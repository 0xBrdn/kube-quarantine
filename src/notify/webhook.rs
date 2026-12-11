// SPDX-License-Identifier: Apache-2.0

use crate::{
    error::AppError, notify::dispatcher::NotificationSink, orchestrator::QuarantineNotification,
};
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use std::{fmt, time::Duration};
use tokio::time::sleep;

type HmacSha256 = Hmac<Sha256>;

pub const OUTBOUND_SIGNATURE_HEADER: &str = "X-Kube-Quarantine-Signature";

/// Supported outbound payload templates for external SOC and ticketing integrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WebhookTemplate {
    #[default]
    GenericJson,
    Slack,
    TicketingRest,
}

/// Configuration for [`WebhookSink`].
#[derive(Clone)]
pub struct WebhookConfig {
    pub url: String,
    pub template: WebhookTemplate,
    pub signing_secret: Option<Vec<u8>>,
    pub bearer_token: Option<String>,
    pub timeout: Duration,
    pub max_attempts: u32,
    pub base_backoff: Duration,
}

impl fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("url", &self.url)
            .field("template", &self.template)
            .field(
                "signing_secret",
                &self.signing_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .field("base_backoff", &self.base_backoff)
            .finish()
    }
}

/// Outbound HTTP webhook connector with HMAC payload signing and exponential retries.
#[derive(Debug, Clone)]
pub struct WebhookSink {
    client: Client,
    config: WebhookConfig,
}

impl WebhookSink {
    /// Creates a new [`WebhookSink`] with a configured HTTP client timeout.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Config`] if the target URL is empty or the HTTP client cannot be built.
    pub fn new(config: WebhookConfig) -> Result<Self, AppError> {
        if config.url.trim().is_empty() {
            return Err(AppError::Config(
                "webhook target URL must not be empty".to_owned(),
            ));
        }
        let client = Client::builder()
            .timeout(config.timeout)
            .build()
            .map_err(|e| AppError::Config(format!("failed to build webhook HTTP client: {e}")))?;
        Ok(Self { client, config })
    }

    /// Formats a [`QuarantineNotification`] according to the configured [`WebhookTemplate`].
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Config`] if the structured payload cannot be serialized to JSON.
    pub fn render_payload(&self, event: &QuarantineNotification) -> Result<Value, AppError> {
        match self.config.template {
            WebhookTemplate::GenericJson => render_generic_payload(event),
            WebhookTemplate::Slack => render_slack_payload(event),
            WebhookTemplate::TicketingRest => render_ticketing_payload(event),
        }
    }

    async fn send_once(&self, body: &[u8]) -> Result<(), DeliveryAttemptError> {
        let mut req = self
            .client
            .post(&self.config.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec());

        if let Some(ref token) = self.config.bearer_token {
            req = req.bearer_auth(token);
        }
        if let Some(ref secret) = self.config.signing_secret {
            let sig = sign_payload(secret, body);
            req = req.header(OUTBOUND_SIGNATURE_HEADER, sig);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| DeliveryAttemptError::Transient(e.to_string()))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        if is_retryable_status(status) {
            return Err(DeliveryAttemptError::Transient(format!(
                "HTTP {}",
                status.as_u16()
            )));
        }
        Err(DeliveryAttemptError::Permanent(format!(
            "HTTP {}",
            status.as_u16()
        )))
    }
}

#[derive(Debug)]
enum DeliveryAttemptError {
    Transient(String),
    Permanent(String),
}

#[async_trait]
impl NotificationSink for WebhookSink {
    async fn deliver(&self, notification: &QuarantineNotification) -> Result<(), AppError> {
        let payload = self.render_payload(notification)?;
        let body = serde_json::to_vec(&payload)
            .map_err(|e| AppError::Config(format!("failed to serialize webhook payload: {e}")))?;

        let attempts = self.config.max_attempts.max(1);
        let mut attempt = 0_u32;

        loop {
            match self.send_once(&body).await {
                Ok(()) => return Ok(()),
                Err(DeliveryAttemptError::Transient(reason)) if attempt + 1 < attempts => {
                    let mult = 1_u32.checked_shl(attempt.min(10)).unwrap_or(u32::MAX);
                    sleep(self.config.base_backoff.saturating_mul(mult)).await;
                    attempt = attempt.saturating_add(1);
                    tracing::debug!(
                        incident_id = %notification.incident_id,
                        attempt,
                        reason = %reason,
                        "retrying transient webhook delivery failure"
                    );
                }
                Err(
                    DeliveryAttemptError::Transient(reason)
                    | DeliveryAttemptError::Permanent(reason),
                ) => {
                    return Err(AppError::Config(format!(
                        "webhook delivery to '{}' failed: {reason}",
                        self.config.url
                    )));
                }
            }
        }
    }
}

fn is_retryable_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS
        || status == StatusCode::REQUEST_TIMEOUT
        || status.is_server_error()
}

fn sign_payload(secret: &[u8], body: &[u8]) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        unreachable!("HMAC-SHA256 accepts keys of arbitrary length");
    };
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(digest))
}

#[derive(Serialize)]
struct GenericWebhookPayload<'a> {
    source: &'static str,
    event_type: &'a str,
    incident_id: String,
    namespace: &'a str,
    pod_name: &'a str,
    severity: &'a str,
    action: &'a str,
    status: &'a str,
    policy_name: &'a str,
}

#[derive(Serialize)]
struct SlackWebhookPayload {
    text: String,
    blocks: Vec<SlackSectionBlock>,
}

#[derive(Serialize)]
struct SlackSectionBlock {
    #[serde(rename = "type")]
    block_type: &'static str,
    text: SlackTextObject,
}

#[derive(Serialize)]
struct SlackTextObject {
    #[serde(rename = "type")]
    text_type: &'static str,
    text: String,
}

#[derive(Serialize)]
struct TicketingWebhookPayload {
    input: TicketInput,
}

#[derive(Serialize)]
struct TicketInput {
    name: String,
    content: String,
    urgency: u8,
}

fn serialize_payload<T: Serialize>(value: &T) -> Result<Value, AppError> {
    serde_json::to_value(value)
        .map_err(|e| AppError::Config(format!("failed to serialize notification template: {e}")))
}

fn render_generic_payload(event: &QuarantineNotification) -> Result<Value, AppError> {
    serialize_payload(&GenericWebhookPayload {
        source: "kube-quarantine",
        event_type: &event.event_type,
        incident_id: event.incident_id.to_string(),
        namespace: &event.namespace,
        pod_name: &event.pod_name,
        severity: &event.severity,
        action: event.action.as_str(),
        status: event.status.as_str(),
        policy_name: &event.policy_name,
    })
}

fn render_slack_payload(event: &QuarantineNotification) -> Result<Value, AppError> {
    let summary = format!(
        "[kube-quarantine] `{}` on `{}/{}` (severity: *{}*, action: `{}`)",
        event.event_type, event.namespace, event.pod_name, event.severity, event.action
    );
    let details = format!(
        "*Event:* `{}`\n*Incident:* `{}`\n*Target:* `{}/{}`\n*Severity:* `{}` | *Action:* `{}` | *Policy:* `{}`",
        event.event_type,
        event.incident_id,
        event.namespace,
        event.pod_name,
        event.severity,
        event.action,
        event.policy_name
    );
    serialize_payload(&SlackWebhookPayload {
        text: summary,
        blocks: vec![SlackSectionBlock {
            block_type: "section",
            text: SlackTextObject {
                text_type: "mrkdwn",
                text: details,
            },
        }],
    })
}

fn render_ticketing_payload(event: &QuarantineNotification) -> Result<Value, AppError> {
    let title = format!(
        "[Security Quarantine] {} - {}/{} ({})",
        event.event_type, event.namespace, event.pod_name, event.severity
    );
    let description = format!(
        "Incident ID: {}\nNamespace: {}\nPod: {}\nSeverity: {}\nAction: {}\nStatus: {}\nPolicy: {}",
        event.incident_id,
        event.namespace,
        event.pod_name,
        event.severity,
        event.action,
        event.status,
        event.policy_name
    );
    serialize_payload(&TicketingWebhookPayload {
        input: TicketInput {
            name: title,
            content: description,
            urgency: map_ticket_urgency(&event.severity),
        },
    })
}

fn map_ticket_urgency(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        _ => 2,
    }
}
