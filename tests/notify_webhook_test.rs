// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::disallowed_methods)]

use hmac::{Hmac, Mac};
use kube_quarantine::{
    domain::{
        action::RemediationAction,
        ids::{IncidentId, NamespaceName, PodName},
        incident::IncidentStatus,
    },
    notify::{
        dispatcher::{NotificationDispatcher, NotificationSink},
        webhook::{OUTBOUND_SIGNATURE_HEADER, WebhookConfig, WebhookSink, WebhookTemplate},
    },
    orchestrator::QuarantineNotification,
};
use serde_json::Value;
use sha2::Sha256;
use std::{error::Error, sync::Arc, time::Duration};
use tokio::sync::watch;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, header_exists, method, path},
};

type HmacSha256 = Hmac<Sha256>;

fn sample_notification() -> Result<QuarantineNotification, Box<dyn Error>> {
    Ok(QuarantineNotification {
        event_type: "incident_isolated".to_owned(),
        incident_id: IncidentId::new(),
        namespace: NamespaceName::new("payments")?.to_string(),
        pod_name: PodName::new("checkout-api-7f9d8c-x1y2z")?.to_string(),
        severity: "critical".to_owned(),
        action: RemediationAction::ForensicSnapshotAndIsolate,
        status: IncidentStatus::Isolated,
        policy_name: "isolate-reverse-shell".to_owned(),
    })
}

fn compute_expected_sig(secret: &[u8], body: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut mac = HmacSha256::new_from_slice(secret)?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

#[tokio::test]
async fn delivers_signed_generic_json_payload_with_valid_hmac() -> Result<(), Box<dyn Error>> {
    let server = MockServer::start().await;
    let secret = b"outbound-webhook-secret-9988";

    Mock::given(method("POST"))
        .and(path("/hooks/soc"))
        .and(header("content-type", "application/json"))
        .and(header("authorization", "Bearer siem-token-123"))
        .and(header_exists(OUTBOUND_SIGNATURE_HEADER))
        .respond_with(ResponseTemplate::new(202))
        .expect(1)
        .mount(&server)
        .await;

    let sink = WebhookSink::new(WebhookConfig {
        url: format!("{}/hooks/soc", server.uri()),
        template: WebhookTemplate::GenericJson,
        signing_secret: Some(secret.to_vec()),
        bearer_token: Some("siem-token-123".to_owned()),
        timeout: Duration::from_secs(5),
        max_attempts: 2,
        base_backoff: Duration::from_millis(10),
    })?;

    let event = sample_notification()?;
    sink.deliver(&event).await?;

    let requests = server
        .received_requests()
        .await
        .ok_or("no requests recorded")?;
    assert_eq!(requests.len(), 1);
    let received_sig = requests[0]
        .headers
        .get(OUTBOUND_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .ok_or("missing signature header")?;
    assert_eq!(
        received_sig,
        compute_expected_sig(secret, &requests[0].body)?
    );

    let json: Value = serde_json::from_slice(&requests[0].body)?;
    assert_eq!(json["source"], "kube-quarantine");
    assert_eq!(json["namespace"], "payments");
    assert_eq!(json["severity"], "critical");
    Ok(())
}

#[tokio::test]
async fn formats_slack_and_ticketing_templates_accurately() -> Result<(), Box<dyn Error>> {
    let event = sample_notification()?;

    let slack_sink = WebhookSink::new(WebhookConfig {
        url: "https://hooks.slack.example/services/T00/B00/XXX".to_owned(),
        template: WebhookTemplate::Slack,
        signing_secret: None,
        bearer_token: None,
        timeout: Duration::from_secs(5),
        max_attempts: 1,
        base_backoff: Duration::from_millis(10),
    })?;
    let slack_json = slack_sink.render_payload(&event)?;
    assert!(
        slack_json["text"]
            .as_str()
            .is_some_and(|t| t.contains("checkout-api-7f9d8c-x1y2z"))
    );
    assert_eq!(slack_json["blocks"][0]["type"], "section");

    let ticket_sink = WebhookSink::new(WebhookConfig {
        url: "https://glpi.example/apirest.php/Ticket".to_owned(),
        template: WebhookTemplate::TicketingRest,
        signing_secret: None,
        bearer_token: None,
        timeout: Duration::from_secs(5),
        max_attempts: 1,
        base_backoff: Duration::from_millis(10),
    })?;
    let ticket_json = ticket_sink.render_payload(&event)?;
    assert_eq!(ticket_json["input"]["urgency"], 5);
    assert!(
        ticket_json["input"]["name"]
            .as_str()
            .is_some_and(|n| n.contains("payments/checkout-api-7f9d8c-x1y2z"))
    );
    Ok(())
}

#[tokio::test]
async fn retries_transient_503_until_success_and_aborts_on_400() -> Result<(), Box<dyn Error>> {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/flaky"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/bad-request"))
        .respond_with(ResponseTemplate::new(400))
        .expect(1)
        .mount(&server)
        .await;

    let event = sample_notification()?;
    let flaky_sink = WebhookSink::new(WebhookConfig {
        url: format!("{}/flaky", server.uri()),
        template: WebhookTemplate::GenericJson,
        signing_secret: None,
        bearer_token: None,
        timeout: Duration::from_secs(5),
        max_attempts: 3,
        base_backoff: Duration::from_millis(10),
    })?;
    flaky_sink.deliver(&event).await?;

    let bad_sink = WebhookSink::new(WebhookConfig {
        url: format!("{}/bad-request", server.uri()),
        template: WebhookTemplate::GenericJson,
        signing_secret: None,
        bearer_token: None,
        timeout: Duration::from_secs(5),
        max_attempts: 3,
        base_backoff: Duration::from_millis(10),
    })?;
    assert!(bad_sink.deliver(&event).await.is_err());
    Ok(())
}

#[tokio::test]
async fn dispatcher_delivers_queued_events_and_drains_on_shutdown() -> Result<(), Box<dyn Error>> {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/dispatch"))
        .respond_with(ResponseTemplate::new(200))
        .expect(2)
        .mount(&server)
        .await;

    let sink = Arc::new(WebhookSink::new(WebhookConfig {
        url: format!("{}/dispatch", server.uri()),
        template: WebhookTemplate::GenericJson,
        signing_secret: None,
        bearer_token: None,
        timeout: Duration::from_secs(5),
        max_attempts: 1,
        base_backoff: Duration::from_millis(10),
    })?);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (dispatcher, handle) = NotificationDispatcher::spawn(8, sink, shutdown_rx);

    assert!(dispatcher.enqueue_non_blocking(sample_notification()?));
    assert!(dispatcher.enqueue_non_blocking(sample_notification()?));

    shutdown_tx.send(true)?;
    handle.await?;
    assert_eq!(dispatcher.dropped_total(), 0);
    Ok(())
}
