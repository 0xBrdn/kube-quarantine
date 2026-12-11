// SPDX-License-Identifier: Apache-2.0

use crate::{
    api::{problem::ProblemDetails, state::AppState},
    domain::{
        action::RemediationAction,
        ids::IncidentId,
        incident::{Incident, IncidentStatus},
    },
    k8s::client::K8sClient,
    orchestrator::IngestionOutcome,
    store::repository::IncidentRepository,
    telemetry::metrics::MetricsRegistry,
};
use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::Serialize;
use std::time::{Duration, Instant};

const WAZUH_SIGNATURE_HEADER: &str = "x-wazuh-signature";
const REQUEST_ID_HEADER: &str = "x-request-id";
const ALERT_ROUTE_PATH: &str = "/api/v1/alerts/wazuh";

#[derive(Debug, Serialize)]
pub struct AlertIngestionResponse {
    pub incident_id: IncidentId,
    pub status: IncidentStatus,
    pub action: RemediationAction,
    pub deduplicated: bool,
    pub occurrence_count: u64,
    pub policy_name: String,
    pub network_policy_name: Option<String>,
    pub forensic_captured: bool,
}

impl AlertIngestionResponse {
    fn from_outcome(incident: &Incident, deduplicated: bool, forensic_captured: bool) -> Self {
        Self {
            incident_id: incident.id,
            status: incident.status,
            action: incident.action,
            deduplicated,
            occurrence_count: incident.occurrence_count,
            policy_name: incident.policy_name.clone(),
            network_policy_name: incident.network_policy_name.clone(),
            forensic_captured,
        }
    }
}

/// Handles `POST /api/v1/alerts/wazuh` with constant-time HMAC-SHA256 verification.
pub async fn ingest_wazuh_alert<R, K>(
    State(state): State<AppState<R, K>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let started = Instant::now();
    let request_id = extract_header(&headers, REQUEST_ID_HEADER).unwrap_or("none");
    let signature = extract_header(&headers, WAZUH_SIGNATURE_HEADER);

    tracing::info!(
        request_id = %request_id,
        payload_bytes = body.len(),
        "received Wazuh webhook alert"
    );

    match state
        .orchestrator
        .ingest_wazuh_alert(&body, signature, Timestamp::now())
        .await
    {
        Ok(outcome) => {
            record_ingestion_metrics(&state.metrics, &outcome, started.elapsed());
            let status = if outcome.deduplicated {
                StatusCode::ACCEPTED
            } else {
                StatusCode::CREATED
            };
            let payload = AlertIngestionResponse::from_outcome(
                &outcome.incident,
                outcome.deduplicated,
                outcome.forensic_bundle.is_some(),
            );
            (status, Json(payload)).into_response()
        }
        Err(err) => ProblemDetails::from_app_error(&err)
            .with_instance(ALERT_ROUTE_PATH)
            .into_response(),
    }
}

fn record_ingestion_metrics(
    metrics: &MetricsRegistry,
    outcome: &IngestionOutcome,
    elapsed: Duration,
) {
    metrics.observe_remediation_duration_seconds(elapsed.as_secs_f64());
    metrics.record_alert_received(
        outcome.incident.severity.as_str(),
        outcome.incident.rule_id.as_str(),
    );
    let outcome_label = if outcome.deduplicated {
        "deduplicated"
    } else {
        "applied"
    };
    metrics.record_quarantine_action(
        outcome.incident.namespace.as_str(),
        outcome.incident.action.as_str(),
        outcome_label,
    );
    if !outcome.deduplicated && outcome.incident.status == IncidentStatus::Isolated {
        metrics.inc_active_isolated_pods(outcome.incident.namespace.as_str());
    }
}

fn extract_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}
