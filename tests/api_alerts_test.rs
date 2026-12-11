// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::disallowed_methods)]

mod common;

use axum::http::{Method, StatusCode};
use common::api_harness::{build_test_harness, send_json_request, send_text_request};
use kube_quarantine::api::problem::PROBLEM_JSON_CONTENT_TYPE;
use std::error::Error;

fn wazuh_alert_bytes(event_id: &str, timestamp: &str) -> Vec<u8> {
    format!(
        r#"{{
            "id": "{event_id}",
            "timestamp": "{timestamp}",
            "rule": {{ "id": "100201", "level": 12, "description": "Reverse shell spawned" }},
            "agent": {{ "id": "012", "name": "checkout-api-7f9d8c-x1y2z", "ip": "10.244.2.15" }},
            "data": {{ "kubernetes": {{ "namespace_name": "payments", "pod_name": "checkout-api-7f9d8c-x1y2z" }} }}
        }}"#
    )
    .into_bytes()
}

#[tokio::test]
async fn ingests_wazuh_alert_with_201_then_deduplicates_with_202() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;
    let first_body = wazuh_alert_bytes("evt-http-1", "2023-11-14T22:13:20Z");
    let first_sig = harness.verifier.sign(&first_body);

    let (status1, _, json1) = send_json_request(
        &harness.router,
        Method::POST,
        "/api/v1/alerts/wazuh",
        &[("x-wazuh-signature", &first_sig), ("x-request-id", "req-1")],
        first_body,
    )
    .await?;
    assert_eq!(status1, StatusCode::CREATED);
    assert_eq!(json1["deduplicated"], false);
    assert_eq!(json1["occurrence_count"], 1);

    let second_body = wazuh_alert_bytes("evt-http-2", "2023-11-14T22:14:10Z");
    let second_sig = harness.verifier.sign(&second_body);
    let (status2, _, json2) = send_json_request(
        &harness.router,
        Method::POST,
        "/api/v1/alerts/wazuh",
        &[("x-wazuh-signature", &second_sig)],
        second_body,
    )
    .await?;
    assert_eq!(status2, StatusCode::ACCEPTED);
    assert_eq!(json2["deduplicated"], true);
    assert_eq!(json2["occurrence_count"], 2);
    assert_eq!(json1["incident_id"], json2["incident_id"]);
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_hmac_signature_with_rfc7807_problem_details() -> Result<(), Box<dyn Error>>
{
    let harness = build_test_harness().await?;
    let body = wazuh_alert_bytes("evt-http-bad-sig", "2023-11-14T22:13:20Z");

    let (status, content_type, json) = send_json_request(
        &harness.router,
        Method::POST,
        "/api/v1/alerts/wazuh",
        &[("x-wazuh-signature", "sha256=deadbeef")],
        body,
    )
    .await?;

    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(content_type, PROBLEM_JSON_CONTENT_TYPE);
    assert_eq!(json["status"], 401);
    assert_eq!(json["instance"], "/api/v1/alerts/wazuh");
    assert!(json["type"].as_str().is_some());
    Ok(())
}

#[tokio::test]
async fn exposes_prometheus_metrics_after_alert_remediation() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;
    let body = wazuh_alert_bytes("evt-http-metrics", "2023-11-14T22:13:20Z");
    let sig = harness.verifier.sign(&body);

    let (status, _, _) = send_json_request(
        &harness.router,
        Method::POST,
        "/api/v1/alerts/wazuh",
        &[("x-wazuh-signature", &sig)],
        body,
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED);

    let (metrics_status, content_type, metrics_text) =
        send_text_request(&harness.router, "/metrics").await?;
    assert_eq!(metrics_status, StatusCode::OK);
    assert!(content_type.starts_with("text/plain"));
    assert!(
        metrics_text.contains("kq_alerts_received_total{severity=\"high\",rule_id=\"100201\"} 1")
    );
    assert!(metrics_text.contains("kq_active_isolated_pods{namespace=\"payments\"} 1"));
    assert!(metrics_text.contains("kq_remediation_duration_seconds_count 1"));
    Ok(())
}
