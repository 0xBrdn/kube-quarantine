// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::disallowed_methods)]

mod common;

use axum::http::{Method, StatusCode};
use common::api_harness::{
    ApiTestHarness, TEST_BEARER_TOKEN, build_test_harness, send_json_request, send_text_request,
};
use kube_quarantine::api::problem::PROBLEM_JSON_CONTENT_TYPE;
use serde_json::json;
use std::error::Error;

fn auth_header() -> String {
    format!("Bearer {TEST_BEARER_TOKEN}")
}

async fn seed_isolated_incident(harness: &ApiTestHarness) -> Result<String, Box<dyn Error>> {
    let alert = br#"{
        "id": "evt-rel-1",
        "timestamp": "2023-11-14T22:13:20Z",
        "rule": { "id": "100201", "level": 12, "description": "Reverse shell" },
        "agent": { "id": "012", "name": "checkout-api-7f9d8c-x1y2z", "ip": "10.244.2.15" },
        "data": { "kubernetes": { "namespace_name": "payments", "pod_name": "checkout-api-7f9d8c-x1y2z" } }
    }"#;
    let sig = harness.verifier.sign(alert);
    let (_, _, created) = send_json_request(
        &harness.router,
        Method::POST,
        "/api/v1/alerts/wazuh",
        &[("x-wazuh-signature", &sig)],
        alert.to_vec(),
    )
    .await?;
    Ok(created["incident_id"]
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

#[tokio::test]
async fn enforces_bearer_auth_on_operator_endpoints() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;

    let (status_no_auth, content_type, body_no_auth) = send_json_request(
        &harness.router,
        Method::GET,
        "/api/v1/incidents",
        &[],
        Vec::new(),
    )
    .await?;
    assert_eq!(status_no_auth, StatusCode::UNAUTHORIZED);
    assert_eq!(content_type, PROBLEM_JSON_CONTENT_TYPE);
    assert_eq!(body_no_auth["instance"], "/api/v1/incidents");

    let (status_bad_auth, _, _) = send_json_request(
        &harness.router,
        Method::GET,
        "/api/v1/policies",
        &[("authorization", "Bearer wrong-token")],
        Vec::new(),
    )
    .await?;
    assert_eq!(status_bad_auth, StatusCode::UNAUTHORIZED);
    Ok(())
}

#[tokio::test]
async fn lists_and_inspects_isolated_incident() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;
    let incident_id = seed_isolated_incident(&harness).await?;
    let bearer = auth_header();

    let (list_status, _, list_json) = send_json_request(
        &harness.router,
        Method::GET,
        "/api/v1/incidents?namespace=payments&status=isolated",
        &[("authorization", &bearer)],
        Vec::new(),
    )
    .await?;
    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(list_json["total"], 1);

    let detail_uri = format!("/api/v1/incidents/{incident_id}");
    let (det_status, _, det_json) = send_json_request(
        &harness.router,
        Method::GET,
        &detail_uri,
        &[("authorization", &bearer)],
        Vec::new(),
    )
    .await?;
    assert_eq!(det_status, StatusCode::OK);
    assert_eq!(
        det_json["forensic_snapshots"].as_array().map(Vec::len),
        Some(1)
    );
    Ok(())
}

#[tokio::test]
async fn releases_isolated_incident_and_updates_metrics() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;
    let incident_id = seed_isolated_incident(&harness).await?;
    let bearer = auth_header();

    let release_uri = format!("/api/v1/incidents/{incident_id}/release");
    let release_body = serde_json::to_vec(&json!({
        "operator": "alice@soc.example",
        "reason": "Verified false positive after triage"
    }))?;
    let (rel_status, _, rel_json) = send_json_request(
        &harness.router,
        Method::POST,
        &release_uri,
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
        release_body,
    )
    .await?;
    assert_eq!(rel_status, StatusCode::OK);
    assert_eq!(rel_json["status"], "released");

    let (_, _, metrics_text) = send_text_request(&harness.router, "/metrics").await?;
    assert!(metrics_text.contains("kq_active_isolated_pods{namespace=\"payments\"} 0"));
    Ok(())
}

#[tokio::test]
async fn serves_policies_and_validates_candidate_yaml() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;
    let bearer = auth_header();

    let (get_status, _, get_json) = send_json_request(
        &harness.router,
        Method::GET,
        "/api/v1/policies",
        &[("authorization", &bearer)],
        Vec::new(),
    )
    .await?;
    assert_eq!(get_status, StatusCode::OK);
    assert_eq!(get_json["rule_count"], 1);

    let invalid_req = serde_json::to_vec(&json!({ "yaml": "invalid: [yaml" }))?;
    let (val_status, content_type, val_json) = send_json_request(
        &harness.router,
        Method::POST,
        "/api/v1/policies/validate",
        &[
            ("authorization", &bearer),
            ("content-type", "application/json"),
        ],
        invalid_req,
    )
    .await?;
    assert_eq!(val_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(content_type, PROBLEM_JSON_CONTENT_TYPE);
    assert_eq!(val_json["instance"], "/api/v1/policies/validate");
    Ok(())
}

#[tokio::test]
async fn reports_healthz_and_readyz_probes_accurately() -> Result<(), Box<dyn Error>> {
    let harness = build_test_harness().await?;

    let (live_status, _, live_json) =
        send_json_request(&harness.router, Method::GET, "/healthz", &[], Vec::new()).await?;
    assert_eq!(live_status, StatusCode::OK);
    assert_eq!(live_json["status"], "ok");

    let (ready_status, _, ready_json) =
        send_json_request(&harness.router, Method::GET, "/readyz", &[], Vec::new()).await?;
    assert_eq!(ready_status, StatusCode::OK);
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["sqlite"], "ok");
    assert_eq!(ready_json["kubernetes"], "ok");
    Ok(())
}
