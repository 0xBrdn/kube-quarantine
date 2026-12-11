// SPDX-License-Identifier: Apache-2.0

use crate::common::mock_k8s::{MockK8sClient, sample_pod};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use http_body_util::BodyExt;
use jiff::SignedDuration;
use kube_quarantine::{
    api::{DEFAULT_REQUEST_TIMEOUT, auth::BearerAuthConfig, build_app_router, state::AppState},
    orchestrator::{OrchestratorConfig, OrchestratorDeps, QuarantineOrchestrator},
    policy::{guards::IsolationCircuitBreaker, loader::PlaybookStore},
    store::sqlite::SqliteIncidentStore,
    telemetry::metrics::MetricsRegistry,
    wazuh::{extractor::DEFAULT_POD_CIDRS, signature::HmacVerifier},
};
use serde_json::Value;
use std::{error::Error, sync::Arc};
use tower::ServiceExt;

pub(crate) const TEST_BEARER_TOKEN: &str = "op-secret-token-778899";
pub(crate) const TEST_WEBHOOK_SECRET: &[u8] = b"wazuh-webhook-secret-112233";

const SAMPLE_PLAYBOOK_YAML: &str = r#"
api_version: quarantine.security/v1alpha1
guards:
  dry_run: false
  protected_namespaces:
    - kube-system
  circuit_breaker_max_isolations: 20
  circuit_breaker_window_seconds: 60
rules:
  - name: isolate-reverse-shell
    priority: 100
    match:
      rule_ids: ["100201"]
      min_level: 11
    action:
      type: forensic_snapshot_and_isolate
      ttl_seconds: 1800
"#;

pub(crate) struct ApiTestHarness {
    pub(crate) router: Router,
    pub(crate) verifier: HmacVerifier,
}

pub(crate) async fn build_test_harness() -> Result<ApiTestHarness, Box<dyn Error>> {
    let store = Arc::new(SqliteIncidentStore::connect("sqlite::memory:", 4).await?);
    let k8s = Arc::new(MockK8sClient::default());
    k8s.insert_pod(sample_pod(
        "payments",
        "checkout-api-7f9d8c-x1y2z",
        "uid-checkout-1",
        "10.244.2.15",
        "containerd://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        Some(("ReplicaSet", "checkout-api-7f9d8c", "uid-rs-1")),
    ));

    let playbooks = Arc::new(PlaybookStore::from_yaml_str(SAMPLE_PLAYBOOK_YAML)?);
    let verifier = HmacVerifier::new(TEST_WEBHOOK_SECRET, None)?;
    let orchestrator = build_test_orchestrator(&store, &k8s, &playbooks, &verifier);

    let state = AppState {
        store,
        k8s,
        playbooks,
        orchestrator,
        bearer_auth: BearerAuthConfig::new(TEST_BEARER_TOKEN),
        metrics: Arc::new(MetricsRegistry::new()),
    };

    Ok(ApiTestHarness {
        router: build_app_router(state, DEFAULT_REQUEST_TIMEOUT),
        verifier,
    })
}

fn build_test_orchestrator(
    store: &Arc<SqliteIncidentStore>,
    k8s: &Arc<MockK8sClient>,
    playbooks: &Arc<PlaybookStore>,
    verifier: &HmacVerifier,
) -> Arc<QuarantineOrchestrator<SqliteIncidentStore, MockK8sClient>> {
    let deps = OrchestratorDeps {
        store: Arc::clone(store),
        k8s: Arc::clone(k8s),
        playbooks: Arc::clone(playbooks),
        circuit_breaker: Arc::new(IsolationCircuitBreaker::new()),
        verifier: Arc::new(verifier.clone()),
    };
    Arc::new(QuarantineOrchestrator::new(
        deps,
        OrchestratorConfig {
            dedup_window: SignedDuration::from_secs(300),
            default_forensic_tail_lines: 500,
            collector_egress: None,
            pod_cidrs: DEFAULT_POD_CIDRS.to_vec(),
            max_concurrent_k8s_ops: 8,
            global_dry_run: false,
        },
        None,
    ))
}

pub(crate) async fn send_json_request(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<(StatusCode, String, Value), Box<dyn Error>> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::from(body))?;
    let resp = router.clone().oneshot(req).await?;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)?
    };
    Ok((status, content_type, json))
}

pub(crate) async fn send_text_request(
    router: &Router,
    uri: &str,
) -> Result<(StatusCode, String, String), Box<dyn Error>> {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())?;
    let resp = router.clone().oneshot(req).await?;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = resp.into_body().collect().await?.to_bytes();
    let text = String::from_utf8(bytes.to_vec())?;
    Ok((status, content_type, text))
}
