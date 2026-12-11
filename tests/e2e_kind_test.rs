// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::disallowed_methods)]

use hmac::{Hmac, Mac};
use k8s_openapi::api::{
    core::v1::{Container, Namespace, Pod, PodSpec},
    networking::v1::NetworkPolicy,
};
use kube::{
    Api, Client,
    api::{DeleteParams, ObjectMeta, PostParams},
};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sha2::Sha256;
use std::{collections::BTreeMap, env, error::Error, time::Duration};
use tokio::time::{Instant, sleep};

type HmacSha256 = Hmac<Sha256>;

struct E2eConfig {
    base_url: String,
    api_token: String,
    hmac_secret: String,
    namespace: String,
    pod_name: String,
}

impl E2eConfig {
    fn from_env() -> Self {
        Self {
            base_url: env::var("KQ_E2E_URL")
                .unwrap_or_else(|_| "http://127.0.0.1:18080".to_owned()),
            api_token: env::var("KQ_E2E_API_TOKEN")
                .unwrap_or_else(|_| "kind-e2e-operator-token".to_owned()),
            hmac_secret: env::var("KQ_E2E_HMAC_SECRET")
                .unwrap_or_else(|_| "kind-e2e-wazuh-hmac-secret".to_owned()),
            namespace: env::var("KQ_E2E_NAMESPACE").unwrap_or_else(|_| "demo-workload".to_owned()),
            pod_name: env::var("KQ_E2E_POD").unwrap_or_else(|_| "checkout-api-e2e".to_owned()),
        }
    }
}

fn sign_payload(secret: &str, body: &[u8]) -> Result<String, Box<dyn Error>> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

async fn ensure_target_pod(client: &Client, cfg: &E2eConfig) -> Result<(), Box<dyn Error>> {
    let ns_api: Api<Namespace> = Api::all(client.clone());
    if ns_api.get_opt(&cfg.namespace).await?.is_none() {
        ns_api
            .create(
                &PostParams::default(),
                &Namespace {
                    metadata: ObjectMeta {
                        name: Some(cfg.namespace.clone()),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            )
            .await?;
    }

    let pods: Api<Pod> = Api::namespaced(client.clone(), &cfg.namespace);
    if pods.get_opt(&cfg.pod_name).await?.is_none() {
        pods.create(&PostParams::default(), &build_target_pod(cfg))
            .await?;
    }

    wait_pod_running(&pods, &cfg.pod_name, Duration::from_secs(90)).await
}

fn build_target_pod(cfg: &E2eConfig) -> Pod {
    Pod {
        metadata: ObjectMeta {
            name: Some(cfg.pod_name.clone()),
            labels: Some(BTreeMap::from([(
                "app".to_owned(),
                "checkout-api".to_owned(),
            )])),
            ..Default::default()
        },
        spec: Some(PodSpec {
            containers: vec![Container {
                name: "api".to_owned(),
                image: Some("busybox:1.36.1".to_owned()),
                command: Some(vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "while true; do sleep 10; done".to_owned(),
                ]),
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    }
}

async fn wait_pod_running(
    pods: &Api<Pod>,
    pod_name: &str,
    timeout: Duration,
) -> Result<(), Box<dyn Error>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(pod) = pods.get_opt(pod_name).await? {
            let phase = pod.status.as_ref().and_then(|s| s.phase.as_deref());
            let ip = pod.status.as_ref().and_then(|s| s.pod_ip.as_deref());
            if phase == Some("Running") && ip.is_some() {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for pod {pod_name} to become Running").into());
        }
        sleep(Duration::from_secs(2)).await;
    }
}

async fn ingest_signed_alert(
    http: &reqwest::Client,
    cfg: &E2eConfig,
) -> Result<String, Box<dyn Error>> {
    let alert_body = serde_json::to_vec(&json!({
        "id": "e2e-kind-1796990200.1",
        "timestamp": "2026-12-11T19:01:40.000+0000",
        "rule": {
            "id": "100140",
            "level": 14,
            "description": "Interactive reverse shell spawned inside container",
            "groups": ["syscheck", "attack", "container"]
        },
        "agent": {
            "id": "014",
            "name": cfg.pod_name,
            "ip": "10.244.0.99"
        },
        "data": {
            "kubernetes": {
                "namespace_name": cfg.namespace,
                "pod_name": cfg.pod_name,
                "container_name": "api"
            }
        }
    }))?;

    let sig = sign_payload(&cfg.hmac_secret, &alert_body)?;
    let resp = http
        .post(format!("{}/api/v1/alerts/wazuh", cfg.base_url))
        .header("Content-Type", "application/json")
        .header("X-Wazuh-Signature", sig)
        .header("X-Request-Id", "e2e-kind-req-1")
        .body(alert_body)
        .send()
        .await?;

    assert!(
        resp.status() == StatusCode::CREATED || resp.status() == StatusCode::ACCEPTED,
        "unexpected alert ingestion status: {}",
        resp.status()
    );
    let body: Value = resp.json().await?;
    let incident_id = body["incident_id"]
        .as_str()
        .ok_or("missing incident_id in response")?
        .to_owned();
    Ok(incident_id)
}

async fn verify_isolation_and_release(
    k8s: &Client,
    http: &reqwest::Client,
    cfg: &E2eConfig,
    incident_id: &str,
) -> Result<(), Box<dyn Error>> {
    let np_api: Api<NetworkPolicy> = Api::namespaced(k8s.clone(), &cfg.namespace);
    let np_name = format!("kq-isolate-{incident_id}");
    let np = np_api
        .get_opt(&np_name)
        .await?
        .ok_or_else(|| format!("expected NetworkPolicy {np_name} in cluster"))?;
    let policy_types = np.spec.and_then(|s| s.policy_types).unwrap_or_default();
    assert!(policy_types.contains(&"Ingress".to_owned()));
    assert!(policy_types.contains(&"Egress".to_owned()));

    let pods: Api<Pod> = Api::namespaced(k8s.clone(), &cfg.namespace);
    let pod = pods.get(&cfg.pod_name).await?;
    let labels = pod.metadata.labels.unwrap_or_default();
    assert_eq!(
        labels.get("quarantine.security/status").map(String::as_str),
        Some("isolated")
    );

    let release_resp = http
        .post(format!(
            "{}/api/v1/incidents/{incident_id}/release",
            cfg.base_url
        ))
        .bearer_auth(&cfg.api_token)
        .json(&json!({
            "operator": "e2e-runner@kube-quarantine.io",
            "reason": "Automated KinD E2E verification release"
        }))
        .send()
        .await?;
    assert_eq!(release_resp.status(), StatusCode::OK);
    assert!(np_api.get_opt(&np_name).await?.is_none());
    Ok(())
}

#[tokio::test]
async fn e2e_kind_quarantine_and_release_lifecycle() -> Result<(), Box<dyn Error>> {
    let cfg = E2eConfig::from_env();
    let k8s = Client::try_default().await?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;

    let health = http.get(format!("{}/readyz", cfg.base_url)).send().await?;
    assert_eq!(health.status(), StatusCode::OK);

    ensure_target_pod(&k8s, &cfg).await?;
    let incident_id = ingest_signed_alert(&http, &cfg).await?;
    verify_isolation_and_release(&k8s, &http, &cfg, &incident_id).await?;

    let pods: Api<Pod> = Api::namespaced(k8s, &cfg.namespace);
    let _ = pods.delete(&cfg.pod_name, &DeleteParams::default()).await?;
    Ok(())
}
