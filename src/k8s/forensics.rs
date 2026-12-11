// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::action::{ContainerLogCapture, ForensicBundle},
    error::K8sError,
    k8s::{client::K8sClient, resolver::ResolvedPod},
};
use jiff::Timestamp;
use sha2::{Digest, Sha256};

const MAX_LOG_BYTES_PER_CONTAINER: usize = 256 * 1024;

/// Collects container logs, Pod status JSON, and Kubernetes Events into a hashed [`ForensicBundle`].
///
/// # Errors
///
/// Returns [`K8sError`] if Pod inspection or event retrieval fails. Individual container log
/// failures (e.g., pending init container) are recorded inline so partial evidence is preserved.
pub async fn collect_forensic_bundle<C: K8sClient + ?Sized>(
    client: &C,
    target: &ResolvedPod,
    tail_lines: u32,
    now: Timestamp,
) -> Result<ForensicBundle, K8sError> {
    let pod_obj = client.get_pod(&target.namespace, &target.pod_name).await?;
    let pod_status_json = pod_obj
        .as_ref()
        .and_then(|p| serde_json::to_string(&p.status).ok())
        .unwrap_or_else(|| "null".to_owned());

    let events = client
        .list_pod_events(&target.namespace, &target.pod_name)
        .await?;
    let recent_events_json = serde_json::to_string(&events).unwrap_or_else(|_| "[]".to_owned());

    let mut container_logs = Vec::with_capacity(target.containers.len());
    for container in &target.containers {
        let capture = capture_single_container_log(client, target, container, tail_lines).await;
        container_logs.push(capture);
    }

    let sha256_digest =
        compute_bundle_digest(now, &container_logs, &pod_status_json, &recent_events_json);

    Ok(ForensicBundle {
        captured_at: now,
        container_logs,
        pod_status_json,
        recent_events_json,
        sha256_digest,
    })
}

async fn capture_single_container_log<C: K8sClient + ?Sized>(
    client: &C,
    target: &ResolvedPod,
    container: &str,
    tail_lines: u32,
) -> ContainerLogCapture {
    match client
        .get_pod_logs(&target.namespace, &target.pod_name, container, tail_lines)
        .await
    {
        Ok(raw) => {
            if raw.len() > MAX_LOG_BYTES_PER_CONTAINER {
                let mut aligned = raw.len() - MAX_LOG_BYTES_PER_CONTAINER;
                while aligned < raw.len() && !raw.is_char_boundary(aligned) {
                    aligned += 1;
                }
                ContainerLogCapture {
                    container_name: container.to_owned(),
                    logs: raw[aligned..].to_owned(),
                    truncated: true,
                }
            } else {
                ContainerLogCapture {
                    container_name: container.to_owned(),
                    logs: raw,
                    truncated: false,
                }
            }
        }
        Err(err) => ContainerLogCapture {
            container_name: container.to_owned(),
            logs: format!("<log_unavailable: {err}>"),
            truncated: false,
        },
    }
}

fn compute_bundle_digest(
    captured_at: Timestamp,
    logs: &[ContainerLogCapture],
    pod_status_json: &str,
    recent_events_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(captured_at.as_second().to_le_bytes());
    for entry in logs {
        hasher.update(entry.container_name.as_bytes());
        hasher.update(entry.logs.as_bytes());
    }
    hasher.update(pod_status_json.as_bytes());
    hasher.update(recent_events_json.as_bytes());
    let digest = hasher.finalize();

    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}
