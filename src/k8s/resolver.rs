// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::ids::{NamespaceName, PodName},
    error::K8sError,
    k8s::client::K8sClient,
    wazuh::extractor::TargetCandidate,
};
use k8s_openapi::api::core::v1::{ContainerStatus, Pod};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Controller reference extracted from `metadata.ownerReferences`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerController {
    pub kind: String,
    pub name: String,
    pub uid: String,
}

impl OwnerController {
    /// Returns `true` when the pod is managed by a controller that recreates evicted pods.
    #[must_use]
    pub fn supports_controlled_rollout(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "ReplicaSet" | "Deployment" | "StatefulSet" | "DaemonSet"
        )
    }
}

/// Resolved Kubernetes Pod metadata, labels, controller ownership, and container list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPod {
    pub namespace: NamespaceName,
    pub pod_name: PodName,
    pub pod_uid: Option<String>,
    pub pod_ip: Option<String>,
    pub labels: BTreeMap<String, String>,
    pub containers: Vec<String>,
    pub owner: Option<OwnerController>,
}

/// Evaluates ordered [`TargetCandidate`] entries until one resolves to an eligible active Pod.
///
/// # Errors
///
/// Returns [`K8sError::AmbiguousPodMatch`] immediately if a candidate matches multiple pods,
/// [`K8sError::Api`] on Kubernetes API errors, or [`K8sError::PodNotFound`] if none match.
pub async fn resolve_from_candidates<C: K8sClient + ?Sized>(
    client: &C,
    candidates: &[TargetCandidate],
) -> Result<ResolvedPod, K8sError> {
    for candidate in candidates {
        match resolve_target_pod(client, candidate).await {
            Ok(resolved) => return Ok(resolved),
            Err(K8sError::PodNotFound(_)) => {}
            Err(err) => return Err(err),
        }
    }
    Err(K8sError::PodNotFound(format!("{candidates:?}")))
}

/// Resolves a single [`TargetCandidate`] to a unique, active, non-hostNetwork Kubernetes [`Pod`].
///
/// # Errors
///
/// Returns [`K8sError::PodNotFound`] when no eligible active pod matches,
/// [`K8sError::AmbiguousPodMatch`] when multiple active pods match, or [`K8sError::Api`] on
/// Kubernetes API failures.
pub async fn resolve_target_pod<C: K8sClient + ?Sized>(
    client: &C,
    candidate: &TargetCandidate,
) -> Result<ResolvedPod, K8sError> {
    if let Some(ref pod_name) = candidate.pod_name {
        return resolve_by_pod_name(client, candidate.namespace.as_ref(), pod_name).await;
    }

    let pods = client.list_pods(candidate.namespace.as_ref()).await?;
    let active_pods: Vec<&Pod> = pods.iter().filter(|p| is_eligible_active_pod(p)).collect();

    if let Some(ref container_id) = candidate.container_id
        && let Some(pod) =
            select_unique(&active_pods, &format!("container_id={container_id}"), |p| {
                pod_has_container_id(p, container_id)
            })?
    {
        return pod_to_resolved(pod);
    }

    if let Some(ip) = candidate.pod_ip
        && let Some(pod) = select_unique(&active_pods, &format!("pod_ip={ip}"), |p| {
            pod_has_ip(p, &ip.to_string())
        })?
    {
        return pod_to_resolved(pod);
    }

    Err(K8sError::PodNotFound(format!("{candidate:?}")))
}

async fn resolve_by_pod_name<C: K8sClient + ?Sized>(
    client: &C,
    namespace: Option<&NamespaceName>,
    pod_name: &PodName,
) -> Result<ResolvedPod, K8sError> {
    if let Some(ns) = namespace {
        let pod = client
            .get_pod(ns, pod_name)
            .await?
            .filter(is_eligible_active_pod)
            .ok_or_else(|| K8sError::PodNotFound(format!("{ns}/{pod_name}")))?;
        return pod_to_resolved(&pod);
    }

    let pods = client.list_pods(None).await?;
    let active: Vec<&Pod> = pods.iter().filter(|p| is_eligible_active_pod(p)).collect();
    let matched = select_unique(&active, &format!("pod_name={pod_name}"), |p| {
        p.metadata.name.as_deref() == Some(pod_name.as_str())
    })?
    .ok_or_else(|| K8sError::PodNotFound(pod_name.to_string()))?;

    pod_to_resolved(matched)
}

fn select_unique<'a, F>(
    pods: &[&'a Pod],
    selector: &str,
    predicate: F,
) -> Result<Option<&'a Pod>, K8sError>
where
    F: Fn(&Pod) -> bool,
{
    let matches: Vec<&Pod> = pods.iter().copied().filter(|p| predicate(p)).collect();
    match matches.len() {
        0 => Ok(None),
        1 => Ok(Some(matches[0])),
        count => Err(K8sError::AmbiguousPodMatch {
            selector: selector.to_owned(),
            count,
        }),
    }
}

fn is_eligible_active_pod(pod: &Pod) -> bool {
    let host_network = pod
        .spec
        .as_ref()
        .and_then(|s| s.host_network)
        .unwrap_or(false);
    if host_network {
        return false;
    }

    let phase = pod
        .status
        .as_ref()
        .and_then(|s| s.phase.as_deref())
        .unwrap_or("Pending");
    !matches!(phase, "Succeeded" | "Failed")
}

fn pod_has_ip(pod: &Pod, target_ip: &str) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if status.pod_ip.as_deref() == Some(target_ip) {
        return true;
    }
    status
        .pod_ips
        .as_ref()
        .is_some_and(|ips| ips.iter().any(|entry| entry.ip == target_ip))
}

fn pod_has_container_id(pod: &Pod, target_id: &str) -> bool {
    let normalized_target = strip_runtime_prefix(target_id);
    if normalized_target.is_empty() {
        return false;
    }
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    let check_list = |list: Option<&Vec<ContainerStatus>>| {
        list.is_some_and(|items| {
            items.iter().any(|cs| {
                cs.container_id
                    .as_deref()
                    .map(strip_runtime_prefix)
                    .is_some_and(|cid| {
                        cid == normalized_target || cid.starts_with(normalized_target)
                    })
            })
        })
    };
    check_list(status.container_statuses.as_ref())
        || check_list(status.init_container_statuses.as_ref())
}

fn strip_runtime_prefix(raw: &str) -> &str {
    raw.split_once("://").map_or(raw, |(_, id)| id)
}

fn pod_to_resolved(pod: &Pod) -> Result<ResolvedPod, K8sError> {
    let raw_ns = pod.metadata.namespace.as_deref().unwrap_or("default");
    let raw_name = pod
        .metadata
        .name
        .as_deref()
        .ok_or_else(|| K8sError::PodNotFound("pod missing metadata.name".to_owned()))?;

    let namespace = NamespaceName::new(raw_ns).map_err(|e| K8sError::Api {
        operation: "resolve_pod",
        status_code: None,
        message: e.to_string(),
    })?;
    let pod_name = PodName::new(raw_name).map_err(|e| K8sError::Api {
        operation: "resolve_pod",
        status_code: None,
        message: e.to_string(),
    })?;

    let containers = pod
        .spec
        .as_ref()
        .map(|s| s.containers.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default();

    let owner = pod
        .metadata
        .owner_references
        .as_ref()
        .and_then(|refs| refs.iter().find(|r| r.controller.unwrap_or(true)))
        .map(|r| OwnerController {
            kind: r.kind.clone(),
            name: r.name.clone(),
            uid: r.uid.clone(),
        });

    Ok(ResolvedPod {
        namespace,
        pod_name,
        pod_uid: pod.metadata.uid.clone(),
        pod_ip: pod.status.as_ref().and_then(|s| s.pod_ip.clone()),
        labels: pod.metadata.labels.clone().unwrap_or_default(),
        containers,
        owner,
    })
}
