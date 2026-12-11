// SPDX-License-Identifier: Apache-2.0

use crate::{
    error::K8sError,
    k8s::{client::K8sClient, resolver::ResolvedPod},
};
use k8s_openapi::{
    api::{core::v1::Pod, policy::v1::Eviction},
    apimachinery::pkg::apis::meta::v1::ObjectMeta,
};

/// Verifies controller ownership and sibling replica health, then evicts the Pod via `/eviction`.
///
/// Using the Kubernetes `Eviction` subresource respects `PodDisruptionBudget` policies.
///
/// # Errors
///
/// Returns [`K8sError::UnsafeEviction`] if the Pod is standalone, lacks a rollout controller, or
/// has no healthy peer replicas, or [`K8sError::Api`] if the Kubernetes eviction call fails.
pub async fn evict_pod_safely<C: K8sClient + ?Sized>(
    client: &C,
    target: &ResolvedPod,
) -> Result<(), K8sError> {
    let owner = target
        .owner
        .as_ref()
        .ok_or_else(|| K8sError::UnsafeEviction {
            namespace: target.namespace.to_string(),
            pod: target.pod_name.to_string(),
            reason: "standalone pod has no ownerReferences controller".to_owned(),
        })?;

    if !owner.supports_controlled_rollout() {
        return Err(K8sError::UnsafeEviction {
            namespace: target.namespace.to_string(),
            pod: target.pod_name.to_string(),
            reason: format!("owner kind '{}' does not support safe rollout", owner.kind),
        });
    }

    let ns_pods = client.list_pods(Some(&target.namespace)).await?;
    let healthy_siblings = ns_pods
        .iter()
        .filter(|p| p.metadata.name.as_deref() != Some(target.pod_name.as_str()))
        .filter(|p| shares_owner(p, &owner.uid))
        .filter(|p| is_pod_ready(p))
        .count();

    if healthy_siblings == 0 {
        return Err(K8sError::UnsafeEviction {
            namespace: target.namespace.to_string(),
            pod: target.pod_name.to_string(),
            reason: format!(
                "no healthy sibling replicas found for {} '{}'",
                owner.kind, owner.name
            ),
        });
    }

    let eviction = Eviction {
        metadata: ObjectMeta {
            name: Some(target.pod_name.to_string()),
            namespace: Some(target.namespace.to_string()),
            ..ObjectMeta::default()
        },
        delete_options: None,
    };

    client
        .evict_pod(&target.namespace, &target.pod_name, &eviction)
        .await
}

fn shares_owner(pod: &Pod, owner_uid: &str) -> bool {
    pod.metadata
        .owner_references
        .as_ref()
        .is_some_and(|refs| refs.iter().any(|r| r.uid == owner_uid))
}

fn is_pod_ready(pod: &Pod) -> bool {
    if pod.metadata.deletion_timestamp.is_some() {
        return false;
    }
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if status.phase.as_deref() != Some("Running") {
        return false;
    }
    status.conditions.as_ref().is_some_and(|conds| {
        conds
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "True")
    })
}
