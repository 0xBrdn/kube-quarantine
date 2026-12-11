// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::ids::{NamespaceName, PodName},
    error::K8sError,
};
use async_trait::async_trait;
use k8s_openapi::api::{
    core::v1::{Event, Pod},
    networking::v1::NetworkPolicy,
    policy::v1::Eviction,
};
use kube::{
    Api, Client,
    api::{DeleteParams, ListParams, LogParams, Patch, PatchParams, PostParams},
};
use serde_json::Value;
use std::{future::Future, time::Duration};
use tokio::time::sleep;

pub const FIELD_MANAGER: &str = "kube-quarantine";

/// Bounded exponential backoff settings for transient Kubernetes API errors (429, 503, timeouts).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay_ms: 100,
            max_delay_ms: 2_000,
        }
    }
}

impl RetryPolicy {
    #[must_use]
    pub fn backoff_delay(&self, attempt: u32, jitter_seed: u64) -> Duration {
        let exp = 1_u64.checked_shl(attempt.min(10)).unwrap_or(u64::MAX);
        let raw = self.base_delay_ms.saturating_mul(exp);
        let capped = raw.min(self.max_delay_ms);
        let jitter = if capped > 0 {
            jitter_seed % (capped / 4 + 1)
        } else {
            0
        };
        Duration::from_millis(capped.saturating_add(jitter))
    }
}

/// Retries an async Kubernetes operation on transient errors with exponential backoff.
///
/// # Errors
///
/// Returns the last [`K8sError`] once attempts are exhausted or immediately on non-transient errors.
pub async fn with_k8s_retry<T, F, Fut>(policy: RetryPolicy, mut op: F) -> Result<T, K8sError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, K8sError>>,
{
    let total_attempts = policy.max_attempts.max(1);
    let mut attempt = 0_u32;

    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if err.is_transient() && attempt + 1 < total_attempts => {
                let jitter_seed = u64::from(attempt).wrapping_mul(37).wrapping_add(13);
                sleep(policy.backoff_delay(attempt, jitter_seed)).await;
                attempt = attempt.saturating_add(1);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Abstraction over Kubernetes API resources used by `kube-quarantine`.
#[async_trait]
pub trait K8sClient: Send + Sync {
    async fn get_pod(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
    ) -> Result<Option<Pod>, K8sError>;

    async fn list_pods(&self, namespace: Option<&NamespaceName>) -> Result<Vec<Pod>, K8sError>;

    async fn patch_pod_labels(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        labels_patch: Value,
    ) -> Result<Pod, K8sError>;

    async fn apply_network_policy(
        &self,
        namespace: &NamespaceName,
        name: &str,
        policy: &NetworkPolicy,
    ) -> Result<NetworkPolicy, K8sError>;

    async fn delete_network_policy(
        &self,
        namespace: &NamespaceName,
        name: &str,
    ) -> Result<bool, K8sError>;

    async fn list_network_policies(
        &self,
        namespace: Option<&NamespaceName>,
        label_selector: Option<&str>,
    ) -> Result<Vec<NetworkPolicy>, K8sError>;

    async fn get_pod_logs(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        container: &str,
        tail_lines: u32,
    ) -> Result<String, K8sError>;

    async fn list_pod_events(
        &self,
        namespace: &NamespaceName,
        pod_name: &PodName,
    ) -> Result<Vec<Event>, K8sError>;

    async fn evict_pod(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        eviction: &Eviction,
    ) -> Result<(), K8sError>;

    async fn health_check(&self) -> Result<(), K8sError>;
}

/// Production Kubernetes client backed by [`kube::Client`] with automatic transient retries.
#[derive(Clone)]
pub struct KubeRsClient {
    client: Client,
    retry: RetryPolicy,
}

impl std::fmt::Debug for KubeRsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KubeRsClient")
            .field("retry", &self.retry)
            .finish_non_exhaustive()
    }
}

impl KubeRsClient {
    /// Initializes an in-cluster or kubeconfig-backed Kubernetes client.
    ///
    /// # Errors
    ///
    /// Returns [`K8sError::ClientInit`] if cluster discovery fails.
    pub async fn try_default(retry: RetryPolicy) -> Result<Self, K8sError> {
        let client = Client::try_default()
            .await
            .map_err(|e| K8sError::ClientInit(e.to_string()))?;
        Ok(Self { client, retry })
    }

    #[must_use]
    pub const fn new(client: Client, retry: RetryPolicy) -> Self {
        Self { client, retry }
    }
}

#[async_trait]
impl K8sClient for KubeRsClient {
    async fn get_pod(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
    ) -> Result<Option<Pod>, K8sError> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace.as_str());
        with_k8s_retry(self.retry, || async {
            api.get_opt(name.as_str())
                .await
                .map_err(|e| map_kube_err("get_pod", e))
        })
        .await
    }

    async fn list_pods(&self, namespace: Option<&NamespaceName>) -> Result<Vec<Pod>, K8sError> {
        let api: Api<Pod> = match namespace {
            Some(ns) => Api::namespaced(self.client.clone(), ns.as_str()),
            None => Api::all(self.client.clone()),
        };
        with_k8s_retry(self.retry, || async {
            let list = api
                .list(&ListParams::default())
                .await
                .map_err(|e| map_kube_err("list_pods", e))?;
            Ok(list.items)
        })
        .await
    }

    async fn patch_pod_labels(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        labels_patch: Value,
    ) -> Result<Pod, K8sError> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace.as_str());
        let params = PatchParams::apply(FIELD_MANAGER);
        with_k8s_retry(self.retry, || async {
            api.patch(name.as_str(), &params, &Patch::Merge(&labels_patch))
                .await
                .map_err(|e| map_kube_err("patch_pod_labels", e))
        })
        .await
    }

    async fn apply_network_policy(
        &self,
        namespace: &NamespaceName,
        name: &str,
        policy: &NetworkPolicy,
    ) -> Result<NetworkPolicy, K8sError> {
        let api: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace.as_str());
        let params = PatchParams::apply(FIELD_MANAGER).force();
        with_k8s_retry(self.retry, || async {
            api.patch(name, &params, &Patch::Apply(policy))
                .await
                .map_err(|e| map_kube_err("apply_network_policy", e))
        })
        .await
    }

    async fn delete_network_policy(
        &self,
        namespace: &NamespaceName,
        name: &str,
    ) -> Result<bool, K8sError> {
        let api: Api<NetworkPolicy> = Api::namespaced(self.client.clone(), namespace.as_str());
        with_k8s_retry(self.retry, || async {
            match api.delete(name, &DeleteParams::default()).await {
                Ok(_) => Ok(true),
                Err(kube::Error::Api(ref resp)) if resp.code == 404 => Ok(false),
                Err(e) => Err(map_kube_err("delete_network_policy", e)),
            }
        })
        .await
    }

    async fn list_network_policies(
        &self,
        namespace: Option<&NamespaceName>,
        label_selector: Option<&str>,
    ) -> Result<Vec<NetworkPolicy>, K8sError> {
        let api: Api<NetworkPolicy> = match namespace {
            Some(ns) => Api::namespaced(self.client.clone(), ns.as_str()),
            None => Api::all(self.client.clone()),
        };
        let mut params = ListParams::default();
        if let Some(sel) = label_selector {
            params = params.labels(sel);
        }
        with_k8s_retry(self.retry, || async {
            let list = api
                .list(&params)
                .await
                .map_err(|e| map_kube_err("list_network_policies", e))?;
            Ok(list.items)
        })
        .await
    }

    async fn get_pod_logs(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        container: &str,
        tail_lines: u32,
    ) -> Result<String, K8sError> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace.as_str());
        let params = LogParams {
            container: Some(container.to_owned()),
            tail_lines: Some(i64::from(tail_lines)),
            ..LogParams::default()
        };
        with_k8s_retry(self.retry, || async {
            api.logs(name.as_str(), &params)
                .await
                .map_err(|e| map_kube_err("get_pod_logs", e))
        })
        .await
    }

    async fn list_pod_events(
        &self,
        namespace: &NamespaceName,
        pod_name: &PodName,
    ) -> Result<Vec<Event>, K8sError> {
        let api: Api<Event> = Api::namespaced(self.client.clone(), namespace.as_str());
        let field_sel = format!("involvedObject.kind=Pod,involvedObject.name={pod_name}");
        let params = ListParams::default().fields(&field_sel);
        with_k8s_retry(self.retry, || async {
            let list = api
                .list(&params)
                .await
                .map_err(|e| map_kube_err("list_pod_events", e))?;
            Ok(list.items)
        })
        .await
    }

    async fn evict_pod(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        eviction: &Eviction,
    ) -> Result<(), K8sError> {
        let api: Api<Pod> = Api::namespaced(self.client.clone(), namespace.as_str());
        let params = PostParams::default();
        let body = serde_json::to_vec(eviction).map_err(|e| K8sError::Api {
            operation: "evict_pod",
            status_code: None,
            message: e.to_string(),
        })?;
        with_k8s_retry(self.retry, || {
            let payload = body.clone();
            async {
                api.create_subresource::<Eviction>("eviction", name.as_str(), &params, payload)
                    .await
                    .map(|_| ())
                    .map_err(|e| map_kube_err("evict_pod", e))
            }
        })
        .await
    }

    async fn health_check(&self) -> Result<(), K8sError> {
        with_k8s_retry(self.retry, || async {
            self.client
                .apiserver_version()
                .await
                .map(|_| ())
                .map_err(|e| map_kube_err("health_check", e))
        })
        .await
    }
}

fn map_kube_err(operation: &'static str, err: kube::Error) -> K8sError {
    match err {
        kube::Error::Api(resp) => K8sError::Api {
            operation,
            status_code: Some(resp.code),
            message: resp.message,
        },
        other => K8sError::Api {
            operation,
            status_code: None,
            message: other.to_string(),
        },
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn retries_transient_429_and_503_until_success() -> Result<(), K8sError> {
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay_ms: 1,
            max_delay_ms: 10,
        };
        let calls = AtomicU32::new(0);

        let result = with_k8s_retry(policy, || {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            async move {
                match attempt {
                    0 => Err(K8sError::Api {
                        operation: "list_pods",
                        status_code: Some(429),
                        message: "rate limited".to_owned(),
                    }),
                    1 => Err(K8sError::Api {
                        operation: "list_pods",
                        status_code: Some(503),
                        message: "service unavailable".to_owned(),
                    }),
                    _ => Ok("recovered"),
                }
            }
        })
        .await?;

        assert_eq!(result, "recovered");
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn does_not_retry_non_transient_403_forbidden() {
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay_ms: 1,
            max_delay_ms: 10,
        };
        let calls = AtomicU32::new(0);

        let err = with_k8s_retry::<(), _, _>(policy, || {
            calls.fetch_add(1, Ordering::SeqCst);
            async {
                Err(K8sError::Api {
                    operation: "apply_network_policy",
                    status_code: Some(403),
                    message: "forbidden".to_owned(),
                })
            }
        })
        .await;

        assert!(err.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}
