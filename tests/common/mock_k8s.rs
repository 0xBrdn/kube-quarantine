// SPDX-License-Identifier: Apache-2.0

use async_trait::async_trait;
use k8s_openapi::{
    api::{
        core::v1::{
            Container, ContainerStatus, Event, ObjectReference, Pod, PodCondition, PodSpec,
            PodStatus,
        },
        networking::v1::NetworkPolicy,
        policy::v1::Eviction,
    },
    apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference},
};
use kube_quarantine::{
    domain::ids::{NamespaceName, PodName},
    error::K8sError,
    k8s::client::K8sClient,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Mutex,
};

#[derive(Debug, Default)]
struct MockState {
    pods: HashMap<(String, String), Pod>,
    network_policies: HashMap<(String, String), NetworkPolicy>,
    logs: HashMap<(String, String, String), String>,
    events: HashMap<(String, String), Vec<Event>>,
    evictions: Vec<(String, String)>,
    eviction_rejections: HashMap<(String, String), String>,
}

/// Thread-safe in-memory implementation of [`K8sClient`] for fast deterministic tests.
#[derive(Debug, Default)]
pub(crate) struct MockK8sClient {
    state: Mutex<MockState>,
}

impl MockK8sClient {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn insert_pod(&self, pod: Pod) {
        let ns = pod.metadata.namespace.clone().unwrap_or_default();
        let name = pod.metadata.name.clone().unwrap_or_default();
        if let Ok(mut guard) = self.state.lock() {
            guard.pods.insert((ns, name), pod);
        }
    }

    pub(crate) fn set_container_log(&self, ns: &str, pod: &str, container: &str, content: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.logs.insert(
                (ns.to_owned(), pod.to_owned(), container.to_owned()),
                content.to_owned(),
            );
        }
    }

    pub(crate) fn push_event(&self, ns: &str, pod: &str, reason: &str, message: &str) {
        if let Ok(mut guard) = self.state.lock() {
            let evt = Event {
                metadata: ObjectMeta {
                    namespace: Some(ns.to_owned()),
                    ..ObjectMeta::default()
                },
                involved_object: ObjectReference {
                    kind: Some("Pod".to_owned()),
                    name: Some(pod.to_owned()),
                    namespace: Some(ns.to_owned()),
                    ..ObjectReference::default()
                },
                reason: Some(reason.to_owned()),
                message: Some(message.to_owned()),
                ..Event::default()
            };
            guard
                .events
                .entry((ns.to_owned(), pod.to_owned()))
                .or_default()
                .push(evt);
        }
    }

    /// Makes `evict_pod` fail for the given pod, like a `PodDisruptionBudget` rejection (HTTP 429).
    pub(crate) fn reject_eviction(&self, ns: &str, pod: &str, message: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .eviction_rejections
                .insert((ns.to_owned(), pod.to_owned()), message.to_owned());
        }
    }

    #[must_use]
    pub(crate) fn evicted_pods(&self) -> Vec<(String, String)> {
        self.state
            .lock()
            .map(|g| g.evictions.clone())
            .unwrap_or_default()
    }

    #[must_use]
    pub(crate) fn network_policy_count(&self) -> usize {
        self.state.lock().map_or(0, |g| g.network_policies.len())
    }
}

#[async_trait]
impl K8sClient for MockK8sClient {
    async fn get_pod(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
    ) -> Result<Option<Pod>, K8sError> {
        let guard = self.state.lock().map_err(|_| lock_err("get_pod"))?;
        Ok(guard
            .pods
            .get(&(namespace.to_string(), name.to_string()))
            .cloned())
    }

    async fn list_pods(&self, namespace: Option<&NamespaceName>) -> Result<Vec<Pod>, K8sError> {
        let guard = self.state.lock().map_err(|_| lock_err("list_pods"))?;
        Ok(guard
            .pods
            .iter()
            .filter(|((ns, _), _)| namespace.is_none_or(|target| target.as_str() == ns))
            .map(|(_, pod)| pod.clone())
            .collect())
    }

    async fn patch_pod_labels(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        labels_patch: Value,
    ) -> Result<Pod, K8sError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| lock_err("patch_pod_labels"))?;
        let pod = guard
            .pods
            .get_mut(&(namespace.to_string(), name.to_string()))
            .ok_or_else(|| K8sError::PodNotFound(format!("{namespace}/{name}")))?;

        apply_metadata_merge_patch(&mut pod.metadata, &labels_patch);
        Ok(pod.clone())
    }

    async fn apply_network_policy(
        &self,
        namespace: &NamespaceName,
        name: &str,
        policy: &NetworkPolicy,
    ) -> Result<NetworkPolicy, K8sError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| lock_err("apply_network_policy"))?;
        let stored = policy.clone();
        guard
            .network_policies
            .insert((namespace.to_string(), name.to_owned()), stored.clone());
        Ok(stored)
    }

    async fn delete_network_policy(
        &self,
        namespace: &NamespaceName,
        name: &str,
    ) -> Result<bool, K8sError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| lock_err("delete_network_policy"))?;
        Ok(guard
            .network_policies
            .remove(&(namespace.to_string(), name.to_owned()))
            .is_some())
    }

    async fn list_network_policies(
        &self,
        namespace: Option<&NamespaceName>,
        _label_selector: Option<&str>,
    ) -> Result<Vec<NetworkPolicy>, K8sError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| lock_err("list_network_policies"))?;
        Ok(guard
            .network_policies
            .iter()
            .filter(|((ns, _), _)| namespace.is_none_or(|target| target.as_str() == ns))
            .map(|(_, np)| np.clone())
            .collect())
    }

    async fn get_pod_logs(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        container: &str,
        _tail_lines: u32,
    ) -> Result<String, K8sError> {
        let guard = self.state.lock().map_err(|_| lock_err("get_pod_logs"))?;
        guard
            .logs
            .get(&(
                namespace.to_string(),
                name.to_string(),
                container.to_owned(),
            ))
            .cloned()
            .ok_or_else(|| K8sError::Api {
                operation: "get_pod_logs",
                status_code: Some(404),
                message: format!("container '{container}' logs not found"),
            })
    }

    async fn list_pod_events(
        &self,
        namespace: &NamespaceName,
        pod_name: &PodName,
    ) -> Result<Vec<Event>, K8sError> {
        let guard = self.state.lock().map_err(|_| lock_err("list_pod_events"))?;
        Ok(guard
            .events
            .get(&(namespace.to_string(), pod_name.to_string()))
            .cloned()
            .unwrap_or_default())
    }

    async fn evict_pod(
        &self,
        namespace: &NamespaceName,
        name: &PodName,
        _eviction: &Eviction,
    ) -> Result<(), K8sError> {
        let mut guard = self.state.lock().map_err(|_| lock_err("evict_pod"))?;
        let key = (namespace.to_string(), name.to_string());
        if let Some(message) = guard.eviction_rejections.get(&key) {
            return Err(K8sError::Api {
                operation: "evict_pod",
                status_code: Some(429),
                message: message.clone(),
            });
        }
        if guard.pods.remove(&key).is_none() {
            return Err(K8sError::PodNotFound(format!("{namespace}/{name}")));
        }
        guard.evictions.push(key);
        Ok(())
    }

    async fn health_check(&self) -> Result<(), K8sError> {
        Ok(())
    }
}

/// Builds a realistic Running Pod fixture for Kubernetes unit/integration tests.
#[must_use]
pub(crate) fn sample_pod(
    ns: &str,
    name: &str,
    uid: &str,
    ip: &str,
    container_id: &str,
    owner: Option<(&str, &str, &str)>,
) -> Pod {
    let owner_refs = owner.map(|(kind, owner_name, owner_uid)| {
        vec![OwnerReference {
            api_version: "apps/v1".to_owned(),
            kind: kind.to_owned(),
            name: owner_name.to_owned(),
            uid: owner_uid.to_owned(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        }]
    });

    Pod {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(ns.to_owned()),
            uid: Some(uid.to_owned()),
            labels: Some(BTreeMap::from([("app".to_owned(), "web".to_owned())])),
            owner_references: owner_refs,
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            containers: vec![Container {
                name: "app".to_owned(),
                ..Container::default()
            }],
            host_network: Some(false),
            ..PodSpec::default()
        }),
        status: Some(PodStatus {
            phase: Some("Running".to_owned()),
            pod_ip: Some(ip.to_owned()),
            conditions: Some(vec![PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                ..PodCondition::default()
            }]),
            container_statuses: Some(vec![ContainerStatus {
                name: "app".to_owned(),
                container_id: Some(container_id.to_owned()),
                ready: true,
                ..ContainerStatus::default()
            }]),
            ..PodStatus::default()
        }),
    }
}

fn apply_metadata_merge_patch(meta: &mut ObjectMeta, patch: &Value) {
    let Some(meta_obj) = patch.get("metadata").and_then(Value::as_object) else {
        return;
    };
    if let Some(labels_obj) = meta_obj.get("labels").and_then(Value::as_object) {
        let map = meta.labels.get_or_insert_with(BTreeMap::new);
        for (k, v) in labels_obj {
            match v {
                Value::Null => {
                    map.remove(k);
                }
                Value::String(s) => {
                    map.insert(k.clone(), s.clone());
                }
                _ => {}
            }
        }
    }
    if let Some(ann_obj) = meta_obj.get("annotations").and_then(Value::as_object) {
        let map = meta.annotations.get_or_insert_with(BTreeMap::new);
        for (k, v) in ann_obj {
            if let Value::String(s) = v {
                map.insert(k.clone(), s.clone());
            }
        }
    }
}

fn lock_err(operation: &'static str) -> K8sError {
    K8sError::Api {
        operation,
        status_code: None,
        message: "mock state mutex poisoned".to_owned(),
    }
}
