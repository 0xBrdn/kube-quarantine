// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::ids::{IncidentId, NamespaceName, PodName},
    error::K8sError,
    k8s::{
        client::K8sClient,
        isolator::{LABEL_INCIDENT_ID, LABEL_POD_UID, LABEL_STATUS},
    },
};
use k8s_openapi::api::core::v1::Pod;
use serde_json::{Map, Value};

pub const ANNOTATION_POLICY_NAME: &str = "quarantine.security/policy";
pub const ANNOTATION_ISOLATED_AT: &str = "quarantine.security/isolated-at";
pub const ANNOTATION_RELEASED_BY: &str = "quarantine.security/released-by";

/// Metadata values applied to a quarantined Pod via strategic merge patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineLabelSpec<'a> {
    pub incident_id: &'a IncidentId,
    pub pod_uid: Option<&'a str>,
    pub policy_name: &'a str,
    pub isolated_at_rfc3339: &'a str,
}

/// Applies quarantine labels and annotations to a compromised Pod via strategic merge patch.
///
/// # Errors
///
/// Returns [`K8sError`] if the Kubernetes API patch fails.
pub async fn apply_quarantine_labels<C: K8sClient + ?Sized>(
    client: &C,
    namespace: &NamespaceName,
    pod_name: &PodName,
    spec: &QuarantineLabelSpec<'_>,
) -> Result<Pod, K8sError> {
    let mut labels = Map::new();
    labels.insert(
        LABEL_STATUS.to_owned(),
        Value::String("isolated".to_owned()),
    );
    labels.insert(
        LABEL_INCIDENT_ID.to_owned(),
        Value::String(spec.incident_id.to_string()),
    );
    if let Some(uid) = spec.pod_uid.filter(|u| !u.trim().is_empty()) {
        labels.insert(LABEL_POD_UID.to_owned(), Value::String(uid.to_owned()));
    }

    let mut annotations = Map::new();
    annotations.insert(
        ANNOTATION_POLICY_NAME.to_owned(),
        Value::String(spec.policy_name.to_owned()),
    );
    annotations.insert(
        ANNOTATION_ISOLATED_AT.to_owned(),
        Value::String(spec.isolated_at_rfc3339.to_owned()),
    );

    let patch = wrap_metadata_patch(labels, annotations);
    client.patch_pod_labels(namespace, pod_name, patch).await
}

/// Removes active quarantine labels from a Pod and records the releasing operator in annotations.
///
/// # Errors
///
/// Returns [`K8sError`] if the Kubernetes API patch fails (returns `Ok(None)` if pod already gone).
pub async fn clear_quarantine_labels<C: K8sClient + ?Sized>(
    client: &C,
    namespace: &NamespaceName,
    pod_name: &PodName,
    operator: &str,
) -> Result<Option<Pod>, K8sError> {
    if client.get_pod(namespace, pod_name).await?.is_none() {
        return Ok(None);
    }

    let mut labels = Map::new();
    labels.insert(LABEL_STATUS.to_owned(), Value::Null);
    labels.insert(LABEL_INCIDENT_ID.to_owned(), Value::Null);
    labels.insert(LABEL_POD_UID.to_owned(), Value::Null);

    let mut annotations = Map::new();
    annotations.insert(
        ANNOTATION_RELEASED_BY.to_owned(),
        Value::String(operator.to_owned()),
    );

    let patch = wrap_metadata_patch(labels, annotations);
    let updated = client.patch_pod_labels(namespace, pod_name, patch).await?;
    Ok(Some(updated))
}

fn wrap_metadata_patch(labels: Map<String, Value>, annotations: Map<String, Value>) -> Value {
    let mut metadata = Map::new();
    metadata.insert("labels".to_owned(), Value::Object(labels));
    metadata.insert("annotations".to_owned(), Value::Object(annotations));

    let mut root = Map::new();
    root.insert("metadata".to_owned(), Value::Object(metadata));
    Value::Object(root)
}
