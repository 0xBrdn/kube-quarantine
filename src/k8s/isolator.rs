// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        action::{EgressRule, TransportProtocol},
        ids::{IncidentId, NamespaceName, PodName},
    },
    error::K8sError,
    k8s::client::K8sClient,
};
use k8s_openapi::{
    api::networking::v1::{
        IPBlock, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyPeer, NetworkPolicyPort,
        NetworkPolicySpec,
    },
    apimachinery::pkg::{
        apis::meta::v1::{LabelSelector, ObjectMeta},
        util::intstr::IntOrString,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
pub const LABEL_INCIDENT_ID: &str = "quarantine.security/incident-id";
pub const LABEL_POD_UID: &str = "quarantine.security/pod-uid";
pub const LABEL_STATUS: &str = "quarantine.security/status";
pub const LABEL_TARGET_POD: &str = "quarantine.security/target-pod";
pub const MANAGED_BY_VALUE: &str = "kube-quarantine";

/// Configured SIEM / Wazuh collector destination allowed during pod quarantine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorEgressTarget {
    pub cidr: Option<String>,
    pub namespace: Option<String>,
    pub port: u16,
    pub protocol: String,
}

/// Inputs required to construct a deterministic quarantine [`NetworkPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolationSpec<'a> {
    pub incident_id: &'a IncidentId,
    pub namespace: &'a NamespaceName,
    pub pod_name: &'a PodName,
    pub pod_uid: Option<&'a str>,
    pub collector: Option<&'a CollectorEgressTarget>,
    pub extra_egress: &'a [EgressRule],
}

/// Returns the deterministic `NetworkPolicy` resource name (`kq-isolate-<incident_id>`).
#[must_use]
pub fn isolation_policy_name(incident_id: &IncidentId) -> String {
    format!("kq-isolate-{incident_id}")
}

/// Builds an idempotent `NetworkPolicy` isolating a single pod while permitting DNS and collector egress.
#[must_use]
pub fn build_isolation_policy(spec: &IsolationSpec<'_>) -> NetworkPolicy {
    let policy_name = isolation_policy_name(spec.incident_id);
    let mut pod_match_labels = BTreeMap::new();
    match spec.pod_uid.filter(|uid| !uid.trim().is_empty()) {
        Some(uid) => {
            pod_match_labels.insert(LABEL_POD_UID.to_owned(), uid.to_owned());
        }
        None => {
            pod_match_labels.insert(LABEL_INCIDENT_ID.to_owned(), spec.incident_id.to_string());
        }
    }

    let mut meta_labels = BTreeMap::new();
    meta_labels.insert(LABEL_MANAGED_BY.to_owned(), MANAGED_BY_VALUE.to_owned());
    meta_labels.insert(LABEL_INCIDENT_ID.to_owned(), spec.incident_id.to_string());
    meta_labels.insert(LABEL_TARGET_POD.to_owned(), spec.pod_name.to_string());

    let mut egress_rules = vec![build_kube_dns_egress_rule()];
    if let Some(collector) = spec.collector {
        egress_rules.push(build_collector_egress_rule(collector));
    }
    for extra in spec.extra_egress {
        egress_rules.push(build_playbook_egress_rule(extra));
    }

    NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(policy_name),
            namespace: Some(spec.namespace.to_string()),
            labels: Some(meta_labels),
            ..ObjectMeta::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: LabelSelector {
                match_labels: Some(pod_match_labels),
                ..LabelSelector::default()
            },
            policy_types: Some(vec!["Ingress".to_owned(), "Egress".to_owned()]),
            ingress: Some(Vec::new()),
            egress: Some(egress_rules),
        }),
    }
}

/// Applies the quarantine `NetworkPolicy` idempotently via Server-Side Apply.
///
/// # Errors
///
/// Returns [`K8sError`] if the Kubernetes API rejects or fails the apply request.
pub async fn apply_isolation_policy<C: K8sClient + ?Sized>(
    client: &C,
    spec: &IsolationSpec<'_>,
) -> Result<String, K8sError> {
    let policy = build_isolation_policy(spec);
    let name = isolation_policy_name(spec.incident_id);
    client
        .apply_network_policy(spec.namespace, &name, &policy)
        .await?;
    Ok(name)
}

/// Removes a quarantine `NetworkPolicy` from the target namespace (idempotent on `404`).
///
/// # Errors
///
/// Returns [`K8sError`] if deletion fails with a non-404 Kubernetes API error.
pub async fn remove_isolation_policy<C: K8sClient + ?Sized>(
    client: &C,
    namespace: &NamespaceName,
    policy_name: &str,
) -> Result<bool, K8sError> {
    client.delete_network_policy(namespace, policy_name).await
}

fn build_kube_dns_egress_rule() -> NetworkPolicyEgressRule {
    let mut ns_labels = BTreeMap::new();
    ns_labels.insert(
        "kubernetes.io/metadata.name".to_owned(),
        "kube-system".to_owned(),
    );
    let mut pod_labels = BTreeMap::new();
    pod_labels.insert("k8s-app".to_owned(), "kube-dns".to_owned());

    NetworkPolicyEgressRule {
        to: Some(vec![NetworkPolicyPeer {
            namespace_selector: Some(LabelSelector {
                match_labels: Some(ns_labels),
                ..LabelSelector::default()
            }),
            pod_selector: Some(LabelSelector {
                match_labels: Some(pod_labels),
                ..LabelSelector::default()
            }),
            ip_block: None,
        }]),
        ports: Some(vec![netpol_port("UDP", 53), netpol_port("TCP", 53)]),
    }
}

fn build_collector_egress_rule(target: &CollectorEgressTarget) -> NetworkPolicyEgressRule {
    let peer = if let Some(ref cidr) = target.cidr {
        NetworkPolicyPeer {
            ip_block: Some(IPBlock {
                cidr: cidr.clone(),
                except: None,
            }),
            namespace_selector: None,
            pod_selector: None,
        }
    } else {
        let mut ns_labels = BTreeMap::new();
        let ns = target.namespace.as_deref().unwrap_or("wazuh");
        ns_labels.insert("kubernetes.io/metadata.name".to_owned(), ns.to_owned());
        NetworkPolicyPeer {
            namespace_selector: Some(LabelSelector {
                match_labels: Some(ns_labels),
                ..LabelSelector::default()
            }),
            pod_selector: None,
            ip_block: None,
        }
    };

    let proto = if target.protocol.trim().is_empty() {
        "TCP"
    } else {
        target.protocol.as_str()
    };

    NetworkPolicyEgressRule {
        to: Some(vec![peer]),
        ports: Some(vec![netpol_port(proto, i32::from(target.port))]),
    }
}

fn build_playbook_egress_rule(rule: &EgressRule) -> NetworkPolicyEgressRule {
    let peer = NetworkPolicyPeer {
        ip_block: Some(IPBlock {
            cidr: rule.cidr.clone(),
            except: None,
        }),
        namespace_selector: None,
        pod_selector: None,
    };
    let proto = match rule.protocol {
        TransportProtocol::Tcp => "TCP",
        TransportProtocol::Udp => "UDP",
    };

    NetworkPolicyEgressRule {
        to: Some(vec![peer]),
        ports: Some(vec![netpol_port(proto, i32::from(rule.port))]),
    }
}

fn netpol_port(protocol: &str, port: i32) -> NetworkPolicyPort {
    NetworkPolicyPort {
        protocol: Some(protocol.to_ascii_uppercase()),
        port: Some(IntOrString::Int(port)),
        end_port: None,
    }
}
