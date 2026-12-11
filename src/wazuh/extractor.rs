// SPDX-License-Identifier: Apache-2.0

use crate::domain::{
    alert::SecurityAlert,
    ids::{NamespaceName, PodName},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionStrategy {
    KubernetesMetadata,
    ContainerId,
    AgentHostname,
    PodCidrIp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetCandidate {
    pub strategy: ExtractionStrategy,
    pub pod_name: Option<PodName>,
    pub namespace: Option<NamespaceName>,
    pub container_id: Option<String>,
    pub pod_ip: Option<IpAddr>,
}

/// IPv4 CIDR block used to distinguish internal Kubernetes Pod IPs from external endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    mask: u32,
}

impl Ipv4Cidr {
    #[must_use]
    pub const fn new(base: Ipv4Addr, prefix_len: u8) -> Self {
        let mask = if prefix_len == 0 {
            0
        } else if prefix_len >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let network = base.to_bits() & mask;
        Self { network, mask }
    }

    #[must_use]
    pub const fn contains(self, ip: Ipv4Addr) -> bool {
        (ip.to_bits() & self.mask) == self.network
    }
}

/// Default internal Pod/Cluster IPv4 ranges covering standard CNI plugins (Calico, Flannel, Cilium, Kind).
pub const DEFAULT_POD_CIDRS: &[Ipv4Cidr] = &[
    Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
    Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
    Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16),
];

/// Extracts ordered target workload candidates from a normalized [`SecurityAlert`].
#[must_use]
pub fn extract_target_candidates(
    alert: &SecurityAlert,
    pod_cidrs: &[Ipv4Cidr],
) -> Vec<TargetCandidate> {
    let mut candidates = Vec::new();

    if let Some(k8s) = extract_from_kubernetes_metadata(alert) {
        candidates.push(k8s);
    }
    if let Some(container) = extract_from_container_context(alert) {
        candidates.push(container);
    }
    if let Some(hostname) = extract_from_agent_hostname(alert) {
        candidates.push(hostname);
    }
    candidates.extend(extract_from_pod_cidrs(alert, pod_cidrs));

    candidates
}

fn extract_from_kubernetes_metadata(alert: &SecurityAlert) -> Option<TargetCandidate> {
    let k8s = alert
        .raw_payload
        .get("data")
        .and_then(|d| d.get("kubernetes"))
        .and_then(Value::as_object);

    let pod_name = alert.container.pod_name.clone().or_else(|| {
        k8s.and_then(|obj| obj.get("pod_name").or_else(|| obj.get("pod")))
            .and_then(Value::as_str)
            .and_then(|s| PodName::new(s).ok())
    });

    let namespace = alert.container.namespace.clone().or_else(|| {
        k8s.and_then(|obj| obj.get("namespace_name").or_else(|| obj.get("namespace")))
            .and_then(Value::as_str)
            .and_then(|s| NamespaceName::new(s).ok())
    });

    let pod_ip = k8s
        .and_then(|obj| obj.get("pod_ip").or_else(|| obj.get("podIP")))
        .and_then(Value::as_str)
        .and_then(|s| s.trim().parse::<IpAddr>().ok());

    if pod_name.is_none() && namespace.is_none() && pod_ip.is_none() {
        return None;
    }

    Some(TargetCandidate {
        strategy: ExtractionStrategy::KubernetesMetadata,
        pod_name,
        namespace,
        container_id: None,
        pod_ip,
    })
}

fn extract_from_container_context(alert: &SecurityAlert) -> Option<TargetCandidate> {
    let raw_id = alert
        .container
        .container_id
        .as_deref()
        .or_else(|| extract_cgroup_container_id(&alert.raw_payload))?;

    let normalized = normalize_container_id(raw_id)?;

    Some(TargetCandidate {
        strategy: ExtractionStrategy::ContainerId,
        pod_name: None,
        namespace: alert.container.namespace.clone(),
        container_id: Some(normalized),
        pod_ip: None,
    })
}

fn normalize_container_id(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("containerd://")
        .or_else(|| raw.trim().strip_prefix("docker://"))
        .or_else(|| raw.trim().strip_prefix("cri-o://"))
        .unwrap_or_else(|| raw.trim());

    if stripped.len() < 12 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }

    Some(stripped.to_ascii_lowercase())
}

fn extract_cgroup_container_id(payload: &Value) -> Option<&str> {
    let cgroup_str = payload
        .get("data")
        .and_then(|d| {
            d.get("cgroup")
                .or_else(|| d.get("process").and_then(|p| p.get("cgroup")))
        })
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("syscheck")
                .and_then(|s| s.get("path"))
                .and_then(Value::as_str)
        })?;

    cgroup_str
        .split(['/', '-', '.'])
        .find(|&segment| segment.len() >= 32 && segment.chars().all(|c| c.is_ascii_hexdigit()))
}

fn extract_from_agent_hostname(alert: &SecurityAlert) -> Option<TargetCandidate> {
    let pod_name = PodName::new(&alert.agent_name).ok()?;
    if !looks_like_k8s_pod(pod_name.as_str()) {
        return None;
    }

    Some(TargetCandidate {
        strategy: ExtractionStrategy::AgentHostname,
        pod_name: Some(pod_name),
        namespace: alert.container.namespace.clone(),
        container_id: None,
        pod_ip: None,
    })
}

fn looks_like_k8s_pod(name: &str) -> bool {
    let parts: Vec<&str> = name.split('-').collect();
    if parts.len() < 2 {
        return false;
    }
    // Exclude standard worker/control-plane node naming conventions.
    if name.starts_with("ip-")
        || name.contains("worker")
        || name.contains("control-plane")
        || name.contains("master")
        || name.contains("node-")
    {
        return false;
    }
    // StatefulSet ordinal (e.g. redis-0) or Deployment ReplicaSet suffix (e.g. api-6d8f9c-abcde).
    let last = parts.last().copied().unwrap_or_default();
    let is_ordinal = !last.is_empty() && last.chars().all(|c| c.is_ascii_digit());
    let is_pod_hash = last.len() == 5
        && last
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    is_ordinal || is_pod_hash
}

fn extract_from_pod_cidrs(alert: &SecurityAlert, pod_cidrs: &[Ipv4Cidr]) -> Vec<TargetCandidate> {
    let mut ips = Vec::new();

    if let Some(ip) = alert.agent_ip.filter(|ip| is_pod_ip(*ip, pod_cidrs)) {
        ips.push(ip);
    }
    if let Some(dst) = &alert.dst
        && is_pod_ip(dst.ip, pod_cidrs)
        && !ips.contains(&dst.ip)
    {
        ips.push(dst.ip);
    }
    if let Some(src) = &alert.src
        && is_pod_ip(src.ip, pod_cidrs)
        && !ips.contains(&src.ip)
    {
        ips.push(src.ip);
    }

    ips.into_iter()
        .map(|ip| TargetCandidate {
            strategy: ExtractionStrategy::PodCidrIp,
            pod_name: None,
            namespace: alert.container.namespace.clone(),
            container_id: None,
            pod_ip: Some(ip),
        })
        .collect()
}

fn is_pod_ip(ip: IpAddr, pod_cidrs: &[Ipv4Cidr]) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() || v4.is_broadcast() {
                return false;
            }
            pod_cidrs.iter().any(|cidr| cidr.contains(v4))
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && v6.is_unique_local(),
    }
}
