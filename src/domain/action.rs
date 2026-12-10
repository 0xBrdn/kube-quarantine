// SPDX-License-Identifier: Apache-2.0

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationAction {
    AuditOnly,
    NetworkIsolate,
    ForensicSnapshotAndIsolate,
    TerminateAndRollout,
}

impl RemediationAction {
    #[must_use]
    pub const fn requires_network_isolation(&self) -> bool {
        matches!(
            self,
            Self::NetworkIsolate | Self::ForensicSnapshotAndIsolate | Self::TerminateAndRollout
        )
    }

    #[must_use]
    pub const fn requires_forensic_capture(&self) -> bool {
        matches!(
            self,
            Self::ForensicSnapshotAndIsolate | Self::TerminateAndRollout
        )
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::AuditOnly => "audit_only",
            Self::NetworkIsolate => "network_isolate",
            Self::ForensicSnapshotAndIsolate => "forensic_snapshot_and_isolate",
            Self::TerminateAndRollout => "terminate_and_rollout",
        }
    }
}

impl fmt::Display for RemediationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRule {
    pub cidr: String,
    pub port: u16,
    pub protocol: TransportProtocol,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerLogCapture {
    pub container_name: String,
    pub logs: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicBundle {
    pub captured_at: Timestamp,
    pub container_logs: Vec<ContainerLogCapture>,
    pub pod_status_json: String,
    pub recent_events_json: String,
    pub sha256_digest: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_action_capabilities_accurately() {
        assert!(!RemediationAction::AuditOnly.requires_network_isolation());
        assert!(!RemediationAction::AuditOnly.requires_forensic_capture());

        assert!(RemediationAction::NetworkIsolate.requires_network_isolation());
        assert!(!RemediationAction::NetworkIsolate.requires_forensic_capture());

        assert!(RemediationAction::ForensicSnapshotAndIsolate.requires_network_isolation());
        assert!(RemediationAction::ForensicSnapshotAndIsolate.requires_forensic_capture());

        assert!(RemediationAction::TerminateAndRollout.requires_network_isolation());
        assert!(RemediationAction::TerminateAndRollout.requires_forensic_capture());
    }
}
