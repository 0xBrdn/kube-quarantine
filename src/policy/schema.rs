// SPDX-License-Identifier: Apache-2.0

use crate::domain::{
    action::{EgressRule, RemediationAction},
    ids::{NamespaceName, RuleId},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SUPPORTED_API_VERSION: &str = "quarantine.security/v1alpha1";
pub const DEFAULT_FORENSIC_TAIL_LINES: u32 = 500;
pub const DEFAULT_CIRCUIT_BREAKER_MAX_ISOLATIONS: u32 = 10;
pub const DEFAULT_CIRCUIT_BREAKER_WINDOW_SECONDS: u64 = 300;

/// Top-level YAML playbook configuration loaded by the policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookConfig {
    #[serde(default = "default_api_version")]
    pub api_version: String,
    #[serde(default)]
    pub guards: GuardSettings,
    #[serde(default)]
    pub rules: Vec<PlaybookRule>,
}

/// Global anti-self-DoS guard configuration embedded in a playbook file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardSettings {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub protected_namespaces: Vec<NamespaceName>,
    #[serde(default = "default_max_isolations")]
    pub circuit_breaker_max_isolations: u32,
    #[serde(default = "default_window_seconds")]
    pub circuit_breaker_window_seconds: u64,
}

impl Default for GuardSettings {
    fn default() -> Self {
        Self {
            dry_run: false,
            protected_namespaces: Vec::new(),
            circuit_breaker_max_isolations: DEFAULT_CIRCUIT_BREAKER_MAX_ISOLATIONS,
            circuit_breaker_window_seconds: DEFAULT_CIRCUIT_BREAKER_WINDOW_SECONDS,
        }
    }
}

/// Single remediation playbook rule evaluated in descending `priority` order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookRule {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(rename = "match")]
    pub matcher: RuleMatcher,
    pub action: ActionSpec,
}

/// Alert and Kubernetes workload selectors for a [`PlaybookRule`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMatcher {
    #[serde(default)]
    pub min_level: Option<u8>,
    #[serde(default)]
    pub max_level: Option<u8>,
    #[serde(default)]
    pub rule_ids: Vec<RuleId>,
    #[serde(default)]
    pub rule_groups: Vec<String>,
    #[serde(default)]
    pub mitre_ids: Vec<String>,
    #[serde(default)]
    pub namespaces: Vec<NamespaceName>,
    #[serde(default)]
    pub pod_labels: BTreeMap<String, String>,
}

/// Remediation parameters triggered when a [`PlaybookRule`] matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSpec {
    #[serde(rename = "type")]
    pub kind: PolicyActionKind,
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub allowed_egress: Vec<EgressRule>,
    #[serde(default = "default_forensic_tail_lines")]
    pub forensic_tail_lines: u32,
}

impl ActionSpec {
    /// Converts this YAML action specification into a canonical [`RemediationAction`].
    #[must_use]
    pub const fn to_remediation_action(&self) -> RemediationAction {
        match self.kind {
            PolicyActionKind::AuditOnly => RemediationAction::AuditOnly,
            PolicyActionKind::NetworkIsolate => RemediationAction::NetworkIsolate,
            PolicyActionKind::ForensicSnapshotAndIsolate => {
                RemediationAction::ForensicSnapshotAndIsolate
            }
            PolicyActionKind::TerminateAndRollout => RemediationAction::TerminateAndRollout,
        }
    }
}

/// Supported remediation action identifiers in YAML playbooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyActionKind {
    AuditOnly,
    NetworkIsolate,
    ForensicSnapshotAndIsolate,
    TerminateAndRollout,
}

fn default_api_version() -> String {
    SUPPORTED_API_VERSION.to_owned()
}

const fn default_enabled() -> bool {
    true
}

const fn default_forensic_tail_lines() -> u32 {
    DEFAULT_FORENSIC_TAIL_LINES
}

const fn default_max_isolations() -> u32 {
    DEFAULT_CIRCUIT_BREAKER_MAX_ISOLATIONS
}

const fn default_window_seconds() -> u64 {
    DEFAULT_CIRCUIT_BREAKER_WINDOW_SECONDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    const SAMPLE_PLAYBOOK_YAML: &str = r"
api_version: quarantine.security/v1alpha1
guards:
  dry_run: false
  protected_namespaces:
    - monitoring
  circuit_breaker_max_isolations: 8
  circuit_breaker_window_seconds: 300
rules:
  - name: isolate-critical-reverse-shell
    description: Isolate and capture logs on reverse shell detection
    priority: 100
    match:
      min_level: 14
      rule_groups:
        - attack
        - containers
      namespaces:
        - prod
      pod_labels:
        tier: backend
    action:
      type: forensic_snapshot_and_isolate
      ttl_seconds: 14400
      forensic_tail_lines: 750
      allowed_egress:
        - cidr: 10.96.10.5/32
          port: 1514
          protocol: TCP
";

    #[test]
    fn deserializes_valid_yaml_playbook_and_converts_actions() -> Result<(), Box<dyn Error>> {
        let config: PlaybookConfig = serde_yaml::from_str(SAMPLE_PLAYBOOK_YAML)?;
        assert_eq!(config.api_version, SUPPORTED_API_VERSION);
        assert_eq!(config.guards.circuit_breaker_max_isolations, 8);
        assert_eq!(config.rules.len(), 1);

        let rule = &config.rules[0];
        assert_eq!(rule.name, "isolate-critical-reverse-shell");
        assert_eq!(rule.priority, 100);
        assert!(rule.enabled);
        assert_eq!(rule.matcher.min_level, Some(14));
        assert_eq!(rule.action.forensic_tail_lines, 750);
        assert_eq!(rule.action.allowed_egress.len(), 1);
        assert_eq!(
            rule.matcher.pod_labels.get("tier").map(String::as_str),
            Some("backend")
        );
        assert_eq!(
            rule.action.to_remediation_action(),
            RemediationAction::ForensicSnapshotAndIsolate
        );
        Ok(())
    }

    #[test]
    fn rejects_unknown_yaml_fields_and_invalid_namespaces() {
        let unknown_field = r"
rules:
  - name: bad-rule
    unknown_key: true
    match:
      min_level: 10
    action:
      type: audit_only
";
        assert!(serde_yaml::from_str::<PlaybookConfig>(unknown_field).is_err());

        let invalid_ns = r"
rules:
  - name: bad-ns-rule
    match:
      namespaces:
        - INVALID_UPPERCASE
    action:
      type: network_isolate
";
        assert!(serde_yaml::from_str::<PlaybookConfig>(invalid_ns).is_err());
    }
}
