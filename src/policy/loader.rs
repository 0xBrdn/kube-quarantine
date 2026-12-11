// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::action::EgressRule,
    error::PolicyError,
    policy::schema::{
        GuardSettings, PlaybookConfig, PlaybookRule, RuleMatcher, SUPPORTED_API_VERSION,
    },
};
use arc_swap::ArcSwap;
use std::{
    collections::HashSet,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_WAZUH_LEVEL: u8 = 16;
const MIN_TTL_SECONDS: u64 = 60;
const MAX_FORENSIC_TAIL_LINES: u32 = 10_000;

/// Thread-safe, lock-free handle to the active [`PlaybookConfig`] supporting atomic hot-reload.
#[derive(Debug, Clone)]
pub struct PlaybookStore {
    source_path: Option<PathBuf>,
    active: Arc<ArcSwap<PlaybookConfig>>,
}

impl PlaybookStore {
    /// Parses, validates, and normalizes a YAML playbook string into an active store.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::YamlSyntax`] if YAML deserialization fails or
    /// [`PolicyError::Validation`] if semantic invariants are violated.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, PolicyError> {
        let config = parse_and_validate_yaml(yaml)?;
        Ok(Self {
            source_path: None,
            active: Arc::new(ArcSwap::from_pointee(config)),
        })
    }

    /// Loads, validates, and normalizes a YAML playbook file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Io`] if the file cannot be read, or a syntax/validation error.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, PolicyError> {
        let path_ref = path.as_ref();
        let raw = read_playbook_file(path_ref)?;
        let config = parse_and_validate_yaml(&raw)?;
        Ok(Self {
            source_path: Some(path_ref.to_path_buf()),
            active: Arc::new(ArcSwap::from_pointee(config)),
        })
    }

    /// Returns a lock-free snapshot of the currently active playbook configuration.
    #[must_use]
    pub fn current(&self) -> Arc<PlaybookConfig> {
        self.active.load_full()
    }

    /// Atomically replaces the active playbook after validating `yaml`.
    /// On failure, the previously active playbook remains untouched.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if parsing or semantic validation fails.
    pub fn reload_from_str(&self, yaml: &str) -> Result<Arc<PlaybookConfig>, PolicyError> {
        let validated = parse_and_validate_yaml(yaml)?;
        let next = Arc::new(validated);
        self.active.store(Arc::clone(&next));
        Ok(next)
    }

    /// Re-reads and atomically swaps the playbook from the configured file path.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Validation`] if this store has no backing file path, or
    /// [`PolicyError::Io`] / [`PolicyError::YamlSyntax`] if reloading fails.
    pub fn reload_from_disk(&self) -> Result<Arc<PlaybookConfig>, PolicyError> {
        let Some(path) = &self.source_path else {
            return Err(PolicyError::Validation(
                "cannot reload from disk: playbook store was initialized in memory".to_owned(),
            ));
        };
        let raw = read_playbook_file(path)?;
        self.reload_from_str(&raw)
    }
}

/// Parses and validates a raw YAML playbook document, sorting rules by descending priority.
///
/// # Errors
///
/// Returns [`PolicyError::YamlSyntax`] or [`PolicyError::Validation`].
pub fn parse_and_validate_yaml(yaml: &str) -> Result<PlaybookConfig, PolicyError> {
    let mut config: PlaybookConfig =
        serde_yaml::from_str(yaml).map_err(|err| PolicyError::YamlSyntax(err.to_string()))?;

    validate_config(&config)?;
    config.rules.sort_by_key(|a| std::cmp::Reverse(a.priority));
    Ok(config)
}

fn read_playbook_file(path: &Path) -> Result<String, PolicyError> {
    fs::read_to_string(path).map_err(|err| PolicyError::Io {
        path: path.display().to_string(),
        reason: err.to_string(),
    })
}

fn validate_config(config: &PlaybookConfig) -> Result<(), PolicyError> {
    if config.api_version != SUPPORTED_API_VERSION {
        return Err(PolicyError::Validation(format!(
            "unsupported api_version '{}', expected '{SUPPORTED_API_VERSION}'",
            config.api_version
        )));
    }
    validate_guards(&config.guards)?;

    let mut seen_names = HashSet::with_capacity(config.rules.len());
    for rule in &config.rules {
        let trimmed_name = rule.name.trim();
        if trimmed_name.is_empty() {
            return Err(PolicyError::Validation(
                "playbook rule name must not be empty".to_owned(),
            ));
        }
        if !seen_names.insert(trimmed_name.to_owned()) {
            return Err(PolicyError::Validation(format!(
                "duplicate playbook rule name '{trimmed_name}'"
            )));
        }
        validate_rule(rule)?;
    }
    Ok(())
}

fn validate_guards(guards: &GuardSettings) -> Result<(), PolicyError> {
    if guards.circuit_breaker_max_isolations == 0 {
        return Err(PolicyError::Validation(
            "circuit_breaker_max_isolations must be at least 1".to_owned(),
        ));
    }
    if guards.circuit_breaker_window_seconds < 10 {
        return Err(PolicyError::Validation(
            "circuit_breaker_window_seconds must be at least 10 seconds".to_owned(),
        ));
    }
    Ok(())
}

fn validate_rule(rule: &PlaybookRule) -> Result<(), PolicyError> {
    validate_matcher(&rule.name, &rule.matcher)?;

    if let Some(ttl) = rule.action.ttl_seconds
        && ttl < MIN_TTL_SECONDS
    {
        return Err(PolicyError::Validation(format!(
            "rule '{}': ttl_seconds ({ttl}) must be at least {MIN_TTL_SECONDS} seconds",
            rule.name
        )));
    }

    if rule.action.forensic_tail_lines == 0
        || rule.action.forensic_tail_lines > MAX_FORENSIC_TAIL_LINES
    {
        return Err(PolicyError::Validation(format!(
            "rule '{}': forensic_tail_lines must be between 1 and {MAX_FORENSIC_TAIL_LINES}",
            rule.name
        )));
    }

    for egress in &rule.action.allowed_egress {
        validate_egress_rule(&rule.name, egress)?;
    }
    Ok(())
}

fn validate_matcher(rule_name: &str, matcher: &RuleMatcher) -> Result<(), PolicyError> {
    if let Some(min) = matcher.min_level
        && min > MAX_WAZUH_LEVEL
    {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': min_level ({min}) exceeds max Wazuh level {MAX_WAZUH_LEVEL}"
        )));
    }
    if let Some(max) = matcher.max_level
        && max > MAX_WAZUH_LEVEL
    {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': max_level ({max}) exceeds max Wazuh level {MAX_WAZUH_LEVEL}"
        )));
    }
    if let (Some(min), Some(max)) = (matcher.min_level, matcher.max_level)
        && min > max
    {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': min_level ({min}) cannot exceed max_level ({max})"
        )));
    }
    if is_matcher_empty(matcher) {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': matcher must specify at least one selector criterion"
        )));
    }
    Ok(())
}

fn is_matcher_empty(matcher: &RuleMatcher) -> bool {
    matcher.min_level.is_none()
        && matcher.max_level.is_none()
        && matcher.rule_ids.is_empty()
        && matcher.rule_groups.is_empty()
        && matcher.mitre_ids.is_empty()
        && matcher.namespaces.is_empty()
        && matcher.pod_labels.is_empty()
}

fn validate_egress_rule(rule_name: &str, egress: &EgressRule) -> Result<(), PolicyError> {
    if egress.port == 0 {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': allowed_egress port must be between 1 and 65535"
        )));
    }

    let Some((addr_str, prefix_str)) = egress.cidr.trim().split_once('/') else {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': invalid CIDR '{}' (expected '<ip>/<prefix>')",
            egress.cidr
        )));
    };

    let ip: IpAddr = addr_str.parse().map_err(|_| {
        PolicyError::Validation(format!(
            "rule '{rule_name}': invalid IP address in CIDR '{}'",
            egress.cidr
        ))
    })?;

    let prefix: u8 = prefix_str.parse().map_err(|_| {
        PolicyError::Validation(format!(
            "rule '{rule_name}': invalid prefix length in CIDR '{}'",
            egress.cidr
        ))
    })?;

    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(PolicyError::Validation(format!(
            "rule '{rule_name}': prefix /{prefix} exceeds /{max_prefix} in CIDR '{}'",
            egress.cidr
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    const VALID_V1: &str = r"
rules:
  - name: low-priority-audit
    priority: 10
    match:
      min_level: 8
    action:
      type: audit_only
  - name: high-priority-isolate
    priority: 90
    match:
      min_level: 12
    action:
      type: network_isolate
      ttl_seconds: 3600
";

    const VALID_V2: &str = r"
rules:
  - name: critical-forensic
    priority: 100
    match:
      min_level: 14
    action:
      type: forensic_snapshot_and_isolate
      ttl_seconds: 7200
";

    #[test]
    fn sorts_rules_by_descending_priority_and_hot_reloads_atomically() -> Result<(), Box<dyn Error>>
    {
        let store = PlaybookStore::from_yaml_str(VALID_V1)?;
        let initial = store.current();
        assert_eq!(initial.rules.len(), 2);
        assert_eq!(initial.rules[0].name, "high-priority-isolate");
        assert_eq!(initial.rules[1].name, "low-priority-audit");

        // Invalid reload must fail without replacing the active ruleset.
        assert!(store.reload_from_str("rules:\n  - name: \"\"\n    match:\n      min_level: 10\n    action:\n      type: audit_only").is_err());
        assert_eq!(store.current().rules[0].name, "high-priority-isolate");

        // Valid reload swaps atomically.
        store.reload_from_str(VALID_V2)?;
        let updated = store.current();
        assert_eq!(updated.rules.len(), 1);
        assert_eq!(updated.rules[0].name, "critical-forensic");
        Ok(())
    }

    #[test]
    fn rejects_semantic_rule_errors() {
        let inverted_levels = r"
rules:
  - name: bad-range
    match:
      min_level: 14
      max_level: 10
    action:
      type: audit_only
";
        assert!(matches!(
            parse_and_validate_yaml(inverted_levels),
            Err(PolicyError::Validation(_))
        ));

        let empty_matcher = r"
rules:
  - name: wildcard-accident
    match: {}
    action:
      type: network_isolate
";
        assert!(matches!(
            parse_and_validate_yaml(empty_matcher),
            Err(PolicyError::Validation(_))
        ));

        let bad_cidr = r"
rules:
  - name: bad-egress
    match:
      min_level: 12
    action:
      type: network_isolate
      allowed_egress:
        - cidr: 10.0.0.1/48
          port: 443
          protocol: TCP
";
        assert!(matches!(
            parse_and_validate_yaml(bad_cidr),
            Err(PolicyError::Validation(_))
        ));
    }
}
