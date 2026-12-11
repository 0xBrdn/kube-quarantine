// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        action::{EgressRule, RemediationAction},
        alert::SecurityAlert,
    },
    policy::{
        guards::{
            GuardBlockReason, GuardVerdict, IsolationCircuitBreaker, WorkloadTarget, enforce_guards,
        },
        loader::PlaybookStore,
        schema::{DEFAULT_FORENSIC_TAIL_LINES, PlaybookConfig, PlaybookRule, RuleMatcher},
    },
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Explainable output produced by evaluating an alert and workload against active playbooks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    pub matched_rule: Option<String>,
    pub proposed_action: RemediationAction,
    pub effective_action: RemediationAction,
    pub ttl_seconds: Option<u64>,
    pub allowed_egress: Vec<EgressRule>,
    pub forensic_tail_lines: u32,
    pub blocked_reasons: Vec<GuardBlockReason>,
    pub circuit_breaker_tripped: bool,
}

/// Evaluates an alert against a [`PlaybookStore`] snapshot and enforces anti-self-DoS guards.
#[must_use]
pub fn evaluate_alert(
    store: &PlaybookStore,
    alert: &SecurityAlert,
    target: &WorkloadTarget,
    global_dry_run: bool,
    circuit_breaker: &IsolationCircuitBreaker,
    now: Timestamp,
) -> PolicyDecision {
    let config = store.current();
    evaluate_with_config(&config, alert, target, global_dry_run, circuit_breaker, now)
}

/// Evaluates an alert directly against a concrete [`PlaybookConfig`].
#[must_use]
pub fn evaluate_with_config(
    config: &PlaybookConfig,
    alert: &SecurityAlert,
    target: &WorkloadTarget,
    global_dry_run: bool,
    circuit_breaker: &IsolationCircuitBreaker,
    now: Timestamp,
) -> PolicyDecision {
    let Some(rule) = find_matching_rule(&config.rules, alert, target) else {
        return default_audit_decision();
    };

    let proposed_action = rule.action.to_remediation_action();
    let verdict: GuardVerdict = enforce_guards(
        proposed_action,
        target,
        &config.guards,
        global_dry_run,
        circuit_breaker,
        now,
    );

    PolicyDecision {
        matched_rule: Some(rule.name.clone()),
        proposed_action,
        effective_action: verdict.effective_action,
        ttl_seconds: rule.action.ttl_seconds,
        allowed_egress: rule.action.allowed_egress.clone(),
        forensic_tail_lines: rule.action.forensic_tail_lines,
        blocked_reasons: verdict.blocked_reasons,
        circuit_breaker_tripped: verdict.circuit_breaker_tripped,
    }
}

fn find_matching_rule<'a>(
    rules: &'a [PlaybookRule],
    alert: &SecurityAlert,
    target: &WorkloadTarget,
) -> Option<&'a PlaybookRule> {
    rules
        .iter()
        .filter(|rule| rule.enabled)
        .find(|rule| rule_matches(&rule.matcher, alert, target))
}

fn rule_matches(matcher: &RuleMatcher, alert: &SecurityAlert, target: &WorkloadTarget) -> bool {
    if let Some(min) = matcher.min_level
        && alert.rule_level < min
    {
        return false;
    }
    if let Some(max) = matcher.max_level
        && alert.rule_level > max
    {
        return false;
    }
    if !matcher.rule_ids.is_empty() && !matcher.rule_ids.contains(&alert.rule_id) {
        return false;
    }
    if !matcher.rule_groups.is_empty()
        && !matcher
            .rule_groups
            .iter()
            .any(|g| alert.rule_groups.iter().any(|ag| ag == g))
    {
        return false;
    }
    if !matcher.mitre_ids.is_empty()
        && !matcher
            .mitre_ids
            .iter()
            .any(|m| alert.mitre_ids.iter().any(|am| am == m))
    {
        return false;
    }
    if !matcher.namespaces.is_empty() && !matcher.namespaces.contains(&target.namespace) {
        return false;
    }
    matcher
        .pod_labels
        .iter()
        .all(|(k, v)| target.labels.get(k).is_some_and(|tv| tv == v))
}

const fn default_audit_decision() -> PolicyDecision {
    PolicyDecision {
        matched_rule: None,
        proposed_action: RemediationAction::AuditOnly,
        effective_action: RemediationAction::AuditOnly,
        ttl_seconds: None,
        allowed_egress: Vec::new(),
        forensic_tail_lines: DEFAULT_FORENSIC_TAIL_LINES,
        blocked_reasons: Vec::new(),
        circuit_breaker_tripped: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        domain::{
            alert::{ContainerContext, Severity},
            ids::{AgentId, NamespaceName, RuleId},
        },
        policy::loader::PlaybookStore,
    };
    use serde_json::json;
    use std::{collections::BTreeMap, error::Error};

    fn sample_alert(
        level: u8,
        rule_id: &str,
        groups: &[&str],
    ) -> Result<SecurityAlert, Box<dyn Error>> {
        Ok(SecurityAlert {
            source_alert_id: "alert-1".to_owned(),
            observed_at: Timestamp::from_second(1_700_000_000)?,
            rule_id: RuleId::new(rule_id)?,
            rule_level: level,
            rule_description: "test alert".to_owned(),
            rule_groups: groups.iter().map(|g| (*g).to_owned()).collect(),
            mitre_ids: vec!["T1059.004".to_owned()],
            severity: Severity::from_wazuh_level(level),
            agent_id: AgentId::new("001")?,
            agent_name: "web-api-7f9b8c-abcde".to_owned(),
            agent_ip: None,
            src: None,
            dst: None,
            container: ContainerContext::default(),
            raw_payload: json!({}),
        })
    }

    fn sample_target(ns: &str, tier: Option<&str>) -> Result<WorkloadTarget, Box<dyn Error>> {
        let mut labels = BTreeMap::new();
        if let Some(t) = tier {
            labels.insert("tier".to_owned(), t.to_owned());
        }
        Ok(WorkloadTarget {
            namespace: NamespaceName::new(ns)?,
            labels,
            has_healthy_controller: true,
        })
    }

    const PRIORITY_PLAYBOOK_YAML: &str = r"
rules:
  - name: fallback-medium-audit
    priority: 10
    match:
      min_level: 8
    action:
      type: audit_only
  - name: prod-backend-reverse-shell
    priority: 100
    match:
      min_level: 14
      rule_groups:
        - attack
      namespaces:
        - prod
      pod_labels:
        tier: backend
    action:
      type: forensic_snapshot_and_isolate
      ttl_seconds: 14400
      forensic_tail_lines: 600
";

    #[test]
    fn selects_highest_priority_matching_rule_and_applies_guards() -> Result<(), Box<dyn Error>> {
        let store = PlaybookStore::from_yaml_str(PRIORITY_PLAYBOOK_YAML)?;
        let cb = IsolationCircuitBreaker::new();
        let now = Timestamp::from_second(1_700_000_000)?;

        let critical_alert = sample_alert(14, "100042", &["attack", "containers"])?;
        let prod_backend = sample_target("prod", Some("backend"))?;
        let decision = evaluate_alert(&store, &critical_alert, &prod_backend, false, &cb, now);

        assert_eq!(
            decision.matched_rule.as_deref(),
            Some("prod-backend-reverse-shell")
        );
        assert_eq!(
            decision.effective_action,
            RemediationAction::ForensicSnapshotAndIsolate
        );
        assert_eq!(decision.ttl_seconds, Some(14400));
        assert_eq!(decision.forensic_tail_lines, 600);
        assert!(!decision.circuit_breaker_tripped);

        let staging_backend = sample_target("staging", Some("backend"))?;
        let fallback = evaluate_alert(&store, &critical_alert, &staging_backend, false, &cb, now);
        assert_eq!(
            fallback.matched_rule.as_deref(),
            Some("fallback-medium-audit")
        );
        assert_eq!(fallback.effective_action, RemediationAction::AuditOnly);
        Ok(())
    }

    #[test]
    fn defaults_to_audit_only_when_no_rule_matches() -> Result<(), Box<dyn Error>> {
        let yaml = r"
rules:
  - name: high-severity-only
    priority: 50
    match:
      min_level: 12
    action:
      type: network_isolate
";
        let store = PlaybookStore::from_yaml_str(yaml)?;
        let cb = IsolationCircuitBreaker::new();
        let now = Timestamp::from_second(1_700_000_000)?;

        let low_alert = sample_alert(6, "5715", &["syslog"])?;
        let prod = sample_target("prod", None)?;
        let decision = evaluate_alert(&store, &low_alert, &prod, false, &cb, now);

        assert!(decision.matched_rule.is_none());
        assert_eq!(decision.effective_action, RemediationAction::AuditOnly);
        assert_eq!(decision.blocked_reasons, Vec::new());
        Ok(())
    }
}
