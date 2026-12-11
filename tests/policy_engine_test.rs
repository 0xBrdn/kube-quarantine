// SPDX-License-Identifier: Apache-2.0

use jiff::{SignedDuration, Timestamp};
use kube_quarantine::{
    domain::{
        action::RemediationAction,
        alert::{ContainerContext, SecurityAlert, Severity},
        ids::{AgentId, NamespaceName, RuleId},
    },
    policy::{
        engine::evaluate_alert,
        guards::{EXEMPT_LABEL_KEY, EXEMPT_LABEL_VALUE, IsolationCircuitBreaker, WorkloadTarget},
        loader::PlaybookStore,
    },
};
use serde_json::json;
use std::{collections::BTreeMap, error::Error};

fn make_alert(level: u8, rule_id: &str, groups: &[&str]) -> Result<SecurityAlert, Box<dyn Error>> {
    Ok(SecurityAlert {
        source_alert_id: format!("evt-{rule_id}-{level}"),
        observed_at: Timestamp::from_second(1_700_000_000)?,
        rule_id: RuleId::new(rule_id)?,
        rule_level: level,
        rule_description: "Integration test security alert".to_owned(),
        rule_groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        mitre_ids: Vec::new(),
        severity: Severity::from_wazuh_level(level),
        agent_id: AgentId::new("007")?,
        agent_name: "payments-api-6d8f9c-x9k2p".to_owned(),
        agent_ip: None,
        src: None,
        dst: None,
        container: ContainerContext::default(),
        raw_payload: json!({}),
    })
}

fn make_target(ns: &str, exempt: bool) -> Result<WorkloadTarget, Box<dyn Error>> {
    let mut labels = BTreeMap::new();
    if exempt {
        labels.insert(EXEMPT_LABEL_KEY.to_owned(), EXEMPT_LABEL_VALUE.to_owned());
    }
    Ok(WorkloadTarget {
        namespace: NamespaceName::new(ns)?,
        labels,
        has_healthy_controller: true,
    })
}

type RemediationCase = (u8, &'static str, &'static [&'static str], RemediationAction);

#[test]
fn loads_default_playbooks_and_enforces_graduated_remediation() -> Result<(), Box<dyn Error>> {
    let store = PlaybookStore::from_file("policies/default-playbooks.yaml")?;
    let cb = IsolationCircuitBreaker::new();
    let now = Timestamp::from_second(1_700_000_000)?;
    let prod = make_target("prod", false)?;

    let cases: &[RemediationCase] = &[
        (10, "5712", &["sshd"], RemediationAction::AuditOnly),
        (12, "550", &["syscheck"], RemediationAction::NetworkIsolate),
        (
            14,
            "100042",
            &["attack"],
            RemediationAction::ForensicSnapshotAndIsolate,
        ),
        (
            15,
            "87901",
            &["docker", "attack"],
            RemediationAction::TerminateAndRollout,
        ),
    ];

    for &(level, rule_id, groups, expected) in cases {
        let alert = make_alert(level, rule_id, groups)?;
        let decision = evaluate_alert(&store, &alert, &prod, false, &cb, now);
        assert_eq!(decision.effective_action, expected);
    }
    Ok(())
}

#[test]
fn enforces_protected_namespaces_exemptions_and_circuit_breaker() -> Result<(), Box<dyn Error>> {
    let store = PlaybookStore::from_file("policies/default-playbooks.yaml")?;
    let cb = IsolationCircuitBreaker::new();
    let t0 = Timestamp::from_second(1_700_000_000)?;
    let high_alert = make_alert(13, "100201", &["malware"])?;

    let kube_sys = make_target("kube-system", false)?;
    assert_eq!(
        evaluate_alert(&store, &high_alert, &kube_sys, false, &cb, t0).effective_action,
        RemediationAction::AuditOnly
    );

    let exempt_prod = make_target("prod", true)?;
    assert_eq!(
        evaluate_alert(&store, &high_alert, &exempt_prod, false, &cb, t0).effective_action,
        RemediationAction::AuditOnly
    );

    let prod = make_target("prod", false)?;
    for offset in 0..10_i64 {
        let d = evaluate_alert(
            &store,
            &high_alert,
            &prod,
            false,
            &cb,
            t0 + SignedDuration::from_secs(offset),
        );
        assert_eq!(d.effective_action, RemediationAction::NetworkIsolate);
    }

    let tripped = evaluate_alert(
        &store,
        &high_alert,
        &prod,
        false,
        &cb,
        t0 + SignedDuration::from_secs(15),
    );
    assert!(tripped.circuit_breaker_tripped);
    assert_eq!(tripped.effective_action, RemediationAction::AuditOnly);
    Ok(())
}
