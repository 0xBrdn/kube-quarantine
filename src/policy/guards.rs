// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{action::RemediationAction, ids::NamespaceName},
    policy::schema::GuardSettings,
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    sync::{Mutex, PoisonError},
};

pub const EXEMPT_LABEL_KEY: &str = "quarantine.security/exempt";
pub const EXEMPT_LABEL_VALUE: &str = "true";

/// Built-in cluster control-plane and security infrastructure namespaces that cannot be isolated.
pub const BUILTIN_PROTECTED_NAMESPACES: &[&str] = &[
    "kube-system",
    "kube-public",
    "kube-node-lease",
    "wazuh",
    "cert-manager",
];

/// Workload metadata evaluated against anti-self-DoS guardrails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadTarget {
    pub namespace: NamespaceName,
    pub labels: BTreeMap<String, String>,
    pub has_healthy_controller: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardBlockReason {
    ProtectedNamespace {
        namespace: String,
    },
    ExemptLabel,
    DryRunEnabled,
    CircuitBreakerOpen {
        recent_isolations: usize,
        max_allowed: u32,
    },
    NoHealthyControllerForRollout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardVerdict {
    pub effective_action: RemediationAction,
    pub blocked_reasons: Vec<GuardBlockReason>,
    pub circuit_breaker_tripped: bool,
}

impl GuardVerdict {
    #[must_use]
    pub fn was_modified(&self) -> bool {
        !self.blocked_reasons.is_empty()
    }
}

/// Thread-safe sliding-window rate limiter preventing mass self-DoS pod isolations.
#[derive(Debug, Default)]
pub struct IsolationCircuitBreaker {
    isolation_timestamps: Mutex<VecDeque<Timestamp>>,
}

impl IsolationCircuitBreaker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks whether a new automatic isolation is permitted at `now` under `settings`.
    /// When permitted, records the isolation slot atomically.
    ///
    /// # Errors
    ///
    /// Returns `Err(recent_isolations)` when the sliding-window threshold has been reached.
    pub fn try_acquire(&self, now: Timestamp, settings: &GuardSettings) -> Result<(), usize> {
        let mut queue = self
            .isolation_timestamps
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        prune_expired(&mut queue, now, settings.circuit_breaker_window_seconds);

        let max_allowed =
            usize::try_from(settings.circuit_breaker_max_isolations).unwrap_or(usize::MAX);
        if queue.len() >= max_allowed {
            return Err(queue.len());
        }

        queue.push_back(now);
        Ok(())
    }

    /// Returns the number of recorded isolations currently active within the window ending at `now`.
    #[must_use]
    pub fn active_count(&self, now: Timestamp, window_seconds: u64) -> usize {
        let mut queue = self
            .isolation_timestamps
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        prune_expired(&mut queue, now, window_seconds);
        queue.len()
    }
}

fn prune_expired(queue: &mut VecDeque<Timestamp>, now: Timestamp, window_seconds: u64) {
    let window = SignedDuration::from_secs(i64::try_from(window_seconds).unwrap_or(i64::MAX));
    let cutoff = now - window;
    while let Some(&oldest) = queue.front() {
        if oldest <= cutoff {
            queue.pop_front();
        } else {
            break;
        }
    }
}

/// Evaluates anti-self-DoS guardrails against a proposed [`RemediationAction`].
#[must_use]
pub fn enforce_guards(
    proposed_action: RemediationAction,
    target: &WorkloadTarget,
    settings: &GuardSettings,
    global_dry_run: bool,
    circuit_breaker: &IsolationCircuitBreaker,
    now: Timestamp,
) -> GuardVerdict {
    if !proposed_action.requires_network_isolation() {
        return pass_through(proposed_action);
    }
    if is_protected_namespace(&target.namespace, settings) {
        return downgraded_audit(GuardBlockReason::ProtectedNamespace {
            namespace: target.namespace.as_str().to_owned(),
        });
    }
    if is_workload_exempt(&target.labels) {
        return downgraded_audit(GuardBlockReason::ExemptLabel);
    }
    if global_dry_run || settings.dry_run {
        return downgraded_audit(GuardBlockReason::DryRunEnabled);
    }

    apply_rollout_and_breaker(proposed_action, target, settings, circuit_breaker, now)
}

fn apply_rollout_and_breaker(
    proposed_action: RemediationAction,
    target: &WorkloadTarget,
    settings: &GuardSettings,
    circuit_breaker: &IsolationCircuitBreaker,
    now: Timestamp,
) -> GuardVerdict {
    let mut reasons = Vec::new();
    let candidate_action = if proposed_action == RemediationAction::TerminateAndRollout
        && !target.has_healthy_controller
    {
        reasons.push(GuardBlockReason::NoHealthyControllerForRollout);
        RemediationAction::ForensicSnapshotAndIsolate
    } else {
        proposed_action
    };

    match circuit_breaker.try_acquire(now, settings) {
        Ok(()) => GuardVerdict {
            effective_action: candidate_action,
            blocked_reasons: reasons,
            circuit_breaker_tripped: false,
        },
        Err(recent_isolations) => {
            reasons.push(GuardBlockReason::CircuitBreakerOpen {
                recent_isolations,
                max_allowed: settings.circuit_breaker_max_isolations,
            });
            GuardVerdict {
                effective_action: RemediationAction::AuditOnly,
                blocked_reasons: reasons,
                circuit_breaker_tripped: true,
            }
        }
    }
}

/// Returns `true` if `namespace` is built-in protected or configured in `settings.protected_namespaces`.
#[must_use]
pub fn is_protected_namespace(namespace: &NamespaceName, settings: &GuardSettings) -> bool {
    if BUILTIN_PROTECTED_NAMESPACES.contains(&namespace.as_str()) {
        return true;
    }
    let configured: HashSet<&str> = settings
        .protected_namespaces
        .iter()
        .map(NamespaceName::as_str)
        .collect();
    configured.contains(namespace.as_str())
}

/// Returns `true` if the pod carries `quarantine.security/exempt=true`.
#[must_use]
pub fn is_workload_exempt(labels: &BTreeMap<String, String>) -> bool {
    labels
        .get(EXEMPT_LABEL_KEY)
        .is_some_and(|val| val.trim().eq_ignore_ascii_case(EXEMPT_LABEL_VALUE))
}

const fn pass_through(action: RemediationAction) -> GuardVerdict {
    GuardVerdict {
        effective_action: action,
        blocked_reasons: Vec::new(),
        circuit_breaker_tripped: false,
    }
}

fn downgraded_audit(reason: GuardBlockReason) -> GuardVerdict {
    GuardVerdict {
        effective_action: RemediationAction::AuditOnly,
        blocked_reasons: vec![reason],
        circuit_breaker_tripped: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    fn target(
        ns: &str,
        exempt: bool,
        healthy_ctrl: bool,
    ) -> Result<WorkloadTarget, Box<dyn Error>> {
        let mut labels = BTreeMap::new();
        if exempt {
            labels.insert(EXEMPT_LABEL_KEY.to_owned(), EXEMPT_LABEL_VALUE.to_owned());
        }
        Ok(WorkloadTarget {
            namespace: NamespaceName::new(ns)?,
            labels,
            has_healthy_controller: healthy_ctrl,
        })
    }

    #[test]
    fn blocks_isolation_for_protected_namespaces_and_exempt_pods() -> Result<(), Box<dyn Error>> {
        let cb = IsolationCircuitBreaker::new();
        let now = Timestamp::from_second(1_700_000_000)?;
        let mut settings = GuardSettings::default();
        settings
            .protected_namespaces
            .push(NamespaceName::new("observability")?);

        let v1 = enforce_guards(
            RemediationAction::NetworkIsolate,
            &target("kube-system", false, true)?,
            &settings,
            false,
            &cb,
            now,
        );
        assert_eq!(v1.effective_action, RemediationAction::AuditOnly);

        let v2 = enforce_guards(
            RemediationAction::NetworkIsolate,
            &target("observability", false, true)?,
            &settings,
            false,
            &cb,
            now,
        );
        assert_eq!(v2.effective_action, RemediationAction::AuditOnly);

        let v3 = enforce_guards(
            RemediationAction::ForensicSnapshotAndIsolate,
            &target("prod", true, true)?,
            &settings,
            false,
            &cb,
            now,
        );
        assert_eq!(v3.blocked_reasons, vec![GuardBlockReason::ExemptLabel]);
        assert_eq!(cb.active_count(now, 300), 0);
        Ok(())
    }

    #[test]
    fn enforces_dry_run_and_downgrades_rollout_without_healthy_controller()
    -> Result<(), Box<dyn Error>> {
        let cb = IsolationCircuitBreaker::new();
        let now = Timestamp::from_second(1_700_000_000)?;
        let settings = GuardSettings::default();
        let prod_standalone = target("prod", false, false)?;

        let dry = enforce_guards(
            RemediationAction::NetworkIsolate,
            &prod_standalone,
            &settings,
            true,
            &cb,
            now,
        );
        assert_eq!(dry.blocked_reasons, vec![GuardBlockReason::DryRunEnabled]);

        let rollout = enforce_guards(
            RemediationAction::TerminateAndRollout,
            &prod_standalone,
            &settings,
            false,
            &cb,
            now,
        );
        assert_eq!(
            rollout.effective_action,
            RemediationAction::ForensicSnapshotAndIsolate
        );
        assert_eq!(
            rollout.blocked_reasons,
            vec![GuardBlockReason::NoHealthyControllerForRollout]
        );
        Ok(())
    }

    fn eval_isolate_at(
        target: &WorkloadTarget,
        settings: &GuardSettings,
        cb: &IsolationCircuitBreaker,
        ts: Timestamp,
    ) -> GuardVerdict {
        enforce_guards(
            RemediationAction::NetworkIsolate,
            target,
            settings,
            false,
            cb,
            ts,
        )
    }

    #[test]
    fn trips_circuit_breaker_within_window_and_recovers_after_expiry() -> Result<(), Box<dyn Error>>
    {
        let cb = IsolationCircuitBreaker::new();
        let settings = GuardSettings {
            circuit_breaker_max_isolations: 2,
            circuit_breaker_window_seconds: 60,
            ..GuardSettings::default()
        };
        let prod = target("prod", false, true)?;
        let t0 = Timestamp::from_second(1_700_000_000)?;

        assert!(!eval_isolate_at(&prod, &settings, &cb, t0).circuit_breaker_tripped);
        assert!(
            !eval_isolate_at(&prod, &settings, &cb, t0 + SignedDuration::from_secs(10))
                .circuit_breaker_tripped
        );

        let tripped = eval_isolate_at(&prod, &settings, &cb, t0 + SignedDuration::from_secs(20));
        assert!(tripped.circuit_breaker_tripped);
        assert_eq!(tripped.effective_action, RemediationAction::AuditOnly);

        let recovered = eval_isolate_at(&prod, &settings, &cb, t0 + SignedDuration::from_secs(65));
        assert!(!recovered.circuit_breaker_tripped);
        assert_eq!(
            recovered.effective_action,
            RemediationAction::NetworkIsolate
        );
        Ok(())
    }
}
