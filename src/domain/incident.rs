// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        action::RemediationAction,
        alert::Severity,
        ids::{IncidentId, NamespaceName, PodName, RuleId},
    },
    error::DomainError,
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Pending,
    Isolated,
    Failed,
    Released,
    Expired,
}

impl IncidentStatus {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Pending | Self::Isolated)
    }

    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Isolated => "isolated",
            Self::Failed => "failed",
            Self::Released => "released",
            Self::Expired => "expired",
        }
    }
}

impl fmt::Display for IncidentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: Timestamp,
    pub actor: String,
    pub event: String,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: IncidentId,
    pub dedup_key: String,
    pub namespace: NamespaceName,
    pub pod_name: PodName,
    pub pod_uid: Option<String>,
    pub rule_id: RuleId,
    pub severity: Severity,
    pub action: RemediationAction,
    pub status: IncidentStatus,
    pub policy_name: String,
    pub network_policy_name: Option<String>,
    pub occurrence_count: u64,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Option<Timestamp>,
    pub release_reason: Option<String>,
    pub failure_reason: Option<String>,
    pub audit_trail: Vec<AuditEntry>,
}

impl Incident {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        dedup_key: String,
        namespace: NamespaceName,
        pod_name: PodName,
        pod_uid: Option<String>,
        rule_id: RuleId,
        severity: Severity,
        action: RemediationAction,
        policy_name: String,
        ttl: Option<SignedDuration>,
        now: Timestamp,
    ) -> Self {
        let id = IncidentId::new();
        let expires_at = ttl.map(|duration| now + duration);
        let initial_audit = AuditEntry {
            timestamp: now,
            actor: "system".to_owned(),
            event: "incident_created".to_owned(),
            detail: Some(format!(
                "matched policy '{policy_name}' with action '{action}'"
            )),
        };

        Self {
            id,
            dedup_key,
            namespace,
            pod_name,
            pod_uid,
            rule_id,
            severity,
            action,
            status: IncidentStatus::Pending,
            policy_name,
            network_policy_name: None,
            occurrence_count: 1,
            created_at: now,
            updated_at: now,
            expires_at,
            release_reason: None,
            failure_reason: None,
            audit_trail: vec![initial_audit],
        }
    }

    /// Transitions `Pending` -> `Isolated` once Kubernetes isolation has succeeded.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidStateTransition`] if the incident is not currently `Pending`.
    pub fn mark_isolated(
        &mut self,
        network_policy_name: Option<String>,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        if !matches!(
            self.status,
            IncidentStatus::Pending | IncidentStatus::Isolated
        ) {
            return Err(DomainError::InvalidStateTransition {
                from: self.status.as_str(),
                to: IncidentStatus::Isolated.as_str(),
            });
        }

        self.status = IncidentStatus::Isolated;
        self.network_policy_name.clone_from(&network_policy_name);
        self.updated_at = now;
        self.audit_trail.push(AuditEntry {
            timestamp: now,
            actor: "system".to_owned(),
            event: "pod_isolated".to_owned(),
            detail: network_policy_name.map(|np| format!("applied NetworkPolicy '{np}'")),
        });
        Ok(())
    }

    /// Records a deduplicated repeat alert while the incident remains active.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidStateTransition`] if the incident is already closed.
    pub fn record_occurrence(
        &mut self,
        new_severity: Severity,
        alert_id: &str,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        if !self.status.is_active() {
            return Err(DomainError::InvalidStateTransition {
                from: self.status.as_str(),
                to: self.status.as_str(),
            });
        }

        self.occurrence_count = self.occurrence_count.saturating_add(1);
        if new_severity > self.severity {
            self.severity = new_severity;
        }
        self.updated_at = now;
        self.audit_trail.push(AuditEntry {
            timestamp: now,
            actor: "system".to_owned(),
            event: "alert_deduplicated".to_owned(),
            detail: Some(format!(
                "attached alert '{alert_id}', total occurrences: {}",
                self.occurrence_count
            )),
        });
        Ok(())
    }

    /// Transitions `Isolated | Pending` -> `Released` upon manual operator action.
    ///
    /// # Errors
    /// Returns [`DomainError::EmptyOperator`], [`DomainError::EmptyReleaseReason`], or
    /// [`DomainError::InvalidStateTransition`] if the incident is not active.
    pub fn release(
        &mut self,
        operator: &str,
        reason: &str,
        now: Timestamp,
    ) -> Result<(), DomainError> {
        if operator.trim().is_empty() {
            return Err(DomainError::EmptyOperator);
        }
        if reason.trim().is_empty() {
            return Err(DomainError::EmptyReleaseReason);
        }
        if !self.status.is_active() {
            return Err(DomainError::InvalidStateTransition {
                from: self.status.as_str(),
                to: IncidentStatus::Released.as_str(),
            });
        }

        self.status = IncidentStatus::Released;
        self.release_reason = Some(reason.trim().to_owned());
        self.updated_at = now;
        self.audit_trail.push(AuditEntry {
            timestamp: now,
            actor: operator.trim().to_owned(),
            event: "quarantine_released".to_owned(),
            detail: Some(reason.trim().to_owned()),
        });
        Ok(())
    }

    /// Transitions `Isolated` -> `Expired` when the incident TTL elapses.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidStateTransition`] if the incident is not `Isolated`.
    pub fn expire(&mut self, now: Timestamp) -> Result<(), DomainError> {
        if self.status != IncidentStatus::Isolated {
            return Err(DomainError::InvalidStateTransition {
                from: self.status.as_str(),
                to: IncidentStatus::Expired.as_str(),
            });
        }

        self.status = IncidentStatus::Expired;
        self.updated_at = now;
        self.audit_trail.push(AuditEntry {
            timestamp: now,
            actor: "ttl_reaper".to_owned(),
            event: "quarantine_expired".to_owned(),
            detail: Some("incident TTL elapsed".to_owned()),
        });
        Ok(())
    }

    /// Transitions `Pending | Isolated` -> `Failed` when Kubernetes enforcement fails irrecoverably.
    ///
    /// An `Isolated` incident can still fail afterwards (e.g. the eviction step of
    /// `TerminateAndRollout` is rejected), in which case the orchestrator rolls back the
    /// isolation and the incident must end up `Failed` with a recorded reason.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidStateTransition`] if the incident is already closed.
    pub fn mark_failed(&mut self, reason: &str, now: Timestamp) -> Result<(), DomainError> {
        if !self.status.is_active() {
            return Err(DomainError::InvalidStateTransition {
                from: self.status.as_str(),
                to: IncidentStatus::Failed.as_str(),
            });
        }

        self.status = IncidentStatus::Failed;
        self.failure_reason = Some(reason.to_owned());
        // The orchestrator removes the NetworkPolicy during rollback.
        self.network_policy_name = None;
        self.updated_at = now;
        self.audit_trail.push(AuditEntry {
            timestamp: now,
            actor: "system".to_owned(),
            event: "remediation_failed".to_owned(),
            detail: Some(reason.to_owned()),
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_pending_incident(now: Timestamp) -> Result<Incident, DomainError> {
        Ok(Incident::new(
            "prod:web-1:5712:100".to_owned(),
            NamespaceName::new("prod")?,
            PodName::new("web-1")?,
            Some("uid-1234".to_owned()),
            RuleId::new("5712")?,
            Severity::Medium,
            RemediationAction::NetworkIsolate,
            "default-isolate".to_owned(),
            Some(SignedDuration::from_hours(4)),
            now,
        ))
    }

    #[test]
    fn transitions_pending_to_isolated_to_released() -> Result<(), DomainError> {
        let t0 = Timestamp::now();
        let mut incident = build_pending_incident(t0)?;
        assert_eq!(incident.status, IncidentStatus::Pending);
        assert!(incident.status.is_active());

        let t1 = t0 + SignedDuration::from_secs(2);
        incident.mark_isolated(Some("kq-isolate-test".to_owned()), t1)?;
        assert_eq!(incident.status, IncidentStatus::Isolated);
        assert_eq!(
            incident.network_policy_name.as_deref(),
            Some("kq-isolate-test")
        );

        let t2 = t1 + SignedDuration::from_mins(15);
        incident.release("soc-analyst", "False positive verified", t2)?;
        assert_eq!(incident.status, IncidentStatus::Released);
        assert!(!incident.status.is_active());
        assert_eq!(incident.audit_trail.len(), 3);
        Ok(())
    }

    #[test]
    fn escalates_severity_and_increments_count_on_dedup() -> Result<(), DomainError> {
        let t0 = Timestamp::now();
        let mut incident = build_pending_incident(t0)?;
        incident.mark_isolated(None, t0 + SignedDuration::from_secs(1))?;

        incident.record_occurrence(
            Severity::Critical,
            "alert-999",
            t0 + SignedDuration::from_secs(10),
        )?;
        assert_eq!(incident.occurrence_count, 2);
        assert_eq!(incident.severity, Severity::Critical);

        incident.record_occurrence(
            Severity::Low,
            "alert-1000",
            t0 + SignedDuration::from_secs(20),
        )?;
        assert_eq!(incident.occurrence_count, 3);
        assert_eq!(incident.severity, Severity::Critical);
        Ok(())
    }

    #[test]
    fn transitions_isolated_to_expired_and_blocks_subsequent_release() -> Result<(), DomainError> {
        let t0 = Timestamp::now();
        let mut incident = build_pending_incident(t0)?;
        incident.mark_isolated(Some("kq-isolate-1".to_owned()), t0)?;
        incident.expire(t0 + SignedDuration::from_hours(4))?;

        assert_eq!(incident.status, IncidentStatus::Expired);
        assert_eq!(
            incident.release("admin", "Late release", t0 + SignedDuration::from_hours(5)),
            Err(DomainError::InvalidStateTransition {
                from: "expired",
                to: "released",
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_empty_operator_or_reason_on_release() -> Result<(), DomainError> {
        let t0 = Timestamp::now();
        let mut incident = build_pending_incident(t0)?;
        assert_eq!(
            incident.release("", "Valid reason", t0),
            Err(DomainError::EmptyOperator)
        );
        assert_eq!(
            incident.release("alice", "   ", t0),
            Err(DomainError::EmptyReleaseReason)
        );
        Ok(())
    }

    #[test]
    fn marks_isolated_incident_as_failed_and_clears_policy_name() -> Result<(), DomainError> {
        let t0 = Timestamp::now();
        let mut incident = build_pending_incident(t0)?;
        incident.mark_isolated(Some("kq-isolate-1".to_owned()), t0)?;

        incident.mark_failed("eviction rejected", t0 + SignedDuration::from_secs(1))?;
        assert_eq!(incident.status, IncidentStatus::Failed);
        assert_eq!(
            incident.failure_reason.as_deref(),
            Some("eviction rejected")
        );
        assert_eq!(incident.network_policy_name, None);
        assert_eq!(
            incident.mark_failed("again", t0),
            Err(DomainError::InvalidStateTransition {
                from: "failed",
                to: "failed",
            })
        );
        Ok(())
    }

    #[test]
    fn rejects_illegal_state_transitions() -> Result<(), DomainError> {
        let t0 = Timestamp::now();
        let mut incident = build_pending_incident(t0)?;

        assert_eq!(
            incident.expire(t0),
            Err(DomainError::InvalidStateTransition {
                from: "pending",
                to: "expired",
            })
        );

        incident.mark_failed("k8s api timeout", t0)?;
        assert_eq!(incident.status, IncidentStatus::Failed);
        assert_eq!(
            incident.mark_isolated(None, t0),
            Err(DomainError::InvalidStateTransition {
                from: "failed",
                to: "isolated",
            })
        );
        Ok(())
    }
}
