// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        action::{ForensicBundle, RemediationAction},
        alert::SecurityAlert,
        ids::IncidentId,
        incident::{AuditEntry, Incident, IncidentStatus},
    },
    error::{AppError, K8sError},
    k8s::{
        client::K8sClient,
        evictor::evict_pod_safely,
        forensics::collect_forensic_bundle,
        isolator::{
            CollectorEgressTarget, IsolationSpec, apply_isolation_policy, remove_isolation_policy,
        },
        labels::{QuarantineLabelSpec, apply_quarantine_labels, clear_quarantine_labels},
        resolver::{OwnerController, ResolvedPod, resolve_from_candidates},
    },
    policy::{
        engine::{PolicyDecision, evaluate_alert},
        guards::{IsolationCircuitBreaker, WorkloadTarget},
        loader::PlaybookStore,
    },
    store::{models::StoredForensicSnapshot, repository::IncidentRepository},
    wazuh::{
        extractor::{Ipv4Cidr, extract_target_candidates},
        parser::parse_wazuh_alert,
        signature::HmacVerifier,
    },
};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{Semaphore, mpsc};
use tracing::warn;

/// Outbound event emitted asynchronously after incident state transitions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineNotification {
    pub incident_id: IncidentId,
    pub event_type: String,
    pub namespace: String,
    pub pod_name: String,
    pub severity: String,
    pub action: RemediationAction,
    pub status: IncidentStatus,
    pub policy_name: String,
}

/// Runtime parameters governing orchestration behavior.
#[derive(Debug, Clone)]
pub struct OrchestratorConfig {
    pub dedup_window: SignedDuration,
    pub default_forensic_tail_lines: u32,
    pub collector_egress: Option<CollectorEgressTarget>,
    pub pod_cidrs: Vec<Ipv4Cidr>,
    pub max_concurrent_k8s_ops: usize,
    pub global_dry_run: bool,
}

/// Core dependencies injected into [`QuarantineOrchestrator`].
pub struct OrchestratorDeps<R, K> {
    pub store: Arc<R>,
    pub k8s: Arc<K>,
    pub playbooks: Arc<PlaybookStore>,
    pub circuit_breaker: Arc<IsolationCircuitBreaker>,
    pub verifier: Arc<HmacVerifier>,
}

impl<R, K> std::fmt::Debug for OrchestratorDeps<R, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OrchestratorDeps").finish_non_exhaustive()
    }
}

/// Outcome returned after processing an incoming Wazuh alert.
#[derive(Debug, Clone)]
pub struct IngestionOutcome {
    pub incident: Incident,
    pub deduplicated: bool,
    pub decision: Option<PolicyDecision>,
    pub forensic_bundle: Option<ForensicBundle>,
}

/// Central security orchestration engine coordinating Wazuh ingestion, policy evaluation,
/// Kubernetes remediation, and transactional SQLite persistence.
pub struct QuarantineOrchestrator<R, K> {
    store: Arc<R>,
    k8s: Arc<K>,
    playbooks: Arc<PlaybookStore>,
    circuit_breaker: Arc<IsolationCircuitBreaker>,
    verifier: Arc<HmacVerifier>,
    config: OrchestratorConfig,
    k8s_semaphore: Arc<Semaphore>,
    notifier: Option<mpsc::Sender<QuarantineNotification>>,
}

impl<R, K> std::fmt::Debug for QuarantineOrchestrator<R, K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuarantineOrchestrator")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<R, K> QuarantineOrchestrator<R, K>
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    #[must_use]
    pub fn new(
        deps: OrchestratorDeps<R, K>,
        config: OrchestratorConfig,
        notifier: Option<mpsc::Sender<QuarantineNotification>>,
    ) -> Self {
        let permits = config.max_concurrent_k8s_ops.max(1);
        Self {
            store: deps.store,
            k8s: deps.k8s,
            playbooks: deps.playbooks,
            circuit_breaker: deps.circuit_breaker,
            verifier: deps.verifier,
            config,
            k8s_semaphore: Arc::new(Semaphore::new(permits)),
            notifier,
        }
    }

    /// Verifies, parses, deduplicates, evaluates policy, and executes Kubernetes remediation.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] on signature mismatch, malformed alert JSON, target resolution
    /// failure, policy/store errors, or unrecoverable Kubernetes API errors.
    pub async fn ingest_wazuh_alert(
        &self,
        raw_payload: &[u8],
        signature_header: Option<&str>,
        now: Timestamp,
    ) -> Result<IngestionOutcome, AppError> {
        let header = signature_header.ok_or(crate::error::AuthError::MissingBearerToken)?;
        self.verifier
            .verify(header, raw_payload)
            .map_err(crate::error::AuthError::from)?;

        let alert = parse_wazuh_alert(raw_payload)
            .map_err(|e| AppError::Config(format!("invalid Wazuh alert payload: {e}")))?;

        let _permit =
            self.k8s_semaphore.acquire().await.map_err(|_| {
                AppError::Config("kubernetes concurrency limiter closed".to_owned())
            })?;

        let candidates = extract_target_candidates(&alert, &self.config.pod_cidrs);
        let target = resolve_from_candidates(self.k8s.as_ref(), &candidates).await?;

        let window_secs = self.config.dedup_window.as_secs();
        let dedup_key = format!(
            "{}:{}:{}",
            target.namespace,
            target.pod_name,
            alert.dedup_key(window_secs)
        );

        if let Some(existing) = self.store.find_active_by_dedup_key(&dedup_key).await? {
            return self.attach_to_existing(existing, &alert, now).await;
        }

        self.create_and_remediate(dedup_key, &alert, &target, now)
            .await
    }

    async fn attach_to_existing(
        &self,
        mut incident: Incident,
        alert: &SecurityAlert,
        now: Timestamp,
    ) -> Result<IngestionOutcome, AppError> {
        incident.record_occurrence(alert.severity, &alert.source_alert_id, now)?;
        let audit = AuditEntry {
            timestamp: now,
            actor: "wazuh-webhook".to_owned(),
            event: "alert_deduplicated".to_owned(),
            detail: Some(format!(
                "rule {} (level {}) attached; occurrences={}",
                alert.rule_id, alert.rule_level, incident.occurrence_count
            )),
        };
        self.store.update_incident(&incident, &audit).await?;
        Ok(IngestionOutcome {
            incident,
            deduplicated: true,
            decision: None,
            forensic_bundle: None,
        })
    }

    async fn create_and_remediate(
        &self,
        dedup_key: String,
        alert: &SecurityAlert,
        target: &ResolvedPod,
        now: Timestamp,
    ) -> Result<IngestionOutcome, AppError> {
        let decision = self.evaluate_target_policy(alert, target, now);
        let mut incident = build_initial_incident(dedup_key, alert, target, &decision, now);
        self.store
            .insert_incident(&incident, &incident.audit_trail[0])
            .await?;

        match self
            .execute_action(&mut incident, target, &decision, now)
            .await
        {
            Ok(bundle) => {
                self.emit_notification(&incident, "incident_remediated");
                Ok(IngestionOutcome {
                    incident,
                    deduplicated: false,
                    decision: Some(decision),
                    forensic_bundle: bundle,
                })
            }
            Err(err) => {
                self.rollback_failed_incident(&mut incident, target, &err.to_string(), now)
                    .await;
                Err(AppError::K8s(err))
            }
        }
    }

    fn evaluate_target_policy(
        &self,
        alert: &SecurityAlert,
        target: &ResolvedPod,
        now: Timestamp,
    ) -> PolicyDecision {
        let workload = WorkloadTarget {
            namespace: target.namespace.clone(),
            labels: target.labels.clone(),
            has_healthy_controller: target
                .owner
                .as_ref()
                .is_some_and(OwnerController::supports_controlled_rollout),
        };
        evaluate_alert(
            &self.playbooks,
            alert,
            &workload,
            self.config.global_dry_run,
            &self.circuit_breaker,
            now,
        )
    }

    async fn execute_action(
        &self,
        incident: &mut Incident,
        target: &ResolvedPod,
        decision: &PolicyDecision,
        now: Timestamp,
    ) -> Result<Option<ForensicBundle>, K8sError> {
        let tail_lines = if decision.forensic_tail_lines > 0 {
            decision.forensic_tail_lines
        } else {
            self.config.default_forensic_tail_lines
        };

        match decision.effective_action {
            RemediationAction::AuditOnly => {
                self.record_audit_only(incident, now).await?;
                Ok(None)
            }
            RemediationAction::NetworkIsolate => {
                self.isolate_and_label(incident, target, decision, now)
                    .await?;
                Ok(None)
            }
            RemediationAction::ForensicSnapshotAndIsolate => {
                let bundle = self
                    .capture_and_store_forensics(incident, target, tail_lines, now)
                    .await?;
                self.isolate_and_label(incident, target, decision, now)
                    .await?;
                Ok(Some(bundle))
            }
            RemediationAction::TerminateAndRollout => {
                let bundle = self
                    .capture_and_store_forensics(incident, target, tail_lines, now)
                    .await?;
                self.isolate_and_label(incident, target, decision, now)
                    .await?;
                self.evict_and_audit(incident, target, now).await?;
                Ok(Some(bundle))
            }
        }
    }

    async fn record_audit_only(&self, incident: &Incident, now: Timestamp) -> Result<(), K8sError> {
        let audit = AuditEntry {
            timestamp: now,
            actor: "policy-engine".to_owned(),
            event: "audit_only_recorded".to_owned(),
            detail: Some(format!("policy={}", incident.policy_name)),
        };
        self.store
            .update_incident(incident, &audit)
            .await
            .map_err(|e| K8sError::Api {
                operation: "record_audit_only",
                status_code: None,
                message: e.to_string(),
            })
    }

    async fn evict_and_audit(
        &self,
        incident: &Incident,
        target: &ResolvedPod,
        now: Timestamp,
    ) -> Result<(), K8sError> {
        evict_pod_safely(self.k8s.as_ref(), target).await?;
        let audit = AuditEntry {
            timestamp: now,
            actor: "orchestrator".to_owned(),
            event: "pod_evicted".to_owned(),
            detail: Some("controlled PDB-aware eviction completed".to_owned()),
        };
        self.store
            .update_incident(incident, &audit)
            .await
            .map_err(|e| K8sError::Api {
                operation: "persist_eviction_audit",
                status_code: None,
                message: e.to_string(),
            })
    }

    async fn capture_and_store_forensics(
        &self,
        incident: &Incident,
        target: &ResolvedPod,
        tail_lines: u32,
        now: Timestamp,
    ) -> Result<ForensicBundle, K8sError> {
        let bundle = collect_forensic_bundle(self.k8s.as_ref(), target, tail_lines, now).await?;

        let snapshot = StoredForensicSnapshot {
            id: format!("snap-{}", IncidentId::new()),
            incident_id: incident.id,
            bundle: bundle.clone(),
        };
        if let Err(err) = self.store.save_forensic_snapshot(&snapshot).await {
            return Err(K8sError::Api {
                operation: "save_forensic_snapshot",
                status_code: None,
                message: err.to_string(),
            });
        }
        Ok(bundle)
    }

    async fn isolate_and_label(
        &self,
        incident: &mut Incident,
        target: &ResolvedPod,
        decision: &PolicyDecision,
        now: Timestamp,
    ) -> Result<(), K8sError> {
        let spec = IsolationSpec {
            incident_id: &incident.id,
            namespace: &target.namespace,
            pod_name: &target.pod_name,
            pod_uid: target.pod_uid.as_deref(),
            collector: self.config.collector_egress.as_ref(),
            extra_egress: &decision.allowed_egress,
        };
        let policy_name = apply_isolation_policy(self.k8s.as_ref(), &spec).await?;

        let label_spec = QuarantineLabelSpec {
            incident_id: &incident.id,
            pod_uid: target.pod_uid.as_deref(),
            policy_name: &incident.policy_name,
            isolated_at_rfc3339: &now.to_string(),
        };
        apply_quarantine_labels(
            self.k8s.as_ref(),
            &target.namespace,
            &target.pod_name,
            &label_spec,
        )
        .await?;

        self.persist_isolated_incident(incident, policy_name, now)
            .await
    }

    async fn persist_isolated_incident(
        &self,
        incident: &mut Incident,
        policy_name: String,
        now: Timestamp,
    ) -> Result<(), K8sError> {
        incident
            .mark_isolated(Some(policy_name), now)
            .map_err(|e| K8sError::Api {
                operation: "mark_isolated",
                status_code: None,
                message: e.to_string(),
            })?;
        let audit = incident
            .audit_trail
            .last()
            .cloned()
            .unwrap_or_else(|| AuditEntry {
                timestamp: now,
                actor: "orchestrator".to_owned(),
                event: "incident_isolated".to_owned(),
                detail: None,
            });
        self.store
            .update_incident(incident, &audit)
            .await
            .map_err(|e| K8sError::Api {
                operation: "persist_isolated_state",
                status_code: None,
                message: e.to_string(),
            })
    }

    async fn rollback_failed_incident(
        &self,
        incident: &mut Incident,
        target: &ResolvedPod,
        reason: &str,
        now: Timestamp,
    ) {
        if let Some(ref policy_name) = incident.network_policy_name
            && let Err(err) =
                remove_isolation_policy(self.k8s.as_ref(), &target.namespace, policy_name).await
        {
            warn!(
                incident_id = %incident.id,
                policy_name,
                error = %err,
                "failed to remove isolation policy during rollback"
            );
        }

        if let Err(err) = clear_quarantine_labels(
            self.k8s.as_ref(),
            &target.namespace,
            &target.pod_name,
            "orchestrator-rollback",
        )
        .await
        {
            warn!(
                incident_id = %incident.id,
                pod = %target.pod_name,
                error = %err,
                "failed to clear quarantine labels during rollback"
            );
        }

        if let Err(err) = incident.mark_failed(reason, now) {
            warn!(
                incident_id = %incident.id,
                error = %err,
                "failed to transition incident to Failed state"
            );
            return;
        }

        if let Some(audit) = incident.audit_trail.last().cloned()
            && let Err(err) = self.store.update_incident(incident, &audit).await
        {
            warn!(
                incident_id = %incident.id,
                error = %err,
                "failed to persist Failed incident state"
            );
        }
    }

    /// Releases an active quarantined incident manually, removing its `NetworkPolicy` and labels.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] if the incident does not exist, cannot transition to `Released`,
    /// or Kubernetes cleanup fails.
    pub async fn release_incident(
        &self,
        incident_id: &IncidentId,
        operator: &str,
        reason: &str,
        now: Timestamp,
    ) -> Result<Incident, AppError> {
        let mut incident =
            self.store.find_by_id(incident_id).await?.ok_or_else(|| {
                crate::error::StoreError::IncidentNotFound(incident_id.to_string())
            })?;

        if let Some(ref policy_name) = incident.network_policy_name {
            remove_isolation_policy(self.k8s.as_ref(), &incident.namespace, policy_name).await?;
        }
        clear_quarantine_labels(
            self.k8s.as_ref(),
            &incident.namespace,
            &incident.pod_name,
            operator,
        )
        .await?;

        incident.release(operator, reason, now)?;
        let audit = incident
            .audit_trail
            .last()
            .cloned()
            .ok_or_else(|| AppError::Config("missing audit trail on release".to_owned()))?;
        self.store.update_incident(&incident, &audit).await?;
        self.emit_notification(&incident, "incident_released");
        Ok(incident)
    }

    /// Expires an isolated incident whose TTL has elapsed, cleaning up Kubernetes isolation state.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] if Kubernetes cleanup or SQLite persistence fails.
    pub async fn expire_incident(
        &self,
        incident_id: &IncidentId,
        now: Timestamp,
    ) -> Result<Incident, AppError> {
        let mut incident =
            self.store.find_by_id(incident_id).await?.ok_or_else(|| {
                crate::error::StoreError::IncidentNotFound(incident_id.to_string())
            })?;

        if let Some(ref policy_name) = incident.network_policy_name {
            remove_isolation_policy(self.k8s.as_ref(), &incident.namespace, policy_name).await?;
        }
        clear_quarantine_labels(
            self.k8s.as_ref(),
            &incident.namespace,
            &incident.pod_name,
            "ttl-reaper",
        )
        .await?;

        incident.expire(now)?;
        let audit = incident
            .audit_trail
            .last()
            .cloned()
            .ok_or_else(|| AppError::Config("missing audit trail on expiry".to_owned()))?;
        self.store.update_incident(&incident, &audit).await?;
        self.emit_notification(&incident, "incident_expired");
        Ok(incident)
    }

    fn emit_notification(&self, incident: &Incident, event_type: &str) {
        if let Some(ref tx) = self.notifier {
            let _ = tx.try_send(QuarantineNotification {
                incident_id: incident.id,
                event_type: event_type.to_owned(),
                namespace: incident.namespace.to_string(),
                pod_name: incident.pod_name.to_string(),
                severity: incident.severity.to_string(),
                action: incident.action,
                status: incident.status,
                policy_name: incident.policy_name.clone(),
            });
        }
    }
}

fn build_initial_incident(
    dedup_key: String,
    alert: &SecurityAlert,
    target: &ResolvedPod,
    decision: &PolicyDecision,
    now: Timestamp,
) -> Incident {
    let policy_name = decision
        .matched_rule
        .clone()
        .unwrap_or_else(|| "default-audit-only".to_owned());
    let ttl = decision
        .ttl_seconds
        .and_then(|s| i64::try_from(s).ok())
        .map(SignedDuration::from_secs);

    Incident::new(
        dedup_key,
        target.namespace.clone(),
        target.pod_name.clone(),
        target.pod_uid.clone(),
        alert.rule_id.clone(),
        alert.severity,
        decision.effective_action,
        policy_name,
        ttl,
        now,
    )
}
