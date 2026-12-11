// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        ids::NamespaceName,
        incident::{Incident, IncidentStatus},
    },
    k8s::{
        client::K8sClient,
        isolator::{
            CollectorEgressTarget, IsolationSpec, LABEL_INCIDENT_ID, LABEL_MANAGED_BY,
            MANAGED_BY_VALUE, apply_isolation_policy, remove_isolation_policy,
        },
        labels::{QuarantineLabelSpec, apply_quarantine_labels},
    },
    store::{models::IncidentFilter, repository::IncidentRepository},
};
use jiff::Timestamp;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio::{sync::watch, time::interval};
use tracing::{error, info, warn};

const RECONCILE_BATCH_LIMIT: u32 = 500;

/// Summary of a single Kubernetes reconciliation pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub active_checked: usize,
    pub drift_repaired: usize,
    pub pods_gone_closed: usize,
    pub orphan_policies_deleted: usize,
}

/// Reconciles active SQLite quarantine state against live Kubernetes Pods and `NetworkPolicy` objects.
pub async fn reconcile_once<R, K>(
    store: &R,
    k8s: &K,
    collector: Option<&CollectorEgressTarget>,
    now: Timestamp,
) -> ReconcileReport
where
    R: IncidentRepository + ?Sized,
    K: K8sClient + ?Sized,
{
    let Some((active_incidents, existing_policies)) = load_reconcile_inputs(store, k8s).await
    else {
        return ReconcileReport::default();
    };

    let policy_index = index_policies_by_incident(&existing_policies);
    let mut report = ReconcileReport {
        active_checked: active_incidents.len(),
        ..ReconcileReport::default()
    };
    let mut valid_incident_ids = HashSet::with_capacity(active_incidents.len());

    for mut incident in active_incidents {
        reconcile_single_incident(
            store,
            k8s,
            &mut incident,
            &policy_index,
            collector,
            now,
            &mut valid_incident_ids,
            &mut report,
        )
        .await;
    }

    report.orphan_policies_deleted =
        prune_orphan_policies(k8s, &existing_policies, &valid_incident_ids).await;
    report
}

async fn load_reconcile_inputs<R, K>(
    store: &R,
    k8s: &K,
) -> Option<(Vec<Incident>, Vec<NetworkPolicy>)>
where
    R: IncidentRepository + ?Sized,
    K: K8sClient + ?Sized,
{
    let filter = IncidentFilter {
        status: Some(IncidentStatus::Isolated),
        namespace: None,
        severity: None,
        limit: RECONCILE_BATCH_LIMIT,
        offset: 0,
    };
    let (active_incidents, _) = match store.list_incidents(&filter).await {
        Ok(res) => res,
        Err(err) => {
            error!(error = %err, "reconciler failed to load active incidents");
            return None;
        }
    };
    let selector = format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}");
    let existing_policies = match k8s.list_network_policies(None, Some(&selector)).await {
        Ok(list) => list,
        Err(err) => {
            error!(error = %err, "reconciler failed to list managed NetworkPolicies");
            return None;
        }
    };
    Some((active_incidents, existing_policies))
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_single_incident<R, K>(
    store: &R,
    k8s: &K,
    incident: &mut Incident,
    policy_index: &HashMap<String, &NetworkPolicy>,
    collector: Option<&CollectorEgressTarget>,
    now: Timestamp,
    valid_ids: &mut HashSet<String>,
    report: &mut ReconcileReport,
) where
    R: IncidentRepository + ?Sized,
    K: K8sClient + ?Sized,
{
    let pod_exists = match k8s.get_pod(&incident.namespace, &incident.pod_name).await {
        Ok(opt) => opt.is_some(),
        Err(err) => {
            warn!(incident_id = %incident.id, error = %err, "reconciler failed to inspect pod");
            valid_ids.insert(incident.id.to_string());
            return;
        }
    };

    if !pod_exists {
        close_deleted_pod_incident(store, k8s, incident, now, report).await;
        return;
    }

    valid_ids.insert(incident.id.to_string());
    if incident.network_policy_name.is_some()
        && !policy_index.contains_key(&incident.id.to_string())
    {
        repair_missing_isolation(k8s, incident, collector, now, report).await;
    }
}

async fn close_deleted_pod_incident<R, K>(
    store: &R,
    k8s: &K,
    incident: &mut Incident,
    now: Timestamp,
    report: &mut ReconcileReport,
) where
    R: IncidentRepository + ?Sized,
    K: K8sClient + ?Sized,
{
    if let Some(ref np_name) = incident.network_policy_name {
        let _ = remove_isolation_policy(k8s, &incident.namespace, np_name).await;
    }
    if incident
        .release("reconciler", "target pod no longer exists in cluster", now)
        .is_ok()
    {
        let audit = incident.audit_trail[incident.audit_trail.len() - 1].clone();
        if store.update_incident(incident, &audit).await.is_ok() {
            report.pods_gone_closed += 1;
            info!(incident_id = %incident.id, "closed incident for deleted pod");
        }
    }
}

async fn repair_missing_isolation<K: K8sClient + ?Sized>(
    k8s: &K,
    incident: &Incident,
    collector: Option<&CollectorEgressTarget>,
    now: Timestamp,
    report: &mut ReconcileReport,
) {
    let spec = IsolationSpec {
        incident_id: &incident.id,
        namespace: &incident.namespace,
        pod_name: &incident.pod_name,
        pod_uid: incident.pod_uid.as_deref(),
        collector,
        extra_egress: &[],
    };
    let label_spec = QuarantineLabelSpec {
        incident_id: &incident.id,
        pod_uid: incident.pod_uid.as_deref(),
        policy_name: &incident.policy_name,
        isolated_at_rfc3339: &now.to_string(),
    };

    if apply_isolation_policy(k8s, &spec).await.is_ok()
        && apply_quarantine_labels(k8s, &incident.namespace, &incident.pod_name, &label_spec)
            .await
            .is_ok()
    {
        report.drift_repaired += 1;
        info!(incident_id = %incident.id, "re-applied drifted NetworkPolicy and quarantine labels");
    }
}

fn index_policies_by_incident(policies: &[NetworkPolicy]) -> HashMap<String, &NetworkPolicy> {
    let mut map = HashMap::new();
    for np in policies {
        if let Some(id) = np
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(LABEL_INCIDENT_ID))
        {
            map.insert(id.clone(), np);
        }
    }
    map
}

async fn prune_orphan_policies<K: K8sClient + ?Sized>(
    k8s: &K,
    policies: &[NetworkPolicy],
    valid_ids: &HashSet<String>,
) -> usize {
    let mut deleted = 0_usize;
    for np in policies {
        let inc_id = np
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(LABEL_INCIDENT_ID));
        let is_orphan = match inc_id {
            Some(id) => !valid_ids.contains(id) && uuid::Uuid::parse_str(id).is_ok(),
            None => true,
        };
        if !is_orphan {
            continue;
        }
        let Some(name) = np.metadata.name.as_deref() else {
            continue;
        };
        let raw_ns = np.metadata.namespace.as_deref().unwrap_or("default");
        let Ok(ns) = NamespaceName::new(raw_ns) else {
            continue;
        };
        if remove_isolation_policy(k8s, &ns, name)
            .await
            .unwrap_or(false)
        {
            deleted += 1;
            info!(namespace = %ns, policy = name, "pruned orphaned quarantine NetworkPolicy");
        }
    }
    deleted
}

/// Runs the periodic Kubernetes drift reconciler until `shutdown` signals `true`.
pub async fn run_reconciler<R, K>(
    store: Arc<R>,
    k8s: Arc<K>,
    collector: Option<CollectorEgressTarget>,
    poll_interval: Duration,
    mut shutdown: watch::Receiver<bool>,
) where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let mut ticker = interval(poll_interval);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let _ = reconcile_once(store.as_ref(), k8s.as_ref(), collector.as_ref(), Timestamp::now()).await;
            }
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    info!("shutting down Kubernetes drift reconciler");
                    break;
                }
            }
        }
    }
}
