// SPDX-License-Identifier: Apache-2.0

use crate::{
    k8s::client::K8sClient, orchestrator::QuarantineOrchestrator,
    store::repository::IncidentRepository,
};
use jiff::Timestamp;
use std::{sync::Arc, time::Duration};
use tokio::{sync::watch, time::interval};
use tracing::{error, info, warn};

/// Summary of a single TTL reaper sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TtlReapReport {
    pub inspected: usize,
    pub expired: usize,
    pub failed: usize,
}

/// Scans for isolated incidents past their `expires_at` timestamp and releases them.
pub async fn reap_expired_once<R, K>(
    store: &R,
    orchestrator: &QuarantineOrchestrator<R, K>,
    now: Timestamp,
) -> TtlReapReport
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let candidates = match store.find_expired_isolated(now).await {
        Ok(list) => list,
        Err(err) => {
            error!(error = %err, "failed to query expired isolated incidents");
            return TtlReapReport::default();
        }
    };

    let mut report = TtlReapReport {
        inspected: candidates.len(),
        expired: 0,
        failed: 0,
    };

    for incident in candidates {
        match orchestrator.expire_incident(&incident.id, now).await {
            Ok(_) => {
                report.expired += 1;
                info!(
                    incident_id = %incident.id,
                    namespace = %incident.namespace,
                    pod = %incident.pod_name,
                    "expired quarantined incident after TTL elapsed"
                );
            }
            Err(err) => {
                report.failed += 1;
                warn!(
                    incident_id = %incident.id,
                    error = %err,
                    "failed to expire quarantined incident"
                );
            }
        }
    }

    report
}

/// Runs the periodic TTL reaper loop until `shutdown` signals `true`.
pub async fn run_ttl_reaper<R, K>(
    store: Arc<R>,
    orchestrator: Arc<QuarantineOrchestrator<R, K>>,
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
                let _ = reap_expired_once(store.as_ref(), orchestrator.as_ref(), Timestamp::now()).await;
            }
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    info!("shutting down TTL reaper worker");
                    break;
                }
            }
        }
    }
}
