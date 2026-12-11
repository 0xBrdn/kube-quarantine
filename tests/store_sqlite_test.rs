// SPDX-License-Identifier: Apache-2.0
#![allow(clippy::disallowed_methods)]

use jiff::{SignedDuration, Timestamp};
use kube_quarantine::{
    domain::{
        action::{ContainerLogCapture, ForensicBundle, RemediationAction},
        alert::Severity,
        ids::{NamespaceName, PodName, RuleId},
        incident::{AuditEntry, Incident, IncidentStatus},
    },
    store::{
        models::{IncidentFilter, StoredForensicSnapshot},
        repository::IncidentRepository,
        sqlite::SqliteIncidentStore,
    },
};
use std::{error::Error, sync::Arc};
use tokio::task::JoinSet;

fn build_incident(
    dedup_key: &str,
    ns: &str,
    pod: &str,
    severity: Severity,
    ttl: Option<SignedDuration>,
    now: Timestamp,
) -> Result<Incident, Box<dyn Error>> {
    Ok(Incident::new(
        dedup_key.to_owned(),
        NamespaceName::new(ns)?,
        PodName::new(pod)?,
        Some(format!("uid-{pod}")),
        RuleId::new("100042")?,
        severity,
        RemediationAction::ForensicSnapshotAndIsolate,
        "critical-reverse-shell".to_owned(),
        ttl,
        now,
    ))
}

async fn record_worker_occurrence(
    repo: Arc<SqliteIncidentStore>,
    key: String,
    worker_idx: u32,
    t0: Timestamp,
) -> Result<(), String> {
    let mut active = repo
        .find_active_by_dedup_key(&key)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "missing active incident".to_owned())?;
    let ts = t0 + SignedDuration::from_secs(i64::from(worker_idx) + 1);
    active
        .record_occurrence(Severity::Critical, &format!("evt-{worker_idx}"), ts)
        .map_err(|e| e.to_string())?;
    let audit = AuditEntry {
        timestamp: ts,
        actor: "system".to_owned(),
        event: "alert_deduplicated".to_owned(),
        detail: Some(format!("worker {worker_idx}")),
    };
    repo.update_incident(&active, &audit)
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn persists_lifecycle_transitions_and_audit_trail_atomically() -> Result<(), Box<dyn Error>> {
    let store = SqliteIncidentStore::connect("sqlite::memory:", 2).await?;
    store.health_check().await?;

    let t0 = Timestamp::from_second(1_700_000_000)?;
    let mut incident = build_incident(
        "prod:api-1:100042:10",
        "prod",
        "api-1",
        Severity::Critical,
        Some(SignedDuration::from_hours(4)),
        t0,
    )?;
    store
        .insert_incident(&incident, &incident.audit_trail[0])
        .await?;

    incident.mark_isolated(
        Some("kq-isolate-api-1".to_owned()),
        t0 + SignedDuration::from_secs(5),
    )?;
    let last_audit = incident.audit_trail[incident.audit_trail.len() - 1].clone();
    store.update_incident(&incident, &last_audit).await?;

    let loaded = store
        .find_by_id(&incident.id)
        .await?
        .ok_or("incident missing after update")?;
    assert_eq!(loaded.status, IncidentStatus::Isolated);
    assert_eq!(loaded.audit_trail.len(), 2);
    assert_eq!(loaded.audit_trail[1].event, "pod_isolated");
    Ok(())
}

#[tokio::test]
async fn deduplicates_concurrent_occurrences_on_shared_sqlite_file() -> Result<(), Box<dyn Error>> {
    let temp_dir = std::env::temp_dir().join(format!(
        "kq-sqlite-test-{}-{}",
        std::process::id(),
        Timestamp::now().as_nanosecond()
    ));
    std::fs::create_dir_all(&temp_dir)?;
    let db_url = format!("sqlite://{}", temp_dir.join("incidents.db").display());

    let store = Arc::new(SqliteIncidentStore::connect(&db_url, 4).await?);
    let t0 = Timestamp::from_second(1_700_000_000)?;
    let dedup_key = "prod:worker-9:100042:55";
    let base = build_incident(dedup_key, "prod", "worker-9", Severity::High, None, t0)?;
    store.insert_incident(&base, &base.audit_trail[0]).await?;

    let mut set: JoinSet<Result<(), String>> = JoinSet::new();
    for worker_idx in 0..8_u32 {
        set.spawn(record_worker_occurrence(
            Arc::clone(&store),
            dedup_key.to_owned(),
            worker_idx,
            t0,
        ));
    }
    while let Some(res) = set.join_next().await {
        res??;
    }

    let final_inc = store.find_by_id(&base.id).await?.ok_or("missing")?;
    assert_eq!(final_inc.severity, Severity::Critical);
    assert_eq!(final_inc.audit_trail.len(), 9);
    std::fs::remove_dir_all(&temp_dir)?;
    Ok(())
}

#[tokio::test]
async fn filters_incidents_and_persists_ttl_expiry() -> Result<(), Box<dyn Error>> {
    let store = SqliteIncidentStore::connect("sqlite::memory:", 1).await?;
    let t0 = Timestamp::from_second(1_700_000_000)?;

    let mut inc_exp = build_incident(
        "prod:web-a:100042:1",
        "prod",
        "web-a",
        Severity::Critical,
        Some(SignedDuration::from_mins(30)),
        t0,
    )?;
    store
        .insert_incident(&inc_exp, &inc_exp.audit_trail[0])
        .await?;
    inc_exp.mark_isolated(Some("kq-web-a".to_owned()), t0)?;
    store
        .update_incident(&inc_exp, &inc_exp.audit_trail[1])
        .await?;

    let filter = IncidentFilter {
        status: Some(IncidentStatus::Isolated),
        namespace: Some(NamespaceName::new("prod")?),
        severity: Some(Severity::Critical),
        limit: 10,
        offset: 0,
    };
    let (filtered, total) = store.list_incidents(&filter).await?;
    assert_eq!(total, 1);
    assert_eq!(filtered[0].id, inc_exp.id);

    let expired = store
        .find_expired_isolated(t0 + SignedDuration::from_mins(31))
        .await?;
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].id, inc_exp.id);
    Ok(())
}

#[tokio::test]
async fn persists_and_retrieves_forensic_snapshots() -> Result<(), Box<dyn Error>> {
    let store = SqliteIncidentStore::connect("sqlite::memory:", 1).await?;
    let t0 = Timestamp::from_second(1_700_000_000)?;
    let incident = build_incident(
        "prod:web-b:100042:2",
        "prod",
        "web-b",
        Severity::High,
        None,
        t0,
    )?;
    store
        .insert_incident(&incident, &incident.audit_trail[0])
        .await?;

    let snapshot = StoredForensicSnapshot {
        id: "snap-001".to_owned(),
        incident_id: incident.id,
        bundle: ForensicBundle {
            captured_at: t0,
            container_logs: vec![ContainerLogCapture {
                container_name: "app".to_owned(),
                logs: "sh: /dev/tcp/10.0.0.8/4444".to_owned(),
                truncated: false,
            }],
            pod_status_json: r#"{"phase":"Running"}"#.to_owned(),
            recent_events_json: "[]".to_owned(),
            sha256_digest: "deadbeef".to_owned(),
        },
    };
    store.save_forensic_snapshot(&snapshot).await?;
    let snapshots = store.list_forensic_snapshots(&incident.id).await?;
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].bundle.sha256_digest, "deadbeef");
    Ok(())
}
