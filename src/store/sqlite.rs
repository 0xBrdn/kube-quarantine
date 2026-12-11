// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        ids::IncidentId,
        incident::{AuditEntry, Incident},
    },
    error::StoreError,
    store::{
        models::{
            IncidentFilter, StoredForensicSnapshot, row_to_audit_entry, row_to_forensic_snapshot,
            row_to_incident, severity_as_str, status_as_str,
        },
        repository::IncidentRepository,
    },
};
use async_trait::async_trait;
use jiff::Timestamp;
use sqlx::{
    QueryBuilder, Sqlite, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::{str::FromStr, time::Duration};

/// Production SQLite-backed implementation of [`IncidentRepository`] with WAL mode enabled.
#[derive(Debug, Clone)]
pub struct SqliteIncidentStore {
    pool: SqlitePool,
}

impl SqliteIncidentStore {
    /// Opens a SQLite connection pool, enables WAL + foreign keys, and runs embedded migrations.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Database`] if connection fails or [`StoreError::Migration`] if
    /// schema migrations fail.
    pub async fn connect(database_url: &str, max_connections: u32) -> Result<Self, StoreError> {
        let options = SqliteConnectOptions::from_str(database_url)
            .map_err(|e| StoreError::Database(e.to_string()))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));

        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections.max(1))
            .connect_with(options)
            .await
            .map_err(|e| StoreError::Database(e.to_string()))?;

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| StoreError::Migration(e.to_string()))?;

        Ok(Self { pool })
    }

    #[must_use]
    pub const fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

#[async_trait]
impl IncidentRepository for SqliteIncidentStore {
    async fn insert_incident(
        &self,
        incident: &Incident,
        initial_audit: &AuditEntry,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(|e| db_err(&e))?;
        let occ_i64 = i64::try_from(incident.occurrence_count)
            .map_err(|e| StoreError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO incidents (
                id, dedup_key, namespace, pod_name, pod_uid, rule_id,
                severity, action, status, policy_name, network_policy_name,
                occurrence_count, created_at, updated_at, expires_at,
                release_reason, failure_reason
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        )
        .bind(incident.id.to_string())
        .bind(&incident.dedup_key)
        .bind(incident.namespace.as_str())
        .bind(incident.pod_name.as_str())
        .bind(&incident.pod_uid)
        .bind(incident.rule_id.as_str())
        .bind(severity_as_str(incident.severity))
        .bind(incident.action.as_str())
        .bind(status_as_str(incident.status))
        .bind(&incident.policy_name)
        .bind(&incident.network_policy_name)
        .bind(occ_i64)
        .bind(incident.created_at.as_second())
        .bind(incident.updated_at.as_second())
        .bind(incident.expires_at.map(Timestamp::as_second))
        .bind(&incident.release_reason)
        .bind(&incident.failure_reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err(&e))?;

        insert_audit_tx(&mut tx, &incident.id, initial_audit).await?;
        tx.commit().await.map_err(|e| db_err(&e))?;
        Ok(())
    }

    async fn update_incident(
        &self,
        incident: &Incident,
        audit_entry: &AuditEntry,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(|e| db_err(&e))?;
        let occ_i64 = i64::try_from(incident.occurrence_count)
            .map_err(|e| StoreError::Database(e.to_string()))?;

        let result = sqlx::query(
            "UPDATE incidents SET
                status = ?1, severity = ?2, pod_uid = ?3, action = ?4,
                policy_name = ?5, network_policy_name = ?6, occurrence_count = ?7,
                updated_at = ?8, expires_at = ?9, release_reason = ?10, failure_reason = ?11
             WHERE id = ?12",
        )
        .bind(status_as_str(incident.status))
        .bind(severity_as_str(incident.severity))
        .bind(&incident.pod_uid)
        .bind(incident.action.as_str())
        .bind(&incident.policy_name)
        .bind(&incident.network_policy_name)
        .bind(occ_i64)
        .bind(incident.updated_at.as_second())
        .bind(incident.expires_at.map(Timestamp::as_second))
        .bind(&incident.release_reason)
        .bind(&incident.failure_reason)
        .bind(incident.id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| db_err(&e))?;

        if result.rows_affected() == 0 {
            return Err(StoreError::IncidentNotFound(incident.id.to_string()));
        }

        insert_audit_tx(&mut tx, &incident.id, audit_entry).await?;
        tx.commit().await.map_err(|e| db_err(&e))?;
        Ok(())
    }

    async fn find_by_id(&self, id: &IncidentId) -> Result<Option<Incident>, StoreError> {
        let row = sqlx::query("SELECT * FROM incidents WHERE id = ?1")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| db_err(&e))?;

        let Some(mut incident) = row.as_ref().map(row_to_incident).transpose()? else {
            return Ok(None);
        };
        incident.audit_trail = self.list_audit_entries(&incident.id).await?;
        Ok(Some(incident))
    }

    async fn find_active_by_dedup_key(
        &self,
        dedup_key: &str,
    ) -> Result<Option<Incident>, StoreError> {
        let row = sqlx::query(
            "SELECT * FROM incidents
             WHERE dedup_key = ?1 AND status IN ('pending', 'isolated')
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(dedup_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| db_err(&e))?;

        let Some(mut incident) = row.as_ref().map(row_to_incident).transpose()? else {
            return Ok(None);
        };
        incident.audit_trail = self.list_audit_entries(&incident.id).await?;
        Ok(Some(incident))
    }

    async fn list_incidents(
        &self,
        filter: &IncidentFilter,
    ) -> Result<(Vec<Incident>, u64), StoreError> {
        let mut count_qb: QueryBuilder<'_, Sqlite> =
            QueryBuilder::new("SELECT COUNT(*) as total FROM incidents WHERE 1=1");
        append_filter_clauses(&mut count_qb, filter);

        let total_row = count_qb
            .build()
            .fetch_one(&self.pool)
            .await
            .map_err(|e| db_err(&e))?;
        let total_i64: i64 = sqlx::Row::try_get(&total_row, "total").map_err(|e| db_err(&e))?;
        let total = u64::try_from(total_i64).unwrap_or(0);

        let mut list_qb: QueryBuilder<'_, Sqlite> =
            QueryBuilder::new("SELECT * FROM incidents WHERE 1=1");
        append_filter_clauses(&mut list_qb, filter);
        list_qb.push(" ORDER BY created_at DESC LIMIT ");
        list_qb.push_bind(filter.effective_limit());
        list_qb.push(" OFFSET ");
        list_qb.push_bind(filter.effective_offset());

        let rows = list_qb
            .build()
            .fetch_all(&self.pool)
            .await
            .map_err(|e| db_err(&e))?;
        let incidents = rows
            .iter()
            .map(row_to_incident)
            .collect::<Result<Vec<_>, _>>()?;

        Ok((incidents, total))
    }

    async fn find_expired_isolated(&self, now: Timestamp) -> Result<Vec<Incident>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM incidents
             WHERE status = 'isolated' AND expires_at IS NOT NULL AND expires_at <= ?1
             ORDER BY expires_at ASC",
        )
        .bind(now.as_second())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| db_err(&e))?;

        rows.iter().map(row_to_incident).collect()
    }

    async fn list_active_isolated(&self) -> Result<Vec<Incident>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM incidents WHERE status = 'isolated' ORDER BY created_at ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| db_err(&e))?;

        rows.iter().map(row_to_incident).collect()
    }

    async fn list_audit_entries(
        &self,
        incident_id: &IncidentId,
    ) -> Result<Vec<AuditEntry>, StoreError> {
        let rows = sqlx::query(
            "SELECT timestamp, actor, event, detail
             FROM incident_audit_log
             WHERE incident_id = ?1
             ORDER BY id ASC",
        )
        .bind(incident_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| db_err(&e))?;

        rows.iter().map(row_to_audit_entry).collect()
    }

    async fn save_forensic_snapshot(
        &self,
        snapshot: &StoredForensicSnapshot,
    ) -> Result<(), StoreError> {
        let logs_json = serde_json::to_string(&snapshot.bundle.container_logs)
            .map_err(|e| StoreError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO forensic_snapshots (
                id, incident_id, captured_at, container_logs_json,
                pod_status_json, recent_events_json, sha256_digest
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&snapshot.id)
        .bind(snapshot.incident_id.to_string())
        .bind(snapshot.bundle.captured_at.as_second())
        .bind(logs_json)
        .bind(&snapshot.bundle.pod_status_json)
        .bind(&snapshot.bundle.recent_events_json)
        .bind(&snapshot.bundle.sha256_digest)
        .execute(&self.pool)
        .await
        .map_err(|e| db_err(&e))?;

        Ok(())
    }

    async fn list_forensic_snapshots(
        &self,
        incident_id: &IncidentId,
    ) -> Result<Vec<StoredForensicSnapshot>, StoreError> {
        let rows = sqlx::query(
            "SELECT * FROM forensic_snapshots WHERE incident_id = ?1 ORDER BY captured_at ASC",
        )
        .bind(incident_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(|e| db_err(&e))?;

        rows.iter().map(row_to_forensic_snapshot).collect()
    }

    async fn health_check(&self) -> Result<(), StoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| db_err(&e))?;
        Ok(())
    }
}

async fn insert_audit_tx(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    incident_id: &IncidentId,
    entry: &AuditEntry,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO incident_audit_log (incident_id, timestamp, actor, event, detail)
         VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(incident_id.to_string())
    .bind(entry.timestamp.as_second())
    .bind(&entry.actor)
    .bind(&entry.event)
    .bind(&entry.detail)
    .execute(&mut **tx)
    .await
    .map_err(|e| db_err(&e))?;

    Ok(())
}

fn append_filter_clauses<'a>(qb: &mut QueryBuilder<'a, Sqlite>, filter: &'a IncidentFilter) {
    if let Some(status) = filter.status {
        qb.push(" AND status = ");
        qb.push_bind(status_as_str(status));
    }
    if let Some(ref ns) = filter.namespace {
        qb.push(" AND namespace = ");
        qb.push_bind(ns.as_str());
    }
    if let Some(severity) = filter.severity {
        qb.push(" AND severity = ");
        qb.push_bind(severity_as_str(severity));
    }
}

fn db_err(err: &sqlx::Error) -> StoreError {
    StoreError::Database(err.to_string())
}
