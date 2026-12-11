// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        ids::IncidentId,
        incident::{AuditEntry, Incident},
    },
    error::StoreError,
    store::models::{IncidentFilter, StoredForensicSnapshot},
};
use async_trait::async_trait;
use jiff::Timestamp;

/// Storage abstraction decoupling incident lifecycle and forensic persistence from SQLite.
#[async_trait]
pub trait IncidentRepository: Send + Sync {
    /// Atomically inserts a new incident along with its initial audit log entry.
    async fn insert_incident(
        &self,
        incident: &Incident,
        initial_audit: &AuditEntry,
    ) -> Result<(), StoreError>;

    /// Atomically updates an incident state and appends a corresponding audit log entry.
    async fn update_incident(
        &self,
        incident: &Incident,
        audit_entry: &AuditEntry,
    ) -> Result<(), StoreError>;

    /// Looks up a single incident by its unique [`IncidentId`].
    async fn find_by_id(&self, id: &IncidentId) -> Result<Option<Incident>, StoreError>;

    /// Finds an active (`pending` or `isolated`) incident matching `dedup_key`.
    async fn find_active_by_dedup_key(
        &self,
        dedup_key: &str,
    ) -> Result<Option<Incident>, StoreError>;

    /// Lists incidents matching `filter` ordered by `created_at DESC`, plus total matching count.
    async fn list_incidents(
        &self,
        filter: &IncidentFilter,
    ) -> Result<(Vec<Incident>, u64), StoreError>;

    /// Lists all `isolated` incidents whose `expires_at <= now`.
    async fn find_expired_isolated(&self, now: Timestamp) -> Result<Vec<Incident>, StoreError>;

    /// Lists all currently `isolated` incidents for drift reconciliation against Kubernetes.
    async fn list_active_isolated(&self) -> Result<Vec<Incident>, StoreError>;

    /// Returns the chronological audit trail for an incident.
    async fn list_audit_entries(
        &self,
        incident_id: &IncidentId,
    ) -> Result<Vec<AuditEntry>, StoreError>;

    /// Persists a captured forensic snapshot tied to an incident.
    async fn save_forensic_snapshot(
        &self,
        snapshot: &StoredForensicSnapshot,
    ) -> Result<(), StoreError>;

    /// Lists all forensic snapshots captured for an incident.
    async fn list_forensic_snapshots(
        &self,
        incident_id: &IncidentId,
    ) -> Result<Vec<StoredForensicSnapshot>, StoreError>;

    /// Lightweight connectivity probe (`SELECT 1`) used by `/readyz`.
    async fn health_check(&self) -> Result<(), StoreError>;
}
