// SPDX-License-Identifier: Apache-2.0

use crate::{
    domain::{
        action::{ContainerLogCapture, ForensicBundle, RemediationAction},
        alert::Severity,
        ids::{IncidentId, NamespaceName, PodName, RuleId},
        incident::{AuditEntry, Incident, IncidentStatus},
    },
    error::StoreError,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sqlx::{Row, sqlite::SqliteRow};
use uuid::Uuid;

/// Query filters and pagination parameters for listing incidents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IncidentFilter {
    pub status: Option<IncidentStatus>,
    pub namespace: Option<NamespaceName>,
    pub severity: Option<Severity>,
    pub limit: u32,
    pub offset: u32,
}

impl IncidentFilter {
    #[must_use]
    pub fn effective_limit(&self) -> i64 {
        let clamped = if self.limit == 0 {
            50
        } else {
            self.limit.min(500)
        };
        i64::from(clamped)
    }

    #[must_use]
    pub fn effective_offset(&self) -> i64 {
        i64::from(self.offset)
    }
}

/// Persisted forensic snapshot record tied to an [`IncidentId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredForensicSnapshot {
    pub id: String,
    pub incident_id: IncidentId,
    pub bundle: ForensicBundle,
}

pub(crate) fn row_to_incident(row: &SqliteRow) -> Result<Incident, StoreError> {
    let id_raw: String = get_col(row, "id")?;
    let status_raw: String = get_col(row, "status")?;
    let severity_raw: String = get_col(row, "severity")?;
    let action_raw: String = get_col(row, "action")?;
    let occ_raw: i64 = get_col(row, "occurrence_count")?;

    Ok(Incident {
        id: parse_incident_id(&id_raw, "id")?,
        dedup_key: get_col(row, "dedup_key")?,
        namespace: NamespaceName::new(get_col::<String>(row, "namespace")?)
            .map_err(|e| corrupt("namespace", e.to_string()))?,
        pod_name: PodName::new(get_col::<String>(row, "pod_name")?)
            .map_err(|e| corrupt("pod_name", e.to_string()))?,
        pod_uid: get_col(row, "pod_uid")?,
        rule_id: RuleId::new(get_col::<String>(row, "rule_id")?)
            .map_err(|e| corrupt("rule_id", e.to_string()))?,
        severity: parse_severity(&severity_raw)?,
        action: parse_action(&action_raw)?,
        status: parse_status(&status_raw)?,
        policy_name: get_col(row, "policy_name")?,
        network_policy_name: get_col(row, "network_policy_name")?,
        occurrence_count: u64::try_from(occ_raw)
            .map_err(|e| corrupt("occurrence_count", e.to_string()))?,
        created_at: parse_timestamp(get_col(row, "created_at")?, "created_at")?,
        updated_at: parse_timestamp(get_col(row, "updated_at")?, "updated_at")?,
        expires_at: get_col::<Option<i64>>(row, "expires_at")?
            .map(|secs| parse_timestamp(secs, "expires_at"))
            .transpose()?,
        release_reason: get_col(row, "release_reason")?,
        failure_reason: get_col(row, "failure_reason")?,
        audit_trail: Vec::new(),
    })
}

pub(crate) fn row_to_audit_entry(row: &SqliteRow) -> Result<AuditEntry, StoreError> {
    let ts_raw: i64 = get_col(row, "timestamp")?;
    Ok(AuditEntry {
        timestamp: parse_timestamp(ts_raw, "timestamp")?,
        actor: get_col(row, "actor")?,
        event: get_col(row, "event")?,
        detail: get_col(row, "detail")?,
    })
}

pub(crate) fn row_to_forensic_snapshot(
    row: &SqliteRow,
) -> Result<StoredForensicSnapshot, StoreError> {
    let inc_raw: String = get_col(row, "incident_id")?;
    let logs_json: String = get_col(row, "container_logs_json")?;
    let container_logs: Vec<ContainerLogCapture> = serde_json::from_str(&logs_json)
        .map_err(|e| corrupt("container_logs_json", e.to_string()))?;

    Ok(StoredForensicSnapshot {
        id: get_col(row, "id")?,
        incident_id: parse_incident_id(&inc_raw, "incident_id")?,
        bundle: ForensicBundle {
            captured_at: parse_timestamp(get_col(row, "captured_at")?, "captured_at")?,
            container_logs,
            pod_status_json: get_col(row, "pod_status_json")?,
            recent_events_json: get_col(row, "recent_events_json")?,
            sha256_digest: get_col(row, "sha256_digest")?,
        },
    })
}

fn parse_incident_id(raw: &str, col: &'static str) -> Result<IncidentId, StoreError> {
    let uuid = Uuid::parse_str(raw).map_err(|e| corrupt(col, e.to_string()))?;
    Ok(IncidentId::from_uuid(uuid))
}

fn get_col<'r, T>(row: &'r SqliteRow, col: &'static str) -> Result<T, StoreError>
where
    T: sqlx::Decode<'r, sqlx::Sqlite> + sqlx::Type<sqlx::Sqlite>,
{
    row.try_get(col).map_err(|e| corrupt(col, e.to_string()))
}

fn parse_timestamp(secs: i64, col: &'static str) -> Result<Timestamp, StoreError> {
    Timestamp::from_second(secs).map_err(|e| corrupt(col, e.to_string()))
}

fn parse_status(raw: &str) -> Result<IncidentStatus, StoreError> {
    match raw {
        "pending" => Ok(IncidentStatus::Pending),
        "isolated" => Ok(IncidentStatus::Isolated),
        "failed" => Ok(IncidentStatus::Failed),
        "released" => Ok(IncidentStatus::Released),
        "expired" => Ok(IncidentStatus::Expired),
        other => Err(corrupt("status", format!("unknown status '{other}'"))),
    }
}

fn parse_severity(raw: &str) -> Result<Severity, StoreError> {
    match raw {
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(corrupt("severity", format!("unknown severity '{other}'"))),
    }
}

fn parse_action(raw: &str) -> Result<RemediationAction, StoreError> {
    match raw {
        "audit_only" => Ok(RemediationAction::AuditOnly),
        "network_isolate" => Ok(RemediationAction::NetworkIsolate),
        "forensic_snapshot_and_isolate" => Ok(RemediationAction::ForensicSnapshotAndIsolate),
        "terminate_and_rollout" => Ok(RemediationAction::TerminateAndRollout),
        other => Err(corrupt("action", format!("unknown action '{other}'"))),
    }
}

pub(crate) const fn status_as_str(status: IncidentStatus) -> &'static str {
    match status {
        IncidentStatus::Pending => "pending",
        IncidentStatus::Isolated => "isolated",
        IncidentStatus::Failed => "failed",
        IncidentStatus::Released => "released",
        IncidentStatus::Expired => "expired",
    }
}

pub(crate) const fn severity_as_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Low => "low",
        Severity::Medium => "medium",
        Severity::High => "high",
        Severity::Critical => "critical",
    }
}

fn corrupt(column: &'static str, reason: String) -> StoreError {
    StoreError::CorruptData { column, reason }
}
