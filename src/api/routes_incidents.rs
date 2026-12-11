// SPDX-License-Identifier: Apache-2.0

use crate::{
    api::{problem::ProblemDetails, state::AppState},
    domain::{
        alert::Severity,
        ids::{IncidentId, NamespaceName},
        incident::{AuditEntry, Incident, IncidentStatus},
    },
    error::{AppError, DomainError, StoreError},
    k8s::client::K8sClient,
    store::{
        models::{IncidentFilter, StoredForensicSnapshot},
        repository::IncidentRepository,
    },
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;

#[derive(Debug, Deserialize)]
pub struct ListIncidentsQuery {
    pub status: Option<IncidentStatus>,
    pub namespace: Option<String>,
    pub severity: Option<Severity>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct IncidentListResponse {
    pub items: Vec<Incident>,
    pub total: u64,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Debug, Serialize)]
pub struct IncidentDetailResponse {
    pub incident: Incident,
    pub audit_trail: Vec<AuditEntry>,
    pub forensic_snapshots: Vec<StoredForensicSnapshot>,
}

#[derive(Debug, Deserialize)]
pub struct ReleaseIncidentRequest {
    pub operator: String,
    pub reason: String,
}

/// Handles `GET /api/v1/incidents` with optional status, namespace, severity, and pagination filters.
pub async fn list_incidents<R, K>(
    State(state): State<AppState<R, K>>,
    Query(query): Query<ListIncidentsQuery>,
) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let filter = match build_incident_filter(&query) {
        Ok(f) => f,
        Err(err) => {
            return ProblemDetails::from_app_error(&err)
                .with_instance("/api/v1/incidents")
                .into_response();
        }
    };

    match state.store.list_incidents(&filter).await {
        Ok((items, total)) => (
            StatusCode::OK,
            Json(IncidentListResponse {
                items,
                total,
                limit: filter.limit,
                offset: filter.offset,
            }),
        )
            .into_response(),
        Err(err) => ProblemDetails::from_app_error(&err.into())
            .with_instance("/api/v1/incidents")
            .into_response(),
    }
}

/// Handles `GET /api/v1/incidents/{id}` returning incident state, audit trail, and forensic snapshots.
pub async fn get_incident_detail<R, K>(
    State(state): State<AppState<R, K>>,
    Path(raw_id): Path<String>,
) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let instance = format!("/api/v1/incidents/{raw_id}");
    match load_incident_detail(state.store.as_ref(), &raw_id).await {
        Ok(detail) => (StatusCode::OK, Json(detail)).into_response(),
        Err(err) => ProblemDetails::from_app_error(&err)
            .with_instance(instance)
            .into_response(),
    }
}

async fn load_incident_detail<R: IncidentRepository + ?Sized>(
    store: &R,
    raw_id: &str,
) -> Result<IncidentDetailResponse, AppError> {
    let incident_id = parse_incident_id(raw_id)?;
    let incident = store
        .find_by_id(&incident_id)
        .await?
        .ok_or_else(|| StoreError::IncidentNotFound(incident_id.to_string()))?;
    let audit_trail = store.list_audit_entries(&incident_id).await?;
    let forensic_snapshots = store.list_forensic_snapshots(&incident_id).await?;

    Ok(IncidentDetailResponse {
        incident,
        audit_trail,
        forensic_snapshots,
    })
}

/// Handles `POST /api/v1/incidents/{id}/release` for manual operator quarantine release.
pub async fn release_incident<R, K>(
    State(state): State<AppState<R, K>>,
    Path(raw_id): Path<String>,
    Json(payload): Json<ReleaseIncidentRequest>,
) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let instance = format!("/api/v1/incidents/{raw_id}/release");
    let incident_id = match parse_incident_id(&raw_id) {
        Ok(id) => id,
        Err(err) => {
            return ProblemDetails::from_app_error(&err)
                .with_instance(instance)
                .into_response();
        }
    };

    match state
        .orchestrator
        .release_incident(
            &incident_id,
            &payload.operator,
            &payload.reason,
            Timestamp::now(),
        )
        .await
    {
        Ok(incident) => {
            state
                .metrics
                .dec_active_isolated_pods(incident.namespace.as_str());
            (StatusCode::OK, Json(incident)).into_response()
        }
        Err(err) => ProblemDetails::from_app_error(&err)
            .with_instance(instance)
            .into_response(),
    }
}

fn build_incident_filter(query: &ListIncidentsQuery) -> Result<IncidentFilter, AppError> {
    let namespace = query
        .namespace
        .as_deref()
        .map(NamespaceName::new)
        .transpose()?;

    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let offset = query.offset.unwrap_or(0);

    Ok(IncidentFilter {
        status: query.status,
        namespace,
        severity: query.severity,
        limit,
        offset,
    })
}

fn parse_incident_id(raw: &str) -> Result<IncidentId, AppError> {
    let uuid = Uuid::parse_str(raw.trim()).map_err(|_| DomainError::InvalidIdentifier {
        value: raw.to_owned(),
        reason: "expected valid UUIDv7 incident identifier",
    })?;
    Ok(IncidentId::from_uuid(uuid))
}
