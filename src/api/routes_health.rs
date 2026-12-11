// SPDX-License-Identifier: Apache-2.0

use crate::{
    api::{problem::ProblemDetails, state::AppState},
    k8s::{
        client::K8sClient,
        isolator::{LABEL_MANAGED_BY, MANAGED_BY_VALUE},
    },
    store::{models::IncidentFilter, repository::IncidentRepository},
};
use axum::{
    Json,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Debug, Serialize)]
pub struct HealthStatusResponse {
    pub status: &'static str,
    pub sqlite: &'static str,
    pub kubernetes: &'static str,
}

/// Handles `GET /healthz` Kubernetes liveness probe.
pub async fn healthz() -> Response {
    (
        StatusCode::OK,
        Json(HealthStatusResponse {
            status: "ok",
            sqlite: "skipped",
            kubernetes: "skipped",
        }),
    )
        .into_response()
}

/// Handles `GET /readyz` verifying live connectivity to SQLite and the Kubernetes API.
pub async fn readyz<R, K>(State(state): State<AppState<R, K>>) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let probe_filter = IncidentFilter {
        status: None,
        namespace: None,
        severity: None,
        limit: 1,
        offset: 0,
    };

    if let Err(err) = state.store.list_incidents(&probe_filter).await {
        return ProblemDetails::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "https://kube-quarantine.io/problems/dependency-unready",
            "Service Unavailable",
            format!("SQLite readiness check failed: {err}"),
        )
        .with_instance("/readyz")
        .into_response();
    }

    let selector = format!("{LABEL_MANAGED_BY}={MANAGED_BY_VALUE}");
    if let Err(err) = state.k8s.list_network_policies(None, Some(&selector)).await {
        state.metrics.record_k8s_api_error("readyz_probe");
        return ProblemDetails::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "https://kube-quarantine.io/problems/dependency-unready",
            "Service Unavailable",
            format!("Kubernetes API readiness check failed: {err}"),
        )
        .with_instance("/readyz")
        .into_response();
    }

    (
        StatusCode::OK,
        Json(HealthStatusResponse {
            status: "ready",
            sqlite: "ok",
            kubernetes: "ok",
        }),
    )
        .into_response()
}

/// Handles `GET /metrics` exposing Prometheus/OpenMetrics counters, gauges, and histograms.
pub async fn prometheus_metrics<R, K>(State(state): State<AppState<R, K>>) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let body = state.metrics.render_prometheus();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)],
        body,
    )
        .into_response()
}
