// SPDX-License-Identifier: Apache-2.0

pub mod auth;
pub mod problem;
pub mod routes_alerts;
pub mod routes_health;
pub mod routes_incidents;
pub mod routes_policies;
pub mod state;

use crate::{
    api::{
        auth::require_bearer_auth,
        routes_alerts::ingest_wazuh_alert,
        routes_health::{healthz, prometheus_metrics, readyz},
        routes_incidents::{get_incident_detail, list_incidents, release_incident},
        routes_policies::{get_active_policies, validate_policy_yaml},
        state::AppState,
    },
    k8s::client::K8sClient,
    store::repository::IncidentRepository,
};
use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    middleware,
    routing::{get, post},
};
use std::time::Duration;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

/// Maximum allowed HTTP request payload size (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default per-request HTTP timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Builds the complete HTTP application router including probes, `/metrics`, and `/api/v1`.
pub fn build_app_router<R, K>(state: AppState<R, K>, request_timeout: Duration) -> Router
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz::<R, K>))
        .route("/metrics", get(prometheus_metrics::<R, K>))
        .nest("/api/v1", build_api_v1_router(&state))
        .with_state(state);

    apply_standard_layers(router, request_timeout)
}

/// Builds the `/api/v1` router separating HMAC-authenticated alert ingestion from Bearer-protected operator routes.
pub fn build_api_v1_router<R, K>(state: &AppState<R, K>) -> Router<AppState<R, K>>
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let bearer_config = state.bearer_auth.clone();

    let operator_routes = Router::new()
        .route("/incidents", get(list_incidents::<R, K>))
        .route("/incidents/{id}", get(get_incident_detail::<R, K>))
        .route("/incidents/{id}/release", post(release_incident::<R, K>))
        .route("/policies", get(get_active_policies::<R, K>))
        .route("/policies/validate", post(validate_policy_yaml))
        .route_layer(middleware::from_fn_with_state(
            bearer_config,
            require_bearer_auth,
        ));

    Router::new()
        .route("/alerts/wazuh", post(ingest_wazuh_alert::<R, K>))
        .merge(operator_routes)
}

/// Attaches standard HTTP observability, 1 MiB body limit, and timeout layers to a router.
pub fn apply_standard_layers<S>(router: Router<S>, request_timeout: Duration) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ))
        .layer(TraceLayer::new_for_http())
}
