// SPDX-License-Identifier: Apache-2.0

pub mod auth;
pub mod problem;

use axum::{Router, extract::DefaultBodyLimit, http::StatusCode};
use std::time::Duration;
use tower_http::{timeout::TimeoutLayer, trace::TraceLayer};

/// Maximum allowed HTTP request payload size (1 MiB).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Default per-request HTTP timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
