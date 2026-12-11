// SPDX-License-Identifier: Apache-2.0

use crate::{
    api::auth::BearerAuthConfig, orchestrator::QuarantineOrchestrator,
    policy::loader::PlaybookStore, telemetry::metrics::MetricsRegistry,
};
use std::{fmt, sync::Arc};

/// Shared thread-safe application state injected into Axum handlers.
pub struct AppState<R, K> {
    pub store: Arc<R>,
    pub k8s: Arc<K>,
    pub playbooks: Arc<PlaybookStore>,
    pub orchestrator: Arc<QuarantineOrchestrator<R, K>>,
    pub bearer_auth: BearerAuthConfig,
    pub metrics: Arc<MetricsRegistry>,
}

impl<R, K> fmt::Debug for AppState<R, K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("bearer_auth", &self.bearer_auth)
            .finish_non_exhaustive()
    }
}

impl<R, K> Clone for AppState<R, K> {
    fn clone(&self) -> Self {
        Self {
            store: Arc::clone(&self.store),
            k8s: Arc::clone(&self.k8s),
            playbooks: Arc::clone(&self.playbooks),
            orchestrator: Arc::clone(&self.orchestrator),
            bearer_auth: self.bearer_auth.clone(),
            metrics: Arc::clone(&self.metrics),
        }
    }
}
