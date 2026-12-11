// SPDX-License-Identifier: Apache-2.0

use crate::{
    api::{problem::ProblemDetails, state::AppState},
    k8s::client::K8sClient,
    policy::{loader::parse_and_validate_yaml, schema::PlaybookConfig},
    store::repository::IncidentRepository,
};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize)]
pub struct ActivePoliciesResponse {
    pub api_version: String,
    pub dry_run: bool,
    pub protected_namespaces: Vec<String>,
    pub rule_count: usize,
    pub playbook: PlaybookConfig,
}

#[derive(Debug, Deserialize)]
pub struct ValidatePolicyRequest {
    pub yaml: String,
}

#[derive(Debug, Serialize)]
pub struct ValidatePolicyResponse {
    pub valid: bool,
    pub api_version: String,
    pub rule_count: usize,
    pub rule_names: Vec<String>,
}

/// Handles `GET /api/v1/policies` returning the currently active playbook loaded in memory.
pub async fn get_active_policies<R, K>(State(state): State<AppState<R, K>>) -> Response
where
    R: IncidentRepository + 'static,
    K: K8sClient + 'static,
{
    let snapshot = state.playbooks.current();
    let playbook = (*snapshot).clone();
    let response = ActivePoliciesResponse {
        api_version: playbook.api_version.clone(),
        dry_run: playbook.guards.dry_run,
        protected_namespaces: playbook
            .guards
            .protected_namespaces
            .iter()
            .map(|n| n.as_str().to_owned())
            .collect(),
        rule_count: playbook.rules.len(),
        playbook,
    };
    (StatusCode::OK, Json(response)).into_response()
}

/// Handles `POST /api/v1/policies/validate` for dry-run validation of a YAML playbook.
pub async fn validate_policy_yaml(Json(payload): Json<ValidatePolicyRequest>) -> Response {
    match parse_and_validate_yaml(&payload.yaml) {
        Ok(parsed) => {
            let rule_names = parsed.rules.iter().map(|r| r.name.clone()).collect();
            (
                StatusCode::OK,
                Json(ValidatePolicyResponse {
                    valid: true,
                    api_version: parsed.api_version,
                    rule_count: parsed.rules.len(),
                    rule_names,
                }),
            )
                .into_response()
        }
        Err(err) => ProblemDetails::from_app_error(&err.into())
            .with_instance("/api/v1/policies/validate")
            .into_response(),
    }
}
