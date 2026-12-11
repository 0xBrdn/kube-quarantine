// SPDX-License-Identifier: Apache-2.0

use crate::error::{AppError, AuthError, DomainError, K8sError, PolicyError, StoreError};
use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};

pub const PROBLEM_JSON_CONTENT_TYPE: &str = "application/problem+json";

/// RFC 7807 Problem Details payload returned by all REST API error responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProblemDetails {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl ProblemDetails {
    #[must_use]
    pub fn new(
        status: StatusCode,
        problem_type: &str,
        title: &str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            problem_type: problem_type.to_owned(),
            title: title.to_owned(),
            status: status.as_u16(),
            detail: detail.into(),
            instance: None,
        }
    }

    #[must_use]
    pub fn with_instance(mut self, instance: impl Into<String>) -> Self {
        self.instance = Some(instance.into());
        self
    }

    #[must_use]
    pub fn from_app_error(err: &AppError) -> Self {
        match err {
            AppError::Auth(auth_err) => Self::from_auth_error(auth_err),
            AppError::Domain(dom_err) => Self::from_domain_error(dom_err),
            AppError::Policy(pol_err) => Self::from_policy_error(pol_err),
            AppError::Store(store_err) => Self::from_store_error(store_err),
            AppError::K8s(k8s_err) => Self::from_k8s_error(k8s_err),
            AppError::Config(msg) => Self::new(
                StatusCode::BAD_REQUEST,
                "https://kube-quarantine.io/problems/bad-request",
                "Bad Request",
                msg,
            ),
            AppError::Telemetry(msg) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "https://kube-quarantine.io/problems/internal-error",
                "Internal Server Error",
                msg,
            ),
            AppError::Io(io_err) => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "https://kube-quarantine.io/problems/internal-error",
                "Internal Server Error",
                io_err.to_string(),
            ),
        }
    }

    fn from_auth_error(err: &AuthError) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "https://kube-quarantine.io/problems/unauthorized",
            "Unauthorized",
            err.to_string(),
        )
    }

    fn from_domain_error(err: &DomainError) -> Self {
        let status = match err {
            DomainError::InvalidStateTransition { .. } => StatusCode::CONFLICT,
            DomainError::InvalidIdentifier { .. }
            | DomainError::EmptyReleaseReason
            | DomainError::EmptyOperator => StatusCode::UNPROCESSABLE_ENTITY,
        };
        Self::new(
            status,
            "https://kube-quarantine.io/problems/domain-violation",
            status.canonical_reason().unwrap_or("Domain Error"),
            err.to_string(),
        )
    }

    fn from_policy_error(err: &PolicyError) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "https://kube-quarantine.io/problems/invalid-policy",
            "Invalid Policy",
            err.to_string(),
        )
    }

    fn from_store_error(err: &StoreError) -> Self {
        match err {
            StoreError::IncidentNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "https://kube-quarantine.io/problems/not-found",
                "Resource Not Found",
                err.to_string(),
            ),
            other => Self::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "https://kube-quarantine.io/problems/storage-error",
                "Storage Error",
                other.to_string(),
            ),
        }
    }

    fn from_k8s_error(err: &K8sError) -> Self {
        match err {
            K8sError::PodNotFound(_) => Self::new(
                StatusCode::NOT_FOUND,
                "https://kube-quarantine.io/problems/target-pod-not-found",
                "Target Pod Not Found",
                err.to_string(),
            ),
            K8sError::AmbiguousPodMatch { .. } | K8sError::UnsafeEviction { .. } => Self::new(
                StatusCode::CONFLICT,
                "https://kube-quarantine.io/problems/remediation-conflict",
                "Remediation Conflict",
                err.to_string(),
            ),
            other => Self::new(
                StatusCode::BAD_GATEWAY,
                "https://kube-quarantine.io/problems/kubernetes-upstream-error",
                "Kubernetes API Error",
                other.to_string(),
            ),
        }
    }
}

impl IntoResponse for ProblemDetails {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (
            status,
            [(header::CONTENT_TYPE, PROBLEM_JSON_CONTENT_TYPE)],
            Json(self),
        )
            .into_response()
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        ProblemDetails::from_app_error(&self).into_response()
    }
}
