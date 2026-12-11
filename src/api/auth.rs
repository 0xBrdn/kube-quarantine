// SPDX-License-Identifier: Apache-2.0

use crate::{api::problem::ProblemDetails, error::AuthError};
use axum::{
    extract::{Request, State},
    http::header,
    middleware::Next,
    response::{IntoResponse, Response},
};
use subtle::ConstantTimeEq;

/// Constant-time Bearer token verifier for operator endpoints (`/incidents`, `/policies`).
#[derive(Clone)]
pub struct BearerAuthConfig {
    expected_token: String,
}

impl std::fmt::Debug for BearerAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BearerAuthConfig")
            .field("expected_token", &"[REDACTED]")
            .finish()
    }
}

impl BearerAuthConfig {
    #[must_use]
    pub fn new(token: impl Into<String>) -> Self {
        Self {
            expected_token: token.into(),
        }
    }

    /// Validates an `Authorization: Bearer <token>` header in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::MissingBearerToken`] when the header is absent or malformed,
    /// and [`AuthError::InvalidBearerToken`] when the token does not match.
    pub fn verify_header(&self, header_value: Option<&str>) -> Result<(), AuthError> {
        let raw = header_value.ok_or(AuthError::MissingBearerToken)?;
        let provided = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or(AuthError::MissingBearerToken)?;

        let expected = self.expected_token.as_bytes();
        let candidate = provided.as_bytes();
        let same_len = expected.len() == candidate.len();
        let equal_bytes = if same_len {
            bool::from(expected.ct_eq(candidate))
        } else {
            let _ = expected.ct_eq(expected);
            false
        };

        if same_len && equal_bytes {
            Ok(())
        } else {
            Err(AuthError::InvalidBearerToken)
        }
    }
}

/// Axum middleware enforcing Bearer token authentication and returning RFC 7807 on failure.
pub async fn require_bearer_auth(
    State(auth): State<BearerAuthConfig>,
    req: Request,
    next: Next,
) -> Response {
    let raw_path = req.uri().path();
    let instance = if raw_path.starts_with("/api/v1") {
        raw_path.to_owned()
    } else {
        format!("/api/v1{raw_path}")
    };
    let header_val = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    match auth.verify_header(header_val) {
        Ok(()) => next.run(req).await,
        Err(err) => ProblemDetails::from_app_error(&err.into())
            .with_instance(instance)
            .into_response(),
    }
}
