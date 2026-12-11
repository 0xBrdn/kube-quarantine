// SPDX-License-Identifier: Apache-2.0

use crate::wazuh::signature::SignatureError;
use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("telemetry initialization failed: {0}")]
    Telemetry(String),

    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),

    #[error("domain invariant violated: {0}")]
    Domain(#[from] DomainError),

    #[error("policy error: {0}")]
    Policy(#[from] PolicyError),

    #[error("persistence store error: {0}")]
    Store(#[from] StoreError),

    #[error("kubernetes error: {0}")]
    K8s(#[from] K8sError),

    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthError {
    #[error("missing bearer authorization header")]
    MissingBearerToken,

    #[error("invalid bearer token")]
    InvalidBearerToken,

    #[error(transparent)]
    Signature(#[from] SignatureError),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("invalid identifier '{value}': {reason}")]
    InvalidIdentifier { value: String, reason: &'static str },

    #[error("invalid incident state transition from {from} to {to}")]
    InvalidStateTransition {
        from: &'static str,
        to: &'static str,
    },

    #[error("release reason cannot be empty")]
    EmptyReleaseReason,

    #[error("operator identity cannot be empty")]
    EmptyOperator,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("failed to read playbook file '{path}': {reason}")]
    Io { path: String, reason: String },

    #[error("invalid YAML syntax in playbook: {0}")]
    YamlSyntax(String),

    #[error("semantic validation failed for playbook: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StoreError {
    #[error("database connection or query failed: {0}")]
    Database(String),

    #[error("database migration failed: {0}")]
    Migration(String),

    #[error("incident '{0}' not found")]
    IncidentNotFound(String),

    #[error("stored data corruption in column '{column}': {reason}")]
    CorruptData {
        column: &'static str,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum K8sError {
    #[error("kubernetes client initialization failed: {0}")]
    ClientInit(String),

    #[error("kubernetes API error during '{operation}' (status {status_code:?}): {message}")]
    Api {
        operation: &'static str,
        status_code: Option<u16>,
        message: String,
    },

    #[error("target pod not found: {0}")]
    PodNotFound(String),

    #[error("ambiguous pod match for '{selector}': matched {count} pods")]
    AmbiguousPodMatch { selector: String, count: usize },

    #[error("pod '{namespace}/{pod}' cannot be evicted safely: {reason}")]
    UnsafeEviction {
        namespace: String,
        pod: String,
        reason: String,
    },
}

impl K8sError {
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        match self {
            Self::Api { status_code, .. } => {
                matches!(status_code, None | Some(408 | 429 | 500 | 502 | 503 | 504))
            }
            Self::ClientInit(_)
            | Self::PodNotFound(_)
            | Self::AmbiguousPodMatch { .. }
            | Self::UnsafeEviction { .. } => false,
        }
    }
}
