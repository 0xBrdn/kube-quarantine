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
