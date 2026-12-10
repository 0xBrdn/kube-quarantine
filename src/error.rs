// SPDX-License-Identifier: Apache-2.0

use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("telemetry initialization failed: {0}")]
    Telemetry(String),

    #[error("domain invariant violated: {0}")]
    Domain(#[from] DomainError),

    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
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
