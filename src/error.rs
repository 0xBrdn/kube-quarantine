// SPDX-License-Identifier: Apache-2.0

use std::io;
use thiserror::Error;

#[derive(Debug, Error)]
pub(crate) enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("telemetry initialization failed: {0}")]
    Telemetry(String),

    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
}
