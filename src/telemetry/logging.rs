// SPDX-License-Identifier: Apache-2.0

use crate::error::AppError;
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    Pretty,
    Json,
}

/// Initializes the global `tracing` subscriber using the requested filter directive and format.
///
/// # Errors
/// Returns [`AppError::Telemetry`] if the filter expression is invalid or a global subscriber
/// has already been registered.
pub fn init_tracing(level: &str, format: LogFormat) -> Result<(), AppError> {
    let filter = EnvFilter::try_new(level)
        .map_err(|err| AppError::Telemetry(format!("invalid log filter '{level}': {err}")))?;

    match format {
        LogFormat::Pretty => {
            tracing_subscriber::registry()
                .with(filter)
                .with(fmt::layer().compact().with_target(true))
                .try_init()
                .map_err(|err| AppError::Telemetry(err.to_string()))?;
        }
        LogFormat::Json => {
            tracing_subscriber::registry()
                .with(filter)
                .with(fmt::layer().json().flatten_event(true))
                .try_init()
                .map_err(|err| AppError::Telemetry(err.to_string()))?;
        }
    }

    Ok(())
}
