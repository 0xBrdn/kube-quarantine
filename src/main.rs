// SPDX-License-Identifier: Apache-2.0

mod cli;
mod config;
mod error;
mod telemetry;

use clap::Parser;
use cli::CliArgs;
use config::AppConfig;
use error::AppError;
use std::process::ExitCode;
use telemetry::logging::init_tracing;
use tokio::{runtime::Builder, signal};
use tracing::{error, info};

fn main() -> ExitCode {
    let runtime = match Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(err) => {
            error!(error = %err, "failed to build tokio runtime");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "kube-quarantine terminated with error");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), AppError> {
    let args = CliArgs::parse();
    let cfg = AppConfig::load(&args)?;
    init_tracing(&cfg.log_level, cfg.log_format)?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        bind_addr = %cfg.bind_addr,
        dry_run = cfg.dry_run,
        "starting kube-quarantine daemon"
    );

    wait_for_shutdown_signal().await;
    info!("shutdown signal received, draining resources");
    Ok(())
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = signal::ctrl_c().await {
            error!(error = %err, "failed to install SIGINT handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match signal::unix::signal(signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
