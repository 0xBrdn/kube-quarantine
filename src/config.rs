// SPDX-License-Identifier: Apache-2.0

use crate::{
    cli::{CliArgs, CliLogFormat},
    error::AppError,
    telemetry::logging::LogFormat,
};
use serde::Deserialize;
use std::{fs, net::SocketAddr, path::Path};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: SocketAddr,
    pub log_level: String,
    pub log_format: LogFormat,
    pub dry_run: bool,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    bind_addr: Option<String>,
    log_level: Option<String>,
    dry_run: Option<bool>,
}

impl AppConfig {
    /// Loads configuration from CLI flags, environment variables, and an optional YAML file.
    ///
    /// # Errors
    /// Returns [`AppError::Config`] if the configuration file cannot be read, contains invalid
    /// YAML, or defines an unparseable socket bind address.
    pub fn load(args: &CliArgs) -> Result<Self, AppError> {
        let file_cfg = load_optional_file(&args.config)?;

        let raw_addr = file_cfg.bind_addr.as_deref().unwrap_or(&args.bind_addr);
        let bind_addr = raw_addr
            .parse::<SocketAddr>()
            .map_err(|err| AppError::Config(format!("invalid bind address '{raw_addr}': {err}")))?;

        let log_level = file_cfg.log_level.unwrap_or_else(|| args.log_level.clone());
        let dry_run = file_cfg.dry_run.unwrap_or(args.dry_run);
        let log_format = match args.log_format {
            CliLogFormat::Pretty => LogFormat::Pretty,
            CliLogFormat::Json => LogFormat::Json,
        };

        Ok(Self {
            bind_addr,
            log_level,
            log_format,
            dry_run,
        })
    }
}

fn load_optional_file(path: &Path) -> Result<FileConfig, AppError> {
    if !path.exists() {
        return Ok(FileConfig::default());
    }
    let content = fs::read_to_string(path)
        .map_err(|err| AppError::Config(format!("failed to read {}: {err}", path.display())))?;
    serde_yaml::from_str(&content)
        .map_err(|err| AppError::Config(format!("invalid YAML in {}: {err}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn loads_default_configuration() -> Result<(), AppError> {
        let args = CliArgs::parse_from(["kube-quarantine", "--config", "nonexistent.yaml"]);
        let cfg = AppConfig::load(&args)?;
        assert_eq!(cfg.bind_addr.port(), 8080);
        assert_eq!(cfg.log_level, "info");
        assert!(!cfg.dry_run);
        Ok(())
    }

    #[test]
    fn rejects_invalid_bind_address() {
        let args = CliArgs::parse_from([
            "kube-quarantine",
            "--config",
            "nonexistent.yaml",
            "--bind-addr",
            "not-an-addr",
        ]);
        assert!(AppConfig::load(&args).is_err());
    }
}
