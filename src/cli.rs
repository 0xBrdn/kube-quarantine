// SPDX-License-Identifier: Apache-2.0

use clap::{Parser, ValueEnum};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum CliLogFormat {
    Pretty,
    Json,
}

#[derive(Debug, Parser)]
#[command(
    name = "kube-quarantine",
    version,
    about = "Automated Kubernetes pod quarantine engine triggered by Wazuh alerts"
)]
pub(crate) struct CliArgs {
    #[arg(long, env = "KQ_CONFIG", default_value = "config.yaml")]
    pub(crate) config: PathBuf,

    #[arg(long, env = "KQ_BIND_ADDR", default_value = "0.0.0.0:8080")]
    pub(crate) bind_addr: String,

    #[arg(long, env = "KQ_LOG_LEVEL", default_value = "info")]
    pub(crate) log_level: String,

    #[arg(long, env = "KQ_LOG_FORMAT", value_enum, default_value_t = CliLogFormat::Pretty)]
    pub(crate) log_format: CliLogFormat,

    #[arg(long, env = "KQ_DRY_RUN", default_value_t = false)]
    pub(crate) dry_run: bool,
}
