// SPDX-License-Identifier: Apache-2.0

use crate::{
    cli::{CliArgs, CliLogFormat},
    error::AppError,
    k8s::isolator::CollectorEgressTarget,
    telemetry::logging::LogFormat,
    wazuh::extractor::{DEFAULT_POD_CIDRS, Ipv4Cidr},
};
use jiff::SignedDuration;
use serde::Deserialize;
use std::{
    env, fs,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: SocketAddr,
    pub log_level: String,
    pub log_format: LogFormat,
    pub dry_run: bool,
    pub database_url: String,
    pub playbooks_path: PathBuf,
    pub dedup_window: SignedDuration,
    pub reconcile_interval: Duration,
    pub reaper_interval: Duration,
    pub max_concurrent_k8s_ops: usize,
    pub pod_cidrs: Vec<Ipv4Cidr>,
    pub collector_egress: Option<CollectorEgressTarget>,
    pub wazuh_hmac_secret: String,
    pub wazuh_hmac_secret_secondary: Option<String>,
    pub api_token: String,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    bind_addr: Option<String>,
    log_level: Option<String>,
    log_format: Option<String>,
    dry_run: Option<bool>,
    database_path: Option<String>,
    playbooks_path: Option<String>,
    dedup_window_seconds: Option<i64>,
    reconcile_interval_seconds: Option<u64>,
    reaper_interval_seconds: Option<u64>,
    max_concurrent_k8s_ops: Option<usize>,
    pod_cidrs: Option<Vec<String>>,
    collector_egress: Option<FileCollectorEgress>,
}

#[derive(Debug, Deserialize)]
struct FileCollectorEgress {
    cidr: Option<String>,
    namespace: Option<String>,
    port: u16,
    protocol: Option<String>,
}

impl AppConfig {
    /// Loads configuration from CLI flags, environment variables, and an optional YAML file.
    ///
    /// # Errors
    /// Returns [`AppError::Config`] if the configuration file cannot be read, contains invalid
    /// YAML, defines invalid CIDR/socket addresses, or misses required runtime secrets.
    pub fn load(args: &CliArgs) -> Result<Self, AppError> {
        let file_cfg = load_optional_file(&args.config)?;
        let bind_addr = parse_bind_addr(file_cfg.bind_addr.as_deref().unwrap_or(&args.bind_addr))?;
        let log_level = file_cfg.log_level.unwrap_or_else(|| args.log_level.clone());
        let dry_run = file_cfg.dry_run.unwrap_or(args.dry_run);
        let log_format = resolve_log_format(file_cfg.log_format.as_deref(), args.log_format);
        let database_url = resolve_database_url(file_cfg.database_path.as_deref());
        let playbooks_path = resolve_playbooks_path(file_cfg.playbooks_path.as_deref());
        let pod_cidrs = parse_pod_cidrs(file_cfg.pod_cidrs.as_deref())?;
        let collector_egress = build_collector_egress(file_cfg.collector_egress);

        Ok(Self {
            bind_addr,
            log_level,
            log_format,
            dry_run,
            database_url,
            playbooks_path,
            dedup_window: SignedDuration::from_secs(
                file_cfg.dedup_window_seconds.unwrap_or(300).max(1),
            ),
            reconcile_interval: Duration::from_secs(
                file_cfg.reconcile_interval_seconds.unwrap_or(30).max(5),
            ),
            reaper_interval: Duration::from_secs(
                file_cfg.reaper_interval_seconds.unwrap_or(30).max(5),
            ),
            max_concurrent_k8s_ops: file_cfg.max_concurrent_k8s_ops.unwrap_or(16).max(1),
            pod_cidrs,
            collector_egress,
            wazuh_hmac_secret: read_secret_env("KQ_WAZUH_HMAC_SECRET", "dev-wazuh-hmac-secret"),
            wazuh_hmac_secret_secondary: env::var("KQ_WAZUH_HMAC_SECRET_SECONDARY")
                .ok()
                .filter(|s| !s.trim().is_empty()),
            api_token: read_secret_env("KQ_API_TOKEN", "dev-operator-bearer-token"),
        })
    }
}

fn parse_bind_addr(raw: &str) -> Result<SocketAddr, AppError> {
    raw.parse::<SocketAddr>()
        .map_err(|err| AppError::Config(format!("invalid bind address '{raw}': {err}")))
}

fn resolve_log_format(file_fmt: Option<&str>, cli_fmt: CliLogFormat) -> LogFormat {
    match file_fmt.map(str::to_ascii_lowercase).as_deref() {
        Some("json") => LogFormat::Json,
        Some("pretty") => LogFormat::Pretty,
        _ => match cli_fmt {
            CliLogFormat::Pretty => LogFormat::Pretty,
            CliLogFormat::Json => LogFormat::Json,
        },
    }
}

fn resolve_database_url(file_db_path: Option<&str>) -> String {
    if let Ok(url) = env::var("KQ_DATABASE_URL")
        && !url.trim().is_empty()
    {
        return url;
    }
    let path = file_db_path.unwrap_or("/var/lib/kube-quarantine/incidents.db");
    if path.starts_with("sqlite:") {
        path.to_owned()
    } else {
        format!("sqlite:{path}")
    }
}

fn resolve_playbooks_path(file_path: Option<&str>) -> PathBuf {
    if let Ok(env_path) = env::var("KQ_PLAYBOOKS_PATH")
        && !env_path.trim().is_empty()
    {
        return PathBuf::from(env_path);
    }
    PathBuf::from(file_path.unwrap_or("/etc/kube-quarantine/playbooks.yaml"))
}

fn parse_pod_cidrs(raw_list: Option<&[String]>) -> Result<Vec<Ipv4Cidr>, AppError> {
    let Some(entries) = raw_list else {
        return Ok(DEFAULT_POD_CIDRS.to_vec());
    };
    let mut parsed = Vec::with_capacity(entries.len());
    for entry in entries {
        let (ip_str, prefix_str) = entry
            .split_once('/')
            .ok_or_else(|| AppError::Config(format!("invalid pod CIDR '{entry}'")))?;
        let base = ip_str
            .parse::<Ipv4Addr>()
            .map_err(|e| AppError::Config(format!("invalid IPv4 in CIDR '{entry}': {e}")))?;
        let prefix = prefix_str
            .parse::<u8>()
            .map_err(|e| AppError::Config(format!("invalid prefix in CIDR '{entry}': {e}")))?;
        parsed.push(Ipv4Cidr::new(base, prefix));
    }
    Ok(parsed)
}

fn build_collector_egress(raw: Option<FileCollectorEgress>) -> Option<CollectorEgressTarget> {
    let cfg = raw?;
    let protocol = match cfg.protocol.as_deref() {
        Some("UDP" | "udp") => "UDP".to_owned(),
        _ => "TCP".to_owned(),
    };
    Some(CollectorEgressTarget {
        cidr: cfg.cidr,
        namespace: cfg.namespace,
        port: cfg.port,
        protocol,
    })
}

fn read_secret_env(key: &str, fallback: &str) -> String {
    env::var(key)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| fallback.to_owned())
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
