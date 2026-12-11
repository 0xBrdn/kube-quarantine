// SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use kube_quarantine::{
    api::{DEFAULT_REQUEST_TIMEOUT, auth::BearerAuthConfig, build_app_router, state::AppState},
    cli::CliArgs,
    config::AppConfig,
    error::{AppError, AuthError},
    k8s::client::{KubeRsClient, RetryPolicy},
    orchestrator::{OrchestratorConfig, OrchestratorDeps, QuarantineOrchestrator},
    policy::{guards::IsolationCircuitBreaker, loader::PlaybookStore},
    store::sqlite::SqliteIncidentStore,
    telemetry::{logging::init_tracing, metrics::MetricsRegistry},
    wazuh::signature::HmacVerifier,
    worker::{reconciler::run_reconciler, ttl_reaper::run_ttl_reaper},
};
use std::{process::ExitCode, sync::Arc};
use tokio::{net::TcpListener, runtime::Builder, signal, sync::watch};
use tracing::{error, info};

const DEFAULT_FORENSIC_TAIL_LINES: u32 = 500;
const SQLITE_MAX_CONNECTIONS: u32 = 8;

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

    let state = build_runtime_state(&cfg).await?;
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|e| AppError::Config(format!("failed to bind {}: {e}", cfg.bind_addr)))?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        bind_addr = %cfg.bind_addr,
        dry_run = cfg.dry_run,
        "kube-quarantine HTTP server listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let workers = spawn_background_workers(&cfg, &state, &shutdown_rx);
    let app = build_app_router(state, DEFAULT_REQUEST_TIMEOUT);

    let serve_res = axum::serve(listener, app)
        .with_graceful_shutdown(wait_for_shutdown_signal())
        .await
        .map_err(|e| AppError::Config(format!("HTTP server error: {e}")));

    info!("shutdown signal received, stopping background workers");
    let _ = shutdown_tx.send(true);
    for handle in workers {
        let _ = handle.await;
    }
    serve_res
}

async fn build_runtime_state(
    cfg: &AppConfig,
) -> Result<AppState<SqliteIncidentStore, KubeRsClient>, AppError> {
    let store =
        Arc::new(SqliteIncidentStore::connect(&cfg.database_url, SQLITE_MAX_CONNECTIONS).await?);
    let k8s = Arc::new(KubeRsClient::try_default(RetryPolicy::default()).await?);
    let playbooks = Arc::new(PlaybookStore::from_file(&cfg.playbooks_path)?);
    let circuit_breaker = Arc::new(IsolationCircuitBreaker::new());
    let verifier = Arc::new(
        HmacVerifier::new(
            cfg.wazuh_hmac_secret.as_bytes(),
            cfg.wazuh_hmac_secret_secondary
                .as_ref()
                .map(|s| s.as_bytes().to_vec()),
        )
        .map_err(AuthError::from)?,
    );

    let orchestrator = Arc::new(QuarantineOrchestrator::new(
        OrchestratorDeps {
            store: Arc::clone(&store),
            k8s: Arc::clone(&k8s),
            playbooks: Arc::clone(&playbooks),
            circuit_breaker,
            verifier,
        },
        build_orchestrator_config(cfg),
        None,
    ));

    Ok(AppState {
        store,
        k8s,
        playbooks,
        orchestrator,
        bearer_auth: BearerAuthConfig::new(cfg.api_token.clone()),
        metrics: Arc::new(MetricsRegistry::new()),
    })
}

fn build_orchestrator_config(cfg: &AppConfig) -> OrchestratorConfig {
    OrchestratorConfig {
        dedup_window: cfg.dedup_window,
        default_forensic_tail_lines: DEFAULT_FORENSIC_TAIL_LINES,
        collector_egress: cfg.collector_egress.clone(),
        pod_cidrs: cfg.pod_cidrs.clone(),
        max_concurrent_k8s_ops: cfg.max_concurrent_k8s_ops,
        global_dry_run: cfg.dry_run,
    }
}

fn spawn_background_workers(
    cfg: &AppConfig,
    state: &AppState<SqliteIncidentStore, KubeRsClient>,
    shutdown_rx: &watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    let reaper = tokio::spawn(run_ttl_reaper(
        Arc::clone(&state.store),
        Arc::clone(&state.orchestrator),
        cfg.reaper_interval,
        shutdown_rx.clone(),
    ));
    let reconciler = tokio::spawn(run_reconciler(
        Arc::clone(&state.store),
        Arc::clone(&state.k8s),
        cfg.collector_egress.clone(),
        cfg.reconcile_interval,
        shutdown_rx.clone(),
    ));
    vec![reaper, reconciler]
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
