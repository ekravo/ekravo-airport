use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use airport_server::config::{Config, LogFormat};
use airport_server::state::AppState;
use airport_server::{db, routes, store};
use anyhow::Context;
use tracing_subscriber::EnvFilter;

/// How long the HTTP server may take to drain in-flight requests once the
/// sockets have been told to close. Bounded so a dead peer cannot hang shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// How long to wait for socket tasks to unregister and clear presence after the
/// server stops, before the pool is closed underneath them.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Both `ring` and `aws-lc-rs` can arrive through transitive dependencies.
    // Rustls 0.23 refuses to guess in that case and panics when a TLS config is
    // built, so choose a provider once before anything touches TLS.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    load_environment()?;

    let config = Config::from_env().context("invalid Airport configuration")?;
    init_tracing(config.log_format);

    let pool = db::connect(&config.database_url, 8).await?;
    db::migrate(&pool).await?;

    let state = Arc::new(AppState::new(config.clone(), pool));
    spawn_cleanup(state.clone());

    let service =
        routes::build_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();

    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        bind = %config.bind_addr,
        tls = config.tls.is_some(),
        registration = config.allow_registration,
        "Ekravo Airport starting"
    );

    let handle = axum_server::Handle::new();
    spawn_shutdown_signal(state.clone(), handle.clone());

    match &config.tls {
        Some(tls) => {
            let rustls =
                axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
                    .await
                    .with_context(|| {
                        format!(
                            "could not load TLS material from {} and {}",
                            tls.cert_path.display(),
                            tls.key_path.display()
                        )
                    })?;
            axum_server::bind_rustls(config.bind_addr, rustls)
                .handle(handle)
                .serve(service)
                .await?;
        }
        None => {
            axum_server::bind(config.bind_addr)
                .handle(handle)
                .serve(service)
                .await?;
        }
    }

    tracing::info!("Airport stopped accepting connections");

    // The sockets were told to close; give them the same bounded window to
    // unregister, clear presence, and release their account slots. Without this
    // the pool could be closed while a guard is still writing `last_seen_at`.
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    while state.registry.connection_count() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let remaining = state.registry.connection_count();
    if remaining > 0 {
        tracing::warn!(
            connections = remaining,
            "connections were still open when the drain deadline expired"
        );
    }

    // Fold the write-ahead log into the main file before closing the pool, so a
    // restart does not begin by recovering a large `-wal`.
    match db::checkpoint(&state.pool).await {
        Ok(()) => tracing::info!("write-ahead log checkpointed"),
        Err(error) => tracing::warn!(error = %error, "could not checkpoint the write-ahead log"),
    }
    if tokio::time::timeout(Duration::from_secs(5), state.pool.close())
        .await
        .is_err()
    {
        tracing::warn!("database pool did not close cleanly before the deadline");
    }

    tracing::info!("Airport stopped");
    Ok(())
}

/// Close live sockets, then drain the HTTP server.
///
/// Order matters: `graceful_shutdown` waits for every connection, and an
/// upgraded WebSocket connection counts as one. Telling the sockets first means
/// each sends a close frame and exits, instead of holding the server open until
/// the deadline and then being dropped without a word.
fn spawn_shutdown_signal(state: Arc<AppState>, handle: axum_server::Handle<SocketAddr>) {
    tokio::spawn(async move {
        shutdown_signal().await;
        tracing::info!("shutdown requested; closing live sockets");
        state.begin_shutdown();

        // The first signal is consumed above, so a second one used to do
        // nothing at all. Treat it as "stop waiting".
        tokio::spawn(async {
            shutdown_signal().await;
            tracing::warn!("second shutdown signal; exiting immediately");
            std::process::exit(1);
        });

        handle.graceful_shutdown(Some(SHUTDOWN_TIMEOUT));
    });
}

/// Load configuration from `.env` or an explicit `AIRPORT_ENV_FILE`.
///
/// An explicit file that cannot be read is a configuration error, not a
/// reason to fall back to an empty environment. The default `.env` may be
/// absent, but a malformed one is also an error: silently ignoring it makes a
/// typo look like a missing secret or a silent fallback to a default.
fn load_environment() -> anyhow::Result<()> {
    if let Ok(path) = std::env::var("AIRPORT_ENV_FILE") {
        let path = path.trim();
        if !path.is_empty() {
            dotenvy::from_path(path)
                .with_context(|| format!("could not load AIRPORT_ENV_FILE at {path}"))?;
            return Ok(());
        }
    }

    match dotenvy::dotenv() {
        Ok(_) => Ok(()),
        // No .env is the normal case for a service manager or container that
        // passes real environment variables directly.
        Err(error) if error.not_found() => Ok(()),
        Err(error) => Err(error).context("could not parse .env"),
    }
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("airport_server=info,airport=info,tower_http=warn"));
    match format {
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .with_target(true)
            .init(),
        LogFormat::Text => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(true)
            .init(),
    }
}

/// Expired pairing codes, tickets, refresh tokens, and old delivered messages
/// have no further use. Running this hourly keeps the database bounded. Unacked
/// mail past the retention cutoff is moved to `dead_letter` by the sweep itself
/// and reported there with a `WARN`, so this task only has to keep ticking.
fn spawn_cleanup(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(3600));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            match store::cleanup(&state.pool, state.config.retention_secs, &state.retention).await {
                Ok(()) => tracing::debug!("retention cleanup complete"),
                Err(error) => tracing::warn!(error = %error, "retention cleanup failed"),
            }
        }
    });
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
