use std::sync::Arc;
use std::time::Duration;

use airport_protocol::PROTOCOL_VERSION;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::Serialize;

use crate::error::ApiError;
use crate::state::AppState;

/// A readiness probe must answer quickly or not at all: an orchestrator that
/// waits on a saturated pool reports "probe timed out" and learns nothing. The
/// API timeout (30 s) is far too long for this.
const READY_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    status: &'static str,
    version: &'static str,
    uptime_seconds: u64,
    connections: usize,
}

pub async fn healthz(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        uptime_seconds: state.uptime_seconds(),
        connections: state.registry.connection_count(),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyResponse {
    status: &'static str,
    checks: ReadyChecks,
}

#[derive(Serialize)]
pub struct ReadyChecks {
    database: &'static str,
}

/// Readiness proves the server can reach its database. It is intentionally
/// separate from liveness: a database blip should drain traffic, not restart the
/// process.
///
/// The probe reads a real table. `SELECT 1` never opens the database file, so a
/// truncated file, a half-applied schema, or `SQLITE_CORRUPT` all answered "ok"
/// while every real request returned 500. Bounded by [`READY_CHECK_TIMEOUT`] so
/// a saturated pool drains the instance instead of stalling the probe.
pub async fn readyz(
    State(state): State<Arc<AppState>>,
) -> Result<(StatusCode, Json<ReadyResponse>), ApiError> {
    let probe = tokio::time::timeout(
        READY_CHECK_TIMEOUT,
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users").fetch_one(&state.pool),
    )
    .await;

    match probe {
        Ok(Ok(_)) => Ok((
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready",
                checks: ReadyChecks { database: "ok" },
            }),
        )),
        Ok(Err(error)) => {
            tracing::error!(error = %error, "readiness check failed");
            Err(ApiError::service_unavailable("database is not ready"))
        }
        Err(_) => {
            tracing::error!(
                timeout_ms = READY_CHECK_TIMEOUT.as_millis() as u64,
                "readiness check timed out"
            );
            Err(ApiError::service_unavailable("database is not ready"))
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionResponse {
    name: &'static str,
    version: &'static str,
    protocol_version: u32,
}

pub async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        name: "ekravo-airport",
        version: env!("CARGO_PKG_VERSION"),
        protocol_version: PROTOCOL_VERSION,
    })
}
