//! Prometheus text exposition for the relay.
//!
//! The exporter is hand-rolled: every series is a single `AtomicU64` (or a
//! fixed bucket array of them), rendered on scrape. A metrics crate would add a
//! dependency and a registry to keep in sync for five numbers, so this module
//! owns the format instead.
//!
//! **Authentication.** `/metrics` is deliberately unauthenticated. Airport has
//! no operator-only route and therefore no operator credential to reuse, and a
//! new shared secret would have to be distributed to every scraper. The series
//! below are aggregate counts and timings: no message content, no account
//! identifiers, no secrets. Operators must expose the port only to the scraper
//! (bind to loopback, or a firewall/private network); the endpoint is safe to
//! scrape but not something to publish on the public listener. Revisit this if
//! a series with account-level labels is ever added.
//!
//! **Cardinality.** No label carries a user, device, or connection id, so the
//! series count is constant regardless of traffic.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;

use crate::state::AppState;
use crate::store;

/// Upper bounds of the acknowledgement latency histogram, in seconds.
///
/// Ack latency here is "how long a mailbox row waited between being stored and
/// being acknowledged", not a network round trip: it spans milliseconds for a
/// live device and hours for one that reconnects the next day. The buckets
/// cover both, and `+Inf` catches anything past an hour.
pub const ACK_LATENCY_BUCKETS_SECONDS: [f64; 8] = [0.1, 0.5, 1.0, 5.0, 15.0, 60.0, 300.0, 3600.0];

/// Counters and gauges shared by every request and socket.
///
/// Everything is an `AtomicU64` with `Relaxed` ordering: these are independent
/// counters read by a scraper, so no other memory needs to be synchronized
/// through them and a slightly stale read costs nothing.
pub struct Metrics {
    connections_opened: AtomicU64,
    connections_closed: AtomicU64,
    hellos_rejected: AtomicU64,
    acks_applied: AtomicU64,
    /// Cumulative counts: a recorded latency increments every bucket whose
    /// bound it is under, so rendering does not have to accumulate.
    ack_latency_buckets: [AtomicU64; ACK_LATENCY_BUCKETS_SECONDS.len()],
    ack_latency_count: AtomicU64,
    /// Microseconds rather than seconds so the sum stays exact in an integer.
    ack_latency_sum_micros: AtomicU64,
    scrape_errors: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            connections_opened: AtomicU64::new(0),
            connections_closed: AtomicU64::new(0),
            hellos_rejected: AtomicU64::new(0),
            acks_applied: AtomicU64::new(0),
            ack_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            ack_latency_count: AtomicU64::new(0),
            ack_latency_sum_micros: AtomicU64::new(0),
            scrape_errors: AtomicU64::new(0),
        }
    }

    /// A socket was accepted (it holds an account slot and is registered).
    pub fn connection_opened(&self) {
        self.connections_opened.fetch_add(1, Ordering::Relaxed);
    }

    /// A socket's task ended, whichever way it ended.
    pub fn connection_closed(&self) {
        self.connections_closed.fetch_add(1, Ordering::Relaxed);
    }

    /// A `hello` was refused because it did not repeat the registered key.
    pub fn hello_rejected(&self) {
        self.hellos_rejected.fetch_add(1, Ordering::Relaxed);
    }

    /// One acknowledgement was applied to a mailbox row; `latency` is the time
    /// between the row being stored and this ack.
    pub fn record_ack(&self, latency: Duration) {
        let seconds = latency.as_secs_f64();
        for (index, bound) in ACK_LATENCY_BUCKETS_SECONDS.iter().enumerate() {
            if seconds <= *bound {
                self.ack_latency_buckets[index].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.ack_latency_count.fetch_add(1, Ordering::Relaxed);
        self.ack_latency_sum_micros
            .fetch_add(latency.as_micros() as u64, Ordering::Relaxed);
        self.acks_applied.fetch_add(1, Ordering::Relaxed);
    }

    /// A scrape could not read something it reports. Surfaced rather than
    /// silently rendering a zero that looks like a healthy empty mailbox.
    pub fn scrape_error(&self) {
        self.scrape_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn connections_opened(&self) -> u64 {
        self.connections_opened.load(Ordering::Relaxed)
    }

    pub fn connections_closed(&self) -> u64 {
        self.connections_closed.load(Ordering::Relaxed)
    }

    pub fn hellos_rejected(&self) -> u64 {
        self.hellos_rejected.load(Ordering::Relaxed)
    }

    pub fn acks_applied(&self) -> u64 {
        self.acks_applied.load(Ordering::Relaxed)
    }

    pub fn ack_latency_count(&self) -> u64 {
        self.ack_latency_count.load(Ordering::Relaxed)
    }

    pub fn ack_latency_sum_seconds(&self) -> f64 {
        self.ack_latency_sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0
    }

    pub fn scrape_errors(&self) -> u64 {
        self.scrape_errors.load(Ordering::Relaxed)
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// `GET /metrics`. Unauthenticated by design; see the module docs.
pub async fn expose(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    (
        [
            (
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            ),
            // A scrape is a point-in-time snapshot; a cached one is a lie.
            (header::CACHE_CONTROL, "no-store"),
        ],
        render(&state).await,
    )
}

/// Render every series in the Prometheus text exposition format.
pub async fn render(state: &AppState) -> String {
    let metrics = &state.metrics;

    // The queue depth is the only series that is not in memory. It is read on
    // scrape rather than tracked incrementally: a counter maintained on insert
    // and decremented on ack would drift from the table the moment a retention
    // sweep, a grant revocation, or a rolled-back transaction removed rows
    // without going through that path.
    let queue_depth = match store::pending_message_count(&state.pool).await {
        Ok(count) => count.max(0) as u64,
        Err(error) => {
            tracing::warn!(error = %error, "could not read the mailbox queue depth for /metrics");
            metrics.scrape_error();
            0
        }
    };

    let mut out = String::with_capacity(2048);

    series(
        &mut out,
        "airport_connections_active",
        "gauge",
        "WebSocket connections that are currently registered.",
    );
    // Taken from the registry rather than from a counter: the registry is the
    // authority the relay already routes on, so the gauge cannot drift from it.
    sample(
        &mut out,
        "airport_connections_active",
        state.registry.connection_count(),
    );

    series(
        &mut out,
        "airport_connections_opened_total",
        "counter",
        "WebSocket connections accepted since start.",
    );
    sample(
        &mut out,
        "airport_connections_opened_total",
        metrics.connections_opened(),
    );

    series(
        &mut out,
        "airport_connections_closed_total",
        "counter",
        "WebSocket connections whose task ended since start.",
    );
    sample(
        &mut out,
        "airport_connections_closed_total",
        metrics.connections_closed(),
    );

    series(
        &mut out,
        "airport_queue_depth",
        "gauge",
        "Mailbox rows that have not been acknowledged yet.",
    );
    sample(&mut out, "airport_queue_depth", queue_depth);

    series(
        &mut out,
        "airport_ack_latency_seconds",
        "histogram",
        "Seconds between a mailbox row being stored and being acknowledged.",
    );
    for (index, bound) in ACK_LATENCY_BUCKETS_SECONDS.iter().enumerate() {
        out.push_str("airport_ack_latency_seconds_bucket{le=\"");
        out.push_str(&bound_label(*bound));
        out.push_str("\"} ");
        out.push_str(
            &metrics.ack_latency_buckets[index]
                .load(Ordering::Relaxed)
                .to_string(),
        );
        out.push('\n');
    }
    let count = metrics.ack_latency_count();
    out.push_str("airport_ack_latency_seconds_bucket{le=\"+Inf\"} ");
    out.push_str(&count.to_string());
    out.push('\n');
    out.push_str("airport_ack_latency_seconds_sum ");
    out.push_str(&seconds(metrics.ack_latency_sum_seconds()));
    out.push('\n');
    out.push_str("airport_ack_latency_seconds_count ");
    out.push_str(&count.to_string());
    out.push('\n');

    series(
        &mut out,
        "airport_acks_applied_total",
        "counter",
        "Acknowledgements that were applied to a mailbox row.",
    );
    sample(
        &mut out,
        "airport_acks_applied_total",
        metrics.acks_applied(),
    );

    series(
        &mut out,
        "airport_hello_rejected_total",
        "counter",
        "Hello frames refused because they did not repeat the registered public key.",
    );
    sample(
        &mut out,
        "airport_hello_rejected_total",
        metrics.hellos_rejected(),
    );

    series(
        &mut out,
        "airport_dead_letters_total",
        "counter",
        "Unacknowledged messages moved to the dead-letter table by the retention sweep.",
    );
    sample(
        &mut out,
        "airport_dead_letters_total",
        state.retention.dead_letters(),
    );

    series(
        &mut out,
        "airport_uptime_seconds",
        "gauge",
        "Seconds since this process started.",
    );
    sample(&mut out, "airport_uptime_seconds", state.uptime_seconds());

    series(
        &mut out,
        "airport_metrics_scrape_errors_total",
        "counter",
        "Scrapes that could not read one of the series they report.",
    );
    sample(
        &mut out,
        "airport_metrics_scrape_errors_total",
        metrics.scrape_errors(),
    );

    out
}

fn series(out: &mut String, name: &str, kind: &str, help: &str) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push('\n');
    out.push_str("# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
}

fn sample(out: &mut String, name: &str, value: impl std::fmt::Display) {
    out.push_str(name);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

/// Bucket bounds are rendered by `Display`, which never emits `NaN` or an
/// exponent for these values and matches the `le` label the scraper parses.
fn bound_label(bound: f64) -> String {
    format!("{bound}")
}

/// Six decimals keeps a sub-microsecond sum visible without exponent notation,
/// which some older parsers reject.
fn seconds(value: f64) -> String {
    format!("{value:.6}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::db;

    async fn test_state() -> Arc<AppState> {
        let config = Config::dev_defaults();
        let pool = db::connect(&config.database_url, 1)
            .await
            .expect("database");
        db::migrate(&pool).await.expect("schema");
        Arc::new(AppState::new(config, pool))
    }

    /// Every metric the spec requires must be present, and every line must be
    /// parseable: a `NaN` or an exponent-only value breaks a scraper.
    #[tokio::test]
    async fn the_exposition_is_valid_prometheus_text() {
        let state = test_state().await;
        let text = render(&state).await;

        for name in [
            "airport_connections_active",
            "airport_connections_opened_total",
            "airport_connections_closed_total",
            "airport_queue_depth",
            "airport_ack_latency_seconds",
            "airport_acks_applied_total",
            "airport_hello_rejected_total",
            "airport_dead_letters_total",
            "airport_uptime_seconds",
            "airport_metrics_scrape_errors_total",
        ] {
            assert!(
                text.contains(&format!("# TYPE {name} ")),
                "missing TYPE for {name}:\n{text}"
            );
        }
        assert!(text.contains("airport_ack_latency_seconds_bucket{le=\"+Inf\"}"));
        assert!(text.contains("airport_ack_latency_seconds_sum 0.000000"));
        assert!(text.contains("airport_ack_latency_seconds_count 0"));

        assert_valid_exposition(&text);
    }

    #[tokio::test]
    async fn an_empty_relay_reports_zeroed_series() {
        let state = test_state().await;
        let text = render(&state).await;

        assert!(text.contains("airport_connections_active 0"));
        assert!(text.contains("airport_queue_depth 0"));
        assert!(text.contains("airport_dead_letters_total 0"));
        assert!(text.contains("airport_hello_rejected_total 0"));
        assert!(text.contains("airport_ack_latency_seconds_bucket{le=\"0.1\"} 0"));
    }

    #[test]
    fn the_histogram_buckets_are_cumulative_and_cover_every_latency() {
        let metrics = Metrics::new();
        metrics.record_ack(Duration::from_millis(50));
        metrics.record_ack(Duration::from_secs(2));
        // Far past the last bound: only `+Inf` (the `_count`) sees it.
        metrics.record_ack(Duration::from_secs(7200));

        assert_eq!(metrics.ack_latency_count(), 3);
        assert_eq!(metrics.acks_applied(), 3);
        assert_eq!(
            metrics.ack_latency_sum_seconds(),
            0.05 + 2.0 + 7200.0,
            "the sum must include every observation"
        );

        let bucket = |bound: f64| {
            let index = ACK_LATENCY_BUCKETS_SECONDS
                .iter()
                .position(|candidate| *candidate == bound)
                .expect("bucket");
            metrics.ack_latency_buckets[index].load(Ordering::Relaxed)
        };
        assert_eq!(bucket(0.1), 1);
        assert_eq!(bucket(0.5), 1);
        assert_eq!(bucket(1.0), 1);
        assert_eq!(bucket(5.0), 2);
        assert_eq!(bucket(3600.0), 2);
    }

    #[test]
    fn event_counters_move_independently() {
        let metrics = Metrics::new();
        metrics.connection_opened();
        metrics.connection_opened();
        metrics.connection_closed();
        metrics.hello_rejected();
        metrics.scrape_error();

        assert_eq!(metrics.connections_opened(), 2);
        assert_eq!(metrics.connections_closed(), 1);
        assert_eq!(metrics.hellos_rejected(), 1);
        assert_eq!(metrics.scrape_errors(), 1);
        assert_eq!(metrics.acks_applied(), 0);
    }

    /// A latency that is not a whole number of seconds must not render as an
    /// exponent and must keep its sub-second part.
    #[test]
    fn a_fractional_sum_is_rendered_in_plain_decimal() {
        assert_eq!(seconds(1.5), "1.500000");
        assert_eq!(seconds(0.0), "0.000000");
        assert_eq!(bound_label(0.1), "0.1");
        assert_eq!(bound_label(3600.0), "3600");
    }

    fn assert_valid_exposition(text: &str) {
        for line in text.lines() {
            let line = line.trim();
            assert!(!line.is_empty(), "blank line in exposition");
            if line.starts_with('#') {
                assert!(
                    line.starts_with("# HELP ") || line.starts_with("# TYPE "),
                    "unexpected comment line: {line}"
                );
                continue;
            }
            let (series, value) = line
                .rsplit_once(' ')
                .unwrap_or_else(|| panic!("sample without a value: {line}"));
            assert!(
                series.starts_with("airport_"),
                "unprefixed series name: {line}"
            );
            assert!(!line.contains("NaN"), "NaN in exposition: {line}");
            let parsed: f64 = value
                .parse()
                .unwrap_or_else(|_| panic!("unparseable value: {line}"));
            assert!(parsed.is_finite(), "non-finite value: {line}");
        }
    }
}
