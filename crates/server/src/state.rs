use std::sync::Arc;
use std::time::Instant;

use sqlx::SqlitePool;
use tokio::sync::watch;

use crate::config::Config;
use crate::ratelimit::HttpRateLimiter;
use crate::registry::Registry;

/// State shared by every request and socket.
pub struct AppState {
    pub config: Arc<Config>,
    pub pool: SqlitePool,
    pub registry: Arc<Registry>,
    pub http_limits: HttpRateLimiter,
    pub started_at: Instant,
    /// Flips to `true` once, when the process begins shutting down. Every live
    /// socket holds a receiver and closes itself instead of being dropped when
    /// `serve` returns, so peers see a close frame and presence is cleared.
    shutdown: watch::Sender<bool>,
}

impl AppState {
    pub fn new(config: Config, pool: SqlitePool) -> Self {
        Self {
            config: Arc::new(config),
            pool,
            registry: Arc::new(Registry::new()),
            http_limits: HttpRateLimiter::new(),
            started_at: Instant::now(),
            shutdown: watch::channel(false).0,
        }
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// A receiver that resolves when the process starts shutting down.
    ///
    /// `watch` rather than `Notify` because a socket that subscribes after the
    /// signal already fired must see it immediately instead of waiting forever
    /// for a notification it can never receive.
    pub fn shutdown_signal(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Ask every live socket to close. Idempotent, and it does not depend on
    /// there being a receiver: a later socket still observes the flag.
    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    async fn test_state() -> AppState {
        let config = Config::dev_defaults();
        let pool = db::connect(&config.database_url, 1)
            .await
            .expect("database");
        AppState::new(config, pool)
    }

    #[tokio::test]
    async fn a_socket_subscribed_after_the_signal_still_sees_it() {
        let state = test_state().await;
        assert!(!*state.shutdown_signal().borrow());

        state.begin_shutdown();
        state.begin_shutdown();

        // No receiver existed when the signal fired, which is exactly the case
        // a `Notify` would lose.
        assert!(*state.shutdown_signal().borrow());
    }

    #[tokio::test]
    async fn a_live_receiver_is_woken_once_the_signal_fires() {
        let state = Arc::new(test_state().await);
        let mut signal = state.shutdown_signal();

        let waiter = tokio::spawn(async move {
            crate::routes::ws::wait_for_shutdown(&mut signal).await;
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());

        state.begin_shutdown();
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the socket waiter must be woken")
            .expect("waiter task");
    }
}
