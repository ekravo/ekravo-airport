//! Ekravo Airport server.
//!
//! Layering:
//! - [`config`] validates the environment.
//! - [`db`] and [`store`] own SQLite.
//! - [`auth`] owns passwords, opaque secrets, and access tokens.
//! - [`crypto`] derives the public-key fingerprints the API and envelopes carry.
//! - [`routes`] exposes the HTTP API and the WebSocket relay.
//! - [`registry`] is the in-memory index of live sockets.
//! - [`owner`] is the per-owner authorization boundary (audit A-04).
//! - [`metrics`] renders the Prometheus series those layers record.

pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod error;
pub mod extract;
pub mod metrics;
pub mod owner;
pub mod ratelimit;
pub mod registry;
pub mod routes;
pub mod state;
pub mod store;
pub mod util;
