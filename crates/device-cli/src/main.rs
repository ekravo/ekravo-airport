//! Reference Ekravo Airport device client.
//!
//! It dials out, pairs once, keeps one WebSocket open, acknowledges messages,
//! and answers `echo` requests. It demonstrates the protocol; it deliberately
//! exposes no shell or filesystem surface.

mod config;
mod crypto;
mod pins;
mod tls;

use std::collections::HashSet;
use std::error::Error as StdError;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use base64::Engine;
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::{self, Message};

use airport_protocol::{ContentType, Encryption, E2EE_ALG, PROTOCOL_VERSION};

use crate::config::DeviceConfig;
use crate::crypto::DeviceKeys;
use crate::pins::VerifiedPeer;

#[derive(Parser)]
#[command(
    name = "airport-device",
    about = "Reference device client for Ekravo Airport",
    version
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pair this computer with an Airport account using a one-time code.
    Pair {
        #[arg(long, env = "AIRPORT_SERVER", default_value = "http://127.0.0.1:8787")]
        server: String,
        #[arg(long)]
        code: String,
        #[arg(long, default_value = "My computer")]
        name: String,
        #[arg(long)]
        platform: Option<String>,
        /// PEM CA certificate to trust for a private Airport instance.
        #[arg(long, env = "AIRPORT_CA_CERT")]
        ca_cert: Option<PathBuf>,
    },
    /// Keep the outbound tunnel open and answer echo requests.
    Run {
        #[arg(long, env = "AIRPORT_SERVER")]
        server: Option<String>,
        /// PEM CA certificate to trust for a private Airport instance.
        #[arg(long, env = "AIRPORT_CA_CERT")]
        ca_cert: Option<PathBuf>,
    },
    /// Show the local pairing state.
    Status,
    /// Forget the credential and the local identity.
    Logout,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairResponse {
    device: PairDevice,
    credential: String,
}

#[derive(Debug, Deserialize)]
struct PairDevice {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TicketResponse {
    path: String,
    url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    // This workspace links rustls with both `ring` (via reqwest) and
    // `aws_lc_rs` (this crate's own default features), so rustls cannot pick a
    // provider on its own and `ClientConfig::builder()` panics. Install one
    // process-wide default before any TLS object is constructed, which is what
    // makes the `wss://`-without-`--ca-cert` path work at all.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();
    match cli.command {
        Command::Pair {
            server,
            code,
            name,
            platform,
            ca_cert,
        } => pair(&server, &code, &name, platform, ca_cert.as_deref()).await,
        Command::Run { server, ca_cert } => run(server, ca_cert).await,
        Command::Status => status(),
        Command::Logout => logout(),
    }
}

async fn pair(
    server: &str,
    code: &str,
    name: &str,
    platform: Option<String>,
    ca_cert: Option<&std::path::Path>,
) -> Result<()> {
    let keys = DeviceKeys::generate();
    let platform =
        platform.unwrap_or_else(|| format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH));
    let response = tls::http_client(ca_cert)?
        .post(format!(
            "{}/api/v1/devices/pair",
            server.trim_end_matches('/')
        ))
        .json(&json!({
            "code": code.trim(),
            "name": name,
            "platform": platform,
            "publicKey": keys.public_b64(),
        }))
        .send()
        .await
        .context("could not reach the Airport server")?;

    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        bail!("pairing failed ({status}): {body}");
    }
    let paired: PairResponse =
        serde_json::from_str(&body).context("Airport returned an unexpected pairing response")?;

    DeviceConfig {
        server: server.trim_end_matches('/').to_string(),
        device_id: paired.device.id.clone(),
        device_name: paired.device.name.clone(),
        credential: paired.credential,
        private_key: keys.secret_b64(),
        public_key: keys.public_b64().to_string(),
        // A fresh pairing starts with no pins: this is the only way to accept a
        // peer key that changed, because `logout` is what removes the old pins.
        peer_keys: Default::default(),
    }
    .save()?;

    println!("Paired as {} ({}).", paired.device.name, paired.device.id);
    println!(
        "This device's key fingerprint is {}.",
        pins::fingerprint(keys.public_b64())
    );
    println!("Start the tunnel with `airport-device run`.");
    Ok(())
}

fn status() -> Result<()> {
    let path = DeviceConfig::path()?;
    // A missing file means "not paired". A file that exists but cannot be read
    // or parsed is a real problem and must not be disguised as a fresh device.
    if !path.exists() {
        println!(
            "Not paired. Create a code in your client and run `airport-device pair --code …`."
        );
        return Ok(());
    }
    let config = DeviceConfig::load()?;
    println!("config:      {}", path.display());
    println!("server:      {}", config.server);
    println!("device:      {} ({})", config.device_name, config.device_id);
    println!("public key:  {}…", public_key_preview(&config.public_key));
    println!("fingerprint: {}", pins::fingerprint(&config.public_key));
    println!("credential:  stored");
    println!("pinned peers: {}", config.peer_keys.len());
    Ok(())
}

fn logout() -> Result<()> {
    if DeviceConfig::delete()? {
        println!("Local device identity removed.");
    } else {
        println!("This computer was not paired.");
    }
    Ok(())
}

const NETWORK_TIMEOUT: Duration = Duration::from_secs(30);
const SILENCE_TIMEOUT: Duration = Duration::from_secs(90);
/// A goodbye must never delay shutdown: the peer may already be gone.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

enum SessionEnd {
    Closed,
    Revoked,
    Replaced,
    Shutdown,
}

/// Why a session failed, before deciding whether reconnecting can help.
///
/// Kept as a type of its own so the retry decision is a property of the cause
/// rather than a `bool` or a string match at the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureCause {
    /// The network, not the configuration: refused, reset, timed out, closed.
    Transport,
    /// The server could not be authenticated: unknown CA, expired or mismatched
    /// certificate. Retrying cannot fix a trust misconfiguration.
    TlsTrust,
    /// The ticket endpoint answered with this HTTP status.
    TicketStatus(u16),
    /// The server said the protocol version this client speaks is unsupported.
    UnsupportedVersion,
    /// The server and this client disagree about the protocol version.
    ProtocolVersionMismatch,
    /// The server flagged an `error` frame as fatal.
    ServerFatal,
    /// Local configuration this client cannot run with.
    Config,
}

/// Whether reconnecting can fix a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Severity {
    /// Transient: retry with backoff.
    Retryable,
    /// Permanent: surface it and stop instead of reprinting it forever.
    Fatal,
}

impl FailureCause {
    /// The single place that decides whether a cause is worth retrying.
    fn severity(self) -> Severity {
        match self {
            FailureCause::Transport => Severity::Retryable,
            FailureCause::TicketStatus(status) => match status {
                // The credential is wrong, revoked, or the path does not exist:
                // a permanently wrong `--server` looks exactly like this.
                401 | 403 => Severity::Fatal,
                // Too many attempts is the one 4xx that waiting fixes.
                429 => Severity::Retryable,
                status if (400..500).contains(&status) => Severity::Fatal,
                // 5xx and anything unexpected: the server may recover.
                _ => Severity::Retryable,
            },
            FailureCause::TlsTrust
            | FailureCause::UnsupportedVersion
            | FailureCause::ProtocolVersionMismatch
            | FailureCause::ServerFatal
            | FailureCause::Config => Severity::Fatal,
        }
    }
}

/// A failed session. The variant, not the message, decides what `run()` does.
#[derive(Debug)]
enum SessionError {
    /// Worth another attempt after a backoff.
    Retryable(anyhow::Error),
    /// Retrying would only reprint the same error forever.
    Fatal(anyhow::Error),
}

impl SessionError {
    /// Build a session error from a cause, keeping cause -> severity in exactly
    /// one place ([`FailureCause::severity`]).
    fn from_cause(cause: FailureCause, error: impl Into<anyhow::Error>) -> Self {
        match cause.severity() {
            Severity::Retryable => SessionError::Retryable(error.into()),
            Severity::Fatal => SessionError::Fatal(error.into()),
        }
    }

    /// A local problem that no retry can fix.
    fn fatal(error: impl Into<anyhow::Error>) -> Self {
        SessionError::Fatal(error.into())
    }

    /// A transient problem: the network, a timeout, or an abrupt close.
    fn retryable(error: impl Into<anyhow::Error>) -> Self {
        SessionError::Retryable(error.into())
    }

    fn into_error(self) -> anyhow::Error {
        match self {
            SessionError::Retryable(error) | SessionError::Fatal(error) => error,
        }
    }
}

/// Why one message could not be handled.
///
/// The distinction matters: a frame this client cannot read must not tear down
/// a healthy tunnel, while a broken socket must.
#[derive(Debug)]
enum MessageError {
    /// The frame itself is unusable — a bad `enc` header, a payload that is not
    /// base64. The connection is fine; this frame has not been acknowledged.
    Malformed(anyhow::Error),
    /// The socket failed. The tunnel has to be rebuilt.
    Transport(anyhow::Error),
}

impl MessageError {
    fn from_session(error: SessionError) -> Self {
        MessageError::Transport(error.into_error())
    }
}

/// Duplicate suppression for at-least-once delivery.
///
/// It lives in `run()` rather than in `session()` so it survives a reconnect:
/// the server redelivers unacknowledged messages to a fresh session, and
/// handling one twice would send a second `echo.reply` for a single request.
#[derive(Debug, Default)]
struct Dedupe {
    seen: HashSet<String>,
}

impl Dedupe {
    /// Bounded so a long-lived tunnel cannot grow memory without limit.
    /// Clearing only relaxes duplicate suppression for old ids, which are
    /// already acknowledged.
    const LIMIT: usize = 4096;

    fn contains(&self, key: &str) -> bool {
        self.seen.contains(key)
    }

    /// Record a message only once it has been fully handled.
    fn record(&mut self, key: String) {
        if self.seen.len() >= Self::LIMIT {
            self.seen.clear();
        }
        self.seen.insert(key);
    }
}

/// Does this error, or anything it wraps, say the peer's certificate is not
/// trusted? A trust failure is permanent: reconnecting cannot fix a wrong CA,
/// an expired certificate, or a hostname mismatch.
///
/// `tokio-tungstenite` reports TLS failures as `io::Error`s and `reqwest` wraps
/// them in its own error, so the whole source chain is inspected.
fn is_trust_failure(error: &(dyn StdError + 'static)) -> bool {
    fn rejects_certificate(error: &rustls::Error) -> bool {
        matches!(
            error,
            rustls::Error::InvalidCertificate(_) | rustls::Error::NoCertificatesPresented
        )
    }

    let mut current = Some(error);
    while let Some(error) = current {
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return rejects_certificate(tls);
        }
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io.get_ref() {
                if let Some(tls) = inner.downcast_ref::<rustls::Error>() {
                    return rejects_certificate(tls);
                }
            }
        }
        current = error.source();
    }
    false
}

/// Classify a library error: a trust failure is permanent, everything else is
/// assumed to be the network.
fn classify_library_failure(error: &(dyn StdError + 'static)) -> FailureCause {
    if is_trust_failure(error) {
        FailureCause::TlsTrust
    } else {
        FailureCause::Transport
    }
}

/// Classify a failed WebSocket dial or frame.
fn classify_socket_failure(error: &tungstenite::Error) -> FailureCause {
    match error {
        tungstenite::Error::Tls(_) => FailureCause::TlsTrust,
        // A rejected upgrade carries the HTTP status, so a 401/403 here is the
        // same permanent credential problem as on the ticket endpoint.
        tungstenite::Error::Http(response) => {
            FailureCause::TicketStatus(response.status().as_u16())
        }
        other => classify_library_failure(other),
    }
}

/// The cause of a fatal `error` frame, if it is one.
fn error_frame_failure(frame: &Value) -> Option<FailureCause> {
    if frame["code"].as_str() == Some("unsupported_version") {
        return Some(FailureCause::UnsupportedVersion);
    }
    if frame["fatal"].as_bool().unwrap_or(false) {
        return Some(FailureCause::ServerFatal);
    }
    None
}

/// The dedupe key for a relayed message. Two senders may reuse a `msgId` and
/// the server treats them as distinct, exactly like its own idempotency key.
fn dedupe_key(frame: &Value) -> Option<String> {
    let msg_id = frame["msgId"].as_str().unwrap_or_default();
    if msg_id.is_empty() {
        return None;
    }
    let sender = frame["from"]["userId"].as_str().unwrap_or_default();
    let sender_device = frame["from"]["deviceId"].as_str().unwrap_or_default();
    Some(format!("{sender}|{sender_device}|{msg_id}"))
}

fn encode_frame(frame: &Value) -> Result<String, SessionError> {
    serde_json::to_string(frame)
        .map_err(|error| SessionError::retryable(anyhow::Error::new(error).context("bad frame")))
}

async fn send_text(socket: &mut Socket, text: String) -> Result<(), SessionError> {
    tokio::time::timeout(NETWORK_TIMEOUT, socket.send(Message::Text(text)))
        .await
        .map_err(|_| SessionError::retryable(anyhow::anyhow!("timed out sending a frame")))?
        .map_err(|error| {
            SessionError::retryable(anyhow::Error::new(error).context("could not send a frame"))
        })?;
    Ok(())
}

async fn send_ack(socket: &mut Socket, msg_id: &str, frame: &Value) -> Result<(), SessionError> {
    let ack = json!({ "v": 1, "type": "ack", "msgId": msg_id, "seq": frame["seq"] });
    send_text(socket, encode_frame(&ack)?).await
}

/// Say goodbye before the socket is dropped, so the peer can tell a deliberate
/// stop from a network failure. Bounded: a peer that is already gone must not
/// be able to delay shutdown.
async fn close_socket(socket: &mut Socket) {
    let closed = tokio::time::timeout(CLOSE_TIMEOUT, async {
        socket.send(Message::Close(None)).await?;
        socket.flush().await
    })
    .await;
    match closed {
        Ok(Ok(())) => {}
        // The peer closed first, which is not a problem worth reporting.
        Ok(Err(tungstenite::Error::ConnectionClosed))
        | Ok(Err(tungstenite::Error::AlreadyClosed)) => {}
        Ok(Err(error)) => eprintln!("tunnel: could not close the socket cleanly: {error}"),
        Err(_) => eprintln!(
            "tunnel: the peer did not answer the close frame within {}s",
            CLOSE_TIMEOUT.as_secs()
        ),
    }
}

async fn run(server_override: Option<String>, ca_cert: Option<PathBuf>) -> Result<()> {
    let mut config = DeviceConfig::load()?;
    let server = server_override.unwrap_or_else(|| config.server.clone());
    let keys = DeviceKeys::from_secret_b64(&config.private_key)?;
    let ca_cert = ca_cert.as_deref();

    println!("Connecting to {server} as {}…", config.device_name);
    let mut backoff = Duration::from_secs(1);

    // One Ctrl-C listener for the whole command, including the first dial and
    // the reconnect backoff. It publishes through a watch channel so every
    // phase — ticket request, socket loop, backoff sleep — observes the same
    // signal, and so the socket loop can close cleanly instead of being dropped
    // mid-frame by an outer `select!`.
    let (stop_tx, mut stop) = watch::channel(false);
    tokio::spawn({
        let stop_tx = stop_tx.clone();
        async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                let _ = stop_tx.send(true);
            }
        }
    });
    // Keeps the channel open so `stop.changed()` reports a signal rather than a
    // dropped sender.
    let _stop_guard = stop_tx;

    // Dedupe outlives a single session; see [`Dedupe`].
    let mut dedupe = Dedupe::default();

    loop {
        let started = Instant::now();
        let ended = session(&server, &mut config, &keys, ca_cert, &mut dedupe, &mut stop).await;
        match ended {
            Ok(SessionEnd::Shutdown) => {
                println!("\nStopping.");
                return Ok(());
            }
            Ok(SessionEnd::Revoked) => {
                println!("This device was revoked. Pair it again to reconnect.");
                return Ok(());
            }
            Ok(SessionEnd::Replaced) => {
                println!("Another process took over this device; stopping.");
                return Ok(());
            }
            // A closed socket is a normal network blip: retry below.
            Ok(SessionEnd::Closed) => {}
            Err(SessionError::Fatal(error)) => {
                // Retrying a permanent failure would only reprint this error.
                return Err(error.context(
                    "the tunnel cannot continue; fix the configuration or upgrade `airport-device`",
                ));
            }
            Err(SessionError::Retryable(error)) => eprintln!("tunnel: {error:#}"),
        }
        if *stop.borrow() {
            println!("\nStopping.");
            return Ok(());
        }

        // A session that lasted is a normal network blip, so retry promptly.
        if started.elapsed() > Duration::from_secs(120) {
            backoff = Duration::from_secs(1);
        }
        println!("Reconnecting in {}s…", backoff.as_secs().max(1));
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = stop.changed() => {
                println!("\nStopping.");
                return Ok(());
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

async fn session(
    server: &str,
    config: &mut DeviceConfig,
    keys: &DeviceKeys,
    ca_cert: Option<&std::path::Path>,
    dedupe: &mut Dedupe,
    stop: &mut watch::Receiver<bool>,
) -> Result<SessionEnd, SessionError> {
    // Validate the configured server before any traffic: a `--server` without a
    // scheme is a permanent configuration error, and retrying cannot fix it.
    let ws_base = if let Some(rest) = server.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = server.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        return Err(SessionError::from_cause(
            FailureCause::Config,
            anyhow::anyhow!("the configured server must start with http:// or https://"),
        ));
    };

    let ticket = tokio::select! {
        ticket = fetch_ticket(server, config, ca_cert) => ticket?,
        _ = stop.changed() => return Ok(SessionEnd::Shutdown),
    };

    // Prefer the absolute URL the server built from AIRPORT_PUBLIC_URL; it may
    // differ from the HTTP base when a reverse proxy terminates TLS.
    let url = dial_url(&ticket, &ws_base)
        .map_err(|error| SessionError::from_cause(FailureCause::Config, error))?;
    let connector = tls::websocket_connector(ca_cert).map_err(|error| {
        SessionError::fatal(error.context("could not prepare TLS for the WebSocket"))
    })?;

    let dial = tokio::select! {
        dial = tokio::time::timeout(
            NETWORK_TIMEOUT,
            tokio_tungstenite::connect_async_tls_with_config(&url, None, false, connector),
        ) => dial,
        _ = stop.changed() => return Ok(SessionEnd::Shutdown),
    };
    let (mut socket, _) = match dial {
        Err(elapsed) => {
            return Err(SessionError::retryable(
                anyhow::Error::new(elapsed).context("timed out opening the WebSocket"),
            ))
        }
        Ok(Err(error)) => {
            let cause = classify_socket_failure(&error);
            return Err(SessionError::from_cause(
                cause,
                anyhow::Error::new(error).context(format!("could not open the WebSocket at {url}")),
            ));
        }
        Ok(Ok(connected)) => connected,
    };
    println!("Connected.");

    let outcome = drive(&mut socket, config, keys, dedupe, stop).await;
    // Every exit goes through here, so the peer always sees a close frame
    // instead of having to wait for its heartbeat to expire.
    close_socket(&mut socket).await;
    outcome
}

/// Fetch a connection ticket, classifying every failure by whether a retry can
/// possibly help.
async fn fetch_ticket(
    server: &str,
    config: &DeviceConfig,
    ca_cert: Option<&std::path::Path>,
) -> Result<TicketResponse, SessionError> {
    let client = tls::http_client(ca_cert).map_err(|error| {
        SessionError::fatal(error.context("could not prepare TLS for the ticket request"))
    })?;
    let response = client
        .post(format!("{server}/api/v1/tickets"))
        .bearer_auth(&config.credential)
        .json(&json!({ "kind": "device" }))
        .send()
        .await
        .map_err(|error| {
            let cause = classify_library_failure(&error);
            SessionError::from_cause(
                cause,
                anyhow::Error::new(error).context("could not request a connection ticket"),
            )
        })?;

    let status = response.status();
    let body = response.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(SessionError::from_cause(
            FailureCause::TicketStatus(status.as_u16()),
            anyhow::anyhow!("ticket request failed ({status}): {body}"),
        ));
    }
    serde_json::from_str(&body).map_err(|error| {
        // A 200 that is not an Airport ticket means `--server` points at
        // something else; retrying would reprint this forever.
        SessionError::from_cause(
            FailureCause::Config,
            anyhow::Error::new(error)
                .context(format!("{server} did not answer with an Airport ticket")),
        )
    })
}

/// The ticket URL decides where the session's frames go. Only `wss://` is
/// acceptable for a remote host; `ws://` is tolerated for a loopback host so a
/// local development instance keeps working. Anything else is a configuration
/// error the server can repeat forever, so retrying cannot fix it.
fn validate_ticket_url(url: &str) -> Result<()> {
    let Some((scheme, rest)) = url.split_once("://") else {
        bail!("the server advertised the ticket URL `{url}` with no scheme; use wss://host[:port]");
    };
    // Schemes are case-insensitive (RFC 3986 §3.1) and `url::Url`, which the
    // WebSocket handshake parses with, lowercases them, so `WSS://host` dials
    // fine and must not be refused here.
    match scheme.to_ascii_lowercase().as_str() {
        "wss" => Ok(()),
        "ws" => {
            if crate::config::loopback_host(rest) {
                Ok(())
            } else {
                bail!(
                    "the server advertised the ticket URL `{url}`, which uses ws:// for a host that \
                     is not loopback, so the device credential and every message would cross the \
                     network in cleartext; the server must publish an https:// URL"
                )
            }
        }
        _ => bail!(
            "the server advertised the ticket URL `{url}` with the unsupported scheme `{scheme}`; \
             use wss://"
        ),
    }
}

/// Resolve the URL a session dials and refuse it when the transport is not
/// secure. `session()` must go through this function: the check is only
/// meaningful on the exact URL handed to `connect_async_tls_with_config`, and
/// it must run after the `ticket.url` fallback so both branches are covered.
fn dial_url(ticket: &TicketResponse, ws_base: &str) -> Result<String> {
    let url = ticket
        .url
        .clone()
        .unwrap_or_else(|| format!("{ws_base}{}", ticket.path));
    // `config.rs::validate_server` only covers the URL the user configured. An
    // absolute `ticket.url` is built by the server, so it can pair an `https`
    // device with `ws://` and downgrade every message in the session.
    validate_ticket_url(&url)?;
    Ok(url)
}

/// Read frames until the session ends. Every ending is reported to the caller,
/// which closes the socket.
async fn drive(
    socket: &mut Socket,
    config: &mut DeviceConfig,
    keys: &DeviceKeys,
    dedupe: &mut Dedupe,
    stop: &mut watch::Receiver<bool>,
) -> Result<SessionEnd, SessionError> {
    let mut heartbeat = tokio::time::interval(Duration::from_secs(20));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut last_received = Instant::now();

    loop {
        tokio::select! {
            _ = stop.changed() => return Ok(SessionEnd::Shutdown),
            _ = heartbeat.tick() => {
                if last_received.elapsed() > SILENCE_TIMEOUT {
                    return Err(SessionError::retryable(anyhow::anyhow!(
                        "the server has not sent anything for {} seconds",
                        SILENCE_TIMEOUT.as_secs()
                    )));
                }
                let ping = json!({ "v": PROTOCOL_VERSION, "type": "ping" });
                send_text(socket, encode_frame(&ping)?).await?;
            }
            incoming = socket.next() => {
                let Some(incoming) = incoming else {
                    return Ok(SessionEnd::Closed);
                };
                last_received = Instant::now();
                let message = match incoming {
                    Ok(message) => message,
                    Err(error) => {
                        let cause = classify_socket_failure(&error);
                        return Err(SessionError::from_cause(
                            cause,
                            anyhow::Error::new(error).context("websocket error"),
                        ));
                    }
                };
                match message {
                    Message::Text(text) => {
                        let frame: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
                        match frame["type"].as_str() {
                            Some("welcome") => {
                                let version = frame["protocolVersion"]
                                    .as_u64()
                                    .or_else(|| frame["v"].as_u64());
                                if let Some(version) = version {
                                    if version != u64::from(PROTOCOL_VERSION) {
                                        return Err(SessionError::from_cause(
                                            FailureCause::ProtocolVersionMismatch,
                                            anyhow::anyhow!(
                                                "the server speaks protocol version {version} but this \
                                                 client speaks {PROTOCOL_VERSION}; upgrade `airport-device`"
                                            ),
                                        ));
                                    }
                                }
                                println!(
                                    "Registered as {} (heartbeat {} ms).",
                                    frame["deviceId"].as_str().unwrap_or(&config.device_id),
                                    frame["limits"]["heartbeatMs"].as_u64().unwrap_or(25_000)
                                );
                            }
                            Some("msg") => {
                                match handle_message(socket, &frame, keys, dedupe, config).await {
                                    Ok(()) => {}
                                    // A frame this client cannot read is not a
                                    // reason to drop a healthy tunnel: report it
                                    // and keep reading. The frame was not acked,
                                    // so the server will offer it again.
                                    Err(MessageError::Malformed(error)) => {
                                        eprintln!(
                                            "tunnel: warning: skipped a frame that could not be \
                                             processed: {error:#}"
                                        );
                                    }
                                    Err(MessageError::Transport(error)) => {
                                        return Err(SessionError::retryable(error));
                                    }
                                }
                            }
                            Some("revoked") => {
                                return Ok(SessionEnd::Revoked);
                            }
                            Some("replaced") => {
                                return Ok(SessionEnd::Replaced);
                            }
                            Some("error") => {
                                let message = frame["message"].as_str().unwrap_or("unknown");
                                let code = frame["code"].as_str().unwrap_or("unknown");
                                if let Some(cause) = error_frame_failure(&frame) {
                                    // The server halts the connection after a
                                    // fatal frame, so reconnecting is pointless.
                                    return Err(SessionError::from_cause(
                                        cause,
                                        anyhow::anyhow!(
                                            "the server rejected this client: {message} ({code}); \
                                             upgrade `airport-device` or fix the device configuration"
                                        ),
                                    ));
                                }
                                eprintln!("server error: {message} ({code})");
                            }
                            _ => {}
                        }
                    }
                    Message::Close(_) => return Ok(SessionEnd::Closed),
                    _ => {}
                }
            }
        }
    }
}

/// Decode a relayed frame's payload, before anything is acknowledged.
fn decode_payload(
    frame: &Value,
    keys: &DeviceKeys,
    msg_id: &str,
    event: &str,
) -> Result<(Vec<u8>, ContentType), MessageError> {
    let wire_type = frame["contentType"].as_str().unwrap_or("json");
    match frame.get("enc") {
        Some(enc) if !enc.is_null() => {
            let enc_header: Encryption = serde_json::from_value(enc.clone()).map_err(|error| {
                MessageError::Malformed(
                    anyhow::Error::new(error).context(format!("bad encryption header on {msg_id}")),
                )
            })?;
            match crypto::open(
                keys,
                &enc_header,
                frame["payload"].as_str().unwrap_or_default(),
                msg_id,
                event,
            ) {
                Ok(bytes) => Ok((bytes, enc_header.plain_type.unwrap_or(ContentType::Text))),
                Err(error) => Err(MessageError::Malformed(
                    error.context(format!("could not decrypt {msg_id}")),
                )),
            }
        }
        _ => {
            let payload = frame["payload"].as_str().unwrap_or_default();
            let kind = parse_content_type(wire_type);
            let bytes = if kind == ContentType::Binary {
                B64.decode(payload).map_err(|error| {
                    MessageError::Malformed(anyhow::Error::new(error).context(format!(
                        "the binary payload of {msg_id} is not standard base64"
                    )))
                })?
            } else {
                payload.as_bytes().to_vec()
            };
            Ok((bytes, kind))
        }
    }
}

/// Build the `echo.reply` for a frame, if the sender is still reachable.
///
/// `peer_key` is the key that already matched the pin; `from.publicKey` is never
/// used directly, because the relay chooses it.
fn build_reply(
    frame: &Value,
    peer_key: Option<&str>,
    msg_id: &str,
    plaintext: &[u8],
    plain_type: ContentType,
) -> Result<Option<Value>, MessageError> {
    let reply_to = frame["from"]["connectionId"].as_str().unwrap_or_default();
    if reply_to.is_empty() {
        return Ok(None);
    }
    let reply_event = "echo.reply";
    let reply_id = new_msg_id();
    let mut reply = json!({
        "v": 1,
        "type": "msg",
        "msgId": reply_id,
        "to": { "kind": "connection", "id": reply_to },
        "event": reply_event,
        "replyTo": msg_id,
    });

    match peer_key {
        Some(public_key) if !public_key.is_empty() => {
            let sealed =
                crypto::seal(public_key, plaintext, &reply_id, reply_event).map_err(|error| {
                    MessageError::Malformed(error.context("could not seal the reply"))
                })?;
            reply["payload"] = json!(sealed.payload_b64);
            reply["contentType"] = json!("binary");
            reply["enc"] = json!({
                "alg": E2EE_ALG,
                "epk": sealed.epk,
                "nonce": sealed.nonce,
                "plainType": plain_type,
            });
        }
        _ => match plain_type {
            ContentType::Binary => {
                reply["payload"] = json!(B64.encode(plaintext));
                reply["contentType"] = json!("binary");
            }
            other => {
                reply["payload"] = json!(String::from_utf8_lossy(plaintext));
                reply["contentType"] = json!(other);
            }
        },
    }

    Ok(Some(reply))
}

/// The peer identity a relayed frame claims: `(peerId, publicKey, fingerprint)`.
///
/// A device is identified by its device id, which is stable across reconnects. A
/// client connection has no device id, so its connection id is used; that pin
/// only covers one session, but it still catches a key swapped mid-session.
fn peer_identity(frame: &Value) -> Option<(String, String, Option<String>)> {
    let public_key = frame["from"]["publicKey"]
        .as_str()
        .filter(|key| !key.is_empty())?;
    let peer_id = frame["from"]["deviceId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .or_else(|| {
            frame["from"]["connectionId"]
                .as_str()
                .filter(|id| !id.is_empty())
        })?;
    Some((
        peer_id.to_string(),
        public_key.to_string(),
        frame["from"]["fingerprint"].as_str().map(str::to_string),
    ))
}

/// Check the sender's key against the pin store, pinning it on first contact.
///
/// `None` means the peer advertised no key, which is not an error: the reply
/// simply cannot be encrypted.
fn verify_sender(
    config: &mut DeviceConfig,
    frame: &Value,
) -> Result<Option<VerifiedPeer>, pins::PinError> {
    let Some((peer_id, public_key, announced)) = peer_identity(frame) else {
        return Ok(None);
    };
    pins::check_peer_key(
        &mut config.peer_keys,
        &peer_id,
        &public_key,
        announced.as_deref(),
    )
    .map(Some)
}

/// Decode a frame and prepare the reply, checking that the ciphertext was sealed
/// to this device's own key.
fn prepare_message(
    frame: &Value,
    keys: &DeviceKeys,
    msg_id: &str,
    event: &str,
    peer_key: Option<&str>,
) -> Result<(Vec<u8>, Option<Value>), MessageError> {
    pins::check_recipient(keys.public_b64(), frame["recipientFingerprint"].as_str())
        .map_err(|error| MessageError::Malformed(anyhow::Error::new(error)))?;
    let (plaintext, plain_type) = decode_payload(frame, keys, msg_id, event)?;
    let reply = build_reply(frame, peer_key, msg_id, &plaintext, plain_type)?;
    Ok((plaintext, reply))
}

async fn handle_message(
    socket: &mut Socket,
    frame: &Value,
    keys: &DeviceKeys,
    dedupe: &mut Dedupe,
    config: &mut DeviceConfig,
) -> Result<(), MessageError> {
    let Some(key) = dedupe_key(frame) else {
        return Ok(());
    };
    let msg_id = frame["msgId"].as_str().unwrap_or_default().to_string();

    if dedupe.contains(&key) {
        // A replay means the previous ack was not seen. Ack again with the
        // frame's exact seq so a throttled or lost ack cannot strand the row.
        send_ack(socket, &msg_id, frame)
            .await
            .map_err(MessageError::from_session)?;
        return Ok(());
    }

    let event = frame["event"].as_str().unwrap_or_default().to_string();
    // The sender's key is relay-supplied, so it is checked against the pin
    // before anything is decrypted or encrypted with it. A changed key is
    // refused here, and the frame stays unacked so nothing is lost silently.
    let peer = verify_sender(config, frame).map_err(|error| {
        // The code is what a log consumer greps for; the message explains it.
        let code = error.code();
        MessageError::Malformed(anyhow::Error::new(error).context(format!("refused ({code})")))
    })?;
    let peer_key = peer.as_ref().map(|peer| peer.public_key.clone());

    // Decode and build the answer *before* acknowledging: an ack retires the
    // message from the server's queue, so acknowledging a frame this client
    // cannot process would drop it neither retried nor reported.
    let (plaintext, reply) =
        match prepare_message(frame, keys, &msg_id, &event, peer_key.as_deref()) {
            Ok(prepared) => prepared,
            Err(error) => {
                // A pin created for a frame that never decoded is not kept: the
                // peer has not completed a successful exchange yet, and persisting
                // it would let a single forged frame pin a key forever.
                if let Some(peer) = peer.as_ref().filter(|peer| peer.newly_pinned) {
                    config.peer_keys.remove(&peer.peer_id);
                }
                return Err(error);
            }
        };

    send_ack(socket, &msg_id, frame)
        .await
        .map_err(MessageError::from_session)?;
    println!("<- {event} ({} bytes)", plaintext.len());

    if let Some(reply) = reply {
        let text = encode_frame(&reply).map_err(MessageError::from_session)?;
        send_text(socket, text)
            .await
            .map_err(MessageError::from_session)?;
    }

    // Recorded only once the reply is on the wire: a message that failed
    // half-way has to be handled again when the server redelivers it.
    dedupe.record(key);

    // The pin is written after a completed exchange. Losing it on restart would
    // let the next key change go unnoticed, so the failure is loud.
    if peer.as_ref().map(|peer| peer.newly_pinned).unwrap_or(false) {
        if let Err(error) = config.save() {
            eprintln!("tunnel: warning: could not persist the pinned peer key: {error:#}");
        }
    }
    Ok(())
}

fn parse_content_type(value: &str) -> ContentType {
    match value {
        "text" => ContentType::Text,
        "binary" => ContentType::Binary,
        _ => ContentType::Json,
    }
}

fn new_msg_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("msg_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// The first 12 *characters* of the public key, for display. Slicing by byte
/// offset would panic on a multi-byte character at the boundary, and the config
/// file is hand-editable (or corruptible), so a bad key must not crash `status`.
fn public_key_preview(public_key: &str) -> String {
    public_key.chars().take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Would this cause stop the tunnel instead of retrying?
    fn is_fatal(cause: FailureCause) -> bool {
        matches!(
            SessionError::from_cause(cause, anyhow::anyhow!("connection refused")),
            SessionError::Fatal(_)
        )
    }

    fn message_frame(msg_id: &str) -> Value {
        json!({
            "v": 1,
            "type": "msg",
            "msgId": msg_id,
            "from": { "userId": "user_1", "deviceId": "dev_1", "connectionId": "conn_1" },
            "event": "echo",
            "contentType": "json",
            "payload": "{\"text\":\"hi\"}",
        })
    }

    #[test]
    fn a_multi_byte_public_key_formats_without_panicking() {
        let config = DeviceConfig {
            server: "https://airport.example.com".into(),
            device_id: "dev_1".into(),
            device_name: "Laptop".into(),
            credential: "airport_dev_credential_secret".into(),
            private_key: "cHJpdmF0ZS1rZXktbWF0ZXJpYWw=".into(),
            // The 12th character is two bytes wide: a byte slice at offset 12
            // would split it and panic.
            public_key: "AAAAAAAAAAAé".into(),
            peer_keys: Default::default(),
        };

        let rendered = format!("public key:  {}…", public_key_preview(&config.public_key));

        assert_eq!(rendered, "public key:  AAAAAAAAAAAé…");
    }

    #[test]
    fn a_short_public_key_is_previewed_whole() {
        assert_eq!(public_key_preview("cHVibGlj"), "cHVibGlj");
        assert_eq!(public_key_preview(""), "");
        assert_eq!(public_key_preview("0123456789abcdef"), "0123456789ab");
    }

    /// The retry decision is the whole point of the classification: a fatal
    /// cause must never be retried, however transient its message sounds.
    #[test]
    fn fatal_causes_are_fatal() {
        for cause in [
            FailureCause::TlsTrust,
            FailureCause::UnsupportedVersion,
            FailureCause::ProtocolVersionMismatch,
            FailureCause::ServerFatal,
            FailureCause::Config,
            FailureCause::TicketStatus(401),
            FailureCause::TicketStatus(403),
        ] {
            assert_eq!(cause.severity(), Severity::Fatal, "{cause:?} must be fatal");
            assert!(
                is_fatal(cause),
                "{cause:?} must produce a fatal session error, not a retry"
            );
        }
    }

    #[test]
    fn transient_causes_are_retryable() {
        for cause in [
            FailureCause::Transport,
            FailureCause::TicketStatus(500),
            FailureCause::TicketStatus(502),
            FailureCause::TicketStatus(503),
            FailureCause::TicketStatus(429),
        ] {
            assert_eq!(
                cause.severity(),
                Severity::Retryable,
                "{cause:?} must be retryable"
            );
            assert!(!is_fatal(cause), "{cause:?} must not stop the tunnel");
        }
    }

    /// A permanently wrong `--server` is the case that used to loop forever:
    /// the path does not exist, so every retry is identical.
    #[test]
    fn client_errors_other_than_rate_limiting_are_fatal() {
        assert_eq!(FailureCause::TicketStatus(404).severity(), Severity::Fatal);
        assert_eq!(FailureCause::TicketStatus(400).severity(), Severity::Fatal);
    }

    #[test]
    fn a_plain_io_error_is_transport() {
        let refused =
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "connection refused");
        assert_eq!(classify_library_failure(&refused), FailureCause::Transport);
    }

    #[test]
    fn an_untrusted_certificate_is_a_trust_failure() {
        let tls = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        assert!(is_trust_failure(&tls));

        // tokio-tungstenite surfaces a failed handshake as an io::Error whose
        // payload is the rustls error; reqwest nests it the same way.
        let wrapped = std::io::Error::new(std::io::ErrorKind::InvalidData, tls);
        assert!(is_trust_failure(&wrapped));
        assert_eq!(classify_library_failure(&wrapped), FailureCause::TlsTrust);
    }

    /// The server sends `unsupported_version` and then halts the connection, so
    /// reconnecting would only reprint the same error.
    #[test]
    fn an_unsupported_version_frame_is_fatal() {
        let frame = json!({
            "v": 1,
            "type": "error",
            "code": "unsupported_version",
            "message": "Airport speaks protocol version 1",
            "fatal": true,
        });
        assert_eq!(
            error_frame_failure(&frame),
            Some(FailureCause::UnsupportedVersion)
        );
        assert_eq!(
            error_frame_failure(&frame).map(FailureCause::severity),
            Some(Severity::Fatal)
        );
    }

    #[test]
    fn a_recoverable_error_frame_is_not_fatal() {
        let frame = json!({
            "v": 1,
            "type": "error",
            "code": "rate_limited",
            "message": "slow down",
            "fatal": false,
        });
        assert_eq!(error_frame_failure(&frame), None);
    }

    #[test]
    fn any_error_frame_the_server_flags_fatal_is_fatal() {
        let frame = json!({ "v": 1, "type": "error", "code": "forbidden", "fatal": true });
        assert_eq!(error_frame_failure(&frame), Some(FailureCause::ServerFatal));
    }

    /// Dedupe has to outlive the session that recorded it. `run()` owns the set
    /// and hands the same instance to every `session()`, so a redelivery after
    /// a reconnect is recognised instead of answered twice. The loop itself
    /// needs a socket, so this exercises the set across two simulated sessions.
    #[test]
    fn a_redelivered_message_is_suppressed_across_a_reconnect() {
        let frame = message_frame("msg_1");
        let mut dedupe = Dedupe::default();

        // Session one: handled and acknowledged, so it is recorded.
        let key = dedupe_key(&frame).expect("a message with a msgId has a key");
        assert!(!dedupe.contains(&key));
        dedupe.record(key);

        // Session two: the server replays the same message to the fresh
        // connection. The set is still the one `run()` owns.
        let redelivered = message_frame("msg_1");
        assert!(
            dedupe.contains(&dedupe_key(&redelivered).expect("key")),
            "the dedupe set must survive the session boundary"
        );
    }

    #[test]
    fn the_dedupe_key_includes_the_sender() {
        let mut first = message_frame("msg_1");
        let mut second = message_frame("msg_1");
        second["from"]["userId"] = json!("user_2");
        assert_ne!(dedupe_key(&first), dedupe_key(&second));

        first["from"]["deviceId"] = json!("dev_2");
        assert_ne!(dedupe_key(&first), dedupe_key(&second));

        assert_eq!(dedupe_key(&message_frame("")), None);
    }

    #[test]
    fn the_dedupe_set_is_bounded() {
        let mut dedupe = Dedupe::default();
        for index in 0..Dedupe::LIMIT {
            dedupe.record(format!("user|device|msg_{index}"));
        }
        assert_eq!(dedupe.seen.len(), Dedupe::LIMIT);
        // Overflowing clears the set rather than growing without limit.
        dedupe.record("user|device|overflow".into());
        assert_eq!(dedupe.seen.len(), 1);
        assert!(dedupe.contains("user|device|overflow"));
    }

    /// A frame that cannot be decoded is `Malformed`, not `Transport`: it must
    /// not tear down the tunnel. Nothing is acked in that case, which is why
    /// decoding happens before `send_ack`.
    #[test]
    fn a_non_base64_binary_payload_is_malformed() {
        let keys = DeviceKeys::generate();
        let mut frame = message_frame("msg_bad");
        frame["contentType"] = json!("binary");
        frame["payload"] = json!("not base64!!");

        match decode_payload(&frame, &keys, "msg_bad", "echo") {
            Err(MessageError::Malformed(error)) => {
                assert!(format!("{error:#}").contains("base64"), "{error:#}");
            }
            other => panic!("expected a malformed frame, got {other:?}"),
        }
    }

    #[test]
    fn a_bad_encryption_header_is_malformed() {
        let keys = DeviceKeys::generate();
        let mut frame = message_frame("msg_enc");
        frame["enc"] = json!({ "alg": "x25519-aes256gcm", "epk": "not-a-key", "nonce": "AAAA" });

        match decode_payload(&frame, &keys, "msg_enc", "echo") {
            Err(MessageError::Malformed(_)) => {}
            other => panic!("expected a malformed frame, got {other:?}"),
        }
    }

    #[test]
    fn a_plain_text_payload_decodes() {
        let keys = DeviceKeys::generate();
        let frame = message_frame("msg_ok");

        let (bytes, kind) = decode_payload(&frame, &keys, "msg_ok", "echo").expect("valid frame");

        assert_eq!(bytes, br#"{"text":"hi"}"#);
        assert_eq!(kind, ContentType::Json);
    }

    /// A server-advertised absolute URL bypasses `config.rs::validate_server`,
    /// so the scheme is re-checked here before anything is dialled.
    #[test]
    fn a_wss_ticket_url_is_accepted() {
        for url in [
            "wss://airport.example.com/v1/ws",
            "wss://airport.example.com:8443/v1/ws?ticket=abc",
            "wss://127.0.0.1:8787/v1/ws",
            // Schemes are case-insensitive, and `url::Url` lowercases them, so
            // an upper-case `WSS://` used to dial fine and must keep working.
            "WSS://airport.example.com/v1/ws",
            "WsS://airport.example.com/v1/ws",
        ] {
            assert!(validate_ticket_url(url).is_ok(), "{url} must be accepted");
        }
    }

    #[test]
    fn a_loopback_ws_ticket_url_is_accepted() {
        for url in [
            "ws://127.0.0.1:8787/v1/ws",
            "ws://localhost:8787/v1/ws",
            "ws://LOCALHOST/v1/ws",
            "ws://[::1]:8787/v1/ws",
        ] {
            assert!(validate_ticket_url(url).is_ok(), "{url} must be accepted");
        }
    }

    /// The finding: an `https`-paired device could be pointed at `ws://` by the
    /// server, which would carry the credential and every frame in cleartext.
    #[test]
    fn a_public_ws_ticket_url_is_a_fatal_config_error() {
        for url in [
            "ws://airport.example.com/v1/ws",
            "ws://203.0.113.7:8787/v1/ws",
            "ws://192.168.1.10:8787/v1/ws",
            // Case does not change the verdict: `WS://` is still cleartext.
            "WS://airport.example.com/v1/ws",
        ] {
            assert!(
                validate_ticket_url(url).is_err(),
                "{url} must be refused: a non-loopback ws:// is cleartext"
            );
        }

        let error = SessionError::from_cause(
            FailureCause::Config,
            validate_ticket_url("ws://airport.example.com/v1/ws").expect_err("refused"),
        );
        assert!(
            matches!(error, SessionError::Fatal(_)),
            "a downgraded ticket URL must stop the tunnel, not retry"
        );
    }

    #[test]
    fn a_non_websocket_ticket_url_is_a_fatal_config_error() {
        for url in [
            "file:///etc/passwd",
            "https://airport.example.com/v1/ws",
            "http://airport.example.com/v1/ws",
            "airport.example.com/v1/ws",
        ] {
            let result = validate_ticket_url(url);
            assert!(result.is_err(), "{url} must be refused");
            let error =
                SessionError::from_cause(FailureCause::Config, result.expect_err("refused"));
            assert!(
                matches!(error, SessionError::Fatal(_)),
                "{url} must be a fatal configuration error"
            );
        }
    }

    /// `session()` dials exactly what `dial_url` returns, so exercising this
    /// function is what proves the validator is wired into the `ticket.url`
    /// branch rather than only into the `path` fallback.
    #[test]
    fn a_plaintext_ticket_url_is_refused_before_it_is_dialled() {
        let ticket = TicketResponse {
            path: "/v1/ws".to_string(),
            url: Some("ws://airport.example.com/v1/ws".to_string()),
        };

        let error = dial_url(&ticket, "wss://airport.example.com").expect_err("refused");
        let error = SessionError::from_cause(FailureCause::Config, error);
        assert!(
            matches!(error, SessionError::Fatal(_)),
            "a downgraded ticket URL must stop the tunnel, not retry"
        );
    }

    #[test]
    fn a_ticket_without_a_url_falls_back_to_the_configured_base() {
        let ticket = TicketResponse {
            path: "/v1/ws".to_string(),
            url: None,
        };

        assert_eq!(
            dial_url(&ticket, "wss://airport.example.com").expect("secure"),
            "wss://airport.example.com/v1/ws"
        );
    }

    #[test]
    fn a_secure_ticket_url_is_dialled_verbatim() {
        let ticket = TicketResponse {
            path: "/v1/ws".to_string(),
            url: Some("wss://proxy.example.com/v1/ws?ticket=abc".to_string()),
        };

        assert_eq!(
            dial_url(&ticket, "wss://airport.example.com").expect("secure"),
            "wss://proxy.example.com/v1/ws?ticket=abc"
        );
    }

    // --- Peer-key pins ------------------------------------------------------

    const PEER_KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
    const OTHER_KEY: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=";

    fn config() -> DeviceConfig {
        DeviceConfig {
            server: "https://airport.example.com".into(),
            device_id: "dev_1".into(),
            device_name: "Laptop".into(),
            credential: "airport_dev_credential_secret".into(),
            private_key: "cHJpdmF0ZS1rZXktbWF0ZXJpYWw=".into(),
            public_key: PEER_KEY.into(),
            peer_keys: Default::default(),
        }
    }

    /// A relayed frame from `device_id`, advertising `public_key`.
    fn peer_frame(device_id: &str, public_key: &str) -> Value {
        json!({
            "v": 1,
            "type": "msg",
            "msgId": "msg_1",
            "from": {
                "userId": "usr_2",
                "deviceId": device_id,
                "connectionId": "conn_2",
                "publicKey": public_key,
                "fingerprint": crate::pins::fingerprint(public_key),
            },
            "event": "echo",
            "contentType": "json",
            "payload": "{\"text\":\"hi\"}",
        })
    }

    #[test]
    fn the_first_peer_key_is_pinned_and_reused_for_the_reply() {
        let mut config = config();
        let frame = peer_frame("dev_2", PEER_KEY);

        let peer = verify_sender(&mut config, &frame)
            .expect("a first-use key is accepted")
            .expect("the frame advertises a key");
        assert!(peer.newly_pinned);
        assert_eq!(peer.public_key, PEER_KEY);
        assert_eq!(
            config.peer_keys.get("dev_2"),
            Some(&crate::pins::fingerprint(PEER_KEY))
        );

        // The reply is sealed to the pinned key, not to a fresh `from.publicKey`.
        let reply = build_reply(
            &frame,
            Some(&peer.public_key),
            "msg_1",
            b"hello",
            ContentType::Json,
        )
        .expect("the reply is built")
        .expect("the sender is reachable");
        assert_eq!(reply["enc"]["alg"], E2EE_ALG);
        assert_eq!(reply["contentType"], "binary");

        // A second message from the same peer reuses the pin.
        let again = verify_sender(&mut config, &frame)
            .expect("a pinned key is accepted")
            .expect("the frame advertises a key");
        assert!(!again.newly_pinned);
    }

    #[test]
    fn a_changed_peer_key_is_refused() {
        let mut config = config();
        verify_sender(&mut config, &peer_frame("dev_2", PEER_KEY)).expect("pin the first key");

        let error = verify_sender(&mut config, &peer_frame("dev_2", OTHER_KEY))
            .expect_err("a changed peer key must be refused");
        assert_eq!(error.code(), crate::pins::PEER_KEY_CHANGED);
        assert!(error.to_string().starts_with("peer_key_changed:"));
        assert_eq!(
            config.peer_keys.get("dev_2"),
            Some(&crate::pins::fingerprint(PEER_KEY)),
            "the refused key must not replace the pin"
        );
    }

    #[test]
    fn a_frame_without_a_peer_key_is_left_unpinned() {
        let mut config = config();
        let mut frame = peer_frame("dev_2", PEER_KEY);
        frame["from"] = json!({ "userId": "usr_2", "connectionId": "conn_2" });

        assert!(verify_sender(&mut config, &frame)
            .expect("no key is not an error")
            .is_none());
        assert!(config.peer_keys.is_empty());
    }

    #[test]
    fn a_frame_sealed_to_another_device_key_is_refused() {
        let keys = DeviceKeys::generate();
        let mut frame = peer_frame("dev_2", PEER_KEY);
        frame["recipientFingerprint"] = json!(crate::pins::fingerprint(OTHER_KEY));

        let error = prepare_message(&frame, &keys, "msg_1", "echo", Some(PEER_KEY))
            .expect_err("a foreign recipient key is refused");
        assert!(format!("{error:?}").contains("recipient_key_mismatch"));
    }
}
