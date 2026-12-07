use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use airport_protocol::ids::event_allowed;
use airport_protocol::{
    decode_client_frame, encode_frame, AckFrame, AckReceipt, ClientFrame, ConnectionKind,
    ContentType, DeliveredFrame, Encryption, ErrorCode, ErrorFrame, Limits, MessageOrigin,
    OutboundMessage, PingFrame, PongFrame, PresenceFrame, PresenceStatus, ProtocolError,
    ReceiptStatus, RelayedMessage, ReplacedFrame, TargetKind, WelcomeFrame,
};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::header::ORIGIN;
use axum::http::HeaderMap;
use axum::response::Response;
use bytes::Bytes;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::{mpsc, watch};

use crate::auth::sha256_hex;
use crate::crypto::public_key_fingerprint;
use crate::error::ApiError;
use crate::owner::OwnerScope;
use crate::ratelimit::TokenBucket;
use crate::registry::ConnHandle;
use crate::routes::client_ip;
use crate::state::AppState;
use crate::store::{self, DeviceRow, InsertOutcome, MessageRow, NewMessage, StoreError, TicketRow};
use crate::util::{new_id, now_secs};

/// A peer that stops reading must not hold a connection task forever.
const SEND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
pub struct ConnectQuery {
    ticket: Option<String>,
}

/// Upgrade to a WebSocket. Authentication uses a single-use ticket because a
/// browser cannot attach an Authorization header to `new WebSocket(...)`, and a
/// long-lived secret in the URL would end up in proxy logs.
pub async fn connect(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(query): Query<ConnectQuery>,
) -> Result<Response, ApiError> {
    // This is the only unauthenticated route that writes: `consume_ticket` is an
    // `UPDATE` against SQLite's single writer, so without a bound one caller can
    // queue unlimited writes simply by retrying. Keyed by IP, because there is
    // no account yet; the budget is far above any legitimate reconnect rate and
    // is spent before the ticket is looked at, so a failed attempt still counts.
    let ip = client_ip(&headers, addr, state.config.trust_proxy);
    if !state.http_limits.check(
        &format!("connect:{ip}"),
        state.config.connect_attempts_per_minute,
    ) {
        return Err(ApiError::too_many_requests(
            "too many connection attempts; try again shortly",
        ));
    }

    // CORS does not apply to WebSocket upgrades. When an operator has listed
    // browser origins, enforce the same list here, before the ticket is spent.
    // Non-browser clients send no Origin and are unaffected.
    if !state.config.trusted_origins.is_empty() {
        if let Some(origin) = headers.get(ORIGIN).and_then(|value| value.to_str().ok()) {
            if !state
                .config
                .trusted_origins
                .iter()
                .any(|allowed| allowed == origin)
            {
                return Err(ApiError::forbidden(
                    "this origin is not allowed to open a WebSocket",
                ));
            }
        }
    }

    let ticket = query
        .ticket
        .ok_or_else(|| ApiError::unauthorized("a connection ticket is required"))?;
    if ticket.len() < 20 || ticket.len() > 256 {
        return Err(ApiError::unauthorized("ticket is invalid or expired"));
    }

    let row = store::consume_ticket(&state.pool, &sha256_hex(&ticket))
        .await?
        .ok_or_else(|| ApiError::unauthorized("ticket is invalid or expired"))?;

    let role = match row.kind.as_str() {
        "device" => ConnectionKind::Device,
        "client" => ConnectionKind::Client,
        _ => return Err(ApiError::unauthorized("ticket is invalid")),
    };

    let device = match (role, row.device_id.as_deref()) {
        (ConnectionKind::Device, Some(device_id)) => {
            let device = store::device_by_id(&state.pool, device_id)
                .await?
                .filter(|device| device.revoked_at.is_none())
                .ok_or_else(|| ApiError::unauthorized("this device is no longer authorized"))?;
            Some(device)
        }
        (ConnectionKind::Client, _) => None,
        _ => return Err(ApiError::unauthorized("ticket is invalid")),
    };

    let user = store::user_by_id(&state.pool, &row.user_id)
        .await?
        .filter(|user| user.disabled == 0)
        .ok_or_else(|| ApiError::unauthorized("account is not active"))?;

    // The ticket carries the scope it was minted with: the account's owner, plus
    // whether the admin capability was presented then (the upgrade request
    // cannot carry the header itself). A device socket may only be opened by a
    // caller whose scope contains the device's owner, so a cross-owner
    // connection is refused at the handshake instead of exposing a mailbox.
    let identity = user.owner_identity();
    let owner = OwnerScope::new(identity.subject, identity.kind, row.admin != 0);
    if let Some(device) = &device {
        owner.require(&device.owner_subject)?;
    }

    let max = state.config.max_frame_bytes;
    Ok(ws
        .max_message_size(max)
        .max_frame_size(max)
        .on_upgrade(move |socket| run_socket(state, socket, row, role, device, owner)))
}

/// One connection: a bounded writer queue, a heartbeat, and the frame loop.
async fn run_socket(
    state: Arc<AppState>,
    socket: WebSocket,
    ticket: TicketRow,
    role: ConnectionKind,
    device: Option<DeviceRow>,
    owner: OwnerScope,
) {
    // The account cap is enforced when the socket is established, not only when
    // a ticket is requested: a burst of tickets must not exceed the limit just
    // because they were all minted before the first connection appeared.
    let Some(_slot) = state
        .registry
        .try_reserve_user(&ticket.user_id, state.config.max_connections_per_user)
    else {
        let mut socket = socket;
        if let Ok(text) = encode_frame(&ErrorFrame::fatal(
            ErrorCode::RateLimited,
            "this account has reached its connection limit",
        )) {
            let _ =
                tokio::time::timeout(SEND_TIMEOUT, socket.send(Message::Text(text.into()))).await;
        }
        let _ = tokio::time::timeout(SEND_TIMEOUT, socket.close()).await;
        return;
    };

    // Counted here rather than at the HTTP upgrade: this is the point where the
    // socket holds an account slot and will be registered, so the counter and
    // the `airport_connections_active` gauge move together.
    state.metrics.connection_opened();

    let connection_id = new_id("conn");
    let device_id = ticket.device_id.clone();
    let device_name = device.as_ref().map(|device| device.name.clone());
    // The owner of the device this socket speaks for, used to scope presence.
    let device_owner = device.as_ref().map(|device| device.owner_subject.clone());
    let mut shutdown = state.shutdown_signal();
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::channel::<String>(state.config.max_queue_depth.clamp(16, 4096));

    let handle = Arc::new(ConnHandle::new(
        connection_id.clone(),
        role,
        ticket.user_id.clone(),
        owner,
        device_id.clone(),
        device_name,
        tx.clone(),
    ));
    if let Some(key) = device.as_ref().and_then(|device| device.public_key.clone()) {
        handle.set_public_key(Some(key.clone()));
        // The paired key is the one this device registered. A later `hello` may
        // repeat it but must never replace it.
        handle.set_registered_public_key(Some(key));
    }

    // A second socket for the same device wins. Telling the old one prevents
    // two processes from fighting over one identity.
    if let Some(old) = state.registry.register(handle.clone()) {
        if let Ok(text) = encode_frame(&ReplacedFrame::new()) {
            let _ = old.tx.try_send(text);
        }
        old.shutdown.notify_one();
    }

    // Cleanup must happen on every exit path, including a panic in the frame
    // handler. The guard owns unregistration and the presence bookkeeping.
    let _unregister = UnregisterOnDrop {
        state: Arc::clone(&state),
        connection_id: connection_id.clone(),
        user_id: ticket.user_id.clone(),
        owner_subject: device_owner.clone(),
        device_id: device_id.clone(),
    };

    let welcome = WelcomeFrame::new(
        connection_id.clone(),
        ticket.user_id.clone(),
        device_id.clone(),
        role,
        now_secs(),
        Limits {
            max_payload_bytes: state.config.max_payload_bytes,
            max_queue_depth: state.config.max_queue_depth,
            messages_per_second: state.config.messages_per_second,
            heartbeat_ms: state.config.heartbeat_ms(),
        },
    );
    match encode_frame(&welcome) {
        Ok(text) => {
            if tx.try_send(text).is_err() {
                return;
            }
        }
        Err(error) => {
            tracing::error!(error = %error, "welcome frame could not be encoded");
            return;
        }
    }

    let mut high_water = 0i64;
    if let Some(device_id) = &device_id {
        let _ = store::touch_device(&state.pool, device_id).await;
        broadcast_presence(
            &state,
            &ticket.user_id,
            device_owner.as_deref(),
            device_id,
            PresenceStatus::Online,
        );
        // The initial replay legitimately starts at zero: it re-sends every
        // unacknowledged row, including rows delivered on a previous socket.
        let fingerprint = recipient_fingerprint(&handle);
        high_water = replay_mailbox(
            &state,
            device_id,
            &tx,
            None,
            state.config.replay_batch,
            fingerprint.as_deref(),
        )
        .await;
    }

    tracing::info!(
        connection_id = %connection_id,
        user_id = %ticket.user_id,
        device_id = ?device_id,
        role = role.as_str(),
        "connection opened"
    );

    let mut bucket = TokenBucket::new(state.config.messages_per_second, state.config.message_burst);
    // Acks are cheap to produce but each one is a write, so they get a more
    // generous budget of their own instead of a free pass. Without this a
    // device flooding acks holds SQLite's single writer and stalls
    // `insert_message` for every other connection.
    let mut ack_bucket = TokenBucket::new(
        state.config.messages_per_second.saturating_mul(4),
        state.config.message_burst.saturating_mul(4),
    );
    let mut heartbeat =
        tokio::time::interval(Duration::from_secs(state.config.heartbeat_interval_secs));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown) => {
                tracing::info!(connection_id = %connection_id, "closing connection for shutdown");
                break;
            }
            _ = handle.shutdown.notified() => break,
            outgoing = rx.recv() => {
                match outgoing {
                    Some(text) => {
                        if !send_message(&mut sink, Message::Text(text.into())).await {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = stream.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        handle.touch();
                        if handle_text(&state, &handle, &mut bucket, &mut ack_bucket, &mut high_water, text.as_str()).await == Flow::Halt {
                            break;
                        }
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        handle.touch();
                        if !send_message(&mut sink, Message::Pong(payload)).await {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => handle.touch(),
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Binary(_))) => send_error(
                        &handle,
                        ErrorCode::InvalidFrame,
                        "binary frames are not supported; send JSON text frames",
                        None,
                    ),
                    Some(Err(error)) => {
                        tracing::debug!(connection_id = %connection_id, error = %error, "socket error");
                        break;
                    }
                }
            }
            _ = heartbeat.tick() => {
                let silence = now_secs() - handle.last_seen();
                if silence > state.config.heartbeat_interval_secs as i64 * 3 {
                    tracing::debug!(connection_id = %connection_id, silence, "heartbeat expired");
                    break;
                }
                if !send_message(&mut sink, Message::Ping(Bytes::new())).await {
                    break;
                }
            }
        }
    }

    // Flush frames the loop queued (fatal errors, `replaced`, `revoked`) and
    // complete the close handshake. Without this the peer sees a TCP reset and
    // never learns why it was disconnected. Bounded so a stalled peer cannot
    // hold the task open.
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while let Ok(text) = rx.try_recv() {
            if sink.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
        let _ = sink.send(Message::Close(None)).await;
    })
    .await;
}

/// Resolve when the process begins shutting down.
///
/// A `watch` receiver also sees a signal that fired before this socket
/// subscribed, which is why the flag is checked first: `changed` alone would
/// wait forever for a value that will never change again.
pub(crate) async fn wait_for_shutdown(signal: &mut watch::Receiver<bool>) {
    if *signal.borrow_and_update() {
        return;
    }
    // The sender lives in `AppState`, so it is only dropped while the process
    // is going away; either way the socket should close.
    let _ = signal.changed().await;
}

/// Unregisters a connection when the socket task ends, however it ends. Drop
/// cannot await, so the presence update is spawned. A connection that was
/// already replaced by a newer socket for the same device leaves the device
/// index pointing at the replacement and therefore does not broadcast offline.
struct UnregisterOnDrop {
    state: Arc<AppState>,
    connection_id: String,
    user_id: String,
    /// The owner of the device this socket spoke for, so the offline frame is
    /// scoped exactly like the online one.
    owner_subject: Option<String>,
    device_id: Option<String>,
}

impl Drop for UnregisterOnDrop {
    fn drop(&mut self) {
        self.state.registry.unregister(&self.connection_id);
        self.state.metrics.connection_closed();
        tracing::info!(connection_id = %self.connection_id, "connection closed");

        let Some(device_id) = self.device_id.clone() else {
            return;
        };
        // `unregister` only removes the device index when it still points at
        // this connection. If a newer socket replaced this one, the device is
        // still online and must not be marked offline.
        if self.state.registry.device(&device_id).is_some() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let state = Arc::clone(&self.state);
        let user_id = self.user_id.clone();
        let owner_subject = self.owner_subject.clone();
        runtime.spawn(async move {
            let _ = store::touch_device(&state.pool, &device_id).await;
            // Re-check after the await: a reconnect may have registered while
            // the touch was in flight.
            if state.registry.device(&device_id).is_none() {
                broadcast_presence(
                    &state,
                    &user_id,
                    owner_subject.as_deref(),
                    &device_id,
                    PresenceStatus::Offline,
                );
            }
        });
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Flow {
    Continue,
    Halt,
}

async fn handle_text(
    state: &Arc<AppState>,
    handle: &Arc<ConnHandle>,
    bucket: &mut TokenBucket,
    ack_bucket: &mut TokenBucket,
    high_water: &mut i64,
    text: &str,
) -> Flow {
    let frame = match decode_client_frame(text, state.config.max_payload_bytes) {
        Ok(frame) => frame,
        Err(ProtocolError::UnsupportedVersion(version)) => {
            send_frame(
                handle,
                &ErrorFrame::fatal(
                    ErrorCode::UnsupportedVersion,
                    format!("Airport speaks protocol version 1; this peer sent {version}"),
                ),
            );
            return Flow::Halt;
        }
        Err(error) => {
            if !bucket.try_acquire() {
                send_error(
                    handle,
                    ErrorCode::RateLimited,
                    "frame rate exceeded; slow down",
                    None,
                );
                return Flow::Continue;
            }
            send_error(handle, error_code_of(&error), error.to_string(), None);
            return Flow::Continue;
        }
    };

    // Pings, hellos, and messages are charged against the main bucket. Acks
    // have their own, more generous bucket: exempting them entirely let one
    // socket turn every frame into a write and stall the relay. An over-budget
    // ack is rejected with `slow_down` (not `rate_limited`) so the peer knows
    // the frame was not processed; the message is replayed after reconnect.
    if matches!(&frame, ClientFrame::Ack(_)) {
        if !ack_bucket.try_acquire() {
            send_error(
                handle,
                ErrorCode::SlowDown,
                "ack rate exceeded; slow down",
                None,
            );
            return Flow::Continue;
        }
    } else if !bucket.try_acquire() {
        send_error(
            handle,
            ErrorCode::RateLimited,
            "frame rate exceeded; slow down",
            None,
        );
        return Flow::Continue;
    }

    match frame {
        ClientFrame::Ping(PingFrame { .. }) => {
            send_frame(handle, &PongFrame::new(now_secs()));
            Flow::Continue
        }
        ClientFrame::Hello(hello) => {
            // A device that registered a key may not advertise a different one.
            // Without this check, anyone holding a valid ticket could send a
            // `hello` naming their own key and receive the device's replies.
            // A missing key counts as a mismatch too: silently clearing the
            // registered key would downgrade every reply to plaintext.
            //
            // Operational consequence: the key is pinned for the life of the
            // device row, and nothing in the API rotates it. A device whose
            // local identity no longer matches must re-pair, which mints a new
            // deviceId and therefore requires re-granting access to it; the
            // old id's grants and queued mail stay orphaned. See
            // docs/security.md ("Key changes").
            if let Some(registered) = handle.registered_public_key() {
                if hello.public_key.as_deref() != Some(registered.as_str()) {
                    state.metrics.hello_rejected();
                    tracing::warn!(
                        device_id = ?handle.device_id,
                        connection_id = %handle.connection_id,
                        "hello public key does not match the registered key"
                    );
                    send_error(
                        handle,
                        ErrorCode::Forbidden,
                        "device public key does not match the registered key",
                        None,
                    );
                    return Flow::Halt;
                }
            }
            handle.set_public_key(hello.public_key);
            Flow::Continue
        }
        ClientFrame::Ack(ack) => {
            handle_ack(state, handle, ack, high_water).await;
            Flow::Continue
        }
        ClientFrame::Message(message) => {
            if state.config.require_e2ee && message.enc.is_none() {
                send_error(
                    handle,
                    ErrorCode::Forbidden,
                    "this server requires end-to-end encrypted messages",
                    Some(message.msg_id),
                );
                return Flow::Continue;
            }
            let msg_id = message.msg_id.clone();
            if let Err((code, message)) = route_message(state, handle, message).await {
                send_error(handle, code, message, Some(msg_id));
            }
            Flow::Continue
        }
    }
}

/// A device confirms receipt. The sender (if still connected) learns the message
/// is no longer pending.
async fn handle_ack(
    state: &Arc<AppState>,
    handle: &Arc<ConnHandle>,
    ack: AckFrame,
    high_water: &mut i64,
) {
    if handle.kind != ConnectionKind::Device {
        return;
    }
    let Some(device_id) = &handle.device_id else {
        return;
    };
    // `seq` identifies one mailbox row exactly. Without it (older peers),
    // acknowledge only the newest unacknowledged row with that msgId, because
    // two senders are allowed to choose the same id.
    let acknowledged = match ack.seq {
        Some(seq) => store::ack_message_by_seq(&state.pool, device_id, seq).await,
        None => store::ack_message_by_msg_id(&state.pool, device_id, &ack.msg_id).await,
    };
    let mut released = false;
    match acknowledged {
        Ok(Some(row)) => {
            released = true;
            // Ack latency is measured from the mailbox row's insert time, so it
            // spans the whole wait: a live device answers in milliseconds, a
            // device that reconnects tomorrow reports hours.
            let waited = (now_secs() - row.created_at).max(0) as u64;
            state.metrics.record_ack(Duration::from_secs(waited));
            if let Some(sender_connection) = &row.sender_connection_id {
                let frame = DeliveredFrame::new(row.id.clone(), row.msg_id.clone(), now_secs());
                if let Ok(text) = encode_frame(&frame) {
                    state.registry.send(sender_connection, &text);
                }
            }
        }
        Ok(None) => {
            // A `seq` that matches no unacknowledged row is not a no-op: the
            // peer must learn the ack was not applied so it can redeliver.
            send_error(
                handle,
                ErrorCode::NotFound,
                "no queued message matches that acknowledgement",
                Some(ack.msg_id.clone()),
            );
        }
        Err(error) => {
            // The peer must learn the ack was not applied, otherwise it waits
            // for a `delivered` receipt that will never arrive.
            send_error(
                handle,
                ErrorCode::Internal,
                "could not record the acknowledgement",
                Some(ack.msg_id.clone()),
            );
            tracing::error!(error = %error, "could not acknowledge a message");
        }
    }

    // A mailbox larger than the initial replay batch drains one message per
    // acknowledgement. Without this, the remainder would wait for a reconnect
    // that may never come. Only a real ack (not a duplicate) advances it, and
    // only rows after this socket's high-water mark are sent: the oldest
    // unacknowledged row is usually already in flight. `ack.seq` is deliberately
    // not folded into the mark, because a live message can arrive out of order
    // and advancing past a gap would skip the earlier row permanently.
    if released {
        let fingerprint = recipient_fingerprint(handle);
        *high_water = replay_mailbox(
            state,
            device_id,
            &handle.tx,
            Some(*high_water),
            1,
            fingerprint.as_deref(),
        )
        .await;
    }
}

/// Preserve the distinction between a malformed frame and one that was valid
/// but simply too large; callers act on those differently.
fn error_code_of(error: &ProtocolError) -> ErrorCode {
    match error {
        ProtocolError::PayloadTooLarge { .. } | ProtocolError::FrameTooLarge { .. } => {
            ErrorCode::PayloadTooLarge
        }
        ProtocolError::UnsupportedVersion(_) => ErrorCode::UnsupportedVersion,
        _ => ErrorCode::InvalidFrame,
    }
}

fn internal() -> (ErrorCode, String) {
    (
        ErrorCode::Internal,
        "the server could not complete the request".to_string(),
    )
}

fn frame_too_large() -> (ErrorCode, String) {
    (
        ErrorCode::PayloadTooLarge,
        "the message does not fit in the configured WebSocket frame limit".to_string(),
    )
}

fn db_error(error: sqlx::Error) -> (ErrorCode, String) {
    tracing::error!(error = %error, "relay database error");
    internal()
}

async fn route_message(
    state: &Arc<AppState>,
    origin: &Arc<ConnHandle>,
    message: OutboundMessage,
) -> Result<(), (ErrorCode, String)> {
    let now = now_secs();
    match message.to.kind {
        TargetKind::Device => route_to_device(state, origin, message, now).await,
        TargetKind::Connection => route_to_connection(state, origin, message, now).await,
        TargetKind::User => route_to_user(state, origin, message, now).await,
    }
}

fn origin_of(handle: &ConnHandle) -> MessageOrigin {
    let public_key = handle.public_key();
    MessageOrigin {
        user_id: handle.user_id.clone(),
        device_id: handle.device_id.clone(),
        device_name: handle.device_name.clone(),
        connection_id: handle.connection_id.clone(),
        fingerprint: public_key.as_deref().map(public_key_fingerprint),
        public_key,
    }
}

/// Fingerprint of the long-term key this device registered.
///
/// Every delivery to the device carries it as `recipientFingerprint`, so the
/// device can confirm the ciphertext was sealed to the key it actually holds
/// rather than to one the relay invented.
fn recipient_fingerprint(handle: &ConnHandle) -> Option<String> {
    handle
        .registered_public_key()
        .or_else(|| handle.public_key())
        .as_deref()
        .map(public_key_fingerprint)
}

fn sender_key(handle: &ConnHandle) -> String {
    match (&handle.kind, &handle.device_id) {
        (ConnectionKind::Device, Some(device_id)) => format!("device:{device_id}"),
        _ => format!("user:{}", handle.user_id),
    }
}

/// Identity that a grant's `workload`/`audience` binding is matched against.
///
/// A device connection is identified by its `deviceId`; a browser client has no
/// device, so it is identified by `user:<id>`. Keeping the two forms distinct
/// means a grant pinned to one of a grantee's devices cannot be exercised by a
/// browser session (or by another device) that happens to share the account.
fn workload_of(handle: &ConnHandle) -> String {
    match (&handle.kind, &handle.device_id) {
        (ConnectionKind::Device, Some(device_id)) => device_id.clone(),
        _ => format!("user:{}", handle.user_id),
    }
}

/// The `(device, grantee)` pair whose grant bounds a cross-account live
/// delivery, in either direction.
///
/// A device replying to a grantee's client connection is bounded by the grant
/// on the sending device for that grantee. A grantee's client sending straight
/// to a live device connection (instead of through the mailbox) is bounded by
/// the grant on the target device for the sending user. Client-to-client
/// sends across accounts have no device to bind a grant to, so they stay
/// forbidden.
fn grant_context<'a>(origin: &'a ConnHandle, target: &'a ConnHandle) -> Option<(&'a str, &'a str)> {
    match (&origin.device_id, &target.device_id) {
        (Some(device_id), _) => Some((device_id.as_str(), target.user_id.as_str())),
        (None, Some(device_id)) => Some((device_id.as_str(), origin.user_id.as_str())),
        (None, None) => None,
    }
}

/// Map a grant authorization failure to the frame the peer receives. Expired
/// and audience-bound grants are distinct codes so a client can refresh the
/// share instead of treating it as a permanent `forbidden`.
fn grant_error(error: StoreError) -> (ErrorCode, String) {
    match error {
        StoreError::GrantExpired => (ErrorCode::GrantExpired, "the grant has expired".to_string()),
        StoreError::GrantAudienceMismatch => (
            ErrorCode::GrantAudienceMismatch,
            "the grant is bound to a different workload".to_string(),
        ),
        StoreError::OwnerMismatch => (
            ErrorCode::OwnerMismatch,
            "the resource belongs to a different owner".to_string(),
        ),
        StoreError::Sqlx(error) => db_error(error),
        StoreError::MailboxFull | StoreError::DeviceUnavailable => internal(),
    }
}

async fn route_to_device(
    state: &Arc<AppState>,
    origin: &Arc<ConnHandle>,
    message: OutboundMessage,
    now: i64,
) -> Result<(), (ErrorCode, String)> {
    let device = store::device_by_id(&state.pool, &message.to.id)
        .await
        .map_err(db_error)?
        .filter(|device| device.revoked_at.is_none())
        .ok_or_else(|| {
            (
                ErrorCode::RecipientUnavailable,
                "the device is not available".to_string(),
            )
        })?;

    // A device in another owner's scope is a scope violation, not a grant
    // question, so it answers `owner_mismatch`. An admin service caller keeps
    // today's shared-account behaviour and delivers without a grant; every
    // other cross-account send still needs one.
    if device.user_id != origin.user_id && !origin.owner.is_admin() {
        if !origin.owner.can_access(&device.owner_subject) {
            return Err((
                ErrorCode::OwnerMismatch,
                "the device belongs to another owner".to_string(),
            ));
        }
        let workload = workload_of(origin);
        let grant = store::active_grant(&state.pool, &device.id, &origin.user_id, Some(&workload))
            .await
            .map_err(grant_error)?
            .ok_or_else(|| {
                (
                    ErrorCode::Forbidden,
                    "you do not have access to this device".to_string(),
                )
            })?;
        let patterns: Vec<String> = serde_json::from_str(&grant.allowed_events).unwrap_or_default();
        if !event_allowed(&patterns, &message.event) {
            return Err((
                ErrorCode::Forbidden,
                "the device owner has not granted this event".to_string(),
            ));
        }
    }

    let ttl_secs = message
        .ttl_ms
        .map(|ttl| (ttl / 1000).max(1) as i64)
        .unwrap_or(state.config.message_ttl_secs)
        .min(state.config.message_ttl_secs);
    let expires_at = Some(now + ttl_secs);
    let enc_json = match &message.enc {
        Some(enc) => Some(serde_json::to_string(enc).map_err(|_| internal())?),
        None => None,
    };
    let content_type = match message.content_type {
        ContentType::Json => "json",
        ContentType::Text => "text",
        ContentType::Binary => "binary",
    };
    let delivery_id = new_id("msg");
    let key = sender_key(origin);
    let sender_public_key = origin.public_key();
    // The recipient key comes from the device row, not from the sender's
    // request: the row holds the key the device proved it holds at `hello`.
    let recipient_fingerprint = device.public_key.as_deref().map(public_key_fingerprint);

    // Validate the outbound frame before writing the mailbox row. `seq` is a
    // placeholder one digit wider than any real sequence, so an encoded frame
    // that fits here is guaranteed to fit after the insert. Without this check,
    // a payload under the configured payload limit could be stored and then
    // silently never delivered because the serialized frame exceeds the frame
    // limit.
    let candidate = RelayedMessage::new(
        delivery_id.clone(),
        message.msg_id.clone(),
        Some(i64::MAX),
        origin_of(origin),
        message.event.clone(),
        message.payload.clone(),
        message.content_type,
        message.enc.clone(),
        recipient_fingerprint.clone(),
        message.reply_to.clone(),
        now,
        expires_at,
    );
    let candidate_text = encode_frame(&candidate).map_err(|_| frame_too_large())?;
    if candidate_text.len() > state.config.max_frame_bytes {
        return Err(frame_too_large());
    }

    let outcome = store::insert_message(
        &state.pool,
        NewMessage {
            id: &delivery_id,
            target_device_id: &device.id,
            sender_key: &key,
            sender_user_id: &origin.user_id,
            sender_device_id: origin.device_id.as_deref(),
            sender_connection_id: Some(&origin.connection_id),
            sender_public_key: sender_public_key.as_deref(),
            msg_id: &message.msg_id,
            event: &message.event,
            content_type,
            payload: &message.payload,
            enc: enc_json.as_deref(),
            reply_to: message.reply_to.as_deref(),
            expires_at,
            queue_limit: state.config.offline_queue_limit,
        },
    )
    .await
    .map_err(|error| match error {
        StoreError::MailboxFull => (
            ErrorCode::MailboxFull,
            "the device mailbox is full; try again later".to_string(),
        ),
        StoreError::DeviceUnavailable => (
            ErrorCode::RecipientUnavailable,
            "the target device is not available".to_string(),
        ),
        // An insert cannot produce these, but the mapping stays exhaustive so
        // a future StoreError variant is a compile error instead of a silent
        // `internal`.
        StoreError::GrantExpired
        | StoreError::GrantAudienceMismatch
        | StoreError::OwnerMismatch => grant_error(error),
        StoreError::Sqlx(error) => db_error(error),
    })?;

    match outcome {
        InsertOutcome::Duplicate(row) => {
            send_receipt(state, origin, &row, ReceiptStatus::Duplicate);
            Ok(())
        }
        InsertOutcome::Inserted(row) => {
            let mut status = ReceiptStatus::Queued;
            if let Some(frame) = relayed_from_row(
                &row,
                origin.device_name.as_deref(),
                recipient_fingerprint.as_deref(),
            ) {
                if let Ok(text) = encode_frame(&frame) {
                    if state.registry.send_device(&device.id, &text) {
                        let _ = store::mark_delivered(&state.pool, &row.id).await;
                        status = ReceiptStatus::Delivered;
                    }
                }
            }
            send_receipt(state, origin, &row, status);
            Ok(())
        }
    }
}

fn send_receipt(
    state: &Arc<AppState>,
    origin: &ConnHandle,
    row: &MessageRow,
    status: ReceiptStatus,
) {
    let receipt = AckReceipt::new(
        row.id.clone(),
        row.msg_id.clone(),
        status,
        Some(row.seq),
        now_secs(),
    );
    if let Ok(text) = encode_frame(&receipt) {
        state.registry.send(&origin.connection_id, &text);
    }
}

async fn route_to_connection(
    state: &Arc<AppState>,
    origin: &Arc<ConnHandle>,
    message: OutboundMessage,
    now: i64,
) -> Result<(), (ErrorCode, String)> {
    let target = state.registry.get(&message.to.id).ok_or_else(|| {
        (
            ErrorCode::RecipientUnavailable,
            "the target connection is not online".to_string(),
        )
    })?;

    let allowed = if origin.user_id == target.user_id {
        true
    } else if origin.owner.is_admin() {
        // An admin service caller may reach any live connection, which is the
        // shared-account behaviour this endpoint had before the owner model.
        true
    } else if !origin.owner.can_access(&target.owner.subject) {
        return Err((
            ErrorCode::OwnerMismatch,
            "the target connection belongs to another owner".to_string(),
        ));
    } else if let Some((device_id, grantee_user_id)) = grant_context(origin, &target) {
        // Cross-account delivery to a live connection is bounded by the same
        // grant that bounds a mailbox delivery. Checking only that a grant
        // exists let a device reply with any event, including ones the owner
        // never shared.
        //
        // The exception is a reply: a device answering a request it received
        // under that grant (same event as the request is handled by the
        // mailbox path; here the reply carries its own event name) is part of
        // the authorized exchange, not a new capability. Replies are therefore
        // allowed whenever an active grant exists for the pair, regardless of
        // the reply event name, while a fresh (non-reply) send still has to
        // match the allowlist.
        let workload = workload_of(origin);
        let grant = store::active_grant(&state.pool, device_id, grantee_user_id, Some(&workload))
            .await
            .map_err(grant_error)?;
        match grant {
            Some(grant) => {
                if message.reply_to.is_some() {
                    true
                } else {
                    let patterns: Vec<String> =
                        serde_json::from_str(&grant.allowed_events).unwrap_or_default();
                    event_allowed(&patterns, &message.event)
                }
            }
            None => false,
        }
    } else {
        false
    };
    if !allowed {
        return Err((
            ErrorCode::Forbidden,
            "the target connection belongs to another account".to_string(),
        ));
    }

    let recipient_fingerprint = target.public_key().as_deref().map(public_key_fingerprint);
    let frame = RelayedMessage::new(
        new_id("msg"),
        message.msg_id.clone(),
        None,
        origin_of(origin),
        message.event,
        message.payload,
        message.content_type,
        message.enc,
        recipient_fingerprint,
        message.reply_to,
        now,
        None,
    );
    let text = encode_frame(&frame).map_err(|_| frame_too_large())?;
    if text.len() > state.config.max_frame_bytes {
        return Err(frame_too_large());
    }
    if !state.registry.send(&target.connection_id, &text) {
        return Err((
            ErrorCode::RecipientUnavailable,
            "the target connection is busy".to_string(),
        ));
    }

    let receipt = AckReceipt::new(
        new_id("msg"),
        message.msg_id,
        ReceiptStatus::Delivered,
        None,
        now_secs(),
    );
    if let Ok(text) = encode_frame(&receipt) {
        state.registry.send(&origin.connection_id, &text);
    }
    Ok(())
}

async fn route_to_user(
    state: &Arc<AppState>,
    origin: &Arc<ConnHandle>,
    message: OutboundMessage,
    now: i64,
) -> Result<(), (ErrorCode, String)> {
    if message.to.id != origin.user_id {
        return Err((
            ErrorCode::Forbidden,
            "messages can only be broadcast to your own connections".to_string(),
        ));
    }

    let frame = RelayedMessage::new(
        new_id("msg"),
        message.msg_id.clone(),
        None,
        origin_of(origin),
        message.event,
        message.payload,
        message.content_type,
        message.enc,
        // A broadcast has no single recipient key to fingerprint.
        None,
        message.reply_to,
        now,
        None,
    );
    let text = encode_frame(&frame).map_err(|_| frame_too_large())?;
    if text.len() > state.config.max_frame_bytes {
        return Err(frame_too_large());
    }
    let delivered =
        state
            .registry
            .broadcast_clients(&origin.user_id, &text, Some(&origin.connection_id));
    if delivered == 0 {
        return Err((
            ErrorCode::RecipientUnavailable,
            "no other client connection is online for this account".to_string(),
        ));
    }

    let receipt = AckReceipt::new(
        new_id("msg"),
        message.msg_id,
        ReceiptStatus::Delivered,
        None,
        now_secs(),
    );
    if let Ok(text) = encode_frame(&receipt) {
        state.registry.send(&origin.connection_id, &text);
    }
    Ok(())
}

async fn send_message(sink: &mut SplitSink<WebSocket, Message>, message: Message) -> bool {
    matches!(
        tokio::time::timeout(SEND_TIMEOUT, sink.send(message)).await,
        Ok(Ok(()))
    )
}

fn content_type_of(value: &str) -> ContentType {
    match value {
        "text" => ContentType::Text,
        "binary" => ContentType::Binary,
        _ => ContentType::Json,
    }
}

/// Rebuild a stored message. `None` means the encryption header is unreadable,
/// in which case the message is skipped rather than delivered as plaintext.
fn relayed_from_row(
    row: &MessageRow,
    sender_device_name: Option<&str>,
    recipient_fingerprint: Option<&str>,
) -> Option<RelayedMessage> {
    let enc: Option<Encryption> = match &row.enc {
        Some(raw) => Some(serde_json::from_str(raw).ok()?),
        None => None,
    };
    Some(RelayedMessage::new(
        row.id.clone(),
        row.msg_id.clone(),
        Some(row.seq),
        MessageOrigin {
            user_id: row.sender_user_id.clone(),
            device_id: row.sender_device_id.clone(),
            device_name: sender_device_name.map(str::to_string),
            connection_id: row.sender_connection_id.clone().unwrap_or_default(),
            fingerprint: row.sender_public_key.as_deref().map(public_key_fingerprint),
            public_key: row.sender_public_key.clone(),
        },
        row.event.clone(),
        row.payload.clone(),
        content_type_of(&row.content_type),
        enc,
        recipient_fingerprint.map(str::to_string),
        row.reply_to.clone(),
        row.created_at,
        row.expires_at,
    ))
}

/// Replays undelivered mailbox rows and returns the highest `seq` considered
/// for this socket. `None` means the initial replay, which starts at zero and
/// includes rows already delivered on a previous socket; `Some(seq)` resumes
/// strictly after the high-water mark of this socket.
async fn replay_mailbox(
    state: &Arc<AppState>,
    device_id: &str,
    tx: &mpsc::Sender<String>,
    after_seq: Option<i64>,
    limit: i64,
    recipient_fingerprint: Option<&str>,
) -> i64 {
    let mut high_water = after_seq.unwrap_or(0);
    let rows = match after_seq {
        Some(after) => store::pending_messages_after(&state.pool, device_id, after, limit).await,
        None => store::pending_messages(&state.pool, device_id, limit).await,
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) => {
            tracing::error!(error = %error, "could not read the device mailbox");
            return high_water;
        }
    };
    if !rows.is_empty() {
        tracing::info!(device_id = %device_id, pending = rows.len(), "replaying the mailbox");
    }
    for row in rows {
        let Some(frame) = relayed_from_row(&row, None, recipient_fingerprint) else {
            tracing::error!(message_id = %row.id, "stored message has an unreadable encryption header");
            high_water = high_water.max(row.seq);
            continue;
        };
        let Ok(text) = encode_frame(&frame) else {
            high_water = high_water.max(row.seq);
            continue;
        };
        if text.len() > state.config.max_frame_bytes {
            tracing::error!(message_id = %row.id, "stored message exceeds the configured frame limit");
            high_water = high_water.max(row.seq);
            continue;
        }
        if tx.try_send(text).is_err() {
            // Not queued, so leave the mark before this row; a later ack may
            // retry it once the writer queue has drained.
            break;
        }
        high_water = high_water.max(row.seq);
        let _ = store::mark_delivered(&state.pool, &row.id).await;
    }
    high_water
}

fn broadcast_presence(
    state: &Arc<AppState>,
    user_id: &str,
    owner_subject: Option<&str>,
    device_id: &str,
    status: PresenceStatus,
) {
    // No owner means no device (a client ticket), and a client connection has no
    // presence to report.
    let Some(owner_subject) = owner_subject else {
        return;
    };
    let frame = PresenceFrame::new(device_id.to_string(), status, now_secs());
    if let Ok(text) = encode_frame(&frame) {
        state
            .registry
            .broadcast_presence(user_id, owner_subject, &text, None);
    }
}

fn send_frame<T: serde::Serialize>(handle: &ConnHandle, frame: &T) {
    if let Ok(text) = encode_frame(frame) {
        let _ = handle.tx.try_send(text);
    }
}

fn send_error(
    handle: &ConnHandle,
    code: ErrorCode,
    message: impl Into<String>,
    msg_id: Option<String>,
) {
    send_frame(handle, &ErrorFrame::new(code, message, msg_id));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    async fn test_state() -> Arc<AppState> {
        let config = crate::config::Config::dev_defaults();
        let pool = db::connect(&config.database_url, 1)
            .await
            .expect("database");
        db::migrate(&pool).await.expect("schema");
        Arc::new(AppState::new(config, pool))
    }

    fn handle(
        connection_id: &str,
        device_id: Option<&str>,
    ) -> (Arc<ConnHandle>, mpsc::Receiver<String>) {
        let (tx, rx) = mpsc::channel(4);
        let handle = Arc::new(ConnHandle::new(
            connection_id.to_string(),
            if device_id.is_some() {
                ConnectionKind::Device
            } else {
                ConnectionKind::Client
            },
            "user_test".to_string(),
            OwnerScope::new("owner_test", crate::owner::OwnerKind::User, false),
            device_id.map(str::to_string),
            None,
            tx,
        ));
        (handle, rx)
    }

    #[tokio::test]
    async fn hello_must_repeat_the_registered_key() {
        use base64::Engine;

        let state = test_state().await;
        let (handle, mut rx) = handle("conn_hello", Some("dev_1"));
        let registered = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let replacement = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        handle.set_registered_public_key(Some(registered.clone()));

        let mut bucket = TokenBucket::new(10, 10);
        let mut ack_bucket = TokenBucket::new(10, 10);
        let mut high_water = 0;
        let hello = |key: &str| {
            serde_json::json!({ "v": 1, "type": "hello", "publicKey": key }).to_string()
        };

        let flow = handle_text(
            &state,
            &handle,
            &mut bucket,
            &mut ack_bucket,
            &mut high_water,
            &hello(&replacement),
        )
        .await;
        assert_eq!(flow, Flow::Halt);
        // `/metrics` reports this as `airport_hello_rejected_total`.
        assert_eq!(state.metrics.hellos_rejected(), 1);
        let frame: serde_json::Value =
            serde_json::from_str(&rx.try_recv().expect("error frame")).expect("json");
        assert_eq!(frame["type"], "error");
        assert_eq!(frame["code"], "forbidden");
        assert_eq!(
            frame["message"],
            "device public key does not match the registered key"
        );

        // The registered key itself is accepted and stays advertised.
        let flow = handle_text(
            &state,
            &handle,
            &mut bucket,
            &mut ack_bucket,
            &mut high_water,
            &hello(&registered),
        )
        .await;
        assert_eq!(flow, Flow::Continue);
        assert_eq!(handle.public_key().as_deref(), Some(registered.as_str()));
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn guard_unregisters_when_the_socket_task_panics() {
        let state = test_state().await;
        let (handle, _rx) = handle("conn_panic", None);
        state.registry.register(handle);

        let guard = UnregisterOnDrop {
            state: Arc::clone(&state),
            connection_id: "conn_panic".to_string(),
            user_id: "user_test".to_string(),
            owner_subject: None,
            device_id: None,
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = guard;
            panic!("injected panic in the socket task");
        }));

        assert!(outcome.is_err(), "the injected panic must unwind");
        assert_eq!(state.registry.connection_count(), 0);
    }

    #[tokio::test]
    async fn guard_does_not_take_a_replaced_device_offline() {
        let state = test_state().await;
        let (old, _old_rx) = handle("conn_old", Some("dev_1"));
        let (new, _new_rx) = handle("conn_new", Some("dev_1"));
        state.registry.register(old);
        assert!(state.registry.register(new).is_some());

        let guard = UnregisterOnDrop {
            state: Arc::clone(&state),
            connection_id: "conn_old".to_string(),
            user_id: "user_test".to_string(),
            owner_subject: Some("owner_test".to_string()),
            device_id: Some("dev_1".to_string()),
        };
        drop(guard);

        assert_eq!(state.registry.connection_count(), 1);
        let active = state
            .registry
            .device("dev_1")
            .expect("the replacement connection stays online");
        assert_eq!(active.connection_id, "conn_new");
    }
}
