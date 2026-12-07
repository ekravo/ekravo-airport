//! Robustness coverage that needs more than one server instance: a restart on
//! the same SQLite file, and a peer that sends a frame the protocol must reject
//! without dropping the connection.
//!
//! The harness is deliberately self-contained (copied from `integration.rs`)
//! because integration test files are separate crates and cannot share helpers.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use airport_server::config::Config;
use airport_server::db;
use airport_server::routes;
use airport_server::state::AppState;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "correct horse battery staple";

/// The X25519/HKDF/AES-GCM algorithm identifier every `enc` header must carry.
const E2EE_ALG: &str = "x25519-hkdf-sha256-aes-256-gcm";

/// A throwaway SQLite file. Unlike the in-memory databases the integration
/// suite uses, a restart test needs the rows to survive the first server.
struct TempDatabase {
    directory: PathBuf,
    url: String,
}

impl TempDatabase {
    fn new() -> Self {
        // A clock-derived suffix is not unique: two tests that start in the same
        // tick pick the same directory and see each other's rows. A
        // process-local counter cannot collide.
        static NEXT_DATABASE: AtomicU64 = AtomicU64::new(0);
        let unique = NEXT_DATABASE.fetch_add(1, Ordering::Relaxed);
        let directory =
            std::env::temp_dir().join(format!("airport-restart-{}-{unique}", std::process::id()));
        fs::create_dir_all(&directory).expect("temp directory");
        let path = directory.join("airport.db");
        let url = format!("sqlite://{}", path.to_string_lossy().replace('\\', "/"));
        Self { directory, url }
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

struct TestServer {
    http: String,
    ws: String,
    state: Arc<AppState>,
    task: JoinHandle<()>,
}

impl TestServer {
    /// Stop the listener, ask every live socket to close, and shut the pool.
    ///
    /// `pool.close()` returns only once every connection has been handed back,
    /// so after this call the old server can no longer write to the file and the
    /// next server starts from a settled database.
    async fn shutdown(self) {
        let TestServer { state, task, .. } = self;
        task.abort();
        let _ = task.await;
        state.begin_shutdown();
        state.pool.close().await;
        drop(state);
    }
}

async fn spawn_with(config: Config) -> TestServer {
    let pool = db::connect(&config.database_url, 1)
        .await
        .expect("database");
    db::migrate(&pool).await.expect("schema");
    let state = Arc::new(AppState::new(config, pool));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("address");
    let app =
        routes::build_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    TestServer {
        http: format!("http://{addr}"),
        ws: format!("ws://{addr}"),
        state,
        task,
    }
}

async fn spawn() -> TestServer {
    spawn_with(Config::dev_defaults()).await
}

/// A server configured to use one file-backed database.
async fn spawn_on(database: &TempDatabase) -> TestServer {
    let mut config = Config::dev_defaults();
    config.database_url = database.url.clone();
    spawn_with(config).await
}

async fn post(server: &TestServer, path: &str, body: Value, token: Option<&str>) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("{}{path}", server.http))
        .json(&body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("request");
    decode(response).await
}

async fn decode(response: reqwest::Response) -> (u16, Value) {
    let status = response.status().as_u16();
    let text = response.text().await.expect("body");
    let value = if text.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("non-JSON response: {text}"))
    };
    (status, value)
}

/// Register, then sign in. `register` answers the same generic `202 Accepted`
/// for a new and for an already-registered address, so the session comes from
/// `login`.
async fn register(server: &TestServer, email: &str) -> (String, String) {
    let (status, body) = post(
        server,
        "/api/v1/auth/register",
        json!({ "email": email, "password": PASSWORD, "displayName": "Test User" }),
        None,
    )
    .await;
    assert_eq!(status, 202, "registration failed: {body}");
    let (status, session) = post(
        server,
        "/api/v1/auth/login",
        json!({ "email": email, "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 200, "sign-in after registration failed: {session}");
    (
        session["accessToken"]
            .as_str()
            .expect("access token")
            .to_string(),
        session["user"]["id"].as_str().expect("user id").to_string(),
    )
}

async fn pair_device(server: &TestServer, token: &str, name: &str) -> (String, String) {
    let (status, body) = post(
        server,
        "/api/v1/devices/pairing",
        json!({ "name": name }),
        Some(token),
    )
    .await;
    assert_eq!(status, 201, "pairing code failed: {body}");
    let code = body["code"].as_str().expect("code");

    let (status, body) = post(
        server,
        "/api/v1/devices/pair",
        json!({ "code": code, "name": name, "platform": "test" }),
        None,
    )
    .await;
    assert_eq!(status, 201, "pairing failed: {body}");
    (
        body["device"]["id"]
            .as_str()
            .expect("device id")
            .to_string(),
        body["credential"].as_str().expect("credential").to_string(),
    )
}

async fn ticket(server: &TestServer, token: &str, kind: &str) -> String {
    let (status, body) = post(
        server,
        "/api/v1/tickets",
        json!({ "kind": kind }),
        Some(token),
    )
    .await;
    assert_eq!(status, 201, "ticket failed: {body}");
    body["ticket"].as_str().expect("ticket").to_string()
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(server: &TestServer, ticket: &str) -> Ws {
    let url = format!("{}/v1/connect?ticket={ticket}", server.ws);
    let (socket, response) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("websocket connect");
    assert_eq!(response.status().as_u16(), 101);
    socket
}

async fn read_frame(socket: &mut Ws) -> Value {
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("timed out waiting for a frame")
        .expect("socket closed")
        .expect("socket error");
    match message {
        Message::Text(text) => serde_json::from_str(&text).expect("JSON frame"),
        other => panic!("expected a text frame, got {other:?}"),
    }
}

async fn read_type(socket: &mut Ws, kind: &str) -> Value {
    loop {
        let frame = read_frame(socket).await;
        if frame["type"] == kind {
            return frame;
        }
    }
}

async fn send_frame(socket: &mut Ws, frame: Value) {
    socket
        .send(Message::Text(
            serde_json::to_string(&frame).expect("frame serializes"),
        ))
        .await
        .expect("frame send");
}

fn message(device_id: &str, msg_id: &str, event: &str, payload: &str) -> Value {
    json!({
        "v": 1,
        "type": "msg",
        "msgId": msg_id,
        "to": { "kind": "device", "id": device_id },
        "event": event,
        "payload": payload,
    })
}

/// An `enc` header with `contentType: binary`, so only the field under test can
/// fail validation.
fn encrypted_message(
    device_id: &str,
    msg_id: &str,
    epk: &str,
    nonce: &str,
    payload: &str,
) -> Value {
    json!({
        "v": 1,
        "type": "msg",
        "msgId": msg_id,
        "to": { "kind": "device", "id": device_id },
        "event": "chat.send",
        "contentType": "binary",
        "payload": payload,
        "enc": {
            "alg": E2EE_ALG,
            "epk": epk,
            "nonce": nonce,
            "plainType": "json",
        },
    })
}

// --- Tests ------------------------------------------------------------------

/// A restart must not lose the mailbox: rows that were queued but never
/// acknowledged are replayed from the same SQLite file, and rows the device
/// acknowledged stay acknowledged.
#[tokio::test]
async fn restart_replays_queued_messages_from_the_same_sqlite_file() {
    let database = TempDatabase::new();
    let server = spawn_on(&database).await;
    let (access, _) = register(&server, "restart@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Desktop").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    assert_eq!(
        read_type(&mut device, "welcome").await["deviceId"],
        device_id
    );

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    // Two messages reach the live device. The receipt is only sent after the
    // mailbox row is committed, so it is the point at which the file is known
    // to hold the message.
    send_frame(
        &mut client,
        message(&device_id, "keep-1", "chat.send", r#"{"text":"ack me"}"#),
    )
    .await;
    let receipt = read_type(&mut client, "ack").await;
    assert_eq!(receipt["msgId"], "keep-1");
    assert_eq!(receipt["status"], "delivered");
    let first = read_type(&mut device, "msg").await;
    assert_eq!(first["msgId"], "keep-1");

    send_frame(
        &mut client,
        message(&device_id, "keep-2", "chat.send", r#"{"text":"replay me"}"#),
    )
    .await;
    let receipt = read_type(&mut client, "ack").await;
    assert_eq!(receipt["msgId"], "keep-2");
    assert_eq!(receipt["status"], "delivered");
    let second = read_type(&mut device, "msg").await;
    assert_eq!(second["msgId"], "keep-2");

    // Acknowledge only the first. The `delivered` frame is emitted after the
    // acknowledgement UPDATE commits, so waiting for it makes the persisted
    // state deterministic before the restart.
    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "keep-1", "seq": first["seq"] }),
    )
    .await;
    let confirmed = read_type(&mut client, "delivered").await;
    assert_eq!(confirmed["msgId"], "keep-1");

    drop(device);
    drop(client);
    server.shutdown().await;

    // A second process on the same file: same database, new in-memory state.
    let server = spawn_on(&database).await;
    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    assert_eq!(
        read_type(&mut device, "welcome").await["deviceId"],
        device_id
    );

    // Replay happens while the connection is set up, before the socket loop
    // starts, so the pending row is already queued behind `welcome`.
    let replayed = read_type(&mut device, "msg").await;
    assert_eq!(replayed["msgId"], "keep-2");
    assert_eq!(replayed["payload"], r#"{"text":"replay me"}"#);

    assert!(
        tokio::time::timeout(Duration::from_millis(600), device.next())
            .await
            .is_err(),
        "an acknowledged message must not be replayed after a restart"
    );

    server.shutdown().await;
}

/// A bad `enc` header is a malformed frame, not a fatal error: the sender is
/// told which field was wrong and the connection keeps working.
#[tokio::test]
async fn a_malformed_enc_header_is_rejected_with_invalid_frame() {
    let server = spawn().await;
    let (access, _) = register(&server, "malformed@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Phone").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let standard = base64::engine::general_purpose::STANDARD;
    let good_epk = standard.encode([5u8; 32]);
    let good_nonce = standard.encode([7u8; 12]);
    let good_payload = standard.encode([0u8; 32]);

    // Each case breaks exactly one field, so the error cannot be attributed to
    // anything but the field named in it.
    let cases = [
        (
            "bad-epk",
            "AAAA".to_string(),
            good_nonce.clone(),
            good_payload.clone(),
            "epk",
        ),
        (
            "bad-nonce",
            good_epk.clone(),
            standard.encode([7u8; 8]),
            good_payload.clone(),
            "nonce",
        ),
        (
            "bad-payload",
            good_epk,
            good_nonce,
            "not base64!".to_string(),
            "payload",
        ),
    ];

    for (msg_id, epk, nonce, payload, field) in cases {
        send_frame(
            &mut device,
            encrypted_message(&device_id, msg_id, &epk, &nonce, &payload),
        )
        .await;

        let error = read_type(&mut device, "error").await;
        assert_eq!(error["code"], "invalid_frame", "case {msg_id}: {error}");
        assert_eq!(error["fatal"], false, "case {msg_id}: {error}");
        let text = error["message"].as_str().expect("message");
        assert!(
            text.contains(field),
            "case {msg_id}: the error must name the bad field, got {text}"
        );
        // Nothing peer-supplied is echoed back in the message.
        assert!(!text.contains("not base64!"), "case {msg_id}: {text}");
    }

    // The socket is still usable: a rejected frame is not a disconnect.
    send_frame(&mut device, json!({ "v": 1, "type": "ping" })).await;
    assert_eq!(read_type(&mut device, "pong").await["type"], "pong");

    server.shutdown().await;
}
