//! End-to-end tests: a real TCP listener, the real router, real SQLite, and real
//! WebSocket clients. Nothing is mocked, so a test passing here exercises the
//! same path a deployment does.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use airport_server::auth::sha256_hex;
use airport_server::config::Config;
use airport_server::db;
use airport_server::routes;
use airport_server::state::AppState;
use airport_server::store::{self, GrantRow, NewMessage, MAX_LIVE_REFRESH_TOKENS};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

const PASSWORD: &str = "correct horse battery staple";

struct TestServer {
    http: String,
    ws: String,
    state: Arc<AppState>,
}

async fn spawn_with(mut config: Config) -> TestServer {
    // The harness runs with an operator capability. Registration helpers that
    // assign an owner identity present it, mirroring a deployment where the
    // Website account is provisioned by the operator rather than by an
    // unauthenticated caller.
    config.service_admin_token = Some(ADMIN_TOKEN.to_string());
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
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    TestServer {
        http: format!("http://{addr}"),
        ws: format!("ws://{addr}"),
        state,
    }
}

async fn spawn() -> TestServer {
    spawn_with(Config::dev_defaults()).await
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

async fn get(server: &TestServer, path: &str, token: Option<&str>) -> (u16, Value) {
    let mut request = reqwest::Client::new().get(format!("{}{path}", server.http));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.expect("request");
    decode(response).await
}

async fn delete(server: &TestServer, path: &str, token: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .delete(format!("{}{path}", server.http))
        .bearer_auth(token)
        .send()
        .await
        .expect("request");
    decode(response).await
}

/// A POST carrying explicit headers, for the proxy and rate-limit cases.
async fn post_with_headers(
    server: &TestServer,
    path: &str,
    body: Value,
    headers: &[(&str, &str)],
) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("{}{path}", server.http))
        .json(&body);
    for (name, value) in headers {
        request = request.header(*name, *value);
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

/// Sign in after a registration and return the session credentials.
async fn sign_in(server: &TestServer, email: &str) -> (String, String) {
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

/// Register, then sign in. `register` deliberately answers the same generic
/// `202 Accepted` whether or not the address was free, so the session has to
/// come from `login`.
///
/// This helper registers as the operator into the shared `legacy-service`
/// scope, which keeps the pre-A-04 deployment model under test: one Website
/// service account owns every device. Tests that need a real owner boundary use
/// [`register_owned`], and tests that need a plain self-registration use
/// [`register_self`].
async fn register(server: &TestServer, email: &str) -> (String, String) {
    let (status, body) = post_with_headers(
        server,
        "/api/v1/auth/register",
        json!({
            "email": email,
            "password": PASSWORD,
            "displayName": "Test User",
            "ownerSubject": "legacy-service",
            "ownerKind": "service",
        }),
        &[("x-airport-admin-capability", ADMIN_TOKEN)],
    )
    .await;
    assert_eq!(status, 202, "registration failed: {body}");
    assert_eq!(body["status"], "accepted", "generic body: {body}");
    sign_in(server, email).await
}

/// Plain self-registration: no operator capability and no owner claim, so the
/// account is bound to its own user id and gets its own owner scope.
async fn register_self(server: &TestServer, email: &str) -> (String, String) {
    let (status, body) = post(
        server,
        "/api/v1/auth/register",
        json!({ "email": email, "password": PASSWORD, "displayName": "Self" }),
        None,
    )
    .await;
    assert_eq!(status, 202, "registration failed: {body}");
    sign_in(server, email).await
}

async fn pair_device(server: &TestServer, token: &str, name: &str) -> (String, String) {
    pair_device_with_key(server, token, name, None).await
}

/// Pair a device that also registers its long-term public key, so the server can
/// bind every later `hello` to that key.
async fn pair_device_with_key(
    server: &TestServer,
    token: &str,
    name: &str,
    public_key: Option<&str>,
) -> (String, String) {
    let (status, body) = post(
        server,
        "/api/v1/devices/pairing",
        json!({ "name": name }),
        Some(token),
    )
    .await;
    assert_eq!(status, 201, "pairing code failed: {body}");
    let code = body["code"].as_str().expect("code");

    let mut request = json!({ "code": code, "name": name, "platform": "test" });
    if let Some(key) = public_key {
        request["publicKey"] = json!(key);
    }
    let (status, body) = post(server, "/api/v1/devices/pair", request, None).await;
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

/// The status the server answers a WebSocket handshake with, without needing
/// the upgrade to succeed.
async fn connect_status(server: &TestServer, ticket: &str) -> u16 {
    let url = format!("{}/v1/connect?ticket={ticket}", server.ws);
    match tokio_tungstenite::connect_async(&url).await {
        Ok((_, response)) => response.status().as_u16(),
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => response.status().as_u16(),
        Err(error) => panic!("unexpected WebSocket error: {error}"),
    }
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

// --- Tests ------------------------------------------------------------------

#[tokio::test]
async fn health_version_and_readiness_are_public() {
    let server = spawn().await;

    let (status, body) = get(&server, "/healthz", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["status"], "ok");

    let (status, body) = get(&server, "/readyz", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["status"], "ready");

    let (status, body) = get(&server, "/version", None).await;
    assert_eq!(status, 200);
    assert_eq!(body["protocolVersion"], 1);

    let (status, body) = get(&server, "/nope", None).await;
    assert_eq!(status, 404);
    assert_eq!(body["error"]["code"], "not_found");
}

#[tokio::test]
async fn auth_requires_credentials_and_refresh_tokens_rotate() {
    let server = spawn().await;
    let (access, user_id) = register(&server, "alice@example.com").await;

    let (status, body) = get(&server, "/api/v1/me", Some(&access)).await;
    assert_eq!(status, 200);
    assert_eq!(body["user"]["id"], user_id);

    let (status, _) = get(&server, "/api/v1/me", None).await;
    assert_eq!(status, 401);

    let (status, _) = post(
        &server,
        "/api/v1/auth/login",
        json!({ "email": "alice@example.com", "password": "wrong password" }),
        None,
    )
    .await;
    assert_eq!(status, 401);

    // A duplicate registration is indistinguishable from a fresh one.
    let (status, body) = post(
        &server,
        "/api/v1/auth/register",
        json!({ "email": "alice@example.com", "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 202);
    assert_eq!(body["status"], "accepted");
    assert!(
        body.get("accessToken").is_none(),
        "register must not hand out a session: {body}"
    );

    let (status, login) = post(
        &server,
        "/api/v1/auth/login",
        json!({ "email": "alice@example.com", "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 200);
    let refresh = login["refreshToken"].as_str().expect("refresh token");

    let (status, rotated) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": refresh }),
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_ne!(rotated["refreshToken"], refresh);

    // Reusing the old token is treated as theft: it fails and revokes the family.
    let (status, _) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": refresh }),
        None,
    )
    .await;
    assert_eq!(status, 401);

    let (status, _) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": rotated["refreshToken"] }),
        None,
    )
    .await;
    assert_eq!(status, 401, "the rotated token must also be revoked");
}

#[tokio::test]
async fn logout_invalidates_every_access_token_for_that_account() {
    let server = spawn().await;
    let (access, refresh) = register_session(&server, "leaver@example.com").await;
    let (bystander, _) = register(&server, "bystander@example.com").await;

    assert_eq!(get(&server, "/api/v1/me", Some(&access)).await.0, 200);

    let (status, _) = post(
        &server,
        "/api/v1/auth/logout",
        json!({ "refreshToken": refresh }),
        None,
    )
    .await;
    assert_eq!(status, 204);

    // Signing out on a shared machine must cut access off immediately, not when
    // the access token happens to expire.
    let (status, body) = get(&server, "/api/v1/me", Some(&access)).await;
    assert_eq!(
        status, 401,
        "the access token must die with the session: {body}"
    );

    // The epoch is per account, so nobody else is signed out.
    assert_eq!(
        get(&server, "/api/v1/me", Some(&bystander)).await.0,
        200,
        "another account's token must keep working"
    );

    // The revoked refresh token is dead too.
    let (status, _) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": refresh }),
        None,
    )
    .await;
    assert_eq!(status, 401);

    // A fresh login reads the bumped epoch, so logout is not a lockout.
    let (status, login) = post(
        &server,
        "/api/v1/auth/login",
        json!({ "email": "leaver@example.com", "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 200, "signing in again must work: {login}");
    let fresh = login["accessToken"].as_str().expect("access token");
    assert_eq!(get(&server, "/api/v1/me", Some(fresh)).await.0, 200);

    // A second logout, this time of an already-revoked session, is a no-op.
    let (status, _) = post(
        &server,
        "/api/v1/auth/logout",
        json!({ "refreshToken": refresh }),
        None,
    )
    .await;
    assert_eq!(status, 204);
}

#[tokio::test]
async fn pairing_codes_are_single_use_and_credentials_rotate() {
    let server = spawn().await;
    let (access, _) = register(&server, "owner@example.com").await;

    let (status, body) = post(
        &server,
        "/api/v1/devices/pairing",
        json!({ "name": "Laptop" }),
        Some(&access),
    )
    .await;
    assert_eq!(status, 201);
    let code = body["code"].as_str().expect("code").to_string();

    let (status, paired) = post(
        &server,
        "/api/v1/devices/pair",
        json!({ "code": code, "name": "Laptop", "platform": "linux" }),
        None,
    )
    .await;
    assert_eq!(status, 201);
    let device_id = paired["device"]["id"].as_str().expect("device id");
    let credential = paired["credential"].as_str().expect("credential");

    // The code cannot be used again.
    let (status, _) = post(
        &server,
        "/api/v1/devices/pair",
        json!({ "code": code, "name": "Laptop" }),
        None,
    )
    .await;
    assert_eq!(status, 400);

    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(credential),
    )
    .await;
    assert_eq!(status, 201);

    let (status, rotated) = post(
        &server,
        &format!("/api/v1/devices/{device_id}/rotate"),
        json!({}),
        Some(&access),
    )
    .await;
    assert_eq!(status, 200);
    let new_credential = rotated["credential"].as_str().expect("new credential");

    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(credential),
    )
    .await;
    assert_eq!(status, 401, "the old credential must stop working");

    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(new_credential),
    )
    .await;
    assert_eq!(status, 201);

    let (status, body) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("devices").len(), 1);
}

#[tokio::test]
async fn relay_delivers_and_reports_acknowledgement() {
    let server = spawn().await;
    let (access, _) = register(&server, "relay@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Desktop").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    let welcome = read_type(&mut device, "welcome").await;
    assert_eq!(welcome["role"], "device");
    assert_eq!(welcome["deviceId"], device_id);

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    assert_eq!(read_type(&mut client, "welcome").await["role"], "client");

    // The client advertises its long-term key so the device can encrypt a reply.
    let client_key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    send_frame(
        &mut client,
        json!({ "v": 1, "type": "hello", "publicKey": client_key }),
    )
    .await;

    send_frame(
        &mut client,
        message(&device_id, "m-1", "chat.send", r#"{"text":"hello"}"#),
    )
    .await;

    let receipt = read_type(&mut client, "ack").await;
    assert_eq!(receipt["msgId"], "m-1");
    assert_eq!(receipt["status"], "delivered");

    let delivered = read_type(&mut device, "msg").await;
    assert_eq!(delivered["msgId"], "m-1");
    assert_eq!(delivered["event"], "chat.send");
    assert_eq!(delivered["payload"], r#"{"text":"hello"}"#);
    assert_eq!(delivered["from"]["publicKey"], client_key);
    assert!(delivered["from"]["connectionId"]
        .as_str()
        .map(|value| value.starts_with("conn_"))
        .unwrap_or(false));
    assert!(delivered["seq"].as_i64().unwrap() >= 1);

    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "m-1", "seq": delivered["seq"] }),
    )
    .await;

    let confirmed = read_type(&mut client, "delivered").await;
    assert_eq!(confirmed["msgId"], "m-1");
}

#[tokio::test]
async fn offline_messages_queue_and_replay_once_on_reconnect() {
    let server = spawn().await;
    let (access, _) = register(&server, "offline@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Laptop").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    send_frame(
        &mut client,
        message(&device_id, "queued-1", "chat.send", r#"{"text":"later"}"#),
    )
    .await;
    let receipt = read_type(&mut client, "ack").await;
    assert_eq!(receipt["status"], "queued");
    assert_eq!(receipt["queued"], true);

    // The device was never online, so the message waited in the mailbox.
    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    let replayed = read_type(&mut device, "msg").await;
    assert_eq!(replayed["msgId"], "queued-1");
    assert_eq!(replayed["payload"], r#"{"text":"later"}"#);

    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "queued-1" }),
    )
    .await;
    assert_eq!(
        read_type(&mut client, "delivered").await["msgId"],
        "queued-1"
    );

    // Drop the device socket (a network interruption) and reconnect. An
    // acknowledged message must not be replayed.
    drop(device);
    let second_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &second_ticket).await;
    read_type(&mut device, "welcome").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(600), device.next())
            .await
            .is_err(),
        "an acknowledged message must not be replayed"
    );
}

#[tokio::test]
async fn duplicate_msg_ids_are_stored_and_delivered_once() {
    let server = spawn().await;
    let (access, _) = register(&server, "dupe@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Desktop").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    let frame = message(&device_id, "same-id", "chat.send", r#"{"n":1}"#);
    send_frame(&mut client, frame.clone()).await;
    let first = read_type(&mut client, "ack").await;
    send_frame(&mut client, frame).await;
    let second = read_type(&mut client, "ack").await;

    assert_eq!(first["status"], "queued");
    assert_eq!(second["status"], "duplicate");
    assert_eq!(first["seq"], second["seq"]);

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    assert_eq!(read_type(&mut device, "msg").await["msgId"], "same-id");
    assert!(
        tokio::time::timeout(Duration::from_millis(600), device.next())
            .await
            .is_err(),
        "a duplicate must not produce a second delivery"
    );
}

#[tokio::test]
async fn the_same_msg_id_queues_for_a_second_device() {
    let server = spawn().await;
    let (access, _) = register(&server, "fanout@example.com").await;
    let (first_device, _) = pair_device(&server, &access, "First").await;
    let (second_device, second_credential) = pair_device(&server, &access, "Second").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    send_frame(
        &mut client,
        message(&first_device, "shared-id", "chat.send", r#"{"n":1}"#),
    )
    .await;
    let first = read_type(&mut client, "ack").await;
    send_frame(
        &mut client,
        message(&second_device, "shared-id", "chat.send", r#"{"n":2}"#),
    )
    .await;
    let second = read_type(&mut client, "ack").await;

    // The idempotency key includes the recipient, so reusing one msgId for a
    // second device queues instead of answering with the first device's row.
    assert_eq!(first["status"], "queued", "first: {first}");
    assert_eq!(
        second["status"], "queued",
        "a reused msgId must queue for a second device: {second}"
    );
    assert_eq!(first["seq"], 1);
    assert_eq!(second["seq"], 1, "each device has its own sequence counter");
    assert_ne!(
        first["deliveryId"], second["deliveryId"],
        "the receipt must describe the row that was actually queued"
    );

    let device_ticket = ticket(&server, &second_credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    let delivered = read_type(&mut device, "msg").await;
    assert_eq!(delivered["msgId"], "shared-id");
    assert_eq!(delivered["payload"], r#"{"n":2}"#);
    assert_eq!(delivered["deliveryId"], second["deliveryId"]);
}

#[tokio::test]
async fn grants_bound_cross_account_access() {
    let server = spawn().await;
    let (owner, _) = register(&server, "device-owner@example.com").await;
    let (guest, _) = register(&server, "guest@example.com").await;
    let (device_id, _credential) = pair_device(&server, &owner, "Workstation").await;

    let guest_ticket = ticket(&server, &guest, "client").await;
    let mut guest_socket = connect(&server, &guest_ticket).await;
    read_type(&mut guest_socket, "welcome").await;

    send_frame(
        &mut guest_socket,
        message(&device_id, "denied-1", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    let denied = read_type(&mut guest_socket, "error").await;
    assert_eq!(denied["code"], "forbidden");

    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "guest@example.com",
            "label": "chat only",
            "allowedEvents": ["chat.*"]
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{grant}");
    let grant_id = grant["id"].as_str().expect("grant id");
    assert!(grant["expiresAt"].is_null(), "{grant}");
    assert!(grant["workload"].is_null(), "{grant}");
    assert!(grant["audience"].is_null(), "{grant}");

    let (status, listed) = get(&server, "/api/v1/grants", Some(&owner)).await;
    assert_eq!(status, 200);
    assert!(listed["owned"][0]["expiresAt"].is_null(), "{listed}");
    assert!(listed["owned"][0]["workload"].is_null(), "{listed}");
    assert!(listed["owned"][0]["audience"].is_null(), "{listed}");

    send_frame(
        &mut guest_socket,
        message(&device_id, "allowed-1", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    let receipt = read_type(&mut guest_socket, "ack").await;
    assert_eq!(receipt["status"], "queued");

    send_frame(
        &mut guest_socket,
        message(&device_id, "denied-2", "shell.exec", r#"{"cmd":"rm"}"#),
    )
    .await;
    let denied = read_type(&mut guest_socket, "error").await;
    assert_eq!(denied["code"], "forbidden");

    let (status, body) = get(&server, "/api/v1/devices/shared", Some(&guest)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("shared").len(), 1);

    let (status, _) = delete(&server, &format!("/api/v1/grants/{grant_id}"), &owner).await;
    assert_eq!(status, 204);

    send_frame(
        &mut guest_socket,
        message(&device_id, "denied-3", "chat.send", r#"{"text":"again"}"#),
    )
    .await;
    assert_eq!(
        read_type(&mut guest_socket, "error").await["code"],
        "forbidden"
    );
}

/// A device replying to a live connection of another account must be bound by
/// the same event allowlist as a mailbox delivery. Before this check the server
/// only verified that *a* grant existed, so a guest shared `chat.*` could still
/// receive `shell.exec` replies.
#[tokio::test]
async fn grant_events_bound_device_replies() {
    let server = spawn().await;
    let (owner, _) = register(&server, "reply-owner@example.com").await;
    let (guest, _) = register(&server, "reply-guest@example.com").await;
    let (device_id, credential) = pair_device(&server, &owner, "Replier").await;

    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "reply-guest@example.com",
            "label": "chat only",
            "allowedEvents": ["chat.*"]
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{grant}");

    let guest_ticket = ticket(&server, &guest, "client").await;
    let mut guest_socket = connect(&server, &guest_ticket).await;
    let guest_welcome = read_type(&mut guest_socket, "welcome").await;
    let guest_connection = guest_welcome["connectionId"]
        .as_str()
        .expect("connection id")
        .to_string();

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let reply = |msg_id: &str, event: &str| {
        json!({
            "v": 1,
            "type": "msg",
            "msgId": msg_id,
            "to": { "kind": "connection", "id": guest_connection },
            "event": event,
            "payload": r#"{"text":"hi"}"#,
        })
    };

    send_frame(&mut device, reply("reply-denied", "shell.exec")).await;
    let denied = read_type(&mut device, "error").await;
    assert_eq!(denied["code"], "forbidden", "{denied}");
    assert_eq!(denied["msgId"], "reply-denied");

    send_frame(&mut device, reply("reply-allowed", "chat.delta")).await;
    let delivered = read_type(&mut guest_socket, "msg").await;
    assert_eq!(delivered["msgId"], "reply-allowed");
    assert_eq!(delivered["event"], "chat.delta");
    assert_eq!(delivered["payload"], r#"{"text":"hi"}"#);
}

/// A `hello` may repeat the key the device registered when it was paired, but a
/// different key would let whoever holds a ticket receive the device's replies.
#[tokio::test]
async fn hello_with_a_different_public_key_is_rejected() {
    let server = spawn().await;
    let (access, _) = register(&server, "hello-key@example.com").await;
    let registered = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (device_id, credential) =
        pair_device_with_key(&server, &access, "Bound", Some(&registered)).await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    // Repeating the registered key is the normal case and is accepted.
    send_frame(
        &mut device,
        json!({ "v": 1, "type": "hello", "publicKey": registered }),
    )
    .await;

    let replacement = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    send_frame(
        &mut device,
        json!({ "v": 1, "type": "hello", "publicKey": replacement }),
    )
    .await;
    let error = read_type(&mut device, "error").await;
    assert_eq!(error["code"], "forbidden", "{error}");
    assert_eq!(
        error["message"],
        "device public key does not match the registered key"
    );

    // The connection halts instead of continuing with a substituted key.
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match device.next().await {
                Some(Ok(Message::Close(_))) | None => return true,
                Some(Ok(_)) => continue,
                Some(Err(_)) => return false,
            }
        }
    })
    .await
    .expect("timed out waiting for the connection to close");
    assert!(closed, "the socket must close after a key mismatch");

    // The peer observes `Close` before `run_socket` returns and
    // `UnregisterOnDrop` removes the registry entry, so poll instead of
    // asserting once: a single check races the cleanup on a loaded machine.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.state.registry.device(&device_id).is_some() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the rejected socket must not stay registered"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn websocket_origin_allowlist_is_enforced_before_the_ticket_is_spent() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let mut config = Config::dev_defaults();
    config.trusted_origins = vec!["https://app.example.com".to_string()];
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "origin@example.com").await;

    let ticket = ticket(&server, &access, "client").await;
    let url = format!("{}/v1/connect?ticket={ticket}", server.ws);
    let mut request = url.into_client_request().expect("request");
    request
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    assert!(
        tokio_tungstenite::connect_async(request).await.is_err(),
        "an unlisted browser origin must be refused"
    );

    // The rejected attempt did not consume the ticket, so a non-browser client
    // (no Origin header) can still use it.
    let mut socket = connect(&server, &ticket).await;
    assert_eq!(read_type(&mut socket, "welcome").await["role"], "client");
}

#[tokio::test]
async fn revoked_devices_are_disconnected_and_cannot_reconnect() {
    let server = spawn().await;
    let (access, _) = register(&server, "revoke@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Old Laptop").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let (status, _) = delete(&server, &format!("/api/v1/devices/{device_id}"), &access).await;
    assert_eq!(status, 204);

    let notice = read_type(&mut device, "revoked").await;
    assert_eq!(notice["reason"], "device was revoked");

    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&credential),
    )
    .await;
    assert_eq!(status, 401);

    let (status, body) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("devices").len(), 0);
}

#[tokio::test]
async fn tickets_are_single_use() {
    let server = spawn().await;
    let (access, _) = register(&server, "tickets@example.com").await;
    let client_ticket = ticket(&server, &access, "client").await;

    let mut socket = connect(&server, &client_ticket).await;
    read_type(&mut socket, "welcome").await;
    drop(socket);

    let url = format!("{}/v1/connect?ticket={client_ticket}", server.ws);
    assert!(
        tokio_tungstenite::connect_async(&url).await.is_err(),
        "a consumed ticket must not be accepted twice"
    );
}

#[tokio::test]
async fn oversized_payloads_and_rate_limits_are_reported() {
    let mut config = Config::dev_defaults();
    config.max_payload_bytes = 1024;
    config.messages_per_second = 1;
    config.message_burst = 1;
    let server = spawn_with(config).await;

    let (access, _) = register(&server, "limits@example.com").await;
    let (device_id, _credential) = pair_device(&server, &access, "Desktop").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    let huge = "x".repeat(2048);
    send_frame(
        &mut client,
        message(&device_id, "too-big", "chat.send", &huge),
    )
    .await;
    let error = read_type(&mut client, "error").await;
    assert_eq!(error["code"], "payload_too_large", "{error}");

    // The first of these consumes the single token; a later one is throttled.
    for index in 0..4 {
        send_frame(
            &mut client,
            message(
                &device_id,
                &format!("rate-{index}"),
                "chat.send",
                r#"{"text":"x"}"#,
            ),
        )
        .await;
    }
    let mut saw_rate_limit = false;
    for _ in 0..10 {
        let frame = read_frame(&mut client).await;
        if frame["type"] == "error" && frame["code"] == "rate_limited" {
            saw_rate_limit = true;
            break;
        }
    }
    assert!(saw_rate_limit, "the connection must report a rate limit");
}

#[tokio::test]
async fn expired_tokens_codes_and_missing_tickets_are_rejected() {
    let server = spawn().await;
    let (_access, user_id) = register(&server, "expiry@example.com").await;
    let now = airport_server::util::now_secs();

    // A correctly signed access token whose exp is in the past must fail.
    let secret = Config::dev_defaults().jwt_secret;
    let claims = json!({
        "sub": user_id,
        "exp": now - 10,
        "iat": now - 100,
        "jti": "test",
        "iss": "ekravo-airport",
        "typ": "access"
    });
    let expired = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
    )
    .expect("token");
    let (status, _) = get(&server, "/api/v1/me", Some(&expired)).await;
    assert_eq!(status, 401);

    // An expired pairing code cannot be exchanged.
    let code = "airport_pair_expired-smoke";
    airport_server::store::create_pairing_code(
        &server.state.pool,
        &airport_server::auth::sha256_hex(code),
        &user_id,
        "Old device",
        now - 5,
    )
    .await
    .expect("expired code");
    let (status, _) = post(
        &server,
        "/api/v1/devices/pair",
        json!({ "code": code, "name": "Old device" }),
        None,
    )
    .await;
    assert_eq!(status, 400);

    // An expired refresh token cannot be rotated.
    let refresh = "expired-refresh-token-value";
    airport_server::store::insert_refresh_token(
        &server.state.pool,
        "rt_expired",
        &user_id,
        &airport_server::auth::sha256_hex(refresh),
        now - 60,
    )
    .await
    .expect("expired refresh");
    let (status, _) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": refresh }),
        None,
    )
    .await;
    assert_eq!(status, 401);

    // The socket endpoint requires a ticket.
    assert!(
        tokio_tungstenite::connect_async(format!("{}/v1/connect", server.ws))
            .await
            .is_err(),
        "a ticketless upgrade must be refused"
    );
}

#[tokio::test]
async fn encrypted_payloads_pass_through_untouched() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    let server = spawn().await;
    let (access, _) = register(&server, "crypto@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Secure Desktop").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    let ciphertext = B64.encode([7u8; 48]);
    let epk = B64.encode([3u8; 32]);
    let nonce = B64.encode([1u8; 12]);
    send_frame(
        &mut client,
        json!({
            "v": 1,
            "type": "msg",
            "msgId": "enc-1",
            "to": { "kind": "device", "id": device_id },
            "event": "vault.get",
            "payload": ciphertext,
            "contentType": "binary",
            "enc": { "alg": "x25519-hkdf-sha256-aes-256-gcm", "epk": epk, "nonce": nonce },
        }),
    )
    .await;

    let delivered = read_type(&mut device, "msg").await;
    assert_eq!(delivered["payload"], ciphertext);
    assert_eq!(delivered["enc"]["epk"], epk);
    assert_eq!(delivered["enc"]["nonce"], nonce);
    assert_eq!(delivered["contentType"], "binary");
}

#[tokio::test]
async fn envelopes_carry_both_key_fingerprints() {
    use airport_server::crypto::public_key_fingerprint;

    let server = spawn().await;
    let (access, _) = register(&server, "fingerprint@example.com").await;
    let device_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (device_id, credential) =
        pair_device_with_key(&server, &access, "Fingerprinted", Some(&device_key)).await;

    // The device DTO publishes the fingerprint so a user can compare it with the
    // one the device prints locally.
    let (status, body) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200, "device list failed: {body}");
    assert_eq!(body["devices"][0]["publicKey"], device_key);
    assert_eq!(
        body["devices"][0]["publicKeyFingerprint"],
        public_key_fingerprint(&device_key)
    );

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    let client_key = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    send_frame(
        &mut client,
        json!({ "v": 1, "type": "hello", "publicKey": client_key }),
    )
    .await;

    send_frame(
        &mut client,
        message(&device_id, "m-fp", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;

    let delivered = read_type(&mut device, "msg").await;
    assert_eq!(delivered["from"]["publicKey"], client_key);
    assert_eq!(
        delivered["from"]["fingerprint"],
        public_key_fingerprint(&client_key),
        "the sender fingerprint must describe the sender key"
    );
    assert_eq!(
        delivered["recipientFingerprint"],
        public_key_fingerprint(&device_key),
        "the recipient fingerprint must describe the device's own key"
    );

    // A reply back to the live connection carries the device's fingerprint and
    // the client key's fingerprint as the recipient.
    let connection_id = delivered["from"]["connectionId"]
        .as_str()
        .expect("connection id")
        .to_string();
    send_frame(
        &mut device,
        json!({
            "v": 1,
            "type": "msg",
            "msgId": "m-fp-reply",
            "to": { "kind": "connection", "id": connection_id },
            "event": "chat.reply",
            "payload": r#"{"text":"hello"}"#,
        }),
    )
    .await;

    let reply = read_type(&mut client, "msg").await;
    assert_eq!(
        reply["from"]["fingerprint"],
        public_key_fingerprint(&device_key)
    );
    assert_eq!(
        reply["recipientFingerprint"],
        public_key_fingerprint(&client_key)
    );
}

#[tokio::test]
async fn mailbox_drains_past_the_replay_batch() {
    let mut config = Config::dev_defaults();
    config.replay_batch = 1;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "drain@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Drain").await;

    // Queue three messages while the device is offline.
    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    for index in 0..3 {
        send_frame(
            &mut client,
            message(
                &device_id,
                &format!("drain-{index}"),
                "chat.send",
                r#"{"text":"queued"}"#,
            ),
        )
        .await;
        assert_eq!(read_type(&mut client, "ack").await["status"], "queued");
    }

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    // Only one message is replayed initially. Each acknowledgement must release
    // the next one without waiting for a reconnect.
    let mut seen = Vec::new();
    for _ in 0..3 {
        let frame = read_type(&mut device, "msg").await;
        seen.push(frame["msgId"].as_str().expect("msgId").to_string());
        send_frame(
            &mut device,
            json!({ "v": 1, "type": "ack", "msgId": frame["msgId"], "seq": frame["seq"] }),
        )
        .await;
    }
    assert_eq!(seen, ["drain-0", "drain-1", "drain-2"]);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), device.next())
            .await
            .is_err(),
        "the drained mailbox must be empty"
    );
}

#[tokio::test]
async fn acknowledgements_do_not_replay_messages_already_in_flight() {
    // Deliberately use the default `replay_batch` (100): the old ack path only
    // looked correct when the batch was 1.
    let server = spawn().await;
    let (access, _) = register(&server, "duplicate@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Duplicate").await;

    // Queue three messages while the device is offline.
    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    for index in 0..3 {
        send_frame(
            &mut client,
            message(
                &device_id,
                &format!("duplicate-{index}"),
                "chat.send",
                r#"{"text":"queued"}"#,
            ),
        )
        .await;
        assert_eq!(read_type(&mut client, "ack").await["status"], "queued");
    }

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let mut seen = Vec::new();
    for _ in 0..3 {
        let frame = read_type(&mut device, "msg").await;
        seen.push(frame["msgId"].as_str().expect("msgId").to_string());
        send_frame(
            &mut device,
            json!({ "v": 1, "type": "ack", "msgId": frame["msgId"], "seq": frame["seq"] }),
        )
        .await;
    }

    seen.sort();
    assert_eq!(seen, ["duplicate-0", "duplicate-1", "duplicate-2"]);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), device.next())
            .await
            .is_err(),
        "an acknowledgement must not re-send a message already in flight"
    );
}

#[tokio::test]
async fn acknowledgements_are_scoped_to_one_delivery() {
    let server = spawn().await;
    let (owner, _) = register(&server, "ack-owner@example.com").await;
    let (guest, _) = register(&server, "ack-guest@example.com").await;
    let (device_id, credential) = pair_device(&server, &owner, "Shared").await;

    let (status, _) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "ack-guest@example.com",
            "allowedEvents": ["*"]
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201);

    // Two different senders are allowed to choose the same msgId.
    let guest_ticket = ticket(&server, &guest, "client").await;
    let mut guest_socket = connect(&server, &guest_ticket).await;
    read_type(&mut guest_socket, "welcome").await;
    send_frame(
        &mut guest_socket,
        message(&device_id, "shared-id", "chat.send", r#"{"from":"guest"}"#),
    )
    .await;
    assert_eq!(
        read_type(&mut guest_socket, "ack").await["status"],
        "queued"
    );

    let owner_ticket = ticket(&server, &owner, "client").await;
    let mut owner_socket = connect(&server, &owner_ticket).await;
    read_type(&mut owner_socket, "welcome").await;
    send_frame(
        &mut owner_socket,
        message(&device_id, "shared-id", "chat.send", r#"{"from":"owner"}"#),
    )
    .await;
    assert_eq!(
        read_type(&mut owner_socket, "ack").await["status"],
        "queued"
    );

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let first = read_type(&mut device, "msg").await;
    let second = read_type(&mut device, "msg").await;
    assert_eq!(first["msgId"], "shared-id");
    assert_eq!(second["msgId"], "shared-id");
    assert_ne!(first["from"]["userId"], second["from"]["userId"]);

    // Acknowledge only the first delivery.
    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "shared-id", "seq": first["seq"] }),
    )
    .await;
    drop(device);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    let replayed = read_type(&mut device, "msg").await;
    assert_eq!(replayed["seq"], second["seq"]);
    assert!(
        tokio::time::timeout(Duration::from_millis(500), device.next())
            .await
            .is_err(),
        "the acknowledged delivery must not replay"
    );
}

#[tokio::test]
async fn connection_limit_is_enforced_at_handshake_and_released() {
    let mut config = Config::dev_defaults();
    config.max_connections_per_user = 1;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "slots@example.com").await;

    let first_ticket = ticket(&server, &access, "client").await;
    let second_ticket = ticket(&server, &access, "client").await;

    let mut first = connect(&server, &first_ticket).await;
    read_type(&mut first, "welcome").await;

    let mut second = connect(&server, &second_ticket).await;
    let error = read_type(&mut second, "error").await;
    assert_eq!(error["code"], "rate_limited");
    assert_eq!(error["fatal"], true);

    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let third_ticket = ticket(&server, &access, "client").await;
    let mut third = connect(&server, &third_ticket).await;
    assert_eq!(read_type(&mut third, "welcome").await["role"], "client");
}

#[tokio::test]
async fn malformed_json_and_wrong_methods_use_the_error_envelope() {
    let server = spawn().await;

    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/auth/login", server.http))
        .header("content-type", "application/json")
        .body("{ not json")
        .send()
        .await
        .expect("request");
    assert_eq!(response.status().as_u16(), 400);
    let body: Value = response.json().await.expect("JSON error body");
    assert_eq!(body["error"]["code"], "invalid_request");

    let (status, body) = get(&server, "/api/v1/auth/login", None).await;
    assert_eq!(status, 405);
    assert_eq!(body["error"]["code"], "method_not_allowed");
}

#[tokio::test]
async fn a_payload_that_cannot_fit_the_outbound_frame_is_rejected_before_storage() {
    let mut config = Config::dev_defaults();
    config.max_payload_bytes = 33 * 1024;
    config.max_frame_bytes = 64 * 1024;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "frame-limit@example.com").await;
    let (device_id, _credential) = pair_device(&server, &access, "Limit").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    let frame = json!({
        "v": 1,
        "type": "msg",
        "msgId": "frame-limit",
        "to": { "kind": "device", "id": device_id },
        "event": "chat.send",
        "payload": "\"".repeat(32_675),
        "contentType": "text"
    });
    assert!(
        serde_json::to_string(&frame).expect("frame").len() < 64 * 1024,
        "the inbound frame must fit the WebSocket limit; the relayed frame must not"
    );
    send_frame(&mut client, frame).await;

    let error = read_type(&mut client, "error").await;
    assert_eq!(error["code"], "payload_too_large");
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM messages")
        .fetch_one(&server.state.pool)
        .await
        .expect("message count");
    assert_eq!(rows, 0, "an undeliverable frame must not be stored");
}

#[tokio::test]
async fn oversized_http_bodies_use_the_error_envelope() {
    let mut config = Config::dev_defaults();
    config.max_payload_bytes = 1024;
    config.max_frame_bytes = 1024;
    let server = spawn_with(config).await;

    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/auth/login", server.http))
        .header("content-type", "application/json")
        .body("x".repeat(8 * 1024))
        .send()
        .await
        .expect("request");
    assert_eq!(response.status().as_u16(), 413);
    let body: Value = response.json().await.expect("JSON error body");
    assert_eq!(body["error"]["code"], "payload_too_large");
}

#[tokio::test]
async fn ticket_creation_is_rate_limited_per_account() {
    let mut config = Config::dev_defaults();
    config.ticket_attempts_per_minute = 1;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "tickets-rate@example.com").await;

    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "client" }),
        Some(&access),
    )
    .await;
    assert_eq!(status, 201);

    let (status, body) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "client" }),
        Some(&access),
    )
    .await;
    assert_eq!(status, 429);
    assert_eq!(body["error"]["code"], "rate_limited");
}

#[tokio::test]
async fn unsupported_versions_are_fatal_and_require_e2ee_is_enforced() {
    let mut config = Config::dev_defaults();
    config.require_e2ee = true;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "policy@example.com").await;
    let (device_id, _) = pair_device(&server, &access, "Policy").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    send_frame(
        &mut client,
        message(&device_id, "plain-1", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    let error = read_type(&mut client, "error").await;
    assert_eq!(error["code"], "forbidden");

    send_frame(&mut client, json!({ "v": 2, "type": "ping" })).await;
    let error = read_type(&mut client, "error").await;
    assert_eq!(error["code"], "unsupported_version");
    assert_eq!(error["fatal"], true);
}

#[tokio::test]
async fn invalid_pairing_input_does_not_burn_the_code() {
    let server = spawn().await;
    let (access, _) = register(&server, "preserve@example.com").await;

    let (status, body) = post(
        &server,
        "/api/v1/devices/pairing",
        json!({ "name": "Laptop" }),
        Some(&access),
    )
    .await;
    assert_eq!(status, 201);
    let code = body["code"].as_str().expect("code").to_string();

    // An invalid request must be rejected before the single-use code is spent.
    let (status, _) = post(
        &server,
        "/api/v1/devices/pair",
        json!({ "code": code, "name": "   " }),
        None,
    )
    .await;
    assert_eq!(status, 400);

    let (status, body) = post(
        &server,
        "/api/v1/devices/pair",
        json!({ "code": code, "name": "Laptop" }),
        None,
    )
    .await;
    assert_eq!(status, 201, "the code must still be usable: {body}");
}

#[tokio::test]
async fn revoking_a_device_removes_its_shares() {
    let server = spawn().await;
    let (owner, _) = register(&server, "share-owner@example.com").await;
    let (guest, _) = register(&server, "share-guest@example.com").await;
    let (device_id, _) = pair_device(&server, &owner, "Shared").await;

    let (status, _) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "share-guest@example.com",
            "allowedEvents": ["*"]
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201);

    let (status, _) = delete(&server, &format!("/api/v1/devices/{device_id}"), &owner).await;
    assert_eq!(status, 204);

    let (status, body) = get(&server, "/api/v1/devices/shared", Some(&guest)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("devices").len(), 0);

    let (status, body) = get(&server, "/api/v1/grants", Some(&owner)).await;
    assert_eq!(status, 200);
    assert_eq!(body["owned"].as_array().expect("owned").len(), 0);
}

#[tokio::test]
async fn a_device_credential_cannot_mint_a_client_ticket() {
    let server = spawn().await;
    let (access, _) = register(&server, "escalate@example.com").await;
    let (_, credential) = pair_device(&server, &access, "Laptop").await;

    // A device ticket is bound to its device; a client ticket is a full user
    // session that `devices::revoke` cannot tear down. A device credential must
    // never be able to ask for one.
    let (status, body) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "client" }),
        Some(&credential),
    )
    .await;
    assert_eq!(
        status, 403,
        "a device credential minted a client ticket: {body}"
    );
    assert_eq!(body["error"]["code"], "forbidden");

    // The mirror case is unchanged: a user token cannot mint a device ticket.
    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&access),
    )
    .await;
    assert_eq!(status, 403);

    // Each credential still mints the ticket that matches its own authority.
    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "client" }),
        Some(&access),
    )
    .await;
    assert_eq!(status, 201);

    let (status, _) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&credential),
    )
    .await;
    assert_eq!(status, 201);
}

#[tokio::test]
async fn rotating_a_device_credential_retires_its_outstanding_tickets() {
    let server = spawn().await;
    let (access, _) = register(&server, "rotate-ticket@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Laptop").await;

    // A leaked credential mints a ticket before the owner reacts. The ticket is
    // authorized from its own row, so it would outlive the credential.
    let stale = ticket(&server, &credential, "device").await;

    let (status, rotated) = post(
        &server,
        &format!("/api/v1/devices/{device_id}/rotate"),
        json!({}),
        Some(&access),
    )
    .await;
    assert_eq!(status, 200);
    let new_credential = rotated["credential"].as_str().expect("new credential");

    // Rotation is the incident-response action: the pre-minted ticket must die
    // with the credential instead of handing the device to its holder.
    assert_eq!(connect_status(&server, &stale).await, 401);

    // The rotated credential itself still works.
    let fresh = ticket(&server, new_credential, "device").await;
    let mut device = connect(&server, &fresh).await;
    let welcome = read_type(&mut device, "welcome").await;
    assert_eq!(welcome["role"], "device");
    assert_eq!(welcome["deviceId"], device_id);
}

#[tokio::test]
async fn rate_limits_are_keyed_on_the_rightmost_forwarded_hop() {
    let mut config = Config::dev_defaults();
    config.trust_proxy = true;
    config.auth_attempts_per_minute = 2;
    let server = spawn_with(config).await;
    let (_, _) = register(&server, "ratelimit@example.com").await;

    let wrong = json!({ "email": "ratelimit@example.com", "password": "wrong password" });

    // A proxy appends the hop it saw, so `2.2.2.2` is the real client and the
    // leading entry is whatever the client wrote. Varying it must not buy a
    // fresh bucket.
    let (status, _) = post_with_headers(
        &server,
        "/api/v1/auth/login",
        wrong.clone(),
        &[("x-forwarded-for", "1.1.1.1, 2.2.2.2")],
    )
    .await;
    assert_eq!(
        status, 401,
        "the first attempt must reach the credential check"
    );

    let (status, _) = post_with_headers(
        &server,
        "/api/v1/auth/login",
        wrong.clone(),
        &[("x-forwarded-for", "9.9.9.9, 2.2.2.2")],
    )
    .await;
    assert_eq!(status, 401, "the second attempt must still be allowed");

    let (status, body) = post_with_headers(
        &server,
        "/api/v1/auth/login",
        wrong.clone(),
        &[("x-forwarded-for", "8.8.8.8, 2.2.2.2")],
    )
    .await;
    assert_eq!(
        status, 429,
        "spoofing the leftmost entry reset the bucket: {body}"
    );

    // A genuinely different rightmost hop keeps its own bucket.
    let (status, _) = post_with_headers(
        &server,
        "/api/v1/auth/login",
        wrong,
        &[("x-forwarded-for", "2.2.2.2, 3.3.3.3")],
    )
    .await;
    assert_eq!(status, 401, "a different peer must not inherit the bucket");
}

#[tokio::test]
async fn dropping_a_socket_removes_the_device_from_the_registry() {
    let server = spawn().await;
    let (access, _) = register(&server, "cleanup@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Cleanup").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    assert!(server.state.registry.is_device_online(&device_id));

    drop(device);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (status, body) = get(&server, "/api/v1/devices", Some(&access)).await;
        assert_eq!(status, 200);
        let online = body["devices"][0]["online"].as_bool().unwrap_or(true);
        if server.state.registry.connection_count() == 0 && !online {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "connection was not cleaned up: count={} online={online}",
            server.state.registry.connection_count()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert!(!server.state.registry.is_device_online(&device_id));
}

#[tokio::test]
async fn a_replaced_device_socket_does_not_mark_the_device_offline() {
    let server = spawn().await;
    let (access, _) = register(&server, "replace@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Replaced").await;

    let first_ticket = ticket(&server, &credential, "device").await;
    let mut first = connect(&server, &first_ticket).await;
    read_type(&mut first, "welcome").await;

    let second_ticket = ticket(&server, &credential, "device").await;
    let mut second = connect(&server, &second_ticket).await;
    read_type(&mut second, "welcome").await;

    // The superseded socket is told why it is closing, then its guard runs.
    read_type(&mut first, "replaced").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.state.registry.connection_count() > 1 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the replaced connection did not close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // The old guard must not broadcast offline for a device that is still live.
    assert!(server.state.registry.is_device_online(&device_id));
    let (status, body) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"][0]["online"], true);
}

/// Register and keep both halves of the session. Most tests only need the
/// access token; the session tests need the refresh token too. The session
/// comes from `login` because `register` answers generically for both a new and
/// an already-registered address.
async fn register_session(server: &TestServer, email: &str) -> (String, String) {
    let (status, body) = post(
        server,
        "/api/v1/auth/register",
        json!({ "email": email, "password": PASSWORD, "displayName": "Test User" }),
        None,
    )
    .await;
    assert_eq!(status, 202, "registration failed: {body}");
    let (status, body) = post(
        server,
        "/api/v1/auth/login",
        json!({ "email": email, "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 200, "sign-in after registration failed: {body}");
    (
        body["accessToken"]
            .as_str()
            .expect("access token")
            .to_string(),
        body["refreshToken"]
            .as_str()
            .expect("refresh token")
            .to_string(),
    )
}

#[tokio::test]
async fn ack_floods_are_throttled_without_spending_the_frame_budget() {
    let mut config = Config::dev_defaults();
    config.messages_per_second = 1;
    config.message_burst = 1;
    let server = spawn_with(config).await;

    let (access, _) = register(&server, "ack-flood@example.com").await;
    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;

    // Acks get their own budget (4/s, burst 4). Ten back-to-back acks must
    // therefore be rejected with `slow_down`, not pass for free.
    for index in 0..10 {
        send_frame(
            &mut client,
            json!({ "v": 1, "type": "ack", "msgId": format!("flood-{index}") }),
        )
        .await;
    }
    let mut saw_slow_down = false;
    for _ in 0..20 {
        let frame = read_frame(&mut client).await;
        if frame["type"] == "error" && frame["code"] == "slow_down" {
            saw_slow_down = true;
            break;
        }
    }
    assert!(saw_slow_down, "acks must be rate limited with slow_down");

    // The acks must not have spent the ordinary frame budget: a ping still
    // succeeds instead of being answered with `rate_limited`.
    send_frame(&mut client, json!({ "v": 1, "type": "ping" })).await;
    loop {
        let frame = read_frame(&mut client).await;
        assert_ne!(
            frame["code"], "rate_limited",
            "an ack flood must not consume the frame budget: {frame}"
        );
        if frame["type"] == "pong" {
            break;
        }
    }
}

#[tokio::test]
async fn a_credential_prefix_collision_authenticates_the_right_device() {
    let server = spawn().await;
    let (access, _) = register(&server, "prefix@example.com").await;
    let (first_id, _) = pair_device(&server, &access, "First").await;
    let (second_id, second_credential) = pair_device(&server, &access, "Second").await;

    // Force a 64-bit prefix collision while the full hashes stay distinct.
    let hash = airport_server::auth::sha256_hex(&second_credential);
    let prefix = airport_server::auth::secret_prefix(&hash);
    sqlx::query("UPDATE devices SET credential_prefix = ?")
        .bind(&prefix)
        .execute(&server.state.pool)
        .await
        .expect("prefix collision");

    // The lookup must select the row whose full hash matches, not whichever
    // row the non-unique prefix index returns first.
    let (status, body) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&second_credential),
    )
    .await;
    assert_eq!(
        status, 201,
        "the matching device must authenticate despite the prefix collision: {body}"
    );

    let (status, body) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200);
    let ids: Vec<&str> = body["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .map(|device| device["id"].as_str().expect("device id"))
        .collect();
    assert!(ids.contains(&first_id.as_str()));
    assert!(ids.contains(&second_id.as_str()));
}

#[tokio::test]
async fn pairing_at_the_device_cap_does_not_burn_the_code() {
    let mut config = Config::dev_defaults();
    config.max_devices_per_user = 1;
    let server = spawn_with(config).await;
    let (access, _user_id) = register(&server, "cap@example.com").await;
    let (first_device, _) = pair_device(&server, &access, "First").await;

    // The pairing-code endpoint itself refuses at the cap, so insert the code
    // directly to exercise the exchange path's own cap check.
    let code = "airport_pair_cap-test";
    airport_server::store::create_pairing_code(
        &server.state.pool,
        &airport_server::auth::sha256_hex(code),
        &_user_id,
        "Second",
        airport_server::util::now_secs() + 60,
    )
    .await
    .expect("pairing code");

    let pair_body = json!({ "code": code, "name": "Second", "platform": "test" });
    let (status, _) = post(&server, "/api/v1/devices/pair", pair_body.clone(), None).await;
    assert_eq!(status, 403, "the device cap must reject the pairing");

    // Free a slot. The rejected attempt must not have destroyed the code.
    let (status, _) = delete(&server, &format!("/api/v1/devices/{first_device}"), &access).await;
    assert_eq!(status, 204);

    let (status, body) = post(&server, "/api/v1/devices/pair", pair_body, None).await;
    assert_eq!(
        status, 201,
        "the single-use code must survive a rejected pairing: {body}"
    );
}

#[tokio::test]
async fn a_grant_must_name_its_allowed_events() {
    let server = spawn().await;
    let (owner, _) = register(&server, "required-owner@example.com").await;
    let _ = register(&server, "required-guest@example.com").await;
    let (device_id, _) = pair_device(&server, &owner, "Shared").await;

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({ "deviceId": device_id, "granteeEmail": "required-guest@example.com" }),
        Some(&owner),
    )
    .await;
    assert_eq!(
        status, 400,
        "omitting allowedEvents must be a 400, not a full-access grant: {body}"
    );

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "required-guest@example.com",
            "allowedEvents": null
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 400, "a null allowedEvents must be a 400: {body}");
}

#[tokio::test]
async fn logout_revokes_its_session_and_leaves_others_alone() {
    let server = spawn().await;
    let (access, first_refresh) = register_session(&server, "logout@example.com").await;

    // A second session for the same account, as if the user signed in twice.
    let (status, body) = post(
        &server,
        "/api/v1/auth/login",
        json!({ "email": "logout@example.com", "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 200, "second login failed: {body}");
    let second_refresh = body["refreshToken"]
        .as_str()
        .expect("second refresh token")
        .to_string();

    // Logout is idempotent and always answers 204, including for values that
    // cannot be a real token.
    for token in [
        first_refresh.clone(),
        first_refresh.clone(),
        "x".repeat(600),
        "not-a-real-token".to_string(),
    ] {
        let (status, _) = post(
            &server,
            "/api/v1/auth/logout",
            json!({ "refreshToken": token }),
            None,
        )
        .await;
        assert_eq!(status, 204, "logout must be 204");
    }

    // Another session survives the logout.
    let (status, body) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": second_refresh }),
        None,
    )
    .await;
    assert_eq!(status, 200, "an unrelated session must survive: {body}");

    // The logged-out refresh token is revoked.
    let (status, _) = post(
        &server,
        "/api/v1/auth/refresh",
        json!({ "refreshToken": first_refresh }),
        None,
    )
    .await;
    assert_eq!(status, 401, "a logged-out refresh token must be rejected");

    // Logout also invalidates the access token, so signing out of a shared
    // machine cuts access off immediately instead of leaving a 15-minute
    // window. The epoch is per account, so this covers every session of the
    // user while other accounts are untouched.
    let (status, body) = get(&server, "/api/v1/me", Some(&access)).await;
    assert_eq!(
        status, 401,
        "a logged-out access token must be rejected: {body}"
    );
}

#[tokio::test]
async fn two_parallel_refreshes_yield_exactly_one_success() {
    let server = spawn().await;
    let (_access, refresh) = register_session(&server, "refresh-race@example.com").await;
    let body = json!({ "refreshToken": refresh });

    // The integration pool is pinned to one connection, so these requests
    // serialize: this pins the replay path (the second use of a rotated token
    // fails) rather than a true database race. The conditional UPDATE in
    // `rotate_refresh_token` is what makes the race safe in production.
    let (first, second) = tokio::join!(
        post(&server, "/api/v1/auth/refresh", body.clone(), None),
        post(&server, "/api/v1/auth/refresh", body, None),
    );

    let statuses = [first.0, second.0];
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "exactly one refresh may succeed: {statuses:?}"
    );
    assert!(
        statuses.contains(&401),
        "the replaying refresh must be rejected: {statuses:?}"
    );
}

#[tokio::test]
async fn refresh_tokens_are_capped_and_the_oldest_is_evicted() {
    let server = spawn().await;
    let (_access, first_refresh) = register_session(&server, "refresh-cap@example.com").await;
    for _ in 0..MAX_LIVE_REFRESH_TOKENS {
        let (status, body) = post(
            &server,
            "/api/v1/auth/login",
            json!({ "email": "refresh-cap@example.com", "password": PASSWORD }),
            None,
        )
        .await;
        assert_eq!(status, 200, "login failed: {body}");
    }
    let now = airport_server::util::now_secs();
    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL AND expires_at > ?",
    )
    .bind(now)
    .fetch_one(&server.state.pool)
    .await
    .expect("count");
    assert_eq!(live, MAX_LIVE_REFRESH_TOKENS, "live sessions are capped");
    let oldest: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM refresh_tokens WHERE token_hash = ?")
            .bind(sha256_hex(&first_refresh))
            .fetch_one(&server.state.pool)
            .await
            .expect("oldest");
    assert_eq!(oldest, 0, "the oldest session is the one evicted");
}

#[tokio::test]
async fn each_device_has_its_own_ticket_budget() {
    let mut config = Config::dev_defaults();
    config.ticket_attempts_per_minute = 1;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "ticket-budget@example.com").await;
    let (_, first) = pair_device(&server, &access, "First").await;
    let (_, second) = pair_device(&server, &access, "Second").await;

    let (status, body) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&first),
    )
    .await;
    assert_eq!(status, 201, "first device ticket: {body}");
    let (status, body) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&second),
    )
    .await;
    assert_eq!(
        status, 201,
        "second device must not share the budget: {body}"
    );
    let (status, body) = post(
        &server,
        "/api/v1/tickets",
        json!({ "kind": "device" }),
        Some(&first),
    )
    .await;
    assert_eq!(status, 429, "one device is still limited: {body}");
}

#[tokio::test]
async fn revoked_grant_notifies_the_grantee_and_drops_queued_mail() {
    let server = spawn().await;
    let (owner, _) = register(&server, "notify-owner@example.com").await;
    let (guest, _) = register(&server, "notify-guest@example.com").await;
    let (device_id, credential) = pair_device(&server, &owner, "Shared").await;
    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "notify-guest@example.com",
            "allowedEvents": ["*"]
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{grant}");
    let grant_id = grant["id"].as_str().expect("grant id").to_string();

    let guest_ticket = ticket(&server, &guest, "client").await;
    let mut guest_socket = connect(&server, &guest_ticket).await;
    read_type(&mut guest_socket, "welcome").await;
    send_frame(
        &mut guest_socket,
        message(
            &device_id,
            "queued-before-revoke",
            "chat.send",
            r#"{"text":"hi"}"#,
        ),
    )
    .await;
    assert_eq!(
        read_type(&mut guest_socket, "ack").await["status"],
        "queued"
    );

    let (status, _) = delete(&server, &format!("/api/v1/grants/{grant_id}"), &owner).await;
    assert_eq!(status, 204);
    let revoked = read_type(&mut guest_socket, "grant.revoked").await;
    assert_eq!(revoked["grantId"], grant_id);
    assert_eq!(revoked["deviceId"], device_id);

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), device.next())
            .await
            .is_err(),
        "mail queued before the revoke must not be delivered afterwards"
    );
}

#[tokio::test]
async fn a_grant_cannot_be_created_on_a_revoked_device() {
    let server = spawn().await;
    let (owner, owner_id) = register(&server, "toctou-owner@example.com").await;
    let (_guest, guest_id) = register(&server, "toctou-guest@example.com").await;
    let (device_id, _) = pair_device(&server, &owner, "Racy").await;
    let (status, _) = delete(&server, &format!("/api/v1/devices/{device_id}"), &owner).await;
    assert_eq!(status, 204);

    // Bypass the route's pre-check and go straight to the store, the way a
    // request that read the device before the revoke would.
    let error = store::create_grant(
        &server.state.pool,
        &GrantRow {
            id: "grant_racy".into(),
            device_id: device_id.clone(),
            owner_user_id: owner_id,
            grantee_user_id: guest_id,
            owner_subject: "legacy-service".into(),
            label: None,
            allowed_events: "[\"*\"]".into(),
            created_at: 1,
            revoked_at: None,
            expires_at: None,
            workload: None,
            audience: None,
        },
    )
    .await
    .expect_err("a revoked device cannot gain a grant");
    assert!(matches!(error, store::StoreError::DeviceUnavailable));
    let active: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM grants WHERE device_id = ? AND revoked_at IS NULL",
    )
    .bind(&device_id)
    .fetch_one(&server.state.pool)
    .await
    .expect("count");
    assert_eq!(active, 0);
}

#[tokio::test]
async fn acks_reject_bad_sequences_and_report_unknown_rows() {
    let server = spawn().await;
    let (access, _) = register(&server, "ack-seq@example.com").await;
    let (_device_id, credential) = pair_device(&server, &access, "Acking").await;
    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "negative", "seq": -1 }),
    )
    .await;
    assert_eq!(
        read_type(&mut device, "error").await["code"],
        "invalid_frame"
    );

    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "unknown", "seq": 999 }),
    )
    .await;
    assert_eq!(read_type(&mut device, "error").await["code"], "not_found");
}

/// An ack that cannot be written is not a no-op: the peer must learn the write
/// failed so it can redeliver, and the socket task must survive the error.
#[tokio::test]
async fn ack_persistence_failure_reports_internal() {
    let server = spawn().await;
    let (access, _) = register(&server, "ack-failure@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Acking").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    send_frame(
        &mut client,
        message(&device_id, "ack-lost", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    read_type(&mut client, "ack").await;
    let delivered = read_type(&mut device, "msg").await;
    let seq = delivered["seq"].as_i64().expect("seq");

    // Every write now fails, including the ack's UPDATE.
    server.state.pool.close().await;

    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "ack-lost", "seq": seq }),
    )
    .await;
    let error = read_type(&mut device, "error").await;
    assert_eq!(error["code"], "internal", "{error}");
    assert_eq!(error["message"], "could not record the acknowledgement");
    assert_eq!(error["msgId"], "ack-lost");

    // The frame loop is still running: a ping is answered without the database.
    device
        .send(Message::Ping(Vec::new()))
        .await
        .expect("ping send");
    let alive = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match device.next().await {
                Some(Ok(Message::Pong(_))) => return true,
                Some(Ok(_)) => continue,
                _ => return false,
            }
        }
    })
    .await
    .expect("timed out waiting for a pong");
    assert!(alive, "the connection must survive an ack write failure");
}

/// `SELECT 1` never opens the database file, so a truncated file, a corrupt
/// database, or a missing schema all answered "ready" while every real request
/// returned 500. The probe must read a real table.
#[tokio::test]
async fn readiness_fails_when_the_schema_is_missing() {
    let config = Config::dev_defaults();
    let pool = db::connect(&config.database_url, 1)
        .await
        .expect("database");
    // Deliberately no `db::migrate`: the `users` table does not exist, which is
    // the shape of a half-applied or truncated database.
    let state = Arc::new(AppState::new(config, pool));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listener");
    let addr = listener.local_addr().expect("address");
    let app =
        routes::build_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let server = TestServer {
        http: format!("http://{addr}"),
        ws: format!("ws://{addr}"),
        state,
    };

    let (status, body) = get(&server, "/readyz", None).await;
    assert_eq!(
        status, 503,
        "a missing schema must drain the instance: {body}"
    );
    assert_eq!(body["error"]["code"], "unavailable");
}

#[tokio::test]
async fn readiness_fails_when_the_database_is_unusable() {
    let server = spawn().await;
    let (status, body) = get(&server, "/readyz", None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["checks"]["database"], "ok");

    // Every pooled connection is gone, which is what a saturated or closed
    // database looks like from the probe's point of view.
    server.state.pool.close().await;
    let (status, body) = get(&server, "/readyz", None).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["error"]["code"], "unavailable");
}

/// The body-limit layer sat outside CORS, so an oversized body got a 413 with no
/// `Access-Control-Allow-Origin`: a browser SDK saw an opaque CORS failure
/// instead of the `payload_too_large` envelope the server builds.
#[tokio::test]
async fn an_oversized_body_still_carries_cors_headers() {
    let mut config = Config::dev_defaults();
    config.max_payload_bytes = 1024;
    config.max_frame_bytes = 1024;
    config.trusted_origins = vec!["https://app.example.com".to_string()];
    let server = spawn_with(config).await;

    let response = reqwest::Client::new()
        .post(format!("{}/api/v1/auth/login", server.http))
        .header("content-type", "application/json")
        .header("origin", "https://app.example.com")
        .body("x".repeat(8 * 1024))
        .send()
        .await
        .expect("request");

    assert_eq!(response.status().as_u16(), 413);
    assert_eq!(
        response
            .headers()
            .get("access-control-allow-origin")
            .and_then(|value| value.to_str().ok()),
        Some("https://app.example.com"),
        "the 413 must be readable by a browser, not an opaque CORS failure"
    );
    let body: Value = response.json().await.expect("JSON error body");
    assert_eq!(body["error"]["code"], "payload_too_large");
}

/// `/v1/connect` is the only unauthenticated route that writes (`consume_ticket`
/// is an `UPDATE`), so it is rate limited per IP before the ticket is looked at.
#[tokio::test]
async fn connection_attempts_are_rate_limited_per_ip_before_the_ticket_is_spent() {
    let mut config = Config::dev_defaults();
    config.connect_attempts_per_minute = 3;
    let server = spawn_with(config).await;
    let (access, _) = register(&server, "connect-rate@example.com").await;
    let client_ticket = ticket(&server, &access, "client").await;

    // Attempts with tickets that cannot exist still spend the budget.
    for attempt in 0..3 {
        assert_eq!(
            connect_status(&server, "airport_ticket_that_does_not_exist").await,
            401,
            "attempt {attempt} must reach the ticket lookup"
        );
    }

    // The budget is exhausted: this is refused before `consume_ticket` runs.
    assert_eq!(connect_status(&server, &client_ticket).await, 429);

    // A rejected attempt must not have burned a single-use ticket.
    let consumed: Option<i64> =
        sqlx::query_scalar("SELECT consumed_at FROM tickets WHERE consumed_at IS NOT NULL")
            .fetch_optional(&server.state.pool)
            .await
            .expect("query");
    assert!(
        consumed.is_none(),
        "the rate limit ran after consume_ticket"
    );
}

/// Shutdown used to wait for in-flight HTTP only: live sockets were dropped by
/// the runtime with no close frame and no presence clear. The `watch` in
/// `AppState` is what the socket loop selects on.
#[tokio::test]
async fn shutdown_sends_a_close_frame_and_clears_presence() {
    let server = spawn().await;
    let (access, _) = register(&server, "shutdown@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Shutdown").await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    assert!(server.state.registry.is_device_online(&device_id));

    server.state.begin_shutdown();

    // A close frame, not a TCP reset: the peer learns the server is going away.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), device.next())
            .await
            .expect("timed out waiting for the close frame")
            .expect("the socket closed without a frame")
            .expect("socket error");
        if matches!(message, Message::Close(_)) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the server must send a close frame, got {message:?}"
        );
    }

    // The guard runs after the loop, so presence clears shortly afterwards.
    while server.state.registry.connection_count() > 0
        || server.state.registry.is_device_online(&device_id)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the socket did not unregister: count={}",
            server.state.registry.connection_count()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// --- Metrics (`/metrics`) ---------------------------------------------------

/// Fetch a route as raw text, keeping the content type: Prometheus clients pick
/// the exposition format from it, not from the path.
async fn get_text(server: &TestServer, path: &str) -> (u16, String, String) {
    let response = reqwest::Client::new()
        .get(format!("{}{path}", server.http))
        .send()
        .await
        .expect("request");
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = response.text().await.expect("body");
    (status, body, content_type)
}

/// The value of one sample, by exact series name (labels included).
fn metric_value(text: &str, series: &str) -> f64 {
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some((name, value)) = line.split_once(' ') {
            if name == series {
                return value
                    .parse()
                    .unwrap_or_else(|_| panic!("unparseable sample: {line}"));
            }
        }
    }
    panic!("series {series} is missing from:\n{text}");
}

/// A scraper rejects the whole payload on one bad line, so assert the shape of
/// every line rather than only the series this test cares about.
fn assert_valid_prometheus(text: &str) {
    for line in text.lines() {
        assert!(!line.trim().is_empty(), "blank line in exposition");
        if line.starts_with('#') {
            assert!(
                line.starts_with("# HELP ") || line.starts_with("# TYPE "),
                "unexpected comment line: {line}"
            );
            continue;
        }
        let (series, value) = line
            .split_once(' ')
            .unwrap_or_else(|| panic!("sample without a value: {line}"));
        assert!(series.starts_with("airport_"), "unprefixed series: {line}");
        assert!(!line.contains("NaN"), "NaN in exposition: {line}");
        let parsed: f64 = value
            .parse()
            .unwrap_or_else(|_| panic!("unparseable value: {line}"));
        assert!(parsed.is_finite(), "non-finite value: {line}");
    }
}

/// `/metrics` is unauthenticated (no operator credential exists to gate it) and
/// must expose every series the operations dashboard reads.
#[tokio::test]
async fn metrics_endpoint_is_public_and_exposes_every_series() {
    let server = spawn().await;

    let (status, body, content_type) = get_text(&server, "/metrics").await;
    assert_eq!(status, 200, "{body}");
    assert!(
        content_type.starts_with("text/plain"),
        "Prometheus scrapers require the text exposition content type, got {content_type}"
    );

    for name in [
        "airport_connections_active",
        "airport_connections_opened_total",
        "airport_connections_closed_total",
        "airport_queue_depth",
        "airport_ack_latency_seconds",
        "airport_acks_applied_total",
        "airport_hello_rejected_total",
        "airport_dead_letters_total",
    ] {
        assert!(
            body.contains(&format!("# TYPE {name} ")),
            "missing {name} in:\n{body}"
        );
    }
    assert!(body.contains("airport_ack_latency_seconds_bucket{le=\"+Inf\"}"));
    assert!(body.contains("airport_ack_latency_seconds_count"));

    // Nothing has happened yet, so every counter is zero and nothing is queued.
    assert_eq!(metric_value(&body, "airport_connections_active"), 0.0);
    assert_eq!(metric_value(&body, "airport_queue_depth"), 0.0);
    assert_eq!(metric_value(&body, "airport_dead_letters_total"), 0.0);
    assert_eq!(metric_value(&body, "airport_hello_rejected_total"), 0.0);

    assert_valid_prometheus(&body);
}

/// A refused `hello` is an authentication event: it must be counted, and the
/// connection gauge must follow the socket down.
#[tokio::test]
async fn a_rejected_hello_and_its_connection_are_counted() {
    let server = spawn().await;
    let (access, _) = register(&server, "metrics-hello@example.com").await;
    let registered = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
    let (_, credential) =
        pair_device_with_key(&server, &access, "Metrics", Some(&registered)).await;

    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;

    let (_, body, _) = get_text(&server, "/metrics").await;
    assert_eq!(
        metric_value(&body, "airport_connections_active"),
        1.0,
        "a live socket must show up in the gauge"
    );
    assert_eq!(metric_value(&body, "airport_connections_opened_total"), 1.0);

    let replacement = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
    send_frame(
        &mut device,
        json!({ "v": 1, "type": "hello", "publicKey": replacement }),
    )
    .await;
    assert_eq!(read_type(&mut device, "error").await["code"], "forbidden");

    // The rejected socket is closed, so wait for the guard to run before
    // asserting the gauge and the close counter.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (_, body, _) = get_text(&server, "/metrics").await;
        if metric_value(&body, "airport_connections_active") == 0.0 {
            assert_eq!(metric_value(&body, "airport_hello_rejected_total"), 1.0);
            assert_eq!(metric_value(&body, "airport_connections_closed_total"), 1.0);
            assert_valid_prometheus(&body);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the rejected socket must unregister"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Queue depth is unacknowledged mail; the ack histogram records how long the
/// row waited. Both must move on a real delivery, not only in a unit test.
#[tokio::test]
async fn acknowledgements_move_the_queue_depth_and_the_latency_histogram() {
    let server = spawn().await;
    let (access, _) = register(&server, "metrics-ack@example.com").await;
    let (device_id, credential) = pair_device(&server, &access, "Ack").await;

    // The device is offline, so the message waits in the mailbox.
    let client_ticket = ticket(&server, &access, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    send_frame(
        &mut client,
        message(&device_id, "m-metrics", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    let receipt = read_type(&mut client, "ack").await;
    assert_eq!(receipt["status"], "queued", "{receipt}");

    let (_, body, _) = get_text(&server, "/metrics").await;
    assert_eq!(
        metric_value(&body, "airport_queue_depth"),
        1.0,
        "one unacknowledged row is queued:\n{body}"
    );
    assert_eq!(metric_value(&body, "airport_acks_applied_total"), 0.0);

    // The device connects, receives the replay, and acknowledges it.
    let device_ticket = ticket(&server, &credential, "device").await;
    let mut device = connect(&server, &device_ticket).await;
    read_type(&mut device, "welcome").await;
    let delivered = read_type(&mut device, "msg").await;
    assert_eq!(delivered["msgId"], "m-metrics");
    send_frame(
        &mut device,
        json!({ "v": 1, "type": "ack", "msgId": "m-metrics", "seq": delivered["seq"] }),
    )
    .await;

    // The ack is a database write, so poll instead of asserting once.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (_, body, _) = get_text(&server, "/metrics").await;
        if metric_value(&body, "airport_acks_applied_total") == 1.0 {
            assert_eq!(metric_value(&body, "airport_queue_depth"), 0.0);
            assert_eq!(
                metric_value(&body, "airport_ack_latency_seconds_count"),
                1.0
            );
            // Stored and acknowledged within a second, so the observation is in
            // the smallest buckets and the sum is below one second.
            assert_eq!(
                metric_value(&body, "airport_ack_latency_seconds_bucket{le=\"1\"}"),
                1.0,
                "{body}"
            );
            let sum = metric_value(&body, "airport_ack_latency_seconds_sum");
            assert!(
                (0.0..1.0).contains(&sum),
                "the observed latency must be a fraction of a second, got {sum}"
            );
            assert_valid_prometheus(&body);
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the ack was not reflected in /metrics"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// --- Device key rotation (A5) -----------------------------------------------

fn x25519_key(byte: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

fn key_fingerprint(key: &str) -> String {
    airport_server::crypto::public_key_fingerprint(key)
}

async fn rotate_key(
    server: &TestServer,
    device_id: &str,
    public_key: &str,
    expected_fingerprint: Option<&str>,
    token: Option<&str>,
) -> (u16, Value) {
    let mut body = json!({ "publicKey": public_key });
    if let Some(fingerprint) = expected_fingerprint {
        body["expectedFingerprint"] = json!(fingerprint);
    }
    post(
        server,
        &format!("/api/v1/devices/{device_id}/rotate-key"),
        body,
        token,
    )
    .await
}

#[tokio::test]
async fn rotating_a_device_key_updates_the_same_device_in_place() {
    let server = spawn().await;
    let (access, _) = register(&server, "rotate-key@example.com").await;
    let old_key = x25519_key(7);
    let new_key = x25519_key(9);
    let (device_id, _) = pair_device_with_key(&server, &access, "Laptop", Some(&old_key)).await;

    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        Some(&access),
    )
    .await;
    assert_eq!(status, 200, "key rotation failed: {body}");
    assert_eq!(
        body["device"]["id"], device_id,
        "the deviceId must not change"
    );
    assert_eq!(body["device"]["publicKey"], new_key);
    assert_eq!(
        body["device"]["publicKeyFingerprint"],
        key_fingerprint(&new_key)
    );
    assert!(
        body["auditEventId"]
            .as_str()
            .is_some_and(|id| id.starts_with("aud_")),
        "the response must name the audit row: {body}"
    );

    // The listing resolves the same row with the new fingerprint, not a second
    // device that would have orphaned every grant.
    let (status, list) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200, "device list failed: {list}");
    let devices = list["devices"].as_array().expect("devices");
    assert_eq!(
        devices.len(),
        1,
        "rotation must not mint a new device: {list}"
    );
    assert_eq!(devices[0]["id"], device_id);
    assert_eq!(
        devices[0]["publicKeyFingerprint"],
        key_fingerprint(&new_key)
    );
}

#[tokio::test]
async fn key_rotation_keeps_grants_and_queued_mail() {
    let server = spawn().await;
    let (owner, owner_id) = register(&server, "key-owner@example.com").await;
    let (_guest, _) = register(&server, "key-guest@example.com").await;
    let old_key = x25519_key(7);
    let new_key = x25519_key(9);
    let (device_id, _) = pair_device_with_key(&server, &owner, "Workstation", Some(&old_key)).await;

    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "key-guest@example.com",
            "label": "chat only",
            "allowedEvents": ["chat.*"]
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "grant failed: {grant}");
    let grant_id = grant["id"].as_str().expect("grant id").to_string();

    let queued = store::insert_message(
        &server.state.pool,
        NewMessage {
            id: "msg_key_rotation",
            target_device_id: &device_id,
            sender_key: "test",
            sender_user_id: &owner_id,
            sender_device_id: None,
            sender_connection_id: None,
            sender_public_key: None,
            msg_id: "key-rotation-queued",
            event: "chat.send",
            content_type: "text",
            payload: r#"{"text":"queued"}"#,
            enc: None,
            reply_to: None,
            expires_at: None,
            queue_limit: 10,
        },
    )
    .await
    .expect("queued message");
    assert!(matches!(queued, store::InsertOutcome::Inserted(_)));

    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 200, "key rotation failed: {body}");

    // The grant still points at the same device id.
    let (status, grants) = get(&server, "/api/v1/grants", Some(&owner)).await;
    assert_eq!(status, 200, "grant list failed: {grants}");
    let grants = grants["owned"].as_array().expect("owned grants");
    assert_eq!(
        grants.len(),
        1,
        "the grant must survive rotation: {grants:?}"
    );
    assert_eq!(grants[0]["id"], grant_id);
    assert_eq!(grants[0]["deviceId"], device_id);

    // The queued row still belongs to the device and is still deliverable.
    let pending = store::pending_messages(&server.state.pool, &device_id, 10)
        .await
        .expect("pending messages");
    assert_eq!(pending.len(), 1, "queued mail must survive rotation");
    assert_eq!(pending[0].msg_id, "key-rotation-queued");
    assert_eq!(pending[0].target_device_id, device_id);
}

#[tokio::test]
async fn a_stale_key_fingerprint_is_rejected() {
    let server = spawn().await;
    let (access, _) = register(&server, "stale-key@example.com").await;
    let old_key = x25519_key(7);
    let first_key = x25519_key(9);
    let second_key = x25519_key(11);
    let (device_id, _) = pair_device_with_key(&server, &access, "Laptop", Some(&old_key)).await;
    let old_fingerprint = key_fingerprint(&old_key);

    let (status, body) = rotate_key(
        &server,
        &device_id,
        &first_key,
        Some(&old_fingerprint),
        Some(&access),
    )
    .await;
    assert_eq!(status, 200, "first rotation failed: {body}");

    // A second caller that read the old fingerprint before the first rotation
    // must not clobber the winner.
    let (status, body) = rotate_key(
        &server,
        &device_id,
        &second_key,
        Some(&old_fingerprint),
        Some(&access),
    )
    .await;
    assert_eq!(status, 409, "a stale fingerprint must conflict: {body}");
    assert_eq!(body["error"]["code"], "conflict");

    let (status, list) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200);
    assert_eq!(
        list["devices"][0]["publicKey"], first_key,
        "the losing rotation must not overwrite the winner"
    );

    // Retrying from a fresh read succeeds.
    let (status, body) = rotate_key(
        &server,
        &device_id,
        &second_key,
        Some(&key_fingerprint(&first_key)),
        Some(&access),
    )
    .await;
    assert_eq!(status, 200, "retry after re-read failed: {body}");
    assert_eq!(body["device"]["publicKey"], second_key);
}

#[tokio::test]
async fn a_stale_device_credential_cannot_rotate_the_key() {
    let server = spawn().await;
    let (access, _) = register(&server, "stale-credential@example.com").await;
    let old_key = x25519_key(7);
    let new_key = x25519_key(9);
    let (device_id, credential) =
        pair_device_with_key(&server, &access, "Laptop", Some(&old_key)).await;

    // The existing credential rotation replaces the credential and leaves the
    // key alone, so the old credential is stale from that moment on.
    let (status, rotated) = post(
        &server,
        &format!("/api/v1/devices/{device_id}/rotate"),
        json!({}),
        Some(&access),
    )
    .await;
    assert_eq!(status, 200, "credential rotation failed: {rotated}");
    let new_credential = rotated["credential"].as_str().expect("new credential");

    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        Some(&credential),
    )
    .await;
    assert_eq!(status, 401, "a stale credential must be rejected: {body}");

    // The current credential can rotate the device's own key.
    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        Some(new_credential),
    )
    .await;
    assert_eq!(status, 200, "the current credential must rotate: {body}");
    assert_eq!(body["device"]["publicKey"], new_key);
}

#[tokio::test]
async fn a_device_credential_cannot_rotate_another_devices_key() {
    let server = spawn().await;
    let (access, _) = register(&server, "other-device@example.com").await;
    let first_key = x25519_key(7);
    let second_key = x25519_key(9);
    let (_first, first_credential) =
        pair_device_with_key(&server, &access, "First", Some(&first_key)).await;
    let (second_id, _) = pair_device_with_key(&server, &access, "Second", Some(&first_key)).await;

    let (status, body) = rotate_key(
        &server,
        &second_id,
        &second_key,
        Some(&key_fingerprint(&first_key)),
        Some(&first_credential),
    )
    .await;
    assert_eq!(status, 403, "cross-device rotation must be refused: {body}");
    assert_eq!(body["error"]["code"], "forbidden");
}

#[tokio::test]
async fn key_rotation_records_an_audit_event() {
    let server = spawn().await;
    let (access, user_id) = register(&server, "audit-key@example.com").await;
    let old_key = x25519_key(7);
    let new_key = x25519_key(9);
    let (device_id, credential) =
        pair_device_with_key(&server, &access, "Laptop", Some(&old_key)).await;

    // Rotate with the device credential so the audit row records the actor.
    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        Some(&credential),
    )
    .await;
    assert_eq!(status, 200, "key rotation failed: {body}");
    let audit_event_id = body["auditEventId"].as_str().expect("audit event id");

    let events = store::audit_events_for_device(&server.state.pool, &device_id)
        .await
        .expect("audit events");
    assert_eq!(events.len(), 1, "one rotation must write one audit row");
    let event = &events[0];
    assert_eq!(event.id, audit_event_id);
    assert_eq!(event.event, "device.key_rotated");
    assert_eq!(event.user_id, user_id, "who");
    assert_eq!(event.device_id.as_deref(), Some(device_id.as_str()));
    assert_eq!(event.actor_device_id.as_deref(), Some(device_id.as_str()));
    assert_eq!(
        event.old_fingerprint.as_deref(),
        Some(key_fingerprint(&old_key).as_str())
    );
    assert_eq!(
        event.new_fingerprint.as_deref(),
        Some(key_fingerprint(&new_key).as_str())
    );
    assert!(event.created_at > 0, "when");
}

#[tokio::test]
async fn key_rotation_requires_authentication_and_a_valid_key() {
    let server = spawn().await;
    let (access, _) = register(&server, "auth-key@example.com").await;
    let old_key = x25519_key(7);
    let new_key = x25519_key(9);
    let (device_id, _) = pair_device_with_key(&server, &access, "Laptop", Some(&old_key)).await;

    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        None,
    )
    .await;
    assert_eq!(status, 401, "unauthenticated rotation must fail: {body}");

    let (status, body) = rotate_key(
        &server,
        &device_id,
        "not-a-key",
        Some(&key_fingerprint(&old_key)),
        Some(&access),
    )
    .await;
    assert_eq!(status, 400, "an invalid key must be refused: {body}");

    // A different account cannot rotate this device's key.
    let (other, _) = register(&server, "not-owner@example.com").await;
    let (status, body) = rotate_key(
        &server,
        &device_id,
        &new_key,
        Some(&key_fingerprint(&old_key)),
        Some(&other),
    )
    .await;
    assert_eq!(
        status, 404,
        "another account must not see the device: {body}"
    );

    let (status, list) = get(&server, "/api/v1/devices", Some(&access)).await;
    assert_eq!(status, 200);
    assert_eq!(
        list["devices"][0]["publicKey"], old_key,
        "no failed call may write"
    );
}

// --- Grant expiry and workload binding (A-14) -------------------------------

/// An RFC 3339 deadline `secs` in the future, matching what the API accepts.
fn in_seconds(secs: i64) -> String {
    airport_server::util::iso(airport_server::util::now_secs() + secs)
}

#[tokio::test]
async fn an_expired_grant_reports_grant_expired() {
    let server = spawn().await;
    let (owner, _) = register(&server, "expiry-owner@example.com").await;
    let (guest, _) = register(&server, "expiry-guest@example.com").await;
    let (device_id, _) = pair_device(&server, &owner, "Expiring").await;

    let deadline = in_seconds(2);
    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "expiry-guest@example.com",
            "allowedEvents": ["*"],
            "expiresAt": deadline,
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{grant}");
    assert_eq!(grant["expiresAt"], deadline);
    assert!(grant["workload"].is_null());
    assert!(grant["audience"].is_null());

    let guest_ticket = ticket(&server, &guest, "client").await;
    let mut guest_socket = connect(&server, &guest_ticket).await;
    read_type(&mut guest_socket, "welcome").await;

    send_frame(
        &mut guest_socket,
        message(&device_id, "before-expiry", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    assert_eq!(
        read_type(&mut guest_socket, "ack").await["status"],
        "queued",
        "the grant is still valid before its deadline"
    );

    tokio::time::sleep(Duration::from_millis(2200)).await;

    send_frame(
        &mut guest_socket,
        message(&device_id, "after-expiry", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    let error = read_type(&mut guest_socket, "error").await;
    assert_eq!(error["code"], "grant_expired", "{error}");
    assert_eq!(error["msgId"], "after-expiry");
}

#[tokio::test]
async fn a_grant_bound_to_an_audience_rejects_another_workload() {
    let server = spawn().await;
    let (owner, _) = register(&server, "audience-owner@example.com").await;
    let (guest, _) = register(&server, "audience-guest@example.com").await;
    let (shared_device, _) = pair_device(&server, &owner, "Shared").await;
    let (bound_device, bound_credential) = pair_device(&server, &guest, "Bound").await;
    let (_other_device, other_credential) = pair_device(&server, &guest, "Other").await;

    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": shared_device,
            "granteeEmail": "audience-guest@example.com",
            "allowedEvents": ["*"],
            "audience": bound_device,
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{grant}");
    assert_eq!(grant["audience"], bound_device);

    // The bound device is the workload the grant names, so it may use it.
    let bound_ticket = ticket(&server, &bound_credential, "device").await;
    let mut bound = connect(&server, &bound_ticket).await;
    read_type(&mut bound, "welcome").await;
    send_frame(
        &mut bound,
        message(&shared_device, "bound-ok", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    assert_eq!(read_type(&mut bound, "ack").await["status"], "queued");

    // Another device of the same grantee is a different workload.
    let other_ticket = ticket(&server, &other_credential, "device").await;
    let mut other = connect(&server, &other_ticket).await;
    read_type(&mut other, "welcome").await;
    send_frame(
        &mut other,
        message(
            &shared_device,
            "other-denied",
            "chat.send",
            r#"{"text":"hi"}"#,
        ),
    )
    .await;
    let error = read_type(&mut other, "error").await;
    assert_eq!(error["code"], "grant_audience_mismatch", "{error}");

    // A browser session is `user:<id>`, which is not the bound device either.
    let client_ticket = ticket(&server, &guest, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    send_frame(
        &mut client,
        message(
            &shared_device,
            "client-denied",
            "chat.send",
            r#"{"text":"hi"}"#,
        ),
    )
    .await;
    assert_eq!(
        read_type(&mut client, "error").await["code"],
        "grant_audience_mismatch"
    );
}

#[tokio::test]
async fn a_grant_bound_to_a_workload_rejects_another_device() {
    let server = spawn().await;
    let (owner, _) = register(&server, "workload-owner@example.com").await;
    let (guest, _) = register(&server, "workload-guest@example.com").await;
    let (shared_device, _) = pair_device(&server, &owner, "Shared").await;
    let (bound_device, bound_credential) = pair_device(&server, &guest, "Agent").await;
    let (_other_device, other_credential) = pair_device(&server, &guest, "Laptop").await;

    let (status, grant) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": shared_device,
            "granteeEmail": "workload-guest@example.com",
            "allowedEvents": ["*"],
            "workload": bound_device,
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{grant}");
    assert_eq!(grant["workload"], bound_device);
    assert!(grant["audience"].is_null());

    let other_ticket = ticket(&server, &other_credential, "device").await;
    let mut other = connect(&server, &other_ticket).await;
    read_type(&mut other, "welcome").await;
    send_frame(
        &mut other,
        message(
            &shared_device,
            "wrong-workload",
            "chat.send",
            r#"{"text":"hi"}"#,
        ),
    )
    .await;
    assert_eq!(
        read_type(&mut other, "error").await["code"],
        "grant_audience_mismatch"
    );

    let bound_ticket = ticket(&server, &bound_credential, "device").await;
    let mut bound = connect(&server, &bound_ticket).await;
    read_type(&mut bound, "welcome").await;
    send_frame(
        &mut bound,
        message(
            &shared_device,
            "right-workload",
            "chat.send",
            r#"{"text":"hi"}"#,
        ),
    )
    .await;
    assert_eq!(read_type(&mut bound, "ack").await["status"], "queued");
}

#[tokio::test]
async fn grant_binding_validation_rejects_bad_expiry_and_bindings() {
    let server = spawn().await;
    let (owner, _) = register(&server, "binding-owner@example.com").await;
    let (_guest, _) = register(&server, "binding-guest@example.com").await;
    let (device_id, _) = pair_device(&server, &owner, "Validated").await;

    let past = airport_server::util::iso(airport_server::util::now_secs() - 60);
    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "binding-guest@example.com",
            "allowedEvents": ["*"],
            "expiresAt": past,
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 400, "a past deadline must be rejected: {body}");

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "binding-guest@example.com",
            "allowedEvents": ["*"],
            "workload": "w".repeat(129),
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(
        status, 400,
        "an over-long workload must be rejected: {body}"
    );

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "binding-guest@example.com",
            "allowedEvents": ["*"],
            "workload": "one",
            "audience": "two",
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(
        status, 400,
        "two different bindings could never match: {body}"
    );

    // The failures above must not have created a grant.
    let (status, list) = get(&server, "/api/v1/grants", Some(&owner)).await;
    assert_eq!(status, 200);
    assert!(list["owned"].as_array().expect("owned").is_empty());
}

// --- Owner model (audit A-04) ------------------------------------------------

/// The capability token configured on the test instance.
const ADMIN_TOKEN: &str = "airport-admin-capability-for-tests-0123456789";

/// A server that honours the admin capability. Without this the header is
/// ignored, which is the safe default for a real deployment.
async fn spawn_with_admin_capability() -> TestServer {
    let mut config = Config::dev_defaults();
    config.service_admin_token = Some(ADMIN_TOKEN.to_string());
    spawn_with(config).await
}

/// Register an account with an explicit owner identity, as the operator would,
/// then sign in.
async fn register_owned(
    server: &TestServer,
    email: &str,
    subject: &str,
    kind: &str,
) -> (String, String) {
    let (status, body) = post_with_headers(
        server,
        "/api/v1/auth/register",
        json!({
            "email": email,
            "password": PASSWORD,
            "displayName": "Owned",
            "ownerSubject": subject,
            "ownerKind": kind,
        }),
        &[("x-airport-admin-capability", ADMIN_TOKEN)],
    )
    .await;
    assert_eq!(status, 202, "registration failed: {body}");
    sign_in(server, email).await
}

async fn get_as_admin(server: &TestServer, path: &str, token: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .get(format!("{}{path}", server.http))
        .bearer_auth(token)
        .header("x-airport-admin-capability", ADMIN_TOKEN)
        .send()
        .await
        .expect("request");
    decode(response).await
}

async fn post_as_admin(server: &TestServer, path: &str, body: Value, token: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(format!("{}{path}", server.http))
        .bearer_auth(token)
        .header("x-airport-admin-capability", ADMIN_TOKEN)
        .json(&body)
        .send()
        .await
        .expect("request");
    decode(response).await
}

async fn delete_as_admin(server: &TestServer, path: &str, token: &str) -> (u16, Value) {
    let response = reqwest::Client::new()
        .delete(format!("{}{path}", server.http))
        .bearer_auth(token)
        .header("x-airport-admin-capability", ADMIN_TOKEN)
        .send()
        .await
        .expect("request");
    decode(response).await
}

async fn ticket_as_admin(server: &TestServer, token: &str, kind: &str) -> String {
    let (status, body) =
        post_as_admin(server, "/api/v1/tickets", json!({ "kind": kind }), token).await;
    assert_eq!(status, 201, "admin ticket failed: {body}");
    body["ticket"].as_str().expect("ticket").to_string()
}

/// User A must not see, manage, or connect to user B's device. The owner
/// boundary is in Airport now, not only in the Website's map.
#[tokio::test]
async fn a_user_cannot_list_manage_or_connect_to_another_owners_device() {
    let server = spawn().await;
    let (alice, alice_id) =
        register_owned(&server, "alice-a@example.com", "ekravo-user-a", "user").await;
    let (bob, _bob_id) =
        register_owned(&server, "bob-b@example.com", "ekravo-user-b", "user").await;
    let (bob_device, _bob_credential) = pair_device(&server, &bob, "Bob's laptop").await;

    // Listing is account-scoped, which is strictly inside the caller's owner
    // scope, so another owner's device is absent.
    let (status, body) = get(&server, "/api/v1/devices", Some(&alice)).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["devices"].as_array().expect("devices").is_empty(),
        "user A must not see user B's devices: {body}"
    );
    // Bob still sees his own device.
    let (status, body) = get(&server, "/api/v1/devices", Some(&bob)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("devices").len(), 1);

    // A known id is a scope violation, answered as such instead of pretending
    // the device does not exist.
    for path in [
        format!("/api/v1/devices/{bob_device}"),
        format!("/api/v1/devices/{bob_device}/rotate"),
    ] {
        let (status, body) = if path.ends_with("/rotate") {
            post(&server, &path, json!({}), Some(&alice)).await
        } else {
            delete(&server, &path, &alice).await
        };
        assert_eq!(status, 403, "{path}: {body}");
        assert_eq!(body["error"]["code"], "owner_mismatch", "{path}: {body}");
    }

    // Connect: a ticket naming a device outside the caller's scope is refused at
    // the handshake. The ticket is inserted directly so the check under test is
    // the connect path, not ticket minting.
    let raw_ticket = airport_server::auth::new_secret(32);
    store::create_ticket(
        &server.state.pool,
        &airport_server::util::new_id("tkt"),
        &sha256_hex(&raw_ticket),
        &alice_id,
        Some(&bob_device),
        "device",
        airport_server::util::now_secs() + 90,
        false,
    )
    .await
    .expect("ticket");
    assert_eq!(
        connect_status(&server, &raw_ticket).await,
        403,
        "a cross-owner device socket must be refused"
    );
}

/// User A must not send into user B's mailbox, and a grant must never join two
/// owners.
#[tokio::test]
async fn a_user_cannot_send_into_another_owners_mailbox_or_grant_their_device() {
    let server = spawn().await;
    let (alice, _alice_id) =
        register_owned(&server, "alice-a@example.com", "ekravo-user-a", "user").await;
    let (bob, _bob_id) =
        register_owned(&server, "bob-b@example.com", "ekravo-user-b", "user").await;
    let (bob_device, _bob_credential) = pair_device(&server, &bob, "Bob's laptop").await;
    let (alice_device, _alice_credential) = pair_device(&server, &alice, "Alice's laptop").await;

    // Sending across owners is `owner_mismatch`, not `forbidden`: the caller
    // never had access, and the two cases must stay distinguishable.
    let client_ticket = ticket(&server, &alice, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    send_frame(
        &mut client,
        message(&bob_device, "cross-1", "chat.send", "{}"),
    )
    .await;
    let error = read_type(&mut client, "error").await;
    assert_eq!(error["code"], "owner_mismatch", "{error}");

    // Creating a grant against Bob's device is a scope violation.
    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": bob_device,
            "granteeEmail": "alice-a@example.com",
            "allowedEvents": ["chat.*"],
        }),
        Some(&alice),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");

    // Sharing Alice's own device with Bob would join two owners, so it is
    // refused even though Alice owns the device.
    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": alice_device,
            "granteeEmail": "bob-b@example.com",
            "allowedEvents": ["chat.*"],
        }),
        Some(&alice),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");

    // Nothing was created on either side.
    let (_, list) = get(&server, "/api/v1/grants", Some(&alice)).await;
    assert!(list["owned"].as_array().expect("owned").is_empty());
}

/// A `service` caller that presents the admin capability keeps today's
/// shared-account behaviour; without it, it is confined like any other owner.
#[tokio::test]
async fn a_service_caller_with_the_admin_capability_acts_across_owners() {
    let server = spawn_with_admin_capability().await;
    let (service, _service_id) =
        register_owned(&server, "website@example.com", "website", "service").await;
    let (bob, _bob_id) =
        register_owned(&server, "bob-b@example.com", "ekravo-user-b", "user").await;
    let (_guest, _guest_id) =
        register_owned(&server, "guest-b@example.com", "ekravo-user-b", "user").await;
    let (bob_device, _bob_credential) = pair_device(&server, &bob, "Bob's laptop").await;

    // Without the capability the service account stays inside its own scope.
    let (status, body) = get(&server, "/api/v1/devices?all=true", Some(&service)).await;
    assert_eq!(status, 403, "{body}");
    let client_ticket = ticket(&server, &service, "client").await;
    let mut client = connect(&server, &client_ticket).await;
    read_type(&mut client, "welcome").await;
    send_frame(
        &mut client,
        message(&bob_device, "no-cap-1", "chat.send", "{}"),
    )
    .await;
    assert_eq!(
        read_type(&mut client, "error").await["code"],
        "owner_mismatch"
    );

    // The capability is only meaningful for a `service` owner: a `user` account
    // that sends the same header is still confined.
    let (status, body) = get_as_admin(&server, "/api/v1/devices?all=true", &bob).await;
    assert_eq!(status, 403, "{body}");

    // With the capability the admin listing spans owners and names them.
    let (status, body) = get_as_admin(&server, "/api/v1/devices?all=true", &service).await;
    assert_eq!(status, 200, "{body}");
    let device = body["devices"]
        .as_array()
        .expect("devices")
        .iter()
        .find(|device| device["id"] == bob_device.as_str())
        .expect("Bob's device in the admin listing");
    assert_eq!(device["owner"]["subject"], "ekravo-user-b");
    assert_eq!(device["owner"]["kind"], "user");

    // A send into Bob's mailbox is accepted without a grant, exactly as the
    // shared service account worked before the owner model.
    let admin_ticket = ticket_as_admin(&server, &service, "client").await;
    let mut admin = connect(&server, &admin_ticket).await;
    read_type(&mut admin, "welcome").await;
    send_frame(
        &mut admin,
        message(&bob_device, "admin-1", "chat.send", r#"{"text":"hi"}"#),
    )
    .await;
    assert_eq!(read_type(&mut admin, "ack").await["status"], "queued");

    // And it can create a grant inside Bob's scope. The grant belongs to Bob's
    // account, not to the service account that created it.
    let (status, body) = post_as_admin(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": bob_device,
            "granteeEmail": "guest-b@example.com",
            "allowedEvents": ["chat.*"],
        }),
        &service,
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert_eq!(body["granteeEmail"], "guest-b@example.com");
    let (status, body) = get(&server, "/api/v1/grants", Some(&bob)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["owned"].as_array().expect("owned").len(),
        1,
        "the grant must belong to the device's owner: {body}"
    );
    let (status, body) = get(&server, "/api/v1/grants", Some(&service)).await;
    assert_eq!(status, 200);
    assert!(
        body["owned"].as_array().expect("owned").is_empty(),
        "the service account must not own another owner's grant: {body}"
    );
}

/// Operator-driven registration without an owner identity keeps the pre-A-04
/// behaviour: it joins the shared service scope, so a grant between two such
/// accounts still works.
#[tokio::test]
async fn default_registration_keeps_the_shared_service_scope() {
    let server = spawn().await;
    let (owner, _) = register(&server, "shared-owner@example.com").await;
    let (guest, _) = register(&server, "shared-guest@example.com").await;
    let (device_id, _credential) = pair_device(&server, &owner, "Shared").await;

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "shared-guest@example.com",
            "allowedEvents": ["chat.*"],
        }),
        Some(&owner),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    let (status, shared) = get(&server, "/api/v1/devices/shared", Some(&guest)).await;
    assert_eq!(status, 200);
    assert_eq!(shared["devices"].as_array().expect("shared").len(), 1);
}

/// Registration must not let an unauthenticated caller assert another tenant's
/// owner subject. Without the capability the claim is rejected outright, and a
/// plain account that does register lands in its own scope and cannot touch
/// another account's device.
#[tokio::test]
async fn registration_cannot_assert_a_foreign_owner_subject() {
    let server = spawn().await;

    // A caller that names an owner without the operator capability is rejected.
    let (status, body) = post(
        &server,
        "/api/v1/auth/register",
        json!({
            "email": "intruder@example.com",
            "password": PASSWORD,
            "ownerSubject": "ekravo-user-victim",
            "ownerKind": "user",
        }),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "invalid_request", "{body}");

    // The rejected attempt created nothing.
    let (status, _) = post(
        &server,
        "/api/v1/auth/login",
        json!({ "email": "intruder@example.com", "password": PASSWORD }),
        None,
    )
    .await;
    assert_eq!(status, 401);

    // `ownerKind` alone is the same claim and is rejected the same way.
    let (status, body) = post(
        &server,
        "/api/v1/auth/register",
        json!({
            "email": "intruder@example.com",
            "password": PASSWORD,
            "ownerKind": "service",
        }),
        None,
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // A plain self-registration lands in its own scope: it can neither read,
    // revoke, rotate nor grant another account's device.
    let (victim, _) =
        register_owned(&server, "victim@example.com", "ekravo-user-victim", "user").await;
    let (victim_device, _) = pair_device(&server, &victim, "Victim's laptop").await;
    let (intruder, _) = register_self(&server, "intruder@example.com").await;

    let (status, body) = get(&server, "/api/v1/devices", Some(&intruder)).await;
    assert_eq!(status, 200);
    assert!(
        body["devices"].as_array().expect("devices").is_empty(),
        "a self-registered account must not see another owner's devices: {body}"
    );

    let (status, body) = delete(
        &server,
        &format!("/api/v1/devices/{victim_device}"),
        &intruder,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");

    let (status, body) = post(
        &server,
        &format!("/api/v1/devices/{victim_device}/rotate"),
        json!({}),
        Some(&intruder),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": victim_device,
            "granteeEmail": "intruder@example.com",
            "allowedEvents": ["chat.*"],
        }),
        Some(&intruder),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");

    // The victim's device is still live and still visible to its owner.
    let (status, body) = get(&server, "/api/v1/devices", Some(&victim)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("devices").len(), 1);
}

/// The admin capability must work on the incident-response paths, not only on
/// reads: a service caller with the capability revokes and rotates another
/// owner's device, while the same caller without it gets `owner_mismatch`.
#[tokio::test]
async fn an_admin_can_revoke_and_rotate_another_owners_device() {
    let server = spawn_with_admin_capability().await;
    let (service, _) = register_owned(&server, "ops@example.com", "website", "service").await;
    let (bob, _) =
        register_owned(&server, "bob-b@example.com", "ekravo-user-b", "user").await;
    let (bob_device, _) = pair_device(&server, &bob, "Bob's laptop").await;

    // Without the capability the service account is confined.
    let (status, body) = delete(
        &server,
        &format!("/api/v1/devices/{bob_device}"),
        &service,
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");
    let (status, body) = post(
        &server,
        &format!("/api/v1/devices/{bob_device}/rotate"),
        json!({}),
        Some(&service),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["code"], "owner_mismatch", "{body}");

    // With the capability the rotation applies to Bob's device, not the
    // admin's account, so it answers 200 instead of the old misleading 404.
    let (status, body) = post_as_admin(
        &server,
        &format!("/api/v1/devices/{bob_device}/rotate"),
        json!({}),
        &service,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["device"]["id"], bob_device.as_str(), "{body}");

    // And the revoke succeeds the same way.
    let (status, body) = delete_as_admin(
        &server,
        &format!("/api/v1/devices/{bob_device}"),
        &service,
    )
    .await;
    assert_eq!(status, 204, "{body}");

    // The revoke is durable: Bob's device is gone from his list.
    let (status, body) = get(&server, "/api/v1/devices", Some(&bob)).await;
    assert_eq!(status, 200);
    assert!(
        body["devices"].as_array().expect("devices").is_empty(),
        "the revoked device must disappear for its owner: {body}"
    );
}

/// A grant may join two accounts of the same owner (a tenant and one of its
/// members). That is the branch a per-account registration would otherwise
/// make unreachable, and both grant views must agree on it.
#[tokio::test]
async fn a_grant_between_two_accounts_in_one_owner_scope_is_received() {
    let server = spawn().await;
    let (tenant, _) =
        register_owned(&server, "tenant-admin@example.com", "ekravo-tenant-x", "tenant").await;
    let (member, _) =
        register_owned(&server, "tenant-member@example.com", "ekravo-tenant-x", "user").await;
    let (device_id, _) = pair_device(&server, &tenant, "Tenant printer").await;

    let (status, body) = post(
        &server,
        "/api/v1/grants",
        json!({
            "deviceId": device_id,
            "granteeEmail": "tenant-member@example.com",
            "allowedEvents": ["chat.*"],
        }),
        Some(&tenant),
    )
    .await;
    assert_eq!(status, 201, "{body}");

    let (status, body) = get(&server, "/api/v1/grants", Some(&member)).await;
    assert_eq!(status, 200, "{body}");
    let received = body["received"].as_array().expect("received");
    assert_eq!(received.len(), 1, "{body}");
    assert_eq!(received[0]["deviceId"], device_id.as_str(), "{body}");

    let (status, body) = get(&server, "/api/v1/devices/shared", Some(&member)).await;
    assert_eq!(status, 200);
    assert_eq!(body["devices"].as_array().expect("devices").len(), 1);
}
