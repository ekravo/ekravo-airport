import test from "node:test";
import assert from "node:assert/strict";

import { AirportClient } from "../dist/index.js";

class FakeWebSocket {
  static instances = [];

  constructor(url) {
    this.url = url;
    this.listeners = new Map();
    this.readyState = 0;
    this.sent = [];
    FakeWebSocket.instances.push(this);
  }

  addEventListener(type, handler) {
    const handlers = this.listeners.get(type) ?? [];
    handlers.push(handler);
    this.listeners.set(type, handlers);
  }

  dispatch(type, event = {}) {
    for (const handler of this.listeners.get(type) ?? []) handler(event);
  }

  /** Move the socket to OPEN and let the client send its `hello`. */
  open() {
    this.readyState = 1;
    this.dispatch("open", {});
  }

  /** Deliver one server frame to the client, as a browser would. */
  receive(frame) {
    this.dispatch("message", { data: JSON.stringify(frame) });
  }

  send(data) {
    this.sent.push(JSON.parse(String(data)));
  }

  close() {
    this.readyState = 3;
    this.dispatch("close", {});
  }
}

function welcomeFrame() {
  return {
    v: 1,
    type: "welcome",
    protocolVersion: 1,
    connectionId: "conn_1",
    userId: "usr_1",
    role: "client",
    serverTime: 1_767_225_600,
    limits: { heartbeatMs: 25_000 },
  };
}

function ticketResponse() {
  return response({
    ticket: "ticket-1",
    kind: "client",
    expiresAt: "2026-01-01T00:01:30Z",
    path: "/v1/connect?ticket=ticket-1",
    url: "ws://airport.test/v1/connect?ticket=ticket-1",
  });
}

function response(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

test("concurrent 401s share one refresh-token rotation", async () => {
  let refreshCalls = 0;
  let meCalls = 0;
  const fetch = async (input, init = {}) => {
    const url = String(input);
    if (url.endsWith("/api/v1/auth/refresh")) {
      refreshCalls += 1;
      assert.equal(JSON.parse(init.body).refreshToken, "refresh-1");
      return response({
        accessToken: "access-2",
        refreshToken: "refresh-2",
        tokenType: "Bearer",
        expiresIn: 900,
      });
    }
    if (url.endsWith("/api/v1/me")) {
      meCalls += 1;
      const authorization = new Headers(init.headers).get("authorization");
      if (authorization === "Bearer access-1") {
        return response({ error: { code: "unauthorized", message: "expired" } }, 401);
      }
      return response({
        user: {
          id: "usr_1",
          email: "test@example.com",
          createdAt: "2026-01-01T00:00:00Z",
        },
        devices: 0,
      });
    }
    throw new Error(`unexpected request: ${url}`);
  };

  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch,
    WebSocket: FakeWebSocket,
  });
  client.setTokens("access-1", "refresh-1");

  const results = await Promise.all([client.me(), client.me()]);
  assert.equal(refreshCalls, 1);
  assert.ok(meCalls >= 3);
  assert.equal(results[0].user.id, "usr_1");
  assert.deepEqual(client.tokens, {
    accessToken: "access-2",
    refreshToken: "refresh-2",
  });
});

test("an HTTP request has a deadline that includes body reading", async () => {
  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch: () => new Promise(() => {}),
    WebSocket: FakeWebSocket,
    requestTimeoutMs: 10,
  });
  client.setTokens("access-1");

  await assert.rejects(client.me(), (error) => error?.code === "timeout");
});

test("a WebSocket that never reaches welcome fails the ready promise", async () => {
  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch: async () => ticketResponse(),
    WebSocket: FakeWebSocket,
    connectTimeoutMs: 10,
  });

  const connection = client.connect({ autoReconnect: false });
  const errors = [];
  connection.on("error", (error) => errors.push(error));

  await assert.rejects(
    connection.ready,
    (error) => /closed before it opened/.test(error.message),
  );
  assert.equal(errors[0]?.code, "connect_timeout");
});

function msgFrame(overrides = {}) {
  return {
    v: 1,
    type: "msg",
    deliveryId: "dlv_1",
    msgId: "msg_inflight",
    seq: 1,
    from: { userId: "usr_1", deviceId: "dev_1", connectionId: "conn_2" },
    event: "echo",
    payload: "in flight",
    contentType: "text",
    createdAt: 1_767_225_600,
    ...overrides,
  };
}

async function openConnection() {
  const before = FakeWebSocket.instances.length;
  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch: async () => ticketResponse(),
    WebSocket: FakeWebSocket,
  });
  client.setTokens("access-1");
  const connection = client.connect({ autoReconnect: false });
  // The socket is created once the ticket request resolves.
  let socket;
  for (let attempt = 0; attempt < 100 && !socket; attempt += 1) {
    socket = FakeWebSocket.instances[before];
    if (!socket) await new Promise((resolve) => setTimeout(resolve, 1));
  }
  assert.ok(socket, "the client never opened a socket");
  socket.open();
  socket.receive(welcomeFrame());
  await connection.ready;
  return { client, connection, socket };
}

test("a frame arriving after revoked does not throw and is not delivered", async () => {
  const { connection, socket } = await openConnection();
  const messages = [];
  const errors = [];
  connection.on("message", (message) => messages.push(message));
  connection.on("error", (error) => errors.push(error));

  socket.receive({ v: 1, type: "revoked", reason: "the device was revoked" });
  assert.equal(connection.currentState, "closed");
  assert.equal(errors.at(-1)?.code, "revoked");

  // The socket had already buffered this frame when the session was torn down.
  // Before the fix `ack()` threw out of the message listener, which Node
  // rethrows as an uncaught exception and exits the process.
  const sentBefore = socket.sent.length;
  assert.doesNotThrow(() => socket.receive(msgFrame()));

  assert.deepEqual(messages, []);
  assert.equal(socket.sent.length, sentBefore);
});

test("an ack on a CLOSING socket is dropped instead of thrown", async () => {
  const { connection, socket } = await openConnection();
  const messages = [];
  connection.on("message", (message) => messages.push(message));

  // CLOSING, but the connection has not been closed yet: the frame still
  // decodes and reaches the application, only the ack is undeliverable.
  socket.readyState = 2;
  assert.doesNotThrow(() => socket.receive(msgFrame({ msgId: "msg_closing" })));

  assert.equal(messages.length, 1);
  assert.equal(
    socket.sent.some((frame) => frame.type === "ack"),
    false,
  );
});

test("reply refuses to fall back to plaintext when the peer has no key", async () => {
  const { connection, socket } = await openConnection();
  const messages = [];
  connection.on("message", (message) => messages.push(message));

  // A peer that never sent `hello` advertises no key, so `from.publicKey` is
  // absent. Encrypting is then impossible, and a silent plaintext fallback is
  // not acceptable.
  socket.receive(
    msgFrame({
      msgId: "msg_nokey",
      from: { userId: "usr_2", deviceId: "dev_2", connectionId: "conn_3" },
    }),
  );
  assert.equal(messages.length, 1);
  assert.equal(messages[0].from.publicKey, undefined);

  const sentBefore = socket.sent.length;
  assert.throws(
    () => connection.reply(messages[0], { text: "hi" }),
    (error) => error?.code === "no_peer_key",
  );
  assert.equal(socket.sent.length, sentBefore, "no frame may be sent");

  // Plaintext is still available, but only when asked for explicitly.
  connection.reply(messages[0], { text: "hi" }, { encrypt: false });
  assert.equal(socket.sent.length, sentBefore + 1);
  const frame = socket.sent.at(-1);
  assert.equal(frame.type, "msg");
  assert.equal(frame.enc, undefined, "an explicit plaintext reply carries no header");
  assert.equal(frame.contentType, "json");
  assert.deepEqual(frame.to, { kind: "connection", id: "conn_3" });
  assert.equal(frame.replyTo, "msg_nokey");
});

test("the dedupe set evicts one id at a time instead of clearing", async () => {
  const { connection, socket } = await openConnection();
  const delivered = [];
  connection.on("message", (message) => delivered.push(message.msgId));

  const total = 4097;
  for (let index = 1; index <= total; index += 1) {
    socket.receive(msgFrame({ msgId: `msg_${index}`, seq: index }));
  }
  assert.equal(delivered.length, total);

  // The oldest ids are evicted to stay bounded, but a replay of the most recent
  // ones must still be recognized. Before the fix the 4097th frame cleared the
  // whole set, so this replay was delivered a second time.
  socket.receive(msgFrame({ msgId: `msg_${total - 1}`, seq: total - 1 }));

  assert.equal(
    delivered.filter((msgId) => msgId === `msg_${total - 1}`).length,
    1,
  );
  assert.equal(delivered.length, total);
});

// Schemes are case-insensitive (RFC 3986 §3.1), so an `HTTPS://` base must not
// slip past the guard that stops a server-advertised plaintext ticket URL.
for (const baseUrl of ["https://airport.test", "HTTPS://airport.test"]) {
  test(`an https base refuses a plaintext ticket URL and does not reconnect (${baseUrl})`, async () => {
    const before = FakeWebSocket.instances.length;
    let ticketCalls = 0;
    const client = new AirportClient({
      baseUrl,
      fetch: async () => {
        ticketCalls += 1;
        return ticketResponse();
      },
      WebSocket: FakeWebSocket,
    });
    client.setTokens("access-1");

    // Reconnect is enabled on purpose: a downgraded transport is permanent, so
    // the client must stop instead of retrying into the same cleartext socket.
    // `reconnectMinMs: 1` keeps any scheduled timer inside this test's reach.
    const connection = client.connect({ autoReconnect: true, reconnectMinMs: 1 });
    const errors = [];
    const closes = [];
    connection.on("error", (error) => errors.push(error));
    connection.on("close", (event) => closes.push(event));
    // Attached synchronously so the rejection is never unhandled, then awaited
    // below: a consumer `await`ing `ready` must fail instead of hanging.
    const readyRejection = assert.rejects(
      connection.ready,
      (error) => error.code === "insecure_transport",
    );

    for (let attempt = 0; attempt < 100 && errors.length === 0; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }

    await readyRejection;
    assert.equal(errors.length, 1, "exactly one error is emitted");
    assert.equal(errors[0].code, "insecure_transport");
    assert.equal(errors[0].fatal, true);
    assert.equal(FakeWebSocket.instances.length, before, "no socket may be opened");
    assert.equal(connection.currentState, "closed");
    assert.deepEqual(closes, [{ reconnecting: false }]);
    assert.equal(connection.reconnectTimer, undefined, "no reconnect timer may be scheduled");
    assert.equal(connection.attempts, 0, "no reconnect attempt may be counted");

    // A timer, had one been scheduled, would fire within `reconnectMinMs` plus
    // the 250 ms jitter ceiling; 300 ms makes the wait below meaningful.
    await new Promise((resolve) => setTimeout(resolve, 300));
    assert.equal(FakeWebSocket.instances.length, before, "no reconnect may open a socket");
    assert.equal(ticketCalls, 1, "the client must not ask for another ticket");
  });
}

// A `wss:` ticket URL is accepted whatever the case of its scheme, which is
// what RFC 3986 §3.1 requires and what `url::Url` already dialled.
for (const ticketUrl of [
  "wss://airport.test/v1/connect?ticket=ticket-1",
  "WSS://airport.test/v1/connect?ticket=ticket-1",
]) {
  test(`an https base still opens a wss ticket normally (${ticketUrl})`, async () => {
    const before = FakeWebSocket.instances.length;
    const client = new AirportClient({
      baseUrl: "https://airport.test",
      fetch: async () =>
        response({
          ticket: "ticket-1",
          kind: "client",
          expiresAt: "2026-01-01T00:01:30Z",
          path: "/v1/connect?ticket=ticket-1",
          url: ticketUrl,
        }),
      WebSocket: FakeWebSocket,
    });
    client.setTokens("access-1");
    const connection = client.connect({ autoReconnect: false });
    const errors = [];
    connection.on("error", (error) => errors.push(error));

    let socket;
    for (let attempt = 0; attempt < 100 && !socket; attempt += 1) {
      socket = FakeWebSocket.instances[before];
      if (!socket) await new Promise((resolve) => setTimeout(resolve, 1));
    }
    assert.ok(socket, "the client never opened a socket");
    assert.equal(socket.url, ticketUrl);
    socket.open();
    socket.receive(welcomeFrame());
    await connection.ready;

    assert.equal(connection.currentState, "open");
    assert.deepEqual(errors, []);
    connection.close();
  });
}
