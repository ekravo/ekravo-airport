import test from "node:test";
import assert from "node:assert/strict";

import {
  AirportClient,
  generateIdentity,
  publicKeyFingerprint,
  seal,
} from "../dist/index.js";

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

test("register posts the account, then logs in for the session", async () => {
  const calls = [];
  const fetch = async (input, init = {}) => {
    const url = String(input);
    calls.push({ url, method: init.method, body: JSON.parse(init.body) });
    if (url.endsWith("/api/v1/auth/register")) {
      // The registration contract: 202 with no session tokens.
      return response(
        { status: "accepted", message: "registration received; sign in" },
        202,
      );
    }
    if (url.endsWith("/api/v1/auth/login")) {
      return response({
        user: { id: "usr_1", email: "new@example.com", createdAt: "2026-01-01T00:00:00Z" },
        accessToken: "access-1",
        refreshToken: "refresh-1",
        tokenType: "Bearer",
        expiresIn: 900,
      });
    }
    throw new Error(`unexpected request: ${url}`);
  };
  const issued = [];
  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch,
    WebSocket: FakeWebSocket,
    onTokens: (tokens) => issued.push(tokens),
  });

  const result = await client.register("new@example.com", "correct horse", "New User");

  assert.deepEqual(
    calls.map((call) => call.url.replace("http://airport.test", "")),
    ["/api/v1/auth/register", "/api/v1/auth/login"],
    "registration is followed by a login",
  );
  assert.deepEqual(calls[0].body, {
    email: "new@example.com",
    password: "correct horse",
    displayName: "New User",
  });
  assert.deepEqual(calls[1].body, {
    email: "new@example.com",
    password: "correct horse",
  });
  assert.equal(result.user.id, "usr_1");
  assert.equal(result.accessToken, "access-1");
  assert.deepEqual(client.tokens, {
    accessToken: "access-1",
    refreshToken: "refresh-1",
  });
  assert.deepEqual(issued, [
    { accessToken: "access-1", refreshToken: "refresh-1", expiresIn: 900 },
  ]);
});

test("a duplicate registration still ends with a session", async () => {
  // The server answers 202 for a taken address exactly as it does for a new
  // one, so the client must not treat the second call as a failure.
  const accounts = new Map();
  const calls = [];
  const fetch = async (input, init = {}) => {
    const url = String(input);
    const body = JSON.parse(init.body);
    calls.push({ url, body });
    if (url.endsWith("/api/v1/auth/register")) {
      if (!accounts.has(body.email)) accounts.set(body.email, body.password);
      return response(
        { status: "accepted", message: "registration received; sign in" },
        202,
      );
    }
    if (url.endsWith("/api/v1/auth/login")) {
      if (accounts.get(body.email) !== body.password) {
        return response({ error: { code: "unauthorized", message: "bad credentials" } }, 401);
      }
      return response({
        user: { id: "usr_1", email: body.email, createdAt: "2026-01-01T00:00:00Z" },
        accessToken: "access-1",
        refreshToken: "refresh-1",
        tokenType: "Bearer",
        expiresIn: 900,
      });
    }
    throw new Error(`unexpected request: ${url}`);
  };
  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch,
    WebSocket: FakeWebSocket,
  });

  await client.register("taken@example.com", "correct horse");
  const result = await client.register("taken@example.com", "correct horse");

  assert.equal(calls.length, 4, "each registration posts register and then login");
  assert.equal(result.user.email, "taken@example.com");
  assert.equal(result.accessToken, "access-1");
  assert.deepEqual(client.tokens, {
    accessToken: "access-1",
    refreshToken: "refresh-1",
  });
});

test("register reports the login error when the password is wrong", async () => {
  const fetch = async (input) => {
    const url = String(input);
    if (url.endsWith("/api/v1/auth/register")) {
      return response(
        { status: "accepted", message: "registration received; sign in" },
        202,
      );
    }
    return response(
      { error: { code: "unauthorized", message: "invalid email or password" } },
      401,
    );
  };
  const client = new AirportClient({
    baseUrl: "http://airport.test",
    fetch,
    WebSocket: FakeWebSocket,
  });

  await assert.rejects(
    client.register("taken@example.com", "wrong horse"),
    (error) =>
      error?.status === 401 &&
      error?.code === "unauthorized" &&
      error?.message === "invalid email or password",
  );
  assert.deepEqual(client.tokens, { accessToken: undefined, refreshToken: undefined });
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

const encoder = new TextEncoder();

/**
 * A frame sealed to somebody else's key: the header and the ciphertext are
 * well formed, so `open()` fails on the tag instead of on a shape check. That
 * is exactly what an undecryptable delivery looks like in the wild.
 */
function undecryptableFrame(overrides = {}) {
  const msgId = overrides.msgId ?? "msg_enc";
  const event = overrides.event ?? "echo";
  const stranger = generateIdentity();
  const sealed = seal(stranger.publicKey, encoder.encode("lost"), msgId, event);
  return msgFrame({
    msgId,
    event,
    payload: sealed.payload,
    contentType: "binary",
    enc: sealed.enc,
    ...overrides,
  });
}

/** A frame the client under test can actually open. */
function encryptedFrame(client, msgId = "msg_enc", event = "echo", text = "hello") {
  const sealed = seal(client.publicKey, encoder.encode(text), msgId, event);
  return msgFrame({
    msgId,
    event,
    payload: sealed.payload,
    contentType: "binary",
    enc: sealed.enc,
  });
}

function acks(socket) {
  return socket.sent.filter((frame) => frame.type === "ack");
}

test("an undecryptable frame emits decrypt_failed and is not acked", async () => {
  const { connection, socket } = await openConnection();
  const errors = [];
  const messages = [];
  connection.on("error", (error) => errors.push(error));
  connection.on("message", (message) => messages.push(message));

  const sentBefore = socket.sent.length;
  socket.receive(undecryptableFrame());

  assert.equal(errors.length, 1);
  assert.equal(errors[0].code, "decrypt_failed");
  assert.equal(errors[0].msgId, "msg_enc");
  assert.deepEqual(messages, [], "an undecryptable frame is never emitted as a message");
  assert.deepEqual(acks(socket), [], "nothing may be acked");
  assert.equal(socket.sent.length, sentBefore, "no frame at all may be sent");
});

test("the same undecryptable frame delivered twice still emits decrypt_failed and is not acked", async () => {
  const { connection, socket } = await openConnection();
  const errors = [];
  connection.on("error", (error) => errors.push(error));

  // The server redelivers because the first delivery was never acked. Before
  // the fix the id was recorded before the decode attempt, so this redelivery
  // hit the dedupe branch, was acked, and the message was lost for good.
  const frame = undecryptableFrame();
  socket.receive(frame);
  socket.receive(frame);

  assert.equal(errors.length, 2, "both deliveries are reported");
  assert.deepEqual(
    errors.map((error) => error.code),
    ["decrypt_failed", "decrypt_failed"],
  );
  assert.deepEqual(acks(socket), [], "an unreadable frame must never be acked");
});

test("a later valid frame with the same msgId is emitted and acked", async () => {
  const { client, connection, socket } = await openConnection();
  const errors = [];
  const messages = [];
  connection.on("error", (error) => errors.push(error));
  connection.on("message", (message) => messages.push(message));

  // The id of the failed delivery must not be poisoned: a redelivery that the
  // client can now read still reaches the application.
  socket.receive(undecryptableFrame());
  assert.equal(errors.length, 1);
  assert.deepEqual(acks(socket), []);

  socket.receive(encryptedFrame(client));

  assert.equal(messages.length, 1, "the valid delivery is emitted");
  assert.equal(messages[0].msgId, "msg_enc");
  assert.equal(messages[0].data, "hello");
  assert.equal(messages[0].encrypted, true);
  assert.deepEqual(
    acks(socket).map((frame) => frame.msgId),
    ["msg_enc"],
  );

  // And once it decoded, a replay of the same id is deduped but re-acked.
  socket.receive(encryptedFrame(client));
  assert.equal(messages.length, 1, "a decoded id is deduped");
  assert.deepEqual(
    acks(socket).map((frame) => frame.msgId),
    ["msg_enc", "msg_enc"],
  );
});

test("an unexpected close backs off, caps the delay, and fetches a fresh ticket per attempt", async () => {
  const realSetTimeout = globalThis.setTimeout;
  const realRandom = Math.random;
  const before = FakeWebSocket.instances.length;
  const delays = [];
  let ticketCalls = 0;

  // Deterministic jitter: the client adds up to 250 ms of random spread on top
  // of the exponential delay.
  Math.random = () => 0;
  // Run reconnect timers immediately instead of waiting for them, but record
  // the delay the client asked for. Anything at or above one second is the
  // connect timeout, which is left alone.
  globalThis.setTimeout = (fn, delay, ...args) => {
    if (delay < 1000) {
      delays.push(delay);
      return realSetTimeout(fn, 0, ...args);
    }
    return realSetTimeout(fn, delay, ...args);
  };

  const wait = (ms) => new Promise((resolve) => realSetTimeout(resolve, ms));
  const socketAt = async (index) => {
    for (let attempt = 0; attempt < 200; attempt += 1) {
      const socket = FakeWebSocket.instances[index];
      if (socket) return socket;
      await wait(1);
    }
    throw new Error(`no socket was opened at index ${index}`);
  };

  let client;
  let connection;
  try {
    client = new AirportClient({
      baseUrl: "http://airport.test",
      fetch: async () => {
        ticketCalls += 1;
        const ticket = `ticket-${ticketCalls}`;
        return response({
          ticket,
          kind: "client",
          expiresAt: "2026-01-01T00:01:30Z",
          path: `/v1/connect?ticket=${ticket}`,
          url: `ws://airport.test/v1/connect?ticket=${ticket}`,
        });
      },
      WebSocket: FakeWebSocket,
    });
    client.setTokens("access-1");

    connection = client.connect({
      autoReconnect: true,
      reconnectMinMs: 10,
      reconnectMaxMs: 40,
    });
    const errors = [];
    connection.on("error", (error) => errors.push(error));

    const first = await socketAt(before);
    first.open();
    first.receive(welcomeFrame());
    await connection.ready;
    assert.equal(ticketCalls, 1);

    // Four unexpected closes: the delay doubles each time until it hits
    // `reconnectMaxMs`, and every attempt asks for its own single-use ticket.
    for (let attempt = 1; attempt <= 4; attempt += 1) {
      const socket = FakeWebSocket.instances[before + attempt - 1];
      socket.close();
      const next = await socketAt(before + attempt);
      assert.equal(ticketCalls, attempt + 1, `attempt ${attempt} fetched a fresh ticket`);
      assert.equal(next.url, `ws://airport.test/v1/connect?ticket=ticket-${attempt + 1}`);
      next.open();
    }

    assert.deepEqual(delays, [10, 20, 40, 40], "doubles, then holds at the cap");
    assert.equal(connection.attempts, 4);
    assert.equal(errors.length, 0, "a reconnect is not an error");
    assert.equal(
      new Set(FakeWebSocket.instances.slice(before).map((socket) => socket.url)).size,
      5,
      "no two attempts reuse a ticket",
    );
  } finally {
    Math.random = realRandom;
    globalThis.setTimeout = realSetTimeout;
    connection?.close();
  }
});

/** A frame from a peer that advertises a long-term key. */
function peerFrame(publicKey, overrides = {}) {
  return msgFrame({
    msgId: "msg_peer",
    from: {
      userId: "usr_2",
      deviceId: "dev_2",
      connectionId: "conn_9",
      publicKey,
      fingerprint: publicKeyFingerprint(publicKey),
    },
    ...overrides,
  });
}

test("the first peer key is pinned and reused", async () => {
  const { client, connection, socket } = await openConnection();
  const peer = generateIdentity();
  const messages = [];
  connection.on("message", (message) => messages.push(message));

  socket.receive(peerFrame(peer.publicKey));

  assert.equal(messages.length, 1);
  assert.equal(
    client.pinnedPeerKey("dev_2"),
    publicKeyFingerprint(peer.publicKey),
    "first use pins the key (TOFU)",
  );
  assert.deepEqual(Object.keys(client.peerKeyPins), ["dev_2"]);

  // The same key on a later frame is accepted without a new pin.
  socket.receive(peerFrame(peer.publicKey, { msgId: "msg_peer_2" }));
  assert.equal(messages.length, 2);
});

test("a changed peer key is refused and never delivered", async () => {
  const { client, connection, socket } = await openConnection();
  const peer = generateIdentity();
  const impostor = generateIdentity();
  const messages = [];
  const errors = [];
  connection.on("message", (message) => messages.push(message));
  connection.on("error", (error) => errors.push(error));

  socket.receive(peerFrame(peer.publicKey));
  assert.equal(messages.length, 1);
  const pinned = client.pinnedPeerKey("dev_2");

  socket.receive(peerFrame(impostor.publicKey, { msgId: "msg_swapped" }));

  assert.equal(messages.length, 1, "the swapped key is never used");
  assert.equal(errors.at(-1)?.code, "peer_key_changed");
  assert.equal(errors.at(-1)?.msgId, "msg_swapped");
  assert.equal(
    client.pinnedPeerKey("dev_2"),
    pinned,
    "a refused key must not replace the pin",
  );
  assert.deepEqual(
    acks(socket).filter((ack) => ack.msgId === "msg_swapped"),
    [],
    "a refused frame is not acked",
  );
});

test("an envelope fingerprint that does not describe its key is refused", async () => {
  const { connection, socket } = await openConnection();
  const peer = generateIdentity();
  const other = generateIdentity();
  const errors = [];
  connection.on("error", (error) => errors.push(error));

  socket.receive(
    peerFrame(peer.publicKey, {
      from: {
        userId: "usr_2",
        deviceId: "dev_2",
        connectionId: "conn_9",
        publicKey: peer.publicKey,
        fingerprint: publicKeyFingerprint(other.publicKey),
      },
    }),
  );

  assert.equal(errors.at(-1)?.code, "peer_fingerprint_mismatch");
});

test("a message sealed to another client's key is refused", async () => {
  const { connection, socket } = await openConnection();
  const errors = [];
  connection.on("error", (error) => errors.push(error));
  const stranger = generateIdentity();

  socket.receive(
    msgFrame({
      msgId: "msg_foreign",
      recipientFingerprint: publicKeyFingerprint(stranger.publicKey),
    }),
  );

  assert.equal(errors.at(-1)?.code, "recipient_key_mismatch");
});

test("seal refuses a changed peer key and sends nothing", async () => {
  const { client, connection, socket } = await openConnection();
  const peer = generateIdentity();
  const impostor = generateIdentity();
  const target = { kind: "device", id: "dev_7" };

  const before = socket.sent.length;
  connection.send({ to: target, event: "chat.send", data: { text: "hi" }, encryptWith: peer.publicKey });
  assert.equal(socket.sent.length, before + 1, "the first use is pinned and sent");
  assert.equal(socket.sent.at(-1).contentType, "binary");
  assert.equal(client.pinnedPeerKey("dev_7"), publicKeyFingerprint(peer.publicKey));

  const sentBefore = socket.sent.length;
  assert.throws(
    () =>
      connection.send({
        to: target,
        event: "chat.send",
        data: { text: "hi" },
        encryptWith: impostor.publicKey,
      }),
    (error) => error?.code === "peer_key_changed",
  );
  assert.equal(socket.sent.length, sentBefore, "nothing may be sealed to a changed key");

  // Re-pairing is the explicit escape hatch.
  const fingerprint = client.pinPeerKey("dev_7", impostor.publicKey);
  assert.equal(fingerprint, publicKeyFingerprint(impostor.publicKey));
  connection.send({
    to: target,
    event: "chat.send",
    data: { text: "hi" },
    encryptWith: impostor.publicKey,
  });
  assert.equal(socket.sent.length, sentBefore + 1);
});

test("an encrypted reply uses the pinned peer key", async () => {
  const { connection, socket } = await openConnection();
  const peer = generateIdentity();
  const messages = [];
  connection.on("message", (message) => messages.push(message));

  socket.receive(peerFrame(peer.publicKey));
  assert.equal(messages.length, 1);

  connection.reply(messages[0], { text: "hi" });
  const frame = socket.sent.at(-1);
  assert.equal(frame.type, "msg");
  assert.equal(frame.contentType, "binary");
  assert.ok(frame.enc, "the reply is encrypted to the pinned key");
});

test("sealing to a key with no pinnable peer id is refused", async () => {
  const { connection } = await openConnection();
  const peer = generateIdentity();

  assert.throws(
    () =>
      connection.send({
        to: { kind: "connection", id: "conn_9" },
        event: "chat.send",
        data: { text: "hi" },
        encryptWith: peer.publicKey,
      }),
    (error) => error?.code === "unpinned_peer_key",
  );
});
