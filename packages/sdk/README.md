# @ekravo/airport-sdk

Browser and Node client for [Ekravo Airport](../../README.md). The only host
requirements are `fetch` and `WebSocket`; cryptography is bundled from the
audited `@noble/ciphers`, `@noble/curves`, and `@noble/hashes` primitives, so
there is no native build and no `ws` dependency.

```bash
npm install @ekravo/airport-sdk
```

## Compatibility

- The package is **ESM-only** (`"type": "module"`, an `import`-only `exports`
  map). `require("@ekravo/airport-sdk")` does not resolve.
- TypeScript declarations ship with the package (`dist/index.d.ts`); no
  `@types` package is needed.
- `engines.node` is `>=20`. Node 22+ ships a stable global `WebSocket`; Node 20
  needs an implementation passed through the `WebSocket` option, which only
  `connect()` uses. `crypto.getRandomValues` is required (it generates `msgId`s),
  so browsers need a secure context.
- `pairDevice()` is the device-side entry point. Browser pages normally create
  pairing codes; the credential belongs on the device.

## Quick start

```ts
import { AirportClient, AirportSocketError } from "@ekravo/airport-sdk";

const airport = new AirportClient({ baseUrl: "https://airport.example.com" });
await airport.login("you@example.com", "your password");

const devices = await airport.listDevices();
const device = devices[0];
if (!device) throw new Error("pair a device first");

const connection = airport.connect({ autoAck: false });

connection.on("state", (state) => console.log("state", state));
connection.on("close", ({ reconnecting }) => console.log("close", reconnecting));
connection.on("error", (error: AirportSocketError) => {
  console.error(error.code, error.fatal, error.message);
});
connection.on("message", async (message) => {
  console.log(message.event, message.data, message.from.publicKey);
  await persist(message); // application work first
  connection.ack(message.msgId, message.seq); // seq identifies this mailbox row
  connection.reply(message, { ok: true }); // event becomes "<event>.reply"
});

await connection.ready; // rejects on unauthorized, insecure_transport, revoked

const msgId = connection.send({
  to: { kind: "device", id: device.id },
  event: "chat.send",
  data: { text: "hello" },
  encryptWith: device.publicKey, // omit to send plaintext
});

connection.close();
```

## Client options

| Option | Default | Notes |
| --- | --- | --- |
| `baseUrl` | required | Server origin, e.g. `https://airport.example.com` |
| `fetch` | `globalThis.fetch` | Throws at construction if absent |
| `WebSocket` | `globalThis.WebSocket` | Throws at construction if absent |
| `accessToken` / `refreshToken` | undefined | Or call `login()` / `setTokens()` |
| `identity` | `generateIdentity()` | Reuse a persisted identity so peers can encrypt replies |
| `clientVersion` | `"airport-sdk/0.1.0"` | Sent in `hello` |
| `requestTimeoutMs` | `30_000` | Per HTTP request, including reading the body |
| `connectTimeoutMs` | `15_000` | WebSocket handshake plus first `welcome` |
| `onTokens` | undefined | Called on issue, rotation, and clear, for persistence |

Connection options (`connect(options)`):

| Option | Default | Notes |
| --- | --- | --- |
| `autoReconnect` | `true` | Reconnect with jittered exponential backoff |
| `autoAck` | `true` | Ack each decoded message automatically |
| `reconnectMinMs` | `500` | First backoff step |
| `reconnectMaxMs` | `30_000` | Backoff ceiling |

Send options (`send()`, `request()`, `reply()`):

| Option | Notes |
| --- | --- |
| `to` | `{ kind: "device" \| "connection" \| "user", id }` |
| `event` | Application event name, matched against a grant's `allowedEvents` |
| `data` | `string`, `Uint8Array` (sent as `contentType: "binary"`), or JSON |
| `encryptWith` | Recipient's base64 X25519 public key; enables E2EE |
| `replyTo` | `msgId` this message answers |
| `msgId` | Override the generated id |
| `ttlMs` | Server-side expiry for queued delivery |
| `timeoutMs` | `request()` only, default `30_000` |

## Client methods

| Method | Returns |
| --- | --- |
| `register(email, password, displayName?)` | `AuthResult` |
| `login(email, password)` | `AuthResult` |
| `refreshSession()` / `logout()` | `void` |
| `me()` | `{ user, devices }` |
| `listDevices()` | `Device[]` (owned) |
| `listSharedDevices()` | `SharedDevice[]` (includes `grantId`, `allowedEvents`) |
| `createPairingCode(name, platform?)` | `PairingCode` |
| `revokeDevice(deviceId)` / `rotateDeviceCredential(deviceId)` | `void` / new credential |
| `listGrants()` | `{ owned: Grant[]; received: Grant[] }` |
| `createGrant({ deviceId, granteeEmail, label?, allowedEvents })` | `Grant` |
| `revokeGrant(grantId)` | `void` |
| `createTicket(kind = "client")` | `Ticket` |
| `connect(options?)` | `AirportConnection` |
| `exportIdentity()` / `setTokens(access, refresh?)` / `tokens` | Identity string / `void` / `TokenState` |
| `publicKey` / `baseUrl` | Base64 X25519 key / origin |

`pairDevice({ baseUrl, code, name, platform?, publicKey?, fetch?, timeoutMs? })`
exchanges a pairing code for `{ device, credential }`.

## Connection methods and events

`ready` resolves with the `WelcomeFrame` and rejects with the fatal
`AirportSocketError`. Also available: `currentState`, `on(event, handler)`,
`send()`, `request()`, `reply()`, `ack(msgId, seq?)`, `close()`.

| Event | Payload |
| --- | --- |
| `open` | `WelcomeFrame` |
| `message` | `DecodedMessage` — `{ msgId, event, data, encrypted, from, replyTo, seq, deliveryId, raw }` |
| `ack` | `AckFrame` — `{ msgId, status: "queued" \| "delivered" \| "duplicate" }` |
| `delivered` | `DeliveredFrame` |
| `presence` | `PresenceFrame` — `{ deviceId, status: "online" \| "offline", at }` |
| `error` | `AirportSocketError` |
| `close` | `{ reconnecting: boolean }` |
| `state` | `"connecting" \| "open" \| "reconnecting" \| "closed"` |

The `close` **event** reports why the socket dropped; the `close()` **method**
stops the client for good.

## Sending and replying

`send()` returns the `msgId` it used and does not wait for a reply.
`request()` is `send()` plus a promise that resolves when a message with
`replyTo === msgId` arrives; it rejects with a plain `Error`
(``request ${msgId} timed out``) after `timeoutMs`, which is **not** an
`AirportSocketError`. `reply(message, data?, options?)` targets the sender's
connection, defaults the event to `<event>.reply` (falling back to `reply` when
that would exceed 128 characters), and encrypts with `from.publicKey` unless
`{ encrypt: false }` is passed.

## Delivery semantics

- Messages to devices are persisted and delivered **at least once**. The SDK
  deduplicates inbound messages per session by `from.userId` +
  `from.deviceId` + `msgId`, bounded to 4096 entries with oldest-first eviction,
  so durable deduplication belongs in the application.
- `ack(msgId, seq)` retires the server mailbox row. Always pass the frame's
  `seq`: two senders may legitimately reuse a `msgId`, and a `msgId`-only ack
  clears the newest row.
- Messages to connections and users are best-effort.

## Encryption

`encryptWith` expects the peer's 32-byte X25519 public key in base64. Devices
receive theirs when pairing (`publicKey` on the device); clients advertise
theirs in `hello`, and Airport includes it in `from.publicKey` so a device can
encrypt its reply. The sealed format is `x25519-hkdf-sha256-aes-256-gcm`
(exported as `E2EE_ALG`).

The identity is generated per `AirportClient` and kept in memory. Persist it with
`exportIdentity()` and `identityFromSecret()` if replies must survive a reload.
The relay sees ciphertext, an ephemeral public key, and a nonce — but the
encryption targets the public key the *server* handed you, so it protects
payloads from a passive operator, not from a server that lies about peer keys.

A fixed vector shared with the Rust client is asserted in both test suites, so
byte-for-byte interoperability is tested rather than assumed. The crypto helpers
are re-exported: `generateIdentity`, `identityFromSecret`,
`identityFromSecretKey`, `exportSecret`, `seal`, `open`, `toBase64`,
`fromBase64`, `E2EE_ALG`.

## Sharing and grants

`createGrant` requires `allowedEvents`; omitting it (or sending `null`) is a
`400` from the server, so a share cannot become full access by accident.

```ts
const grant = await airport.createGrant({
  deviceId: device.id,
  granteeEmail: "friend@example.com",
  label: "chat only",
  allowedEvents: ["chat.*"],
});
await airport.revokeGrant(grant.id);
```

`allowedEvents` takes 1-20 patterns. Each is `*` (everything), an exact event
name, or a prefix ending in `*`; the pattern is matched against `event` on send.
Use `listSharedDevices()` to see devices shared with you — it returns
`SharedDevice` with `grantId` and `allowedEvents`.

### Known gap: `grant.revoked`

When a share is revoked, the server sends the grantee's live connections
`{"v":1,"type":"grant.revoked","grantId":"grant_…","deviceId":"dev_…","at":…}`
so a client can stop offering the device immediately. **This SDK does not model
that frame**: it is absent from the `ServerFrame` union and from
`ConnectionEvents`, so `onFrame` ignores it and no `error` or `close` fires.
Until the SDK emits it, treat a revoked share as discovered on the next send —
re-check `listSharedDevices()` after any `forbidden` error, or poll it while a
shared device is displayed. The protocol itself is unaffected; Rust and
protocol-level clients do receive the frame.

## Errors

`AirportApiError` (`status`, `code`) covers HTTP. `AirportSocketError`
(`code`, `msgId?`, `fatal`) covers the socket.

| Code | Class | Meaning |
| --- | --- | --- |
| `timeout` | `AirportApiError` | HTTP deadline exceeded (`requestTimeoutMs`) |
| `http_error` | `AirportApiError` | Non-2xx response without a server error code |
| `unauthorized` | `AirportSocketError` (fatal) | Ticket request got 401/403; no retry |
| `insecure_transport` | `AirportSocketError` (fatal) | `https` base URL but the ticket advertised `ws://`; refused |
| `revoked` | `AirportSocketError` (fatal) | Server revoked this device; the connection closes |
| `connect_timeout` | `AirportSocketError` | No `welcome` within `connectTimeoutMs` |
| `invalid_frame` | `AirportSocketError` | Non-JSON frame from the server |
| `frame_failed` | `AirportSocketError` | A handler threw while processing a frame |
| `decrypt_failed` | `AirportSocketError` | Sealed payload failed to open; the message is not acked |
| `no_peer_key` | `AirportSocketError` | `reply()` without a peer key and without `{ encrypt: false }` |

`unauthorized`, `insecure_transport`, and `revoked` set `fatal: true`: the client
stops reconnecting, rejects `ready`, and emits `close` with
`{ reconnecting: false }`. A `replaced` frame (another socket took the identity)
has no error event at all — only `close`.

## Deadlines and reconnection

Every HTTP request has a 30-second deadline by default, including reading the
response body (`requestTimeoutMs`). `connect()` waits at most 15 seconds for the
handshake and first `welcome` (`connectTimeoutMs`), then reconnects with jittered
exponential backoff between `reconnectMinMs` and `reconnectMaxMs`, requesting a
fresh single-use ticket each time. Concurrent 401 responses share one
refresh-token rotation, so two requests cannot revoke the token family by
racing. Reconnection is skipped entirely when `autoReconnect: false` or after a
fatal error.

## Releasing

Publishing is CI-only: never run `npm publish` from a workstation. The registry
token lives in the `NPM_TOKEN` repository secret, and `--provenance` is signed
with the workflow's GitHub OIDC identity, so a local publish would either fail or
ship an unattested tarball.

1. Bump `version` in `packages/sdk/package.json` and commit it.
2. Tag that same commit and push the tag:

   ```bash
   git tag sdk-v0.1.1 && git push origin sdk-v0.1.1
   ```

3. `.github/workflows/publish-sdk.yml` runs `npm ci`, `npm run build`,
   `npm test`, rejects a tag that disagrees with `package.json`, and then runs
   `npm publish --provenance --access public`. Nothing reaches the registry
   unless the tag, the build, and the suite all agree.

`prepublishOnly` re-runs the build and the suite, so an unbuilt or failing tree
cannot be published even if the workflow is edited later.

To rehearse without uploading, run the workflow manually (`workflow_dispatch`).
Its `dry-run` input defaults to `true`, which publishes with `--dry-run`; set it
to `false` only for a deliberate manual publish.

Consumers pin a version. The Ekravo website vendors the `src` tree and refreshes
it with `npm run sync:airport-sdk` (see `apps/server/src/airport/sdk/VENDORED.md`
in that repository), so a release here is what a website sync picks up.
