# Protocol v1

Airport speaks **one JSON object per WebSocket text frame**. Every frame carries:

```json
{ "v": 1, "type": "msg" }
```

- `v` is the protocol version and must be `1`. The header is parsed before the
  body, so a frame with any other `v` is rejected as `unsupported_version`
  whatever its shape. That error is fatal and the server closes. There is no
  negotiation and no downgrade: a rejected peer must upgrade its client.
  `welcome.protocolVersion` always echoes the `v` the server accepted.
- `type` selects the frame. An unknown type is answered with a non-fatal
  `invalid_frame` error and the socket stays open; it is never silently ignored.
- Binary frames are not supported. One gets a non-fatal `invalid_frame` error and
  the socket stays open. Base64 is used where bytes are needed.
- Dotted type names (`grant.revoked`) are extension namespaces. Because unknown
  types are errors, a client must ship support for a type before the server sends
  it, and an old client that receives one sees `invalid_frame`, not a dropped
  frame.

Endpoint: `GET /v1/connect?ticket=<single-use ticket>`. The HTTP upgrade must
succeed within the ticket's 90-second lifetime. Upgrade failures are HTTP
statuses, not frames — see [api.md](api.md#websocket-upgrade).

Limits (production defaults from `Config::from_env`, each configurable):

| Limit | Default | Enforced by |
| --- | --- | --- |
| Frame size | 1 MiB (`AIRPORT_MAX_FRAME_BYTES`); 8 MiB protocol ceiling | WebSocket layer and codec |
| Payload | 256 KiB (`AIRPORT_MAX_PAYLOAD_BYTES`) | Protocol validation |
| Queue depth per socket | 256 frames (`AIRPORT_MAX_QUEUE_DEPTH`) | Server registry |
| Connections per account | 20 (`AIRPORT_MAX_CONNECTIONS_PER_USER`) | Slot reserved at handshake |
| Inbound frames per second | 20, burst 40 (`hello`, `msg`, `ping`) | Token bucket |
| Inbound acks per second | 80, burst 160 (`ack`) | Separate token bucket |
| Offline mailbox | 500 messages (`AIRPORT_OFFLINE_QUEUE_LIMIT`), 24 h TTL | Store transaction |
| Replay batch | 100 rows (`AIRPORT_REPLAY_BATCH`) | Mailbox replay |
| Heartbeat | 25 000 ms (`AIRPORT_HEARTBEAT_INTERVAL_SECS`, 5–120 s) | Server `Ping` |

Acks are **not** exempt from rate limiting. They have their own bucket, four
times the message budget, because every ack is a database write; an over-budget
ack is rejected with `slow_down`, and the row is replayed after reconnect.

`Config::dev_defaults()` — used by tests and the examples, never by a deployed
server — differs: 50 messages/s with burst 100, a 100-message mailbox, and a
permissive HTTP attempt budget.

## Frame reference

| Type | Direction | Required fields | Optional fields | Effect | Failure |
| --- | --- | --- | --- | --- | --- |
| `hello` | client → server | `v`, `type` | `clientVersion` (≤64 chars), `platform` (≤64), `publicKey` (base64 of 32 X25519 bytes) | Advertises the sender's long-term key; no reply | `invalid_frame` (non-fatal), `forbidden` (the key does not match the registered key; the connection is closed) |
| `msg` | client → server | `v`, `type`, `msgId`, `to`, `event`, `payload` | `contentType`, `enc`, `replyTo`, `ttlMs` | Server `ack` receipt (`queued`, `delivered`, or `duplicate`) | `invalid_frame`, `payload_too_large`, `forbidden`, `recipient_unavailable`, `mailbox_full`, `internal` |
| `ack` | client → server | `v`, `type`, `msgId` | `seq` (integer ≥ 1) | `delivered` to the sender for stored mail; releases the next replayed row | `invalid_frame`, `not_found`, `slow_down` |
| `ping` | client → server | `v`, `type` | — | `pong` | `rate_limited` |
| `welcome` | server → peer | `v`, `type`, `protocolVersion`, `connectionId`, `userId`, `role`, `serverTime`, `limits` | `deviceId` | First frame after a successful upgrade | Replaced by a fatal `rate_limited` at the connection cap |
| `msg` | server → peer | `v`, `type`, `deliveryId`, `msgId`, `from`, `event`, `payload`, `contentType`, `createdAt` | `seq`, `enc`, `replyTo`, `expiresAt` | Recipient should `ack` it | — |
| `ack` | server → peer | `v`, `type`, `deliveryId`, `msgId`, `status`, `queued`, `at` | `seq` (device targets only) | — | — |
| `delivered` | server → peer | `v`, `type`, `deliveryId`, `msgId`, `at` | — | The stored message is no longer pending | — |
| `presence` | server → peer | `v`, `type`, `deviceId`, `status`, `at` | — | Owner's client connections only | — |
| `error` | server → peer | `v`, `type`, `code`, `message`, `fatal` | `msgId` | `fatal: true` means the server closes | — |
| `pong` | server → peer | `v`, `type`, `at` | — | Answer to an application `ping` | — |
| `revoked` | server → peer | `v`, `type`, `reason` | — | Server closes; do not reconnect with the old credential | — |
| `replaced` | server → peer | `v`, `type` | — | A newer socket owns this device; stop | — |
| `grant.revoked` | server → peer | `v`, `type`, `grantId`, `deviceId`, `at` | — | The share is gone; stop offering the device | — |

## Connection lifecycle

1. `POST /api/v1/tickets` mints a single-use ticket. See
   [api.md](api.md#tickets).
2. `GET /v1/connect?ticket=…` upgrades. A refused upgrade is an HTTP status
   (`401`, `403`, `429`), never a frame.
3. The server reserves an account connection slot. If the account is at its cap,
   the handshake completes and the server sends **one fatal `rate_limited`
   error** and closes. No `welcome` follows and nothing is replayed; retrying
   immediately loops, so back off.
4. `welcome` is sent. It carries the connection id, the role, the server time and
   the limits above.
5. Optionally the peer sends `hello` to advertise its long-term public key.
6. A device connection replays unacknowledged, unexpired mailbox rows in
   sequence order, up to the replay batch size. Each `ack` releases the next row,
   so a backlog larger than one batch drains without another reconnect.
7. Live traffic: `msg` in, `ack` receipt out; the recipient acks, and the
   original sender receives `delivered` when the row is stored mail.
8. Liveness: the server sends a WebSocket `Ping` every `heartbeatMs`; a peer that
   sends nothing for three intervals is disconnected.
9. Teardown is a `revoked`, a `replaced`, a fatal `error`, or a plain close.

Ordering is guaranteed only per device mailbox: replay is in `seq` order, and the
next replayed row is sent after the previous one is acked. Live `msg` frames on
one connection arrive in the order the server queued them.

### Liveness and heartbeat

- The server sends a WebSocket `Ping` every `heartbeatMs` (default 25 000).
- The server closes the socket when inbound silence exceeds `3 * heartbeatMs`.
- Any inbound frame — text, `Pong`, or `Ping` — resets the silence timer.
- A browser answers WebSocket pings automatically. A non-browser client must
  either answer `Ping` with `Pong` or send an application `ping` periodically.
- The `pong` frame (application level) is only a reply to `ping`; it is not the
  heartbeat itself.

## Client to server frames

Every error caused by a specific `msg` carries its `msgId`. `fatal` is present on
every `error` frame and is the field that tells a peer whether the socket
survives. A fatal error is flushed and followed by a normal close handshake.

### `hello`

Optional. `welcome` already establishes the session. `hello` advertises the
peer's long-term X25519 public key so the other side can encrypt replies.

```json
{
  "v": 1,
  "type": "hello",
  "clientVersion": "airport-sdk/0.1.0",
  "platform": "macos-arm64",
  "publicKey": "<base64 of 32 X25519 bytes>"
}
```

| Field | Required | Rules |
| --- | --- | --- |
| `clientVersion` | no | At most 64 characters |
| `platform` | no | At most 64 characters |
| `publicKey` | no | Standard base64 of exactly 32 non-zero X25519 bytes |

Devices also register a key at pairing, and the server pins that key when the
socket opens. A device that registered a key may only repeat that exact key in
`hello`. A different key, or a `hello` without `publicKey`, is rejected with
`forbidden` and the connection is closed; the registered key cannot be replaced
or cleared over the socket. A device with no registered key (paired before keys
were recorded) may set one, which then lasts for the life of that socket.

Failures: `invalid_frame`, non-fatal. `forbidden` when `publicKey` differs from
the registered key or is omitted for a device that has one — fatal, the server
closes the connection. See [security.md](security.md#key-changes) for how to
recover a device whose key no longer matches.

### `msg`

```json
{
  "v": 1,
  "type": "msg",
  "msgId": "msg_5f0c…",
  "to": { "kind": "device", "id": "dev_…" },
  "event": "chat.send",
  "payload": "{\"text\":\"hello\"}",
  "contentType": "json",
  "replyTo": "msg_…",
  "ttlMs": 60000
}
```

An encrypted message sets `contentType` to `binary` (the payload is
ciphertext) and declares what the decrypted bytes mean in `enc.plainType`:

```json
{
  "v": 1,
  "type": "msg",
  "msgId": "msg_5f0c…",
  "to": { "kind": "device", "id": "dev_…" },
  "event": "chat.send",
  "payload": "<base64 ciphertext>",
  "contentType": "binary",
  "enc": {
    "alg": "x25519-hkdf-sha256-aes-256-gcm",
    "epk": "<base64 ephemeral public key>",
    "nonce": "<base64 12-byte nonce>",
    "plainType": "json"
  }
}
```

| Field | Required | Rules |
| --- | --- | --- |
| `msgId` | yes | 1–128 chars of `[A-Za-z0-9._:-]`; idempotency key per sender |
| `to.kind` | yes | `device`, `connection`, or `user` |
| `to.id` | yes | Same charset; device ids start with `dev_` |
| `event` | yes | Same charset, no `*` |
| `payload` | yes | Up to the payload limit |
| `contentType` | no | `json` (default), `text`, `binary` |
| `enc` | no | Encryption header; requires `contentType: binary` |
| `replyTo` | no | A previous `msgId` |
| `ttlMs` | no | 1–604 800 000; capped by the server's message TTL |

`contentType: json` requires `payload` to be valid JSON. `binary` without `enc`
requires standard base64. When `enc` is present the payload is base64 ciphertext
and the server never interprets it. The server sets `from` itself.

Failure, non-fatal, `msgId` included:

| Code | Cause |
| --- | --- |
| `invalid_frame` | Bad id or event charset, `replyTo` that is not an id, `ttlMs` of 0 or over 604 800 000, non-JSON payload under `contentType: json`, `enc` without `contentType: binary`, unknown `enc.alg`, bad `epk`/`nonce`, ciphertext shorter than the 16-byte tag |
| `payload_too_large` | Payload over the payload limit, or the encoded frame over the frame limit |
| `forbidden` | No grant for the target device, event not covered by an allowed pattern, or a server that requires end-to-end encryption (`AIRPORT_REQUIRE_E2EE`) |
| `recipient_unavailable` | The device is revoked or gone, the connection id is unknown, or no other client socket is online for a `user` target |
| `mailbox_full` | The target device's offline mailbox is at its cap |
| `internal` | Server-side failure; retry with backoff |

### `ack`

Confirms receipt. A device must ack stored messages or they replay.

```json
{ "v": 1, "type": "ack", "msgId": "msg_5f0c…", "seq": 42 }
```

`seq` identifies one mailbox row exactly and should be copied from the delivered
frame. It must be a positive integer: `seq` of `0` or less is `invalid_frame`.
Two different senders may legitimately choose the same `msgId`, so an
acknowledgement without `seq` is applied only to the newest unacknowledged row
with that id. Include `seq` whenever the server supplied it.

Failure, non-fatal:

- `invalid_frame` — invalid `msgId`, or `seq <= 0`.
- `not_found` — no unacknowledged row matches; the offending `msgId` is included.
  The socket stays open and nothing is redelivered automatically, so re-drive
  from your own pending list or reconnect.
- `slow_down` — the ack bucket (80/s, burst 160 at the defaults) is exhausted.
  The ack was **not** applied and the row will be replayed after reconnect.

### `ping`

```json
{ "v": 1, "type": "ping" }
```

Answered with `pong`. WebSocket-level pings are also used by the server; browsers
answer those automatically. A `ping` is charged against the message bucket, so an
over-budget one gets a non-fatal `rate_limited`.

## Server to peer frames

### `welcome`

First frame after a successful upgrade, unless the account is at its connection
cap, in which case a single fatal `error` (`rate_limited`) is sent and the socket
is closed without a `welcome`.

```json
{
  "v": 1,
  "type": "welcome",
  "protocolVersion": 1,
  "connectionId": "conn_…",
  "userId": "usr_…",
  "deviceId": "dev_…",
  "role": "device",
  "serverTime": 1770000000,
  "limits": {
    "maxPayloadBytes": 262144,
    "maxQueueDepth": 256,
    "messagesPerSecond": 20,
    "heartbeatMs": 25000
  }
}
```

`deviceId` is present only for device connections. `connectionId` is the address
other peers use for `to.kind: "connection"`. `messagesPerSecond` is the message
budget; the ack budget is four times it.

### `msg`

A delivered message.

```json
{
  "v": 1,
  "type": "msg",
  "deliveryId": "msg_…",
  "msgId": "msg_5f0c…",
  "seq": 42,
  "from": {
    "userId": "usr_…",
    "deviceId": "dev_…",
    "deviceName": "Laptop",
    "connectionId": "conn_…",
    "publicKey": "<base64>"
  },
  "event": "chat.send",
  "payload": "…",
  "contentType": "json",
  "replyTo": "msg_…",
  "createdAt": 1770000000,
  "expiresAt": 1770086400
}
```

`from` is authoritative: Airport sets `userId`, `deviceId`, `deviceName`,
`connectionId`, and `publicKey` from the authenticated socket, so a peer cannot
claim another identity. `from.deviceId`, `from.deviceName`, and `from.publicKey`
are absent when unknown. `seq` is present for stored device mail and replayed
mail, absent for live-only messages (`connection` and `user` targets).

### `ack`

Immediate receipt for a submitted `msg`, sent to its sender.

```json
{
  "v": 1,
  "type": "ack",
  "deliveryId": "msg_…",
  "msgId": "msg_5f0c…",
  "status": "delivered",
  "queued": false,
  "seq": 42,
  "at": 1770000000
}
```

| `status` | Meaning |
| --- | --- |
| `queued` | Stored for an offline device (or its socket queue is full). Durable across a server crash, but see [Architecture → Durability](architecture.md#durability): a host power loss can still lose it |
| `delivered` | Written to a device socket, or fanned out to a live `connection`/`user` target |
| `duplicate` | This sender already stored this `msgId` **for this device**; nothing was sent again |

`queued` is `true` exactly for `status: "queued"`. `seq` is present only for
`device` targets; live fan-out to a `connection` or `user` has no mailbox row.

### `delivered`

Sent to the original sender when the recipient acknowledges a stored message.

```json
{ "v": 1, "type": "delivered", "deliveryId": "msg_…", "msgId": "msg_5f0c…", "at": 1770000060 }
```

Best effort: it is sent only if the original sender's connection is still
registered. If the sender has disconnected, the frame is dropped silently — the
row is acked either way.

### `presence`

Broadcast to the device owner's client connections when a device connects or
disconnects.

```json
{ "v": 1, "type": "presence", "deviceId": "dev_…", "status": "online", "at": 1770000000 }
```

Presence is sent only to the device owner's client connections. A grantee sees
the current `online` field from `GET /api/v1/devices/shared` and should treat it
as a snapshot, not a subscription.

### `error`

A recoverable or fatal problem. `fatal` is always present.

```json
{
  "v": 1,
  "type": "error",
  "code": "forbidden",
  "message": "you do not have access to this device",
  "msgId": "msg_5f0c…",
  "fatal": false
}
```

| Code | Closes socket? | Retry? | Meaning |
| --- | --- | --- | --- |
| `forbidden` | no | no | Authenticated but not allowed (owner, grant, or event) |
| `invalid_frame` | no | no | Malformed JSON, unknown `type`, binary frame, or schema violation |
| `unsupported_version` | yes | no | Protocol version mismatch |
| `payload_too_large` | no | no | Reduce the payload |
| `rate_limited` | yes at connect, no afterwards | later | Fatal before `welcome` when the account is at its connection cap; non-fatal mid-session when the frame budget is exhausted. Back off |
| `slow_down` | no | later | The ack bucket is exhausted; the ack was not applied |
| `recipient_unavailable` | no | maybe | The connection or device is not reachable |
| `mailbox_full` | no | later | The device's offline queue is at its cap |
| `not_found` | no | no | No mailbox row matches that acknowledgement |
| `conflict` | no | no | Duplicate account or grant |
| `internal` | no | maybe | Server failure; retry with backoff |

`unauthorized` exists in the shared error enum but is never sent as a frame:
credential failures happen before the upgrade and are HTTP `401` responses. See
[api.md](api.md#websocket-upgrade).

### `pong`

```json
{ "v": 1, "type": "pong", "at": 1770000000 }
```

### `revoked`

The device was revoked or its credential rotated. The server closes the socket
and the device must not reconnect with the old credential.

```json
{ "v": 1, "type": "revoked", "reason": "device was revoked" }
```

`reason` is `"device was revoked"` after `DELETE /api/v1/devices/{id}` and
`"device credential was rotated"` after `POST /api/v1/devices/{id}/rotate`.

### `replaced`

Another socket took over this device. The older process must stop rather than
fight for the identity. The frame carries no fields.

```json
{ "v": 1, "type": "replaced" }
```

### `grant.revoked`

A share that let this account reach a device has been revoked. Sent to every live
client connection of the grantee so a client can stop offering the device without
waiting for its next send to fail.

```json
{ "v": 1, "type": "grant.revoked", "grantId": "grant_…", "deviceId": "dev_…", "at": 1770000000 }
```

Field names are camelCase on the wire (`grantId`, `deviceId`), and grant ids use
the `grant_` prefix. Queued messages sent under the revoked grant are dropped by
the server rather than delivered after the share is gone.

## Authorization rules

| Sender | Target | Rule |
| --- | --- | --- |
| Owner client | own device | allowed |
| Other account | device | active grant, and the event must match an allowed pattern |
| Any client | connection | same account |
| Device | connection | its own account, or a user who has granted this device access, and the event must match an allowed pattern |
| Client | user | only its own user id |
| Device | user | only its own user id |
| Any | itself | allowed (useful for tests) |

Grant patterns are `*`, an exact event (`chat.send`), or a prefix ending in `*`
(`fs.*`). A grant must list 1–20 patterns; `allowedEvents` is required and its
omission is a `400` at creation time. See [api.md](api.md#post-grants). The
device owner is never constrained by patterns.

## Delivery guarantees

- **Device targets** are stored before delivery. On connect the server sends up
  to one replay batch (100 rows) of unacknowledged, unexpired rows in sequence
  order, then sends the next row as each acknowledgement arrives. A large backlog
  therefore drains without waiting for another reconnect. Expect duplicates
  after a network blip: deduplicate by `(from.userId, from.deviceId, msgId)`,
  which matches the server's per-sender idempotency key. Two senders may reuse
  an id, and they are distinct messages.
- **Acknowledging** a mailbox row requires its `seq`. Without it the server acks
  only the newest row with the supplied `msgId`, because two senders are allowed
  to reuse an id. An ack that matches nothing is `not_found`.
- **Connection and user targets** are live fan-out. If no socket is reachable,
  the sender gets `recipient_unavailable`; nothing is queued.
- **Idempotency:** `(target device, authenticated sender, msgId)` is unique. The
  sender identity is `device:<deviceId>` for a device socket and `user:<userId>`
  for a client socket, so two browser sessions of one account deduplicate
  together while two devices of one account do not. Reusing an id for the same
  device returns `duplicate` with the original `seq` and `deliveryId`. The same id
  sent to a different device is a separate message and queues normally.
- **Durability:** `queued` means committed to the server's database, which
  survives a process crash. It does not survive host power loss or a kernel
  panic: the WAL is not fsynced on every commit. See
  [Architecture → Durability](architecture.md#durability).
- **Expiry:** messages older than the TTL are not replayed. Acknowledged
  messages are retained for the configured retention window for idempotency, then
  pruned.

## End-to-end encryption

See [Security → End-to-end encryption](security.md#end-to-end-encryption). The
server validates `alg`, `epk` (32 bytes), `nonce` (12 bytes), and that the
ciphertext is long enough to contain a 16-byte tag. It forwards everything else
unchanged. Encryption is off by default; a server with
`AIRPORT_REQUIRE_E2EE=true` rejects an unencrypted `msg` with `forbidden`.
