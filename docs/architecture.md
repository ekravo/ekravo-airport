# Architecture

Airport is a single-node message relay between untrusted HTTP/WebSocket clients and
devices that dial out. Three things make up the process: an HTTP API for identity,
pairing, grants, and tickets; a WebSocket endpoint that keeps one live socket per
device; and one SQLite file that is both the identity store and the mailbox. Live
sockets exist only in process memory, so a message to an offline device is a row in
SQLite and a message to a live one is a frame on a socket. There is no cluster, no
message broker, and no inbound port on a device.

## Goals

1. A device never accepts inbound connections. It dials out, so NAT, carrier-grade
   NAT (CGNAT), and corporate firewalls are not a problem and no address is
   published.
2. Airport decides **who may reach which endpoint**, but does not need to
   understand application messages. It can be run by someone who is not Ekravo.
3. A message to an offline device is not lost. Reconnect is the normal case, not
   an exception.
4. The security-sensitive surface stays small and legible: one HTTP API, one
   WebSocket endpoint, one SQLite schema.

## Components

```text
                     ┌──────────────────────────────────────────┐
  client / SDK ─────▶│  HTTP API            /api/v1/*           │
  (browser, Node)    │  auth · pairing · devices · grants ·     │
                     │  tickets                                 │
                     ├──────────────────────────────────────────┤
  device       ─────▶│  WebSocket relay     /v1/connect         │
  (dials out)        │  authenticate ticket · registry · route  │
                     │  mailbox · presence · heartbeat          │
                     ├──────────────────────────────────────────┤
                     │  SQLite              users, devices,     │
                     │  grants, mailboxes, tickets, refresh     │
                     └──────────────────────────────────────────┘
```

Both actors dial out. "Client" means the browser or Node side that holds a user
access token; "device" means the paired agent that holds a device credential. The
code uses exactly those two words (`ConnectionKind::{Client, Device}` in
`crates/protocol/src/server.rs`), and so does this document.

### `crates/protocol`

Pure types with no I/O:

- `FrameHeader` and version checks.
- Inbound frames: `hello`, `msg`, `ack`, `ping`.
- Outbound frames: `welcome`, `msg`, `ack`, `delivered`, `presence`, `error`,
  `pong`, `revoked`, `replaced`, `grant.revoked`.
- Validation: ids, event names, payload ceilings, encryption header shape.
- `ErrorCode`, the stable set of machine-readable failures.

See [Protocol → server to peer frames](protocol.md#server-to-peer-frames) for the
field-level definition. The outbound `type` string is `grant.revoked`, with a dot;
the others that carry no argument are single words (`welcome`, `delivered`, …).

The server and the device client both depend on it, so a frame cannot drift
between them without a compile error.

### `crates/server`

| Module | Responsibility |
| --- | --- |
| `config` | Read and validate the environment; refuse unsafe combinations |
| `db` | Open SQLite with WAL and foreign keys; migrate to `SCHEMA_VERSION` |
| `store` | Every query, including the mailbox transaction and cleanup |
| `auth` | Argon2id, opaque secrets, JWT signing and verification |
| `extract` | `AuthUser` (JWT) and `Actor` (JWT or device credential) |
| `state` | Shared application state and the shutdown flag |
| `registry` | Live socket index: one socket per device, fan-out, takeover |
| `ratelimit` | Per-connection token bucket, per-IP minute windows |
| `routes` | HTTP endpoints and the WebSocket handler |
| `routes::ws` | The relay: routing, acknowledgements, replay, presence |

`main` wires those together, loads TLS material, starts the hourly retention task,
and owns the shutdown sequence described under
[Shutdown and restart](#shutdown-and-restart).

### `crates/device-cli`

The reference device. It pairs with the server, stores a local identity and
credential, requests tickets, connects, acknowledges, and answers messages with
`echo.reply`. It is deliberately not a general remote-execution agent.

### `packages/sdk`

The client package for browsers and Node. It performs the same HTTP flow, opens a
WebSocket with a ticket, reconnects, deduplicates, and exposes request/response
helpers. Its cryptography matches the Rust implementation byte for byte.

## Request lifecycle

### Client to device

1. The client calls [`POST /api/v1/tickets`](api.md#post-tickets) with its access
   token and receives a single-use ticket.
2. It opens `wss://…/v1/connect?ticket=…`. The server checks `Origin`, consumes the
   ticket, registers the connection, and sends `welcome`.
3. The client sends `msg` with `to: { kind: "device", id }`, an `event`, and a
   payload.
4. Airport checks ownership or an active grant, including the event pattern. See
   [Protocol → authorization rules](protocol.md#authorization-rules).
5. The message is written to `messages` inside a transaction that also reserves a
   per-device sequence number and enforces the mailbox cap.
6. If the device is online, the frame is queued on its socket and the row is
   marked `delivered_at`. Otherwise it stays queued.
7. The sender receives an `ack` receipt: `queued`, `delivered`, or `duplicate`.
8. The device processes the message and sends `ack`. The row is marked `acked_at`
   and the original sender receives `delivered` if still connected.

`delivered_at` is informational only. Replay keys off `acked_at`, so a row that was
queued on a socket but never acknowledged is sent again on the next socket.

### Device to client

Devices reply to the `from.connectionId` included in the delivered frame. That is a
live connection, so the message is best-effort: if the client is gone, the device
gets `recipient_unavailable` and can decide what to do.

A device can also send to another device (same owner or a grant), or broadcast to
its owner's client connections with `to: { kind: "user", id }`.

### Reconnect and takeover

- A device has exactly one live socket. A second connection for the same device
  receives a `replaced` frame and the older socket is closed. Its `unregister`
  cannot remove the newer device index.
- Per-account connection slots are reserved atomically before the socket is
  registered and released by a drop guard, so the cap holds under a burst of
  ticket requests and is not leaked by early returns.
- A reconnect streams up to `AIRPORT_REPLAY_BATCH` (default 100) unacknowledged,
  unexpired rows in `seq` order, one ordinary `msg` frame per row. Each ack then
  releases one more row, so a 500-message mailbox drains on a single connection
  instead of waiting for a reconnect per batch.
- Acks have their own token bucket (four times the message budget by default,
  80/s with burst 160) because each ack is a SQLite write. An ack over budget is
  rejected with `slow_down`, not `rate_limited`: the frame was not processed and
  will be replayed.
- Presence `online` is broadcast when the device socket registers; `offline` only
  when no newer socket owns the device.
- Heartbeats are WebSocket pings every `AIRPORT_HEARTBEAT_INTERVAL_SECS`; three
  silent intervals close the socket.

### Shutdown and restart

`main` implements a four-stage shutdown. The order matters because an upgraded
WebSocket counts as an open HTTP connection, and `graceful_shutdown` waits for
every one of them.

1. On `SIGTERM` or `Ctrl-C`, `AppState::begin_shutdown` flips a `watch<bool>`.
   Every socket holds a receiver and closes itself, so peers see a close frame
   instead of a TCP reset. A `watch` is used rather than a `Notify` because a
   socket that subscribes after the flag was set still observes it.
2. `graceful_shutdown(Some(10s))` on the `axum_server` handle stops accepting new
   connections and gives open ones a deadline.
3. A bounded 5-second drain waits for the registry to report zero connections, so
   each socket can unregister, clear presence, and release its account slot
   before the pool closes.
4. `PRAGMA wal_checkpoint(TRUNCATE)` folds the write-ahead log back into the main
   database file, then the pool is closed. A restart therefore does not begin by
   recovering a large `-wal`.

A second signal skips the remaining stages and exits with status 1. A restart is
always safe: unacknowledged mail is still in SQLite and is replayed when devices
reconnect.

## Identity and credentials

| Secret | Entropy | Storage | Lifetime |
| --- | --- | --- | --- |
| Password | user-chosen | Argon2id hash | until changed |
| Access token | HS256 JSON Web Token (JWT) | client memory | 15 minutes (default) |
| Refresh token | 32 random bytes | SHA-256 hash in SQLite | 30 days, rotated on use |
| Pairing code | 24 random bytes | SHA-256 hash in SQLite | 10 minutes, single use |
| Connection ticket | 32 random bytes | SHA-256 hash in SQLite | 90 seconds, single use |
| Device credential | 32 random bytes | SHA-256 hash + prefix index | until rotated/revoked |

Every outage of an access token is capped by the row's `token_epoch`, not only by
its expiry. The token carries the epoch value that was current when it was issued
and `AuthUser` compares it against `users.token_epoch` on every request; `logout`
increments the column in the same transaction that revokes the refresh row, which
retires every access token issued before it. Tokens minted before the claim
existed fail to deserialize and are rejected outright rather than being read as
epoch 0.

A connection ticket exists because browsers cannot set headers on a WebSocket
handshake. The long-lived device credential is never placed in a URL. The device
client stores it in a 0600 config file; a production desktop client should keep it
in the OS credential store (see [integration.md](integration.md)).

## Owner model

The authorization boundary between two Ekravo users lives in Airport, not in the
Website's map (audit A-04).

* `users` carries `owner_subject` (an opaque Ekravo user or tenant id) and
  `owner_kind` (`user`, `tenant`, or `service`). Both are fixed at registration.
* `devices` copies its account's identity at pairing time; `grants` and
  `messages` copy the owner subject of the device they reference. The owner of a
  row is therefore never taken from the caller's request, only from the row it
  is attached to.
* Every read and write path checks the caller's scope: device list, WebSocket
  connect, mailbox send and receive, grant create and revoke, and presence. A
  cross-scope resource answers `owner_mismatch` (`403`, or the `owner_mismatch`
  error frame) instead of pretending it is missing.
* A `service` account that presents `AIRPORT_SERVICE_ADMIN_TOKEN` in
  `x-airport-admin-capability` keeps the pre-A-04 shared-account behaviour and
  may act across owners. The capability is minted into a connection ticket
  (`tickets.admin`) so a WebSocket, which cannot carry the header, keeps the
  scope it was authorized with. A `user` or `tenant` account is never widened.
* Schema version 6 backfills every pre-existing row as one shared `service` owner
  named `legacy-service`, so an upgrade changes no authorization decision. An
  account registered without an owner identity joins that same scope.

## Delivery semantics

- **Devices: at-least-once across process crashes.** A stored message is
  replayed until the device acknowledges it or it expires. Devices and clients
  deduplicate by the tuple `(sender user, sender device, msgId)`, matching the
  `(target device, sender, msgId)` idempotency key on the server. Deduplicating
  by `msgId` alone would drop a second sender's message.
  The promise has one hole, documented under
  [Durability](#durability): a `queued` receipt survives a process crash but not
  a host power loss or kernel panic.
- **Connections and users: at-most-once.** These targets are live sockets; a
  failed send returns an error rather than queueing.
- **Idempotency is a schema constraint.** `messages_idempotency` is
  `UNIQUE(target_device_id, sender_key, msg_id)`, so the duplicate check and the
  insert cannot diverge under concurrency. The same id can be sent to two devices
  and each queues independently; re-sending it to the same device returns a
  `duplicate` receipt carrying that device's `seq` and `deliveryId` and does not
  deliver again. Because the key is sender-scoped, a reused id does not suppress
  a different sender's message.
- **Dedupe on both ends is bounded.** The SDK keeps the `(userId, deviceId,
  msgId)` keys in a fixed-size set that clears when full, and the device CLI does
  the same. A sender that reuses an id after the set has wrapped will be delivered
  again, which is the at-least-once contract, not a bug.
- **Acknowledgement scope.** Devices ack a mailbox row by its per-device `seq`.
  That matters because two senders may reuse a `msgId`; acknowledging by id alone
  would clear both rows and lose one message.
- See [Protocol → delivery guarantees](protocol.md#delivery-guarantees) for the
  wire-level statement of the same guarantees.

## Persistence

```text
users ──< devices ──< device_counters
  │           │
  │           └──< messages  (mailbox + idempotency)
  ├──< refresh_tokens
  ├──< pairing_codes
  └──< grants >── users (grantee)
tickets (short-lived, independent)
```

- Timestamps are Unix seconds, stored as integers.
- `SCHEMA_VERSION` is **2**. `PRAGMA user_version` records the revision on every
  database, fresh or upgraded.

### Indexes

Each index serves one query; `crates/server/src/db.rs` pins them with
`EXPLAIN QUERY PLAN` tests so a dropped index fails the build rather than quietly
turning into a full scan.

| Index | Shape | Serves |
| --- | --- | --- |
| `messages_pending` | partial, `acked_at IS NULL`, on `(target_device_id, seq)` | replay: unacked rows for a device in sequence order |
| `messages_retention` | `(created_at)` | the retention sweep |
| `messages_idempotency` | UNIQUE `(target_device_id, sender_key, msg_id)` | the duplicate check on insert |
| `grants_owner` | `(owner_user_id, created_at)` | listing a user's grants in creation order |
| `refresh_tokens_expiry` | `(expires_at)` | expiry lookups and cleanup |
| `pairing_codes_expiry` | `(expires_at)` | expiry lookups and cleanup |

### Concurrency

The mailbox transaction is serialized by SQLite, and it begins with
`BEGIN IMMEDIATE`, taking the write lock before it reads. A deferred transaction
would read a snapshot first and then lose the upgrade to `SQLITE_BUSY_SNAPSHOT`
in WAL mode, which surfaces as a failed send. With the write lock held from the
start, two senders cannot obtain the same sequence number and the duplicate check
and insert are atomic; concurrent writes queue behind the lock instead of
failing.

### Migrations

Migration runs before the server accepts a request:

- The baseline schema is re-applied first on every start (all statements are
  `IF NOT EXISTS`), so a fresh database and an upgraded one converge.
- A database that reports `user_version = 0` but already has the `users` table is
  treated as v1, not as a fresh install. That is the compatibility path for
  databases written before the version marker existed.
- Steps then run in numbered order. Everything, including
  `PRAGMA user_version = SCHEMA_VERSION`, happens inside one `BEGIN IMMEDIATE`
  transaction, so a step that fails leaves the database untouched at its previous
  version.
- A database whose `user_version` is newer than the binary's `SCHEMA_VERSION` is
  refused rather than misread.

Version 2 is the interesting step. It rebuilds `messages` — `CREATE messages_v2`,
`INSERT … SELECT`, `DROP TABLE messages`, `RENAME` — because SQLite cannot alter a
table constraint, and moves the idempotency key from `UNIQUE(sender_key, msg_id)`
to `UNIQUE(target_device_id, sender_key, msg_id)`. The same migration adds
`users.token_epoch`, which is what makes `logout` invalidate outstanding access
tokens.

### Retention

An hourly task calls `store::cleanup`; the first tick is skipped, so the first
sweep runs one hour after start.

- Messages older than `AIRPORT_RETENTION_SECS` are deleted **regardless of
  `acked_at`**, in batches of 500 with a `yield_now` between batches. One
  unbounded `DELETE` would hold the write lock for its whole duration and stall
  every `BEGIN IMMEDIATE` insert behind it.
- Pairing codes and tickets are deleted one hour past their expiry, not at the
  retention cutoff.
- Refresh tokens are deleted at the retention cutoff (they have their own, longer
  TTL).

The delete being unconditional is a real boundary: an unacknowledged row for a
device that has been offline longer than `AIRPORT_RETENTION_SECS` is dropped
without ever being delivered.

## Durability

The mailbox is committed to SQLite with `synchronous = NORMAL` under a
write-ahead log (WAL). What that does and does not promise:

- **Survives a process crash, a `kill -9`, or a container restart.** The write is
  in the WAL before the `queued` receipt is sent, and recovery on the next start
  replays it.
- **Does not survive host power loss or a kernel panic.** With `NORMAL`, commits
  are not fsynced; a machine that loses power can roll back transactions the
  sender was already told were queued. The window is bounded by how much WAL the
  kernel has not flushed — typically milliseconds, but it is not zero.
- **Retention is the other data-loss boundary.** A message that is never
  acknowledged is deleted once it passes `AIRPORT_RETENTION_SECS`, so that
  setting, not the mailbox cap, is the real replay window for a device that stays
  offline. See [Retention](#retention).
- **The relay never loses a message it already delivered to a live socket**, and
  a device that acknowledged a row has already received it; the loss window is
  the `queued` receipt for a message that was not yet sent to the device.

If that window is unacceptable for a deployment, run the database on local
storage that honours `NORMAL` semantics (`O_DIRECT`-capable disks behave better
than network filesystems) and treat `AIRPORT_RETENTION_SECS` as the replay
window. Raising the setting to `FULL` would fsync every commit and is a
deliberate trade the project does not make by default: the relay is a message
queue, not a ledger.

## Scaling

The current release is a **single-node** relay:

- Live sockets are in process memory; SQLite is local.
- Running two instances behind a load balancer would split the registry, and a
  message could be routed to an instance that does not own the device socket.

A multi-node deployment needs a shared connection directory (for example Redis or
NATS) and a routing hop between instances, or sticky assignment of each device to
an instance. The protocol does not change: the ticket and mailbox model already
separates identity from transport. This is intentionally left out of 0.1.0 rather
than half-implemented.

## Failure modes

| Failure | Behavior |
| --- | --- |
| Device socket drops | Device reconnects with backoff; unacked mail replays |
| Client socket drops | Client reconnects with a new ticket; in-flight requests reject |
| Server restarts | All sockets close; devices reconnect and receive unacked mail |
| Shutdown in progress | Sockets receive a close frame, then new connections are refused once the server stops accepting; the WAL is checkpointed before exit |
| Database unavailable | `/readyz` fails; API returns 500; sockets that are already open can still exchange live messages until they touch the database |
| Mailbox full | Sender gets `mailbox_full`; nothing is silently dropped |
| Device revoked | Live socket receives `revoked`, then closes; credential stops authenticating |
| Credential rotated | Same as revocation; the device must use the new credential |
| Duplicate submission | `duplicate` receipt with the original sequence, no second delivery |
