# Security

## Threat model

Airport assumes:

- The network is hostile. Transport may be inspected or altered; use TLS.
- A device and the server are separate trust domains. The device holds secrets
  the server must not learn.
- Any peer may be malicious: a browser tab, another account, or a stolen device
  credential.
- The operator is trusted to configure the server and protect its host. Airport
  does not defend against a compromised host that can read process memory or the
  database.

Airport is **not** a VPN, a reverse proxy, or a remote-shell service. It relays
application-defined messages. It never opens a shell, reads files, or executes a
command on a device.

## What Airport protects

| Risk | Control |
| --- | --- |
| Credential theft from a URL or proxy log | WebSockets use single-use 90 s tickets (default; configurable 15–600 s); device credentials stay in headers |
| Password database leak | Argon2id with per-password salt |
| Stolen refresh token replayed | Refresh tokens rotate; reuse revokes the whole family |
| Access token still live after sign-out | `logout` increments `users.token_epoch`; every token carries the epoch and is rejected once it moves |
| Cross-account device access | Owner check, then an explicit, revocable, event-scoped grant |
| Identity spoofing in a frame | Sender identity and connection id are injected by the server |
| Replay of a message | `(target device, sender, msgId)` uniqueness; tickets and pairing codes are single-use |
| Resource exhaustion | Frame/payload ceilings, bounded socket queues, mailbox caps, token buckets, per-IP windows |
| Payload inspection by the relay, *when the client encrypts* | E2EE is off by default; when it is on, the relay forwards opaque bytes and stores ciphertext |
| Payload confidentiality in the default configuration | **Not provided.** Payloads are stored and replayed as plaintext |
| Silent logging of content | No payload, token, password, or email is logged; ids and sizes only |
| Revoked device continuing | Live socket is told `revoked`, then closed; credential stops authenticating |

## What Airport does not protect against

These are outside the design, not gaps waiting to be closed:

- **A hostile operator.** The threat model trusts whoever runs the server. It
  reads every plaintext payload and can substitute the public key it hands to a
  sender. Self-host if the relay is not yours.
- **Plaintext payloads in the default configuration.** E2EE is opt-in
  (`AIRPORT_REQUIRE_E2EE` defaults to `false`), so unless a client encrypts, the
  payload is stored and replayed in the clear.
- **Encryption at rest.** The SQLite file is not encrypted. Anyone who can read
  the file — or a backup of it — reads every plaintext payload, every user row,
  and every hashed credential. Use filesystem or volume encryption and
  restrict file permissions.
- **Metadata.** The relay knows and stores the routing envelope: see
  [Metadata and enumeration](#metadata-and-enumeration). There is no cover
  traffic and no padding, so message sizes and timing are visible.
- **A substituted key on the very first contact.** Clients pin a peer's key the
  first time they use it (TOFU), so a key substituted *later* is refused and
  surfaces `peer_key_changed`. A relay that substitutes the key on that first
  exchange is not detected unless the user compares fingerprints out of band.
  There is still no transparency log.
- **Device attestation.** A compromised device is an authenticated device. Its
  credential plus its local private key read all queued mail for it, and
  revoking it re-keys nothing that was already delivered.
- **A device that exposes dangerous events.** See
  [Designing a safe device](#designing-a-safe-device).
- **Multi-node replay guarantees.** The relay is single-node; there is no
  cross-instance handoff of a mailbox or a socket.

## Credentials

- **Passwords** are hashed with Argon2id at the `argon2` crate defaults
  (m = 19456 KiB, t = 2, p = 1) with a per-password salt, and never logged.
  Login performs the same expensive work for unknown accounts (it verifies
  against a fixed dummy hash), so timing does not reveal whether an address
  exists.
- **Access tokens** are HS256 JWTs with `iss=ekravo-airport`, `typ=access`, a
  unique `jti`, and a 15-minute default lifetime
  (`AIRPORT_ACCESS_TOKEN_TTL_SECS`). The secret must be at least 32 bytes of
  UTF-8; rotating it invalidates every access token immediately. Every token also
  carries the account's `token_epoch`, which `logout` increments — so a token is
  dead at sign-out, not at expiry.
- **Refresh tokens** are 32 random bytes, stored only as SHA-256 hashes, 30 days
  by default (`AIRPORT_REFRESH_TOKEN_TTL_SECS`). The hash is unsalted, which is
  only acceptable because the input already has 256 bits of entropy; never copy
  this pattern for a password. Every refresh rotates the token in a single
  transaction: revoking the old row and inserting its replacement cannot be split
  by two simultaneous requests. Presenting an already-rotated token is treated as
  theft: every refresh token for that account is revoked.
- **Device credentials** are `airport_dev_` plus 32 random bytes, stored as a
  SHA-256 hash with a 16-hex-character indexed prefix. The prefix narrows the
  lookup to one 64-bit bucket as a single SQL predicate, and the same predicate
  matches the full `credential_hash`, so a prefix collision cannot authenticate.
  The Rust side re-checks the returned hash against the presented one before
  trusting the row. Both comparisons are over the SHA-256 of a 256-bit random
  secret, never the secret itself, so a timing oracle on the comparison reveals
  neither the credential nor a usable prefix.
- **Pairing codes** are `airport_pair_` plus 24 random bytes, stored hashed,
  single-use, ten minutes by default (`AIRPORT_PAIRING_TTL_SECS`), and
  rate-limited per account.
- **Connection tickets** are 32 random bytes, stored hashed, single-use, 90
  seconds by default and configurable in 15–600 s (`AIRPORT_TICKET_TTL_SECS`).
  They appear in a URL by necessity; their lifetime and single use are what make
  that acceptable.
- **The published development secret is rejected.** `AIRPORT_JWT_SECRET` set to
  the value published in this repository fails startup validation, because anyone
  with the source could otherwise forge access tokens.

### Client-side storage

The reference device client writes its identity and credential to
`<config>/ekravo-airport/device.json` with mode 0600 and an atomic rename. A
production desktop application should store the credential in the OS credential
store (Keychain, libsecret, DPAPI/Credential Manager) and keep only non-secret
metadata in the config file. See [integration](integration.md).

### Key changes

A device's public key is recorded at pairing and pinned to that device row. When
the socket opens the server loads the key, and every `hello` on that socket must
repeat it exactly: a different key, or a `hello` without `publicKey`, is rejected
with `forbidden` and the connection is closed. This stops a ticket holder from
substituting their own key and receiving the device's replies, and stops a
missing field from downgrading replies to plaintext.

Every key has a **fingerprint**: `SHA-256(publicKey)` over the base64 string as
it appears on the wire, lowercase hex grouped in fours
(`ebba d97f 4787 55d9 …`). It is exposed as `publicKeyFingerprint` on the device
DTO, as `from.fingerprint` on every relayed message, and as
`recipientFingerprint` (the fingerprint of the key the ciphertext was addressed
to). The device CLI prints it after `pair` and in `status`, so a user can compare
it with the one the client shows.

The fingerprint is only useful because the endpoints pin it: see
[Peer key pinning](#peer-key-pinning-tofu).

A device's key can be replaced without re-pairing.
`POST /devices/{id}/rotate-key` updates `public_key` and its fingerprint on the
same `deviceId`, so every grant and queued mailbox row stays attached. It
requires the owner's access token or the device's own credential, validates the
new key, and takes the fingerprint the caller last saw as a compare-and-swap
precondition. A concurrent rotation that is working from a stale fingerprint
fails with `409` instead of overwriting the winner. Each successful rotation
writes an `audit_events` row with the acting account, the device, the time, and
the old and new fingerprints, so a key change can be distinguished from a relay
substitution after the fact.

Rotation is still visible to every peer. Pins are keyed by `deviceId`, and a
`deviceId` keeps its identity across a rotation, so a peer that pinned the old
key refuses the new one with `peer_key_changed` until the user confirms the new
fingerprint out of band and re-pins it. Rotation therefore fixes the server side
of a lost or compromised key without silently extending trust: re-pairing is no
longer required to change the key, and no peer accepts the new key without an
out-of-band fingerprint check.

## Transport

- Use `https://` and `wss://` in production. Either terminate TLS at Airport
  (`AIRPORT_TLS_CERT` / `AIRPORT_TLS_KEY`) or at a reverse proxy you control.
- When Airport terminates TLS itself it sends HSTS. Behind a proxy, set HSTS at
  the proxy.
- `AIRPORT_TRUSTED_ORIGINS` is enforced on both the HTTP API (CORS) and the
  WebSocket upgrade. A browser `Origin` that is not listed is refused before its
  ticket is consumed; non-browser clients send no `Origin` and are unaffected.
- `AIRPORT_TRUST_PROXY=true` makes rate limiting honor `X-Forwarded-For`. Enable
  it only when every request passes through a proxy you control; otherwise a
  caller can choose its own bucket.
- The reference device verifies platform roots by default. With `--ca-cert` /
  `AIRPORT_CA_CERT`, its HTTP client adds that CA and its WebSocket trust store
  contains exactly the configured CA; verification is never disabled. The
  TypeScript SDK uses the `fetch`/`WebSocket` runtime's trust store (for Node,
  `NODE_EXTRA_CA_CERTS`).

## Authorization

Every routed message is checked against:

1. The authenticated sender, established by ticket or credential.
2. The target device's owner (`device.user_id`).
3. If the sender is not the owner, an **active grant** from the owner to the
   sender's account, and the event must match one of the grant's patterns.

A device replying to a connection must either own that connection's account or
hold a grant for that account. A client may broadcast only to its own account.
Airport rewrites `from` from server-side state, so a frame cannot claim another
identity.

Patterns (`*`, exact, `prefix*`) constrain grantees only. The owner can always
reach their own devices. Revoking a grant takes effect on the next message; no
cache has to expire.

## Resource limits

Defaults; all configurable.

| Limit | Default |
| --- | --- |
| WebSocket frame | 1 MiB |
| Message payload | 256 KiB |
| Socket outbound queue | 256 frames |
| Messages per second per socket | 20, burst 40 |
| Auth attempts per IP per minute | 10 |
| WebSocket connection attempts per IP per minute | 600 |
| Pairing-code requests per account per minute | 10 |
| Grant requests per account per minute | 10 |
| Ticket requests per minute | 80 (4 × connections per account), keyed per device when a device credential is used, else per account |
| HTTP API request deadline | 30 seconds |
| WebSocket write deadline | 10 seconds |
| Offline mailbox per device | 500 messages |
| Message TTL | 24 hours |
| Idempotency/retention | 7 days |
| Devices per account | 25 |
| Connections per account | 20 |

Exceeding the message rate returns `rate_limited`; exceeding the ack budget
returns `slow_down`. Neither closes the socket. Acks have their own bucket at
four times the message budget (80/s with burst 160 by default) because every ack
is a SQLite write, and `slow_down` rather than `rate_limited` tells the peer the
frame was not processed and will be replayed. Exceeding a payload limit is
rejected during validation, before the payload is processed.

The per-account connection cap is reserved atomically when the socket is
established and released when it ends, so a burst of minted tickets cannot exceed
it or leak a slot.

## End-to-end encryption

E2EE is optional per message and **off by default**. When a sender encrypts,
Airport forwards opaque bytes. The construction below is the same one specified in
[Protocol → End-to-end encryption](protocol.md#end-to-end-encryption); that
section is the canonical description, this one is the operational summary.

### Construction

For a sender with an ephemeral X25519 key `e` and a recipient with long-term
public key `R`:

```text
shared = X25519(e_private, R)
key    = HKDF-SHA256(
           ikm  = shared,
           salt = "airport-e2ee-v1",
           info = "x25519-hkdf-sha256-aes-256-gcm",
           len  = 32)
nonce  = 12 random bytes
aad    = "airport-e2ee-v1|" + msgId + "|" + event
ct     = AES-256-GCM(key, nonce, aad, plaintext)
```

The frame carries `alg`, `epk` (the ephemeral public key), `nonce`, and base64
ciphertext as `payload` with `contentType: "binary"`. The Rust client and
TypeScript SDK implement exactly this, and both test suites pin the same fixed
vector: identical inputs must yield byte-identical ciphertext and each side must
decrypt the other's output.

AAD binds ciphertext to its message id and event name, so a relay cannot
re-label or replay a ciphertext under a different id without detection.

### Properties

- **Airport cannot read the payload when the sender encrypts.** The recipient's
  long-term public key is whatever the server last stored on the device row, so
  both ends check it against a locally pinned fingerprint before using it (see
  below). A hostile or compromised server can hand out a substituted key, but it
  cannot do so silently: the pin refuses it and the client reports
  `peer_key_changed`. It can still deny service by withholding or reordering
  messages, and it can substitute a key on the very first exchange.
- A new ephemeral key per message gives forward secrecy *against compromise of
  that ephemeral key*: it exposes that one message, not the others.
- Compromise of a recipient's long-term private key exposes messages encrypted to
  that key, past and future. This is static-recipient encryption, not a full
  Double Ratchet; it provides no post-compromise healing. Do not describe it as
  more than it is.
- A stolen device credential *plus* that device's private key reads every queued
  E2EE message for the device. Revoking the device stops new mail; it does not
  re-key or retract what the thief already has.
- The full routing envelope stays visible to Airport even when E2EE is used:
  sender and recipient ids, sender and target connection ids, timestamps,
  message sizes, event names, `contentType`, `replyTo`, message ids, the
  `enc.plainType` hint, and how long a device was offline. If that is sensitive,
  operate your own Airport.
- The server validates the header shape (algorithm, 32-byte key, 12-byte nonce,
  minimum ciphertext length) and rejects an all-zero public key. It cannot
  validate authenticity or bind a key to a device.
### Peer key pinning (TOFU)

A relay is not a trust anchor. Each endpoint therefore remembers the key it first
used for a peer and refuses a different one afterwards:

- The **device CLI** persists `{peerId: fingerprint}` in
  `<config>/ekravo-airport/device.json` (`peerKeys`). The pin is written only
  after a frame decodes successfully, so a single forged frame cannot pin a key.
  A device is keyed by its `deviceId`; a client connection, which has no device
  id, is keyed by its `connectionId`, which still catches a key swapped
  mid-session. A changed key is refused with `peer_key_changed` and the frame is
  left unacknowledged, so nothing is silently lost.
- The **TypeScript SDK** exposes `pinPeerKey(peerId, publicKey)` and
  `verifyPeerKey(peerId, publicKey)`. `verifyPeerKey` pins on first use and
  throws `peer_key_changed` on a mismatch; `seal` and `open` go through it, so a
  reply is never encrypted to `from.publicKey` unchecked. Load pins from your own
  storage through the `peerKeyPins` option and persist them from `onPeerKeyPin`.
- Both also check the relay-supplied fingerprint against the key it came with
  (`peer_fingerprint_mismatch`) and check `recipientFingerprint` against the
  local key (`recipient_key_mismatch`).

**A changed key is accepted only by re-pinning it out of band.** `airport-device
logout` removes the config, and with it every pin; `pinPeerKey` is the SDK
equivalent and must be called only after the user confirms the new fingerprint
out of band. A server-side key rotation (see [Key changes](#key-changes)) does
not bypass this: the `deviceId` is unchanged, so the old pin still applies and
the peer keeps refusing the new key until the user re-pins it. There is no
"trust anyway" path, because that would hand the decision back to the relay.

- Plaintext mode exists for compatibility and debugging. Set
  `AIRPORT_REQUIRE_E2EE=true` to refuse unencrypted application messages. This
  affects every client, including devices that only speak plaintext.

## Metadata and enumeration

Registration returns `409` for an existing address, and grant creation returns
`404` for an address without an account. Both are rate-limited, but the signal
remains: an authenticated caller can discover whether an address is registered.
This is inherent to signing in by email and to sharing by email. If that matters
for your deployment, close registration, distribute invitations out of band, and
avoid the sharing flow.

Airport also sees the full routing envelope even with E2EE: sender and recipient
ids, sender and target connection ids, timestamps, message sizes, event names,
`contentType`, `replyTo`, message ids, the `enc.plainType` hint, and how long a
device was offline before it collected its mail. The list is the whole envelope,
not a sample — there is no field in a stored message the relay does not read.
Operating your own instance is the only way to keep that from a third-party
relay.

## Logging and privacy

- Structured logs contain connection ids, user ids, device ids, error codes, and
  counts. They never contain payloads, passwords, tokens, pairing codes,
  credentials, or email addresses. The HTTP trace span logs the request path,
  never the full URI, so a single-use ticket in `/v1/connect?ticket=…` cannot be
  written by debug logging. `Config`'s `Debug` implementation redacts the
  signing key, so a future diagnostic log cannot leak it by printing the config.
- HTTP error bodies are generic for internal failures; database errors are logged
  server-side only. API requests have a 30-second deadline and WebSocket writes
  have a 10-second deadline, so a slow peer cannot hold a task forever.
- The database necessarily stores message payloads for offline devices, because
  delivery requires it. **The database is not encrypted at rest.** With E2EE
  those payloads are ciphertext; in the default plaintext mode they are readable
  by anyone who can read the file or a backup. Enable full-disk or volume
  encryption and keep the file's permissions tight. Retention is bounded by
  `AIRPORT_RETENTION_SECS`.
- Pairing codes and tickets are deleted an hour after expiry; messages are
  deleted once they pass the retention window, acknowledged or not.

## Designing a safe device

Airport enforces **authorization**, not **intent**. A device that exposes
`exec.run` to every grantee is a remote shell, and no relay can make that safe.

Rules for device implementations:

- Expose a small, named event API (`document.open`, `media.play`, `chat.send`).
  Never expose a generic shell, `eval`, or unrestricted filesystem read/write.
- Validate every field of an event again on the device. The relay's schema check
  says nothing about your payload.
- Treat encrypted and plaintext messages with the same suspicion.
- Require explicit, per-device user consent before handling a new event type.
- Keep authorization decisions on the device for destructive actions; a grant
  pattern is a coarse filter, not a capability system.
- Never let a grantee enumerate other devices or other accounts.

## Operator checklist

- [ ] `AIRPORT_JWT_SECRET` is at least 32 random bytes, stored outside the repo
      and not the development value published in the repository (startup refuses
      it).
- [ ] TLS is enabled, or a trusted proxy terminates it.
- [ ] `AIRPORT_TRUSTED_ORIGINS` lists only your real web origins.
- [ ] `AIRPORT_ALLOW_REGISTRATION` matches your policy (first account always
      works; close registration afterwards).
- [ ] `AIRPORT_TRUST_PROXY` is true only behind a controlled proxy.
- [ ] The database file and `.env` are readable only by the service account.
- [ ] The database is not encrypted by Airport; full-disk or volume encryption is
      on, and plaintext-mode payloads are treated as readable by anyone who can
      read the file.
- [ ] Backups exist and a restore has been tested.
- [ ] `/healthz` and `/readyz` are monitored.
- [ ] Logs are shipped somewhere with retention, and access is restricted.
- [ ] Revoking a device is part of your incident runbook.

## Dependency hygiene

CI runs two advisory gates against the committed lockfiles:

```bash
cargo audit --deny warnings
(cd packages/sdk && npm audit --audit-level=high)
```

`cargo audit` scans the full Rust graph, including dev-dependencies; `npm audit`
scans the SDK's installed graph. A new vulnerability or unmaintained crate fails
the job. Do not add a silent ignore: fix the dependency, or document the reason
and the follow-up here and in the audit configuration.

### Pinned SQLite binding

`sqlx-sqlite` 0.8.6 pins `libsqlite3-sys 0.30.1`, which bundles SQLite 3.46 and
is affected by [RUSTSEC-2026-0459] (CVE-2026-119375): a crafted database and
`-wal` file pair can make a process that opens them return uninitialized
page-cache memory. The attack is local and requires the victim to open
attacker-written files, but it is a real information-disclosure bug.

The upstream fix is `libsqlite3-sys 0.39.0` (SQLite 3.54.0). The sqlx release
that allows it, 0.9.1, requires Rust 1.94, above this project's supported 1.89
MSRV. `vendor/sqlx-sqlite` is the upstream 0.8.6 source with only the binding
version changed to 0.39.1 (SQLite 3.54.1, Rust 1.88). The workspace
`[patch.crates-io]` selects it, and `cargo audit --deny warnings` is clean on
the resulting lockfile. This removes the vulnerable code rather than relying on
Airport's usual file permissions.

Remove the patch when a released sqlx uses `libsqlite3-sys >= 0.39` and still
builds on Rust 1.89. The exact diff and removal steps are in
[`vendor/sqlx-sqlite/PATCH.md`](../vendor/sqlx-sqlite/PATCH.md).

[RUSTSEC-2026-0459]: https://rustsec.org/advisories/RUSTSEC-2026-0459

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md). Please do not open a public issue for a
suspected vulnerability.
