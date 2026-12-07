# HTTP API

`/api/v1` is the base path for everything except the probes, `/version`,
`/metrics`, and the WebSocket upgrade, which are absolute paths (`/healthz`,
`/readyz`, `/version`, `/metrics`, `/v1/connect`). All request and response
bodies are JSON, except `/metrics`, which is the Prometheus text exposition.

Every failure — including a malformed body, an unknown route, and a wrong
method — uses the same envelope:

```json
{ "error": { "code": "forbidden", "message": "you do not have access to this device" } }
```

| Status | `error.code` | When |
| --- | --- | --- |
| 400 | `invalid_request` | Body is not valid JSON, or a field fails validation |
| 401 | `unauthorized` | Missing, malformed, expired, or revoked credential; disabled account |
| 403 | `forbidden` | Authenticated but not allowed, or registration is closed |
| 404 | `not_found` | Unknown route, or a resource that is unknown or not yours |
| 405 | `method_not_allowed` | Known path, wrong method |
| 409 | `conflict` | Duplicate account or grant, or a registration race |
| 413 | `payload_too_large` | Body over `AIRPORT_MAX_FRAME_BYTES` |
| 422 | `invalid_request` | Body is valid JSON but does not match the schema |
| 429 | `rate_limited` | Over a budget; also carries `Retry-After: 60` |
| 500 | `internal` | Server-side failure |
| 503 | `unavailable` | Readiness probe failed |
| 408 | `request_timeout` | The request did not finish within 30 seconds |

Response headers:

- `/api/v1` responses carry `Cache-Control: no-store`, because they can contain
  tokens or account details. Error responses carry it on every route. The probes,
  `/version`, and `/v1/connect` do not. `/metrics` sets it itself.
- The 30-second request timeout applies to `/api/v1` only. `/readyz` bounds
  itself to 2 seconds; the probes and `/version` have no timeout.
- `/api/v1` bodies over `AIRPORT_MAX_FRAME_BYTES` are refused with `413
  payload_too_large`, using the same envelope.
- A `GET` route also answers `HEAD`. When `AIRPORT_TRUSTED_ORIGINS` is set,
  `OPTIONS` preflight is answered for the allowed origins.

Authentication is `Authorization: Bearer <access token>` unless noted. Device
credentials (`airport_dev_…`) use the same header and are accepted only where
stated. Timestamps in responses are RFC 3339 UTC strings; internal storage uses
Unix seconds.

## Route index

| Method | Path | Auth |
| --- | --- | --- |
| GET | `/healthz` | none |
| GET | `/readyz` | none |
| GET | `/version` | none |
| GET | [`/metrics`](#get-metrics) | none |
| POST | [`/api/v1/auth/register`](#post-authregister) | none |
| POST | [`/api/v1/auth/login`](#post-authlogin) | none |
| POST | [`/api/v1/auth/refresh`](#post-authrefresh) | none |
| POST | [`/api/v1/auth/logout`](#post-authlogout) | none |
| GET | [`/api/v1/me`](#get-me) | user |
| POST | [`/api/v1/devices/pairing`](#post-devicespairing) | user |
| POST | [`/api/v1/devices/pair`](#post-devicespair) | pairing code |
| GET | [`/api/v1/devices`](#get-devices) | user |
| GET | [`/api/v1/devices/shared`](#get-devicesshared) | user |
| DELETE | [`/api/v1/devices/{id}`](#delete-devicesid) | user |
| POST | [`/api/v1/devices/{id}/rotate`](#post-devicesidrotate) | user |
| POST | [`/api/v1/devices/{id}/rotate-key`](#post-devicesidrotate-key) | user or device |
| GET | [`/api/v1/grants`](#get-grants) | user |
| POST | [`/api/v1/grants`](#post-grants) | user |
| DELETE | [`/api/v1/grants/{id}`](#delete-grantsid) | user (owner or grantee) |
| POST | [`/api/v1/tickets`](#post-tickets) | user or device |
| GET | [`/v1/connect`](#websocket-upgrade) | ticket (query parameter) |

## Runnable bootstrap

Every example below uses these shell variables. `jq` is required.

```bash
export BASE_URL=http://127.0.0.1:8787

# Create the account if it is missing; the answer is the same whether or not it
# already existed. Sign in afterwards to get a session.
curl -s -X POST "$BASE_URL/api/v1/auth/register" \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"at least 10 characters","displayName":"You"}'

export TOKEN=$(curl -s -X POST "$BASE_URL/api/v1/auth/login" \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"at least 10 characters"}' \
  | jq -r .accessToken)

curl -s "$BASE_URL/api/v1/me" -H "authorization: Bearer $TOKEN"
```

`register` always answers `202` with a fixed body, so it never reveals whether
an address is already taken; `login` is what returns the session:

```json
{
  "user": { "id": "usr_…", "email": "you@example.com", "displayName": "You", "createdAt": "2026-01-01T00:00:00Z" },
  "accessToken": "eyJ…",
  "refreshToken": "…",
  "tokenType": "Bearer",
  "expiresIn": 900
}
```

`user.displayName` is `null` when none was given. `expiresIn` is seconds.

## Probes

### `GET /healthz`

`200`. Liveness only; it touches no dependencies.

```json
{ "status": "ok", "version": "0.1.0", "uptimeSeconds": 42, "connections": 3 }
```

### `GET /readyz`

`200` when SQLite answers a real `SELECT COUNT(*) FROM users`, `503` otherwise.
The query is bounded to 2 seconds.

```json
{ "status": "ready", "checks": { "database": "ok" } }
```

A failure is the standard error envelope with code `unavailable`, not a `checks`
object:

```json
{ "error": { "code": "unavailable", "message": "database is not ready" } }
```

Readiness is deliberately separate from liveness: a failing database should drain
traffic, not restart the process.

### `GET /version`

`200`.

```json
{ "name": "ekravo-airport", "version": "0.1.0", "protocolVersion": 1 }
```

### `GET /metrics`

`200`, `Content-Type: text/plain; version=0.0.4; charset=utf-8`: the Prometheus
text exposition format, rendered on scrape from atomics in `AppState`.

| Series | Type | Meaning |
| --- | --- | --- |
| `airport_connections_active` | gauge | Registered WebSocket connections |
| `airport_connections_opened_total` | counter | Sockets accepted since start |
| `airport_connections_closed_total` | counter | Sockets whose task ended since start |
| `airport_queue_depth` | gauge | Mailbox rows not yet acknowledged |
| `airport_ack_latency_seconds` | histogram | Seconds from mailbox insert to ack (buckets 0.1 s … 1 h, plus `+Inf`) |
| `airport_acks_applied_total` | counter | Acknowledgements applied to a mailbox row |
| `airport_hello_rejected_total` | counter | `hello` frames refused for not repeating the registered public key |
| `airport_dead_letters_total` | counter | Unacked messages moved to `dead_letter` by the retention sweep |
| `airport_uptime_seconds` | gauge | Seconds since the process started |
| `airport_metrics_scrape_errors_total` | counter | Scrapes that could not read a series they report |

**No authentication.** Airport has no operator-only route and therefore no
operator credential to gate this with, and a new shared secret would have to be
distributed to every scraper. The series are aggregate counts and timings: no
message content, no account, device, or connection identifiers, so cardinality
is constant. Operators must expose the listener only to the scraper (loopback or
a private network); the endpoint is safe to scrape but is not intended for the
public listener. Revisit this if a series with account-level labels is added.

`airport_queue_depth` is a table read (`COUNT(*) … WHERE acked_at IS NULL`,
covered by the `messages_pending` partial index) rather than a maintained
counter: the retention sweep, grant revocation, and message TTL all delete rows
without going through the delivery path, so a counter would drift.

## Accounts

### `POST /auth/register`

No authentication. The first account is always allowed, even with
`AIRPORT_ALLOW_REGISTRATION=false`.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `email` | string | yes | Trimmed and lowercased; at most 254 characters; one `@` with a dot in the domain |
| `password` | string | yes | 10–256 characters |
| `displayName` | string | no | Trimmed; truncated to 80 characters; `null` when empty |
| `ownerSubject` | string | no | Opaque Ekravo user or tenant id the account acts for; trimmed, at most 128 characters, no control characters |
| `ownerKind` | string | no | `user`, `tenant`, or `service`. See [Owner model](#owner-model) |

Response `202`: a fixed acknowledgement, identical for a new address and for one
that is already registered:

```json
{ "status": "accepted", "message": "registration received; sign in with your email and password to continue" }
```

No session is issued. `register` is therefore not an account-enumeration oracle:
the status, the body, and the Argon2id work are the same either way. Call
[`login`](#post-authlogin) to obtain an access token. A duplicate registration
leaves the stored password hash untouched.

Errors:

| Status | When |
| --- | --- |
| 400 | Invalid email or password length |
| 403 | Registration is closed and an account already exists |
| 429 | Over the per-IP or per-email attempt budget |

```bash
curl -s -X POST "$BASE_URL/api/v1/auth/register" \
  -H 'content-type: application/json' \
  -d '{"email":"friend@example.com","password":"at least 10 characters"}'
```

### `POST /auth/login`

Same request body as `register` minus `displayName`. Response `200` is the auth
response. A wrong password and an unknown account return the same `401` and
perform the same Argon2id work, so the endpoint is not an account oracle.

Errors: `400` invalid email format, `401` bad credentials (also for an email over
254 characters or a password over 256, checked before hashing), `403` disabled
account, `429` per-IP budget.

### `POST /auth/refresh`

```json
{ "refreshToken": "…" }
```

Response `200` is flat — there is no `user` object:

```json
{ "accessToken": "eyJ…", "refreshToken": "…", "tokenType": "Bearer", "expiresIn": 900 }
```

Returns a new access token and a **new** refresh token. The old token is revoked.
Reusing an already-rotated token revokes the whole family and returns `401`.
Errors: `401` for an invalid, expired, reused, or disabled-account token; `429`
per IP.

```bash
export REFRESH=$(curl -s -X POST "$BASE_URL/api/v1/auth/login" \
  -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"at least 10 characters"}' | jq -r .refreshToken)

curl -s -X POST "$BASE_URL/api/v1/auth/refresh" \
  -H 'content-type: application/json' -d "{\"refreshToken\":\"$REFRESH\"}"
```

### `POST /auth/logout`

```json
{ "refreshToken": "…" }
```

`204`, idempotent — an unknown or oversized token also gets `204`. Revokes the
refresh token **and** invalidates every access token already issued to the
account: the user's `token_epoch` is incremented and access tokens carry the
epoch they were minted with, so an outstanding token stops working immediately
instead of at its expiry. Sign in again to get a token with the new epoch. Other
accounts are unaffected. `429` per IP.

### `GET /me`

Response `200`:

```json
{ "user": { "id": "usr_…", "email": "you@example.com", "displayName": "You", "createdAt": "2026-01-01T00:00:00Z" }, "devices": 2 }
```

`devices` counts active (non-revoked) devices. `401` for a missing or stale token.
The account's owner identity is deliberately not exposed here; see
[Owner model](#owner-model).

## Owner model

Airport, not the Website, is the authorization boundary between Ekravo users
(audit A-04). Every account carries an **owner identity**:

| Field | Meaning |
| --- | --- |
| `ownerSubject` | Opaque Ekravo user or tenant id. Fixed at registration; a later request cannot move an account into another owner's scope. |
| `ownerKind` | `user` (one person), `tenant` (several accounts and devices), or `service` (a backend acting for users, such as the Website). |

A device inherits its account's owner at pairing time. Every grant and every
queued mailbox row is bound to the owner subject of the device it belongs to.
A grant **never** crosses owners: the grantee must be in the same owner scope as
the device.

Rules enforced on every read and write path (device list, connect, mailbox
send/receive, grant create/revoke, presence):

* A caller acts only within its own owner subject. A device, grant, or mailbox
  row in another scope is refused with `403 owner_mismatch`, not `404`. The
  distinction matters: `not_found` means the id is wrong, `owner_mismatch` means
  the caller reached into another owner's scope.
* A `service` caller may act across owners only when it presents the admin
  capability: the `x-airport-admin-capability` header carrying
  `AIRPORT_SERVICE_ADMIN_TOKEN`. Without it, a service account is confined
  exactly like any other owner. A `user` or `tenant` account is never widened,
  whatever header it sends. An instance with no `AIRPORT_SERVICE_ADMIN_TOKEN`
  configured never honours the header.
* `GET /devices?all=true` lists every device on the instance and includes each
  device's `owner` object. It requires the admin capability; any other caller
  gets `403`.
* Only the operator may assign an owner identity. `ownerSubject` and
  `ownerKind` are honoured only when the registration request presents the
  admin capability; a plain self-registration that supplies either is rejected
  with `400`. Without an assigned identity a self-registered account is bound
  to its own user id, so two self-registered accounts are two owners.
  Operator-driven registration that names no owner keeps the shared
  `legacy-service` scope of the pre-A-04 deployment.

```bash
# One account per Ekravo user: the boundary now lives in Airport, and only the
# operator may place the account in that owner's scope.
curl -s -X POST "$BASE_URL/api/v1/auth/register" \
  -H 'content-type: application/json' \
  -H "x-airport-admin-capability: $AIRPORT_SERVICE_ADMIN_TOKEN" \
  -d '{"email":"alice@example.com","password":"at least 10 characters",
       "ownerSubject":"ekravo-user-1234","ownerKind":"user"}'

# Operator-only: list every owner's devices.
curl -s "$BASE_URL/api/v1/devices?all=true" \
  -H "authorization: Bearer $ACCESS_TOKEN" \
  -H "x-airport-admin-capability: $AIRPORT_SERVICE_ADMIN_TOKEN"
```

## Devices

### `POST /devices/pairing`

Auth: user access token.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `name` | string | yes | Trimmed; at most 60 characters; empty is `400` |
| `platform` | string | no | Trimmed; truncated to 64 characters |

Response `201`:

```json
{ "code": "airport_pair_…", "expiresAt": "2026-01-01T00:10:00Z" }
```

The code is single-use, valid for ten minutes (`AIRPORT_PAIRING_TTL_SECS`), and
only its hash is stored.

Errors: `400` empty name, `403` device cap reached
(`AIRPORT_MAX_DEVICES_PER_USER`), `429` this account requested codes too quickly.

```bash
export PAIR_CODE=$(curl -s -X POST "$BASE_URL/api/v1/devices/pairing" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"Laptop","platform":"macos-arm64"}' | jq -r .code)
```

### `POST /devices/pair`

No bearer token; the pairing code is the authorization.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `code` | string | yes | The one-time code; at most 256 characters |
| `name` | string | yes | Trimmed; at most 60 characters |
| `platform` | string | no | Trimmed; truncated to 64 characters |
| `publicKey` | string | no | Base64 of exactly 32 non-zero X25519 bytes |

The request is validated before the code is spent, so a malformed name or key
does not burn a valid code. A disabled owner or a full device list also leaves
the code usable.

Response `201`:

```json
{
  "device": {
    "id": "dev_…", "name": "Laptop", "platform": "macos-arm64",
    "publicKey": null, "online": false, "createdAt": "2026-01-01T00:00:00Z", "lastSeenAt": null
  },
  "credential": "airport_dev_…"
}
```

The credential is shown **once**. `platform`, `publicKey`, and `lastSeenAt` are
`null` when absent.

Errors:

| Status | When |
| --- | --- |
| 400 | Invalid, used, or expired code; the owning account is not active; empty name; invalid `publicKey` |
| 403 | The account already has `AIRPORT_MAX_DEVICES_PER_USER` devices |
| 409 | The device could not be registered (a concurrent pairing won the race) |
| 429 | Over the per-IP attempt budget |

The `400` for an inactive account and the `400` for a bad code differ only in
message text, so do not key behaviour on the status alone.

```bash
export DEVICE_CRED=$(curl -s -X POST "$BASE_URL/api/v1/devices/pair" \
  -H 'content-type: application/json' \
  -d "{\"code\":\"$PAIR_CODE\",\"name\":\"Laptop\"}" | jq -r .credential)
```

### `GET /devices`

Response `200`:

```json
{ "devices": [ { "id": "dev_…", "name": "Laptop", "platform": "macos-arm64", "publicKey": null, "online": true, "createdAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T00:05:00Z" } ] }
```

`online` reflects the live registry at request time. `platform`, `publicKey`, and
`lastSeenAt` are nullable.

### `GET /devices/shared`

Devices another account has shared with this one.

```json
{
  "devices": [
    {
      "id": "dev_…", "name": "Workstation", "platform": "linux-x64",
      "publicKey": null, "online": true,
      "createdAt": "2026-01-01T00:00:00Z", "lastSeenAt": null,
      "ownerName": "Alex", "grantId": "grant_…", "allowedEvents": ["chat.*"]
    }
  ]
}
```

Every `DeviceDto` field is present, plus `ownerName`, `grantId`, and
`allowedEvents`. `ownerName` is `null` when the owner set no display name.
Devices whose owner revoked them are filtered out.

### `DELETE /devices/{id}`

`204`. Closes the live socket (the device first receives `revoked` with reason
`"device was revoked"`), invalidates the credential, revokes every share of the
device, and removes it from future listings and from grantees' shared-device
lists. `404` if the id is malformed or does not belong to this account.

```bash
A device in another owner's scope is `403 owner_mismatch`; a device in the same
scope that belongs to another account is `404`, exactly as before.

curl -s -o /dev/null -w '%{http_code}\n' -X DELETE "$BASE_URL/api/v1/devices/$DEVICE_ID" \
  -H "authorization: Bearer $TOKEN"
```

### `POST /devices/{id}/rotate`

Auth: user access token. No request body.

Response `200`:

```json
{ "device": { "id": "dev_…", "name": "Laptop", "platform": "macos-arm64", "publicKey": null, "online": false, "createdAt": "2026-01-01T00:00:00Z", "lastSeenAt": "2026-01-01T00:05:00Z" }, "credential": "airport_dev_…" }
```

The new credential is shown once. Side effect: the live socket receives `revoked`
with reason `"device credential was rotated"` and is then closed, so the device
must re-authenticate with the new credential. See
[protocol.md](protocol.md#revoked).

Errors: `401` missing or stale token, `404` unknown id or not owned by the caller.

### `POST /devices/{id}/rotate-key`

Auth: a user access token, or the credential of the device named in the path. A
device credential may rotate only its own key.

Replaces the device's long-term public key **in place**. The `deviceId` does not
change, so every grant and queued mailbox row stays attached to the device;
re-pairing is no longer the only way to change a key.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `publicKey` | string | yes | Base64 of exactly 32 non-zero X25519 bytes |
| `expectedFingerprint` | string | yes, unless the device has no key | The `publicKeyFingerprint` the caller last saw; compared ignoring case and whitespace |

Response `200`:

```json
{
  "device": { "id": "dev_…", "name": "Laptop", "platform": "macos-arm64", "publicKey": "…", "publicKeyFingerprint": "…", "online": false, "createdAt": "2026-01-01T00:00:00Z", "lastSeenAt": null },
  "auditEventId": "aud_…"
}
```

`expectedFingerprint` is a compare-and-swap precondition. The update only applies
while the stored `public_key` still matches it, so two concurrent rotations
cannot both win: the loser gets `409 conflict` and the stored key is left
touched by the winner only. Re-read the device (`GET /devices`) and retry with
the new fingerprint.

Side effects: the live socket receives `revoked` with reason
`"device key was rotated"` and is closed, so the device reconnects and sends a
`hello` bound to the new key. An `audit_events` row records the acting account,
the device, the time, and the old and new fingerprints. The credential is not
changed; use [`POST /devices/{id}/rotate`](#post-devicesidrotate) for that.

Errors: `400` invalid `publicKey`; `401` missing, malformed, or stale
credential; `403` a device credential for a different device; `404` unknown id or
not owned by the caller; `409` stale `expectedFingerprint` (a concurrent rotation
won).

Peers pin the old fingerprint, and the `deviceId` keeps its identity across a
rotation, so a peer refuses the new key with `peer_key_changed` until the user
confirms the new fingerprint out of band and re-pins it. See
[security.md](security.md#key-changes).

```bash
curl -s -X POST "$BASE_URL/api/v1/devices/$DEVICE_ID/rotate-key" \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"publicKey":"…","expectedFingerprint":"ebba d97f 4787 55d9 …"}'
```

## Grants

### `POST /grants`

Auth: user access token. Shares one of your devices with another account.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `deviceId` | string | yes | Must be one of your active devices |
| `granteeEmail` | string | yes | Normalised like a login email; must be an existing account |
| `label` | string | no | Trimmed; truncated to 80 characters; `null` when empty |
| `allowedEvents` | string[] | yes | 1–20 patterns |
| `expiresAt` | string | no | RFC 3339 deadline; must be in the future. Omitted or `null` means the grant never expires |
| `workload` | string | no | Trimmed; at most 128 characters, no control characters. Binds the grant to that workload; `null` means no binding |
| `audience` | string | no | Trimmed; same bounds as `workload`. The requesting connection must match it; `null` means no binding |

Response `201`:

```json
{
  "id": "grant_…", "deviceId": "dev_…", "deviceName": "Workstation",
  "granteeEmail": "friend@example.com", "label": "chat only",
  "allowedEvents": ["chat.*"], "createdAt": "2026-01-01T00:00:00Z",
  "expiresAt": null, "workload": null, "audience": null
}
```

`expiresAt`, `workload`, and `audience` are nullable. A `null` value is the
pre-v5 behaviour: the grant never expires and is usable from any connection of
the grantee. When a binding is set, the requesting workload must equal it. A
device connection is identified by its `deviceId`; a browser client by
`user:<userId>`. An expired grant is rejected with the WebSocket error code
`grant_expired`, and a binding mismatch with `grant_audience_mismatch`; neither
is reported as a generic `forbidden`. If both `workload` and `audience` are set
they must be equal, because one requester cannot match two different values.

`allowedEvents` is required: omitting it (or sending `null`) is a `400`, so a
client cannot create a full-access share by forgetting the field. Patterns: `*`,
an exact event, or a prefix ending in `*`.

Errors:

| Status | When |
| --- | --- |
| 400 | Invalid email, self-grant, missing/empty `allowedEvents`, more than 20 patterns, an invalid pattern, a past `expiresAt`, an over-long or malformed binding, or `workload` and `audience` that differ |
| 404 | Unknown device, a device that is not yours, or no account with that email |
| 409 | An active grant already exists for this device and grantee |
| 429 | Over this account's per-minute budget |

```bash
export GRANT_ID=$(curl -s -X POST "$BASE_URL/api/v1/grants" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"deviceId":"'"$DEVICE_ID"'","granteeEmail":"friend@example.com","allowedEvents":["chat.*"]}' \
  | jq -r .id)
```

### `GET /grants`

Response `200`:

```json
{ "owned": [ … ], "received": [ … ] }
```

Both lists carry `id`, `deviceId`, `deviceName`, `label`, `allowedEvents`,
`createdAt`, `expiresAt`, `workload`, and `audience`. Owned grants also carry
`granteeEmail`; received grants do not include the owner's email. `label`,
`expiresAt`, `workload`, and `audience` are nullable; `expiresAt` is `null` for
a grant that never expires. Received grants are filtered to non-revoked devices,
matching `GET /devices/shared`.

### `DELETE /grants/{id}`

`204`. Either the owner or the grantee may revoke. A stranger gets `404`, so the
id's existence is not confirmed.

Side effect: every live client connection of the grantee receives `grant.revoked`
(`grantId`, `deviceId`, `at`) so an open socket learns the share is gone instead
of failing on its next send. See [protocol.md](protocol.md#grantrevoked). Queued
messages sent under that grant are dropped.

## Tickets

### `POST /tickets`

Auth: user access token **or** device credential.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `kind` | string | no | `client` (default) or `device` |

- A user access token may request `client` tickets.
- A device credential may request **only** `device` tickets; asking for `client`
  is `403`. A client ticket is user-scoped and would survive device revocation.
- A user access token asking for `device` is also `403`.

Response `201`:

```json
{
  "ticket": "…",
  "kind": "client",
  "expiresAt": "2026-01-01T00:01:30Z",
  "path": "/v1/connect?ticket=…",
  "url": "wss://airport.example.com/v1/connect?ticket=…"
}
```

`url` is `null` unless `AIRPORT_PUBLIC_URL` is configured. Tickets are single-use
and expire after 90 seconds (`AIRPORT_TICKET_TTL_SECS`). The ticket is a URL
parameter, which is safe precisely because it is short-lived and single-use; the
device credential never is.

Errors:

| Status | When |
| --- | --- |
| 400 | `kind` is not `client` or `device` |
| 401 | Missing or invalid credential, or the device is no longer authorized |
| 403 | The credential may not mint that kind of ticket |
| 429 | Over the ticket budget (`AIRPORT_TICKET_ATTEMPTS_PER_MINUTE`, default 80) or the account connection cap |

```bash
export TICKET=$(curl -s -X POST "$BASE_URL/api/v1/tickets" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"kind":"client"}' | jq -r .ticket)
```

## WebSocket upgrade

### `GET /v1/connect`

Query parameter `ticket`. See [protocol.md](protocol.md) for the frames.

The account's connection cap is enforced again when the socket is established,
not only when a ticket is minted: a burst of tickets cannot exceed the limit. A
refused upgrade completes the WebSocket handshake and then sends a fatal
`rate_limited` frame before closing.

When `AIRPORT_TRUSTED_ORIGINS` is configured, a browser `Origin` header on the
upgrade must match one of the listed origins. The check runs before the ticket is
consumed, and clients that send no `Origin` (native apps, servers) are allowed.

| Status | When |
| --- | --- |
| 401 | Missing ticket, ticket shorter than 20 or longer than 256 characters, consumed or expired ticket, revoked device, or disabled account |
| 403 | `Origin` not in `AIRPORT_TRUSTED_ORIGINS` |
| 429 | Over the per-IP connect budget (`AIRPORT_CONNECT_ATTEMPTS_PER_MINUTE`, default 600) |

Both the `403` and the `429` are answered before the ticket is consumed, so a
refused attempt never spends a ticket.

```bash
# Requires a client that speaks the protocol; this only shows the URL shape.
echo "$BASE_URL/v1/connect?ticket=$TICKET"
```

## Rate limits

All windows are one minute.

| Scope | Budget | Variable |
| --- | --- | --- |
| `POST /auth/register` | per client IP **and** per normalised email | `AIRPORT_AUTH_ATTEMPTS_PER_MINUTE` (default 10) |
| `POST /auth/login`, `/auth/refresh`, `/auth/logout`, `/devices/pair` | per client IP | `AIRPORT_AUTH_ATTEMPTS_PER_MINUTE` (default 10) |
| `POST /devices/pairing`, `POST /grants` | per account | `AIRPORT_AUTH_ATTEMPTS_PER_MINUTE` (default 10) |
| `POST /tickets` | per device for a device credential, per account otherwise | `AIRPORT_TICKET_ATTEMPTS_PER_MINUTE` (default 80) |
| `GET /v1/connect` | per client IP | `AIRPORT_CONNECT_ATTEMPTS_PER_MINUTE` (default 600) |
| WebSocket frames | per connection token bucket, 20/s burst 40 | `AIRPORT_MESSAGES_PER_SECOND`, `AIRPORT_MESSAGE_BURST` |
| WebSocket acks | per connection token bucket, 80/s burst 160 | four times the message budget |

Notes:

- The ticket budget has its own variable and defaults to four times
  `AIRPORT_MAX_CONNECTIONS_PER_USER`, so a reconnect storm does not starve the
  rest of the account. It is not the login budget.
- Keying tickets per device means a device does not consume its owner's browser
  budget.
- Grant creation accepts an email address, so throttling it prevents the endpoint
  from becoming an address-enumeration oracle.
- `/tickets` and the WebSocket handshake both enforce the account connection cap,
  in addition to the ticket rate limit.
- The client IP is the socket address unless `AIRPORT_TRUST_PROXY=true`, in which
  case the rightmost `X-Forwarded-For` entry is used.
- Exceeding a WebSocket frame budget returns a non-fatal `rate_limited` without
  closing the socket; exceeding the ack budget returns `slow_down`. See
  [protocol.md](protocol.md#error).
