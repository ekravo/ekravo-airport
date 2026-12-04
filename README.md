# Ekravo Airport

A self-hostable relay that lets a website reach software on your computer, with no open port.

[![ci](https://github.com/ekravo/ekravo-airport/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ekravo/ekravo-airport/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/ekravo/ekravo-airport/blob/main/LICENSE)
[![rust](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://github.com/ekravo/ekravo-airport/blob/main/Cargo.toml)
[![node](https://img.shields.io/badge/node-20%2B-brightgreen.svg)](https://github.com/ekravo/ekravo-airport/blob/main/packages/sdk/package.json)

Devices dial **out** to Airport over one persistent WebSocket, so nothing listens
on the device, no port is forwarded, and no address is published. An authorized
website, browser extension, or app sends a message to the relay; Airport checks
who may reach which device and delivers it. Replies travel back on the same
socket. End-to-end encryption is optional, for devices that want to send
ciphertext the relay cannot read.

The constraint is deliberate: one Rust binary, one SQLite file, one node. The
live connection registry is in memory, so there is no second instance to join it
(see [Architecture → Scaling](docs/architecture.md#scaling)). Delivery is
at-least-once across server crashes, so a device can see the same `msgId` twice
and has to deduplicate; an acknowledged message can still be lost if the host
loses power (see [Architecture → Durability](docs/architecture.md#durability)).
Airport is MIT licensed and never requires an Ekravo account.

```
 browser / website ──HTTPS──▶ ┌──────────────────┐ ◀──WSS── desktop app
                              │  Ekravo Airport  │
                              │  auth · routing  │
                              │  mailboxes · TLS │
                              └──────────────────┘
```

## What's here

| Component | Path | Purpose |
| --- | --- | --- |
| Protocol | `crates/protocol` | Versioned JSON frames, validation, error codes, E2EE constants |
| Server | `crates/server` | Axum/Tokio HTTP API and WebSocket relay, SQLite persistence |
| Device client | `crates/device-cli` | Reference Rust client: pair, connect, ack, reply |
| TypeScript SDK | `packages/sdk` | Browser and Node client with end-to-end encryption |
| Deployment | `Dockerfile`, `docker-compose.yml`, `deploy/` | Container image and systemd units |

## Quick start

Requirements: Rust 1.89+. Node 20+ only if you want the TypeScript SDK.

1. Clone, copy the environment file, and write a generated secret into it:

   ```bash
   git clone https://github.com/ekravo/ekravo-airport.git
   cd ekravo-airport
   cp .env.example .env
   sed -i.bak "s|^AIRPORT_JWT_SECRET=.*|AIRPORT_JWT_SECRET=$(openssl rand -base64 48)|" .env
   ```

2. Start the server. It binds `127.0.0.1:8787` by default, so a plaintext
   instance is not reachable from the network; set
   `AIRPORT_BIND_ADDR=0.0.0.0:8787` to listen on every interface (as the
   container images do):

   ```bash
   cargo run -p airport-server
   curl -s http://127.0.0.1:8787/healthz
   ```

3. Create the first account. This works even when registration is closed, so a
   fresh instance is never locked out:

   ```bash
   curl -s http://127.0.0.1:8787/api/v1/auth/register \
     -H 'content-type: application/json' \
     -d '{"email":"you@example.com","password":"correct horse battery","displayName":"You"}'
   ```

For a local-only instance set `AIRPORT_BIND_ADDR=127.0.0.1:8787` in `.env`;
otherwise put a firewall and a TLS proxy in front of the public interface.

Next, take `accessToken` from the registration response, mint a one-time pairing
code, and hand it to the reference client:

```bash
TOKEN='<accessToken>'   # from the registration response above
CODE=$(curl -s http://127.0.0.1:8787/api/v1/devices/pairing \
  -H "authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"name":"Laptop"}' | jq -r .code)

cargo run -p airport-device -- pair --code "$CODE" --name "Laptop"
cargo run -p airport-device -- run
```

Then send it a message with the SDK. The reference device answers `echo` with
`echo.reply` on the connection that asked:

```bash
(cd packages/sdk && npm ci && npm run build)

AIRPORT_EMAIL=you@example.com \
AIRPORT_PASSWORD='correct horse battery' \
node examples/node-echo.mjs
```

## Docker

```bash
cp .env.example .env                      # set AIRPORT_JWT_SECRET
docker compose -p airport up -d --build
docker inspect --format '{{.State.Health.Status}}' airport-airport-1
```

Or without Compose:

```bash
docker build -t ekravo-airport:0.1.0 .
docker run -d --name airport \
  --restart unless-stopped \
  -p 127.0.0.1:8787:8787 \
  -v airport-data:/var/lib/airport \
  --env-file .env \
  ekravo-airport:0.1.0
```

The container runs as an unprivileged user and keeps SQLite in the `airport-data`
volume, so paired devices and queued messages survive `docker restart`.
`docker-compose.yml` also drops all capabilities and mounts the root filesystem
read-only, and publishes on `127.0.0.1` only; change the mapping to `"8787:8787"`
once the plaintext port is safe to expose.

Airport can terminate TLS itself; the CA, certificate, env file, and
`docker-compose.tls.yml` stack are in
[Self-hosting → Docker with in-process TLS](docs/self-hosting.md#docker-with-in-process-tls).

## How routing works

- A device can always be reached by its owner.
- Another account can reach it only through a grant the owner created. Grants are
  revocable and can be limited to event patterns such as `chat.*`.
- A device may reply on the connection that sent a request, or to another
  connection belonging to its owner or to a grantee.
- A client may broadcast only to its own account's connections.
- Airport injects the sender identity, so a peer cannot claim to be someone else.

## Configuration

Every setting is an environment variable documented in [`.env.example`](.env.example).
The server reads `.env` from the working directory, or the path in `AIRPORT_ENV_FILE`
when set; real environment variables win over the file. `AIRPORT_JWT_SECRET` is
required, at least 32 characters, and nothing else is mandatory.

## Docs

- [Architecture](docs/architecture.md): components, data flow, persistence, limits
- [Protocol](docs/protocol.md): every frame, acknowledgements, delivery semantics
- [HTTP API](docs/api.md): endpoints, request and response shapes
- [Security](docs/security.md): threat model, credentials, E2EE, what Airport cannot do
- [Self-hosting](docs/self-hosting.md): Docker, systemd, TLS, backups, upgrades
- [Integration](docs/integration.md): how Ekravo Desktop and Ekravo Website can adopt Airport

## Development

```bash
cargo test --workspace --locked          # protocol, server, device client
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check

(cd packages/sdk && npm ci && npm test)

node scripts/e2e.mjs                     # full proof: plaintext and TLS/WSS
```

The end-to-end proof builds release binaries and the SDK, generates an ephemeral
CA, and runs two real paired `airport-device` processes. It covers two accounts,
SDK and raw WebSocket payloads, sender-sealed E2EE, grants and forbidden events,
offline queue and replay, send/kill/reconnect races, restart on a preserved
database, and mid-session revocation. It needs Node 22+ for `node:sqlite`, npm,
OpenSSL, Rust 1.89+.

`E2E_MODES=plaintext` or `E2E_MODES=tls` selects one transport (the default runs
both), `E2E_CYCLES` takes an integer from 1 to 100 to set the number of race
windows, and `E2E_KEEP=1` keeps the temporary work directory.

The Rust test suite runs on the declared MSRV, 1.89, with `--locked`, and the
E2E proof runs on stable with Node 22. The `Dependency audit` job runs
`cargo audit --deny warnings` and `npm audit --audit-level=high`; the pinned
SQLite binding is in [Security → Pinned SQLite binding](docs/security.md#pinned-sqlite-binding).

## Status

Version 0.1.0 is a complete single-node relay, with three limits worth knowing.

- A restart disconnects every socket; devices reconnect and receive unacknowledged messages.
- Horizontal scaling is not implemented: instances would need a shared registry and sticky routing.
- Airport is transport, not an application protocol. It has no shell or filesystem surface.

## Contributing

Rules and the check list are in [CONTRIBUTING.md](CONTRIBUTING.md). Bugs and
feature requests go to [GitHub Issues](https://github.com/ekravo/ekravo-airport/issues);
suspected vulnerabilities must follow [SECURITY.md](SECURITY.md), not a public
issue.

## License

MIT, see [LICENSE](LICENSE). The TypeScript SDK is MIT licensed as well
([packages/sdk/LICENSE](packages/sdk/LICENSE)).
