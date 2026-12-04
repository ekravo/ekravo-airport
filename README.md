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

The constraint is deliberate: one Rust binary, one SQLite file, one server node. The
live connection registry is in memory, so there is no second instance to join it
(see [Architecture → Scaling](docs/architecture.md#scaling)). Delivery is
at-least-once across server crashes, so a device can see the same `msgId` twice
and has to deduplicate; an acknowledged message can still be lost if the host
loses power (see [Architecture → Durability](docs/architecture.md#durability)).
Airport is MIT licensed and never requires an Ekravo account.

```text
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

`cp .env.example .env`, set `AIRPORT_JWT_SECRET`, then `cargo run -p airport-server`.
The full walkthrough — first account, pairing a device, sending a message — is in
[QUICKSTART.md](QUICKSTART.md).

## Docker

Container start commands, the two-port model (8787 inside, 8443 mapped for TLS), and
the TLS stack are in [QUICKSTART.md](QUICKSTART.md#docker) and
[Self-hosting](docs/self-hosting.md#docker).

## How routing works

- A device can always be reached by its owner.
- Another account can reach it only through a grant the owner created: a per-device
  permission that names the events it exposes (for example `chat.*`) and can be
  revoked at any time. The allowed events are required, not optional.
- A device may reply on the connection that sent a request, or to another
  connection belonging to its owner or to a grantee.
- A client may broadcast only to its own account's connections.
- Airport injects the sender identity, so a peer cannot claim to be someone else.

## Configuration

Every setting is an environment variable documented in [`.env.example`](.env.example).
The server reads `.env` from the working directory, or the path in `AIRPORT_ENV_FILE`
when set; real environment variables win over the file. `AIRPORT_JWT_SECRET` is
required, at least 32 characters, must not be the development secret published in
this repository, and nothing else is mandatory.

The binary binds `127.0.0.1:8787` by default, so a plaintext instance is not reachable
from the network. `.env.example` pins `AIRPORT_BIND_ADDR=0.0.0.0:8787` for the
container images, so set it to `127.0.0.1:8787` in a copied `.env` for a
loopback-only install, and put a firewall and a TLS proxy in front of anything else.
[QUICKSTART.md](QUICKSTART.md#2-pin-the-bind-address) walks through that edit.

## Docs

Start with [QUICKSTART.md](QUICKSTART.md); the [docs index](docs/README.md) lists every
page and who it is for.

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

- A restart disconnects every socket; devices reconnect and receive unacknowledged
  messages.
- Horizontal scaling is not implemented: deployments would need a shared registry and
  sticky routing.
- Airport is transport, not an application protocol. It has no shell or filesystem surface.

## Contributing

Rules and the check list are in [CONTRIBUTING.md](CONTRIBUTING.md). Bugs and
feature requests go to [GitHub Issues](https://github.com/ekravo/ekravo-airport/issues);
suspected vulnerabilities must follow [SECURITY.md](SECURITY.md), not a public
issue.

## License

MIT, see [LICENSE](LICENSE). The TypeScript SDK is MIT licensed as well
([packages/sdk/LICENSE](packages/sdk/LICENSE)).
