# Contributing

## Getting set up

- Rust 1.89 or newer (`rust-version` in `Cargo.toml`).
- Node 20+ for the SDK in `packages/sdk`. Its `engines` field requires `>=20`.
- Node 22+ for `scripts/e2e.mjs` only, because it imports `node:sqlite`.
- npm and OpenSSL for the E2E proof.

Read [Architecture](docs/architecture.md) and [Protocol](docs/protocol.md) once.

## Before you open a PR

Open an issue first if your change touches the wire format. Version 1 is already
consumed by the TypeScript SDK and the Rust device client, so an additive change
needs a compatibility note and a test in both.

## Checks

Every change must pass:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

(cd packages/sdk && npm ci && npm test)

# End-to-end proof (Node 22+, npm, OpenSSL, Rust 1.89+)
node scripts/e2e.mjs

# Dependency advisories (install once: cargo install cargo-audit --locked --version 0.23.0)
cargo audit --deny warnings
(cd packages/sdk && npm audit --audit-level=high)
```

CI also runs the Rust suite on the declared MSRV (Rust 1.89) and the E2E proof on
Node 22. If you add a dependency, check its `rust-version` before raising the
floor. The pinned SQLite binding is explained in
[docs/security.md](docs/security.md#pinned-sqlite-binding); do not remove the
vendor patch without checking the removal conditions there.

End-to-end tests must synchronise on observable state: presence frames, receipts,
device state queries, health checks, process exits, or the read-only SQLite
acknowledgement check. Do not add fixed sleep-based settle delays; a timeout must
fail the test, not retry it.

Tests use the real router and a real database, as `crates/server/tests/integration.rs`
does. Do not mock the relay to make a test pass.

## Rules

- No secrets in the repository, logs, error messages, or test fixtures.
- Never log payloads, tokens, pairing codes, credentials, or email addresses.
- Preserve the distinction between a validation failure and an internal failure.
- A new endpoint needs an authorization story, a rate-limit story, and a test.
- Do not add a dependency for something the standard library or an existing dependency already does.
- Cryptographic changes go in both Rust and TypeScript, covered by the shared
  interoperability vector in `crates/device-cli/src/crypto.rs` and
  `packages/sdk/test/crypto.test.mjs`. Both sides must produce the same ciphertext
  for the same fixed inputs.

Participation follows [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Security reports go
through [SECURITY.md](SECURITY.md), not public issues.

## Commits

Small, focused commits. The message explains why. Include tests and documentation
with behaviour changes.
