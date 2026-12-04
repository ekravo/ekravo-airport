# Contributing

## Your first contribution

1. Install the toolchain:
   - Rust 1.89 or newer (`rust-version` in `Cargo.toml`).
   - Node 20+ for the SDK in `packages/sdk`. Its `engines` field requires `>=20`.
   - Node 22+ for `scripts/e2e.mjs` only, because it imports `node:sqlite`.
   - npm and OpenSSL for the E2E proof.
2. Clone the repository and build the workspace with `cargo build --workspace --locked`.
3. Run `cargo test --workspace --locked` to confirm the baseline is green.
4. Read [Architecture](docs/architecture.md) and [Protocol](docs/protocol.md) once.
5. Pick an issue, or open one if your change touches the wire format (see
   [Before you open a PR](#before-you-open-a-pr)).
6. Branch off `main`, make the change, and run every command in
   [Checks](#checks) before pushing.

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

### Running the E2E proof

The runner is `scripts/e2e.mjs`. It needs Node 22+, npm and OpenSSL, and `cargo`
must be on `PATH`: it shells out to `cargo build --release --locked --workspace`
and then executes the release binaries (`target/release/airport` and
`target/release/airport-device`).

```bash
# Both transports (plaintext and TLS), the default
node scripts/e2e.mjs
# One transport only
E2E_MODES=plaintext node scripts/e2e.mjs
E2E_MODES=tls node scripts/e2e.mjs
# Fewer race windows, and keep the work directory for debugging
E2E_CYCLES=4 E2E_KEEP=1 node scripts/e2e.mjs
```

- `E2E_MODES` selects the transports to run; the default runs both.
- `E2E_CYCLES` is the number of disconnect/send interleavings per transport, an
  integer from 1 to 100.
- `E2E_KEEP=1` keeps the temporary work directory on exit.
- The runner enforces a 30-minute wall-clock budget. A run that overruns it fails;
  raise the budget with `E2E_TIMEOUT_MS` (default `1800000`) rather than polling.

The proof binds an ephemeral loopback port itself, so no port configuration is
required.

End-to-end tests must synchronise on observable state: presence frames, receipts,
device state queries, health checks, process exits, or the read-only SQLite
acknowledgement check. Do not add fixed sleep-based settle delays; a timeout must
fail the test, not retry it.

Tests use the real router and a real database, as `crates/server/tests/integration.rs`
does. Do not mock the relay to make a test pass.

## Branch and pull request conventions

- Branch off `main` and open the pull request against `main`; `main` is the only
  long-lived branch and CI runs on it.
- One logical change per pull request. Keep commits small and focused.
- Fill in the checklist in
  [.github/pull_request_template.md](.github/pull_request_template.md): it lists
  the CI commands you ran, the safety checks, and the request that you link the
  issue the pull request closes (`Closes #123`).
- Wire-format changes need a compatibility note, a Rust test, and a TypeScript
  test in the same pull request.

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

Use Conventional Commits prefixes (`fix:`, `feat:`, `test:`, `docs:`, scoped as
`fix(server):`). Small, focused commits. The message explains why. Include tests
and documentation with behaviour changes.
