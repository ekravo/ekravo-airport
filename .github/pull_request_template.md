## Summary

Explain the problem and the fix. Link the issue this closes (`Closes #123`).

## Checks

CI runs these commands. Run them locally first so the review is about the change.

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `cargo +1.89.0 test --workspace --locked` (or the change cannot affect the MSRV)
- [ ] `(cd packages/sdk && npm ci && npm test)`
- [ ] `node scripts/e2e.mjs` (all transports) or `E2E_MODES=plaintext node scripts/e2e.mjs` for the one you touched — modes come from `E2E_MODES` (`plaintext`, `tls`), not from an argument. Needs Node 22+, OpenSSL, and Rust 1.89+.
- [ ] `cargo audit --deny warnings`
- [ ] `(cd packages/sdk && npm audit --audit-level=high)`
- [ ] Docs updated where behaviour changed: `docs/api.md`, `docs/protocol.md`, `packages/sdk/README.md`, and configuration examples.

## Safety

- [ ] No credentials, tokens, keys, certificates, or message contents included.
- [ ] New request paths and untrusted input are bounded, with a documented failure response.
- [ ] A new endpoint has an authorization story, a rate-limit story, and a test.
- [ ] No new dependency, or this PR explains why the standard library or an existing dependency cannot do it (and checks `rust-version`).
- [ ] Wire-format changes are mirrored in Rust and TypeScript with interoperability coverage.

Apply the `Skillz` label before requesting review — a Markdown template cannot set labels.
