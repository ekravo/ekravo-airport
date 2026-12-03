## Summary

Explain the problem and the fix. Link the issue this closes (`Closes #123`).

## Checks

CI runs these commands. Run them locally first so the review is about the change.

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `(cd packages/sdk && npm ci && npm test)`
- [ ] `node scripts/e2e.mjs` (or the transport mode you touched)
- [ ] `cargo audit --deny warnings`
- [ ] `(cd packages/sdk && npm audit --audit-level=high)`
- [ ] Docs and configuration examples updated if behaviour changed

## Safety

- [ ] No credentials, tokens, keys, certificates, or message contents included.
- [ ] New request paths and untrusted input are bounded, with a documented failure response.
- [ ] Wire-format changes are mirrored in Rust and TypeScript with interoperability coverage.
