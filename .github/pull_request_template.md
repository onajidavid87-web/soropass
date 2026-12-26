## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issue

<!-- Link the issue(s) this PR resolves so GitHub closes them automatically on merge. -->
- Closes #

## Component(s) Affected

- [ ] Soroban Smart Contract (`src/`)
- [ ] TypeScript SDK (`sdk/` — `@soropass/sdk`)
- [ ] Gasless Fee-Bump Relayer (`relayer/`)
- [ ] Browser Demo (`demo/`)
- [ ] CI / Tooling / Docs

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] Security fix / hardening
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that alters existing contract storage, API, or signature format)
- [ ] Tests / Refactoring / Documentation

## Key Changes

<!-- Bullet list of the concrete technical changes made. -->
- 
- 

## Security & Smart Contract Impact

<!-- Required for changes touching src/, WebAuthn/crypto, or relayer/. Write "N/A" for docs/UI-only PRs. -->
- **Auth / Access Control impact:** <!-- Does this change __check_auth, signer permissions, or relayer allowlists? -->
- **Storage / TTL / Migration impact:** <!-- Any changes to DataKey, Signer, or persistent/instance storage layout? -->
- **Signature / Cryptography impact:** <!-- Any changes to DER parsing, low-S normalization, WebAuthn verification, or key encoding? -->

## Verification & Testing

<!-- Describe how you tested your changes and check every command you ran locally. -->

- [ ] `cargo test` (Soroban contract tests)
- [ ] `cargo clippy --all-targets` / `cargo fmt --check`
- [ ] `cd sdk && npm test` (`@soropass/sdk` build & tests)
- [ ] `cd relayer && npm run build` (relayer build & tests)
- [ ] `cd demo && npm run build` (browser demo build)
- [ ] Manual / Testnet / Browser WebAuthn verification (describe below if applicable)

### Test Output / Screenshots (if applicable)

<!-- Paste relevant test output, curl responses, or screenshots for UI changes. -->

## Contributor Checklist

- [ ] My changes stay strictly within the scope of the linked issue.
- [ ] I added or updated unit/integration tests covering both happy paths and failure/edge cases.
- [ ] I did not commit secrets, private keys, `.env` files, or build artifacts (`target/`, `dist/`, `*.wasm`).
- [ ] I updated documentation (`README.md` or inline doc comments) where behavior or env vars changed.
- [ ] All acceptance criteria on the linked issue are satisfied.
