# SoroPass

WebAuthn **P-256 (secp256r1) Passkey Smart-Account**, **time-bounded session keys**, and **gasless fee-bump relayer** on Stellar Soroban (`soroban-sdk = "25.0.0"`).

## Components

- **Soroban Smart Account (`src/`)**:
  - Implements `CustomAccountInterface` (`__check_auth`) with native `env.crypto().secp256r1_verify`.
  - Supports `initialize`, `add_signer` (time-bounded session keys / secondary passkeys), `revoke_signer`, and `get_signer`.
- **TypeScript SDK (`sdk/` — `@soropass/sdk`)**:
  - DER-to-raw 64-byte `(r || s)` P-256 signature normalization for WebAuthn assertions and `SoroPassClient`.
- **Gasless Fee-Bump Relayer (`relayer/`)**:
  - Node HTTP relayer using `@stellar/stellar-sdk` `TransactionBuilder.buildFeeBumpTransaction` with contract allowlisting and fee caps.

## Commands

```bash
# Run Soroban contract tests
cargo test

# Run SoroShield security scan
soroshield scan . --fail-on low

# Test @soropass/sdk
cd sdk && npm install && npm test

# Build gasless relayer
cd relayer && npm install && npm run build
```
