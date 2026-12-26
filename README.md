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

## Architecture overview

SoroPass has four main parts:

| Part | Path | Role |
| --- | --- | --- |
| Smart account contract | `src/` | Soroban contract that implements `CustomAccountInterface`. It verifies WebAuthn P-256 assertions in `__check_auth`, stores signers, and supports time-bounded session keys. |
| TypeScript SDK | `sdk/` | The `@soropass/sdk` package. It normalises DER-encoded P-256 signatures to raw 64-byte `r \|\| s` form and provides `SoroPassClient`. |
| Gasless relayer | `relayer/` | Node HTTP service that accepts a signed transaction XDR, checks it against an allowlist and fee cap, wraps it in a fee-bump transaction, and submits it so the user does not pay the network fee directly. |
| Demo | `demo/` | Vite and React demo that exercises the passkey flow in the browser. |

A typical flow is:

1. The user creates or uses a passkey in the browser through WebAuthn.
2. The demo or an integrating app builds a Soroban transaction for the SoroPass smart account.
3. The SDK helps prepare the WebAuthn assertion data expected by the contract.
4. The contract verifies the P-256 signature on chain in `__check_auth` and checks signer and session-key rules.
5. For a gasless flow, the signed transaction XDR is sent to the relayer `POST /relay` endpoint. The relayer validates the transaction, builds a fee-bump transaction with the sponsor account, submits it, and returns the result.

Session keys are secondary signers with an expiry. They can be added with `add_signer`, removed with `revoke_signer`, and read with `get_signer`, alongside the primary passkey signer set up during `initialize`.

## Demo setup

Prerequisites: Node.js 18 or newer and a browser with WebAuthn passkey support. Use a secure context for passkeys, such as `localhost` during development or HTTPS in deployment.

```bash
cd demo
npm install
npm run dev
```

Open the local URL printed by Vite. To build the demo for hosting:

```bash
cd demo
npm run build
npm run preview
```

The demo uses React, Vite and `@stellar/stellar-sdk`. If passkey creation fails, check that the page is served from `localhost` or HTTPS, that the browser and device support platform passkeys, and that any relayer URL used by the demo points to a running relayer.

## Relayer environment reference

Install and run the relayer from the `relayer/` directory:

```bash
cd relayer
npm install
npm run build
npm start
```

For local development with rebuilds:

```bash
cd relayer
npm run dev
```

Configure the relayer through environment variables:

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SPONSOR_SECRET` | Yes | None | Secret key for the sponsor account that pays fees through fee-bump transactions. The relayer refuses to start without it. Keep it out of source control and never expose it to the browser. |
| `PORT` | No | `8787` | HTTP port for the relayer service. |
| `SOROBAN_RPC_URL` | No | `https://soroban-testnet.stellar.org` | Soroban RPC endpoint used to submit transactions and poll for results. |
| `STELLAR_NETWORK_PASSPHRASE` | No | `Test SDF Network ; September 2015` | Network passphrase that must match the RPC endpoint and the transactions being relayed. |
| `MAX_FEE_STROOPS` | No | `1000000` | Maximum fee, in stroops, that the relayer will sponsor for a fee-bump transaction. |

Example local setup:

```bash
export SPONSOR_SECRET="S..."
export PORT="8787"
export SOROBAN_RPC_URL="https://soroban-testnet.stellar.org"
export STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
export MAX_FEE_STROOPS="1000000"
npm start
```

Endpoints:

- `GET /health` returns the service status and sponsor public key.
- `POST /relay` accepts JSON with a `txXdr` field containing the signed transaction XDR. It returns the submission result, or an error if the transaction is rejected by allowlist, fee or validation checks.

## Testnet deployment guide

This guide targets Stellar Testnet. Do not use a mainnet sponsor secret or mainnet passphrase with these steps.

### 1. Prepare accounts and tools

You need:

- Rust with the Soroban contract build target used by this repository.
- The Stellar CLI, configured for Testnet.
- A funded Testnet account to deploy the contract.
- A separate funded Testnet sponsor account for the relayer.
- Node.js 18 or newer for the SDK, demo and relayer.

Fund Testnet accounts with Friendbot before deploying or relaying. Keep deployer and sponsor secrets in your shell or a secret manager, not in committed files.

### 2. Build and test the contract

From the repository root:

```bash
cargo test
```

Build the contract Wasm with the Stellar CLI or your usual Soroban build command for this workspace, then deploy the built Wasm to Testnet and record the contract ID. The exact Wasm path depends on the build profile, so check the build output before deploying.

### 3. Configure the relayer for Testnet

Set the relayer environment to Testnet values:

```bash
cd relayer
npm install
npm run build
export SPONSOR_SECRET="S..."
export SOROBAN_RPC_URL="https://soroban-testnet.stellar.org"
export STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
export MAX_FEE_STROOPS="1000000"
npm start
```

Check the service:

```bash
curl http://localhost:8787/health
```

The health response should report the sponsor public key. Confirm that this account is funded on Testnet before sending relay requests.

### 4. Run the demo against Testnet

```bash
cd demo
npm install
npm run dev
```

Open the Vite URL in a passkey-capable browser. Use the deployed Testnet contract ID and the local relayer URL where the demo asks for configuration. Create a passkey, initialise the smart account, and try a transaction through the relayer.

### 5. Troubleshooting Testnet setup

- If the relayer exits at startup, confirm `SPONSOR_SECRET` is set in the same shell that starts the service.
- If submission fails with a network mismatch, confirm `STELLAR_NETWORK_PASSPHRASE` and `SOROBAN_RPC_URL` both point to Testnet.
- If the fee-bump transaction is rejected for fees, check `MAX_FEE_STROOPS` and the sponsor account balance.
- If passkey creation fails, serve the demo from `localhost` or HTTPS and use a browser and device with WebAuthn support.
- If contract calls fail after deployment, confirm the demo and SDK are using the new Testnet contract ID, not an older deployment.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, test commands and pull request guidance.
