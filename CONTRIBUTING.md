# Contributing to SoroPass

Thanks for helping improve SoroPass. This guide covers local setup for the contract, SDK, relayer and demo, plus the checks to run before opening a pull request.

## Before you start

- Check open issues and pull requests first so work is not duplicated.
- Comment on the issue you plan to work on before starting a larger change.
- Keep pull requests focused. Separate contract, SDK, relayer, demo and documentation changes where practical.
- Never commit secrets. In particular, do not commit `SPONSOR_SECRET`, deployer secret keys, or funded account secrets.

## Prerequisites

- Rust and Cargo for the Soroban contract in `src/`.
- Node.js 18 or newer for `sdk/`, `relayer/` and `demo/`.
- A browser with WebAuthn passkey support for demo work. Use `localhost` or HTTPS so passkeys work in a secure context.
- The Stellar CLI if you are deploying or testing against Stellar Testnet.

## Repository layout

| Path | What it contains |
| --- | --- |
| `src/` | Soroban smart account contract and tests. |
| `sdk/` | TypeScript SDK package, `@soropass/sdk`. |
| `relayer/` | Node HTTP relayer for gasless fee-bump submission. |
| `demo/` | Vite and React browser demo. |
| `test_snapshots/` | Contract test snapshots. Update them only when a contract change intentionally changes snapshot output. |

## Contract setup and tests

From the repository root:

```bash
cargo test
```

Run the contract tests after any change under `src/` or `Cargo.toml`. If snapshots change, review the diff carefully and explain the reason in the pull request.

## SDK setup

```bash
cd sdk
npm install
```

Check `sdk/package.json` for the scripts available in your checkout before running build or test commands, and include the commands you ran in the pull request description.

## Relayer setup

```bash
cd relayer
npm install
npm run build
```

The relayer requires a sponsor secret at runtime:

```bash
export SPONSOR_SECRET="S..."
export PORT="8787"
export SOROBAN_RPC_URL="https://soroban-testnet.stellar.org"
export STELLAR_NETWORK_PASSPHRASE="Test SDF Network ; September 2015"
export MAX_FEE_STROOPS="1000000"
npm start
```

For development rebuilds:

```bash
cd relayer
npm run dev
```

Use a Testnet sponsor account for local work. Check `GET /health` after startup, and use `POST /relay` with a signed transaction XDR in the `txXdr` field when testing relay submission.

## Demo setup

```bash
cd demo
npm install
npm run dev
```

Open the Vite URL in a passkey-capable browser. Before opening a pull request that touches the demo, also check the production build:

```bash
cd demo
npm run build
```

## Documentation changes

- Keep commands copy-pasteable and tied to files or scripts that exist in the repository.
- When documenting environment variables, include whether they are required, their default value, and what they control.
- Do not use real secret keys in examples. Use placeholders such as `S...`.
- Preview Markdown before submitting, and check that tables and code fences render correctly.

## Pull request checklist

- Link the issue the pull request addresses, for example `Fixes #13`.
- Describe what changed and why.
- List the commands you ran, such as `cargo test`, `npm run build` in `relayer/`, or `npm run build` in `demo/`.
- Note anything you did not test, such as browser passkey behaviour or Testnet submission.
- Confirm no secrets or funded account keys are included.
