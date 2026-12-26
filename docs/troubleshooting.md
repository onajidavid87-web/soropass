# Troubleshooting

This guide covers common problems when building or testing soropass.

## Contract build fails

1. Confirm that the Rust toolchain and Stellar CLI versions match the README.
2. Check that the `wasm32-unknown-unknown` target is installed for the release build.
3. Build the contract on its own before building the SDK, demo or relayer, so you can see which part failed.
4. Read the first compiler error, since later errors often follow from it.

## Tests fail after a contract change

Run the contract tests again and compare any snapshot changes before accepting them. A changed snapshot may show a real behaviour change, not only a formatting difference. Check the authorisation and session key tests first if you touched signing or expiry logic.

## Passkey signing fails in the demo

1. Confirm that the browser and device support WebAuthn passkeys.
2. Check that the demo is served from the origin you registered the passkey with.
3. Confirm that the contract ID and network settings in the demo match the deployment you intend to use.
4. Try a fresh passkey in a private window to separate credential problems from app state problems.

## Relayer requests fail

Check the relayer configuration against the example in the README, confirm that the fee payer account is funded on the right network, and read the relayer logs for the first rejected transaction. Never share secret keys in an issue.

## Reporting a problem

Open an issue with your operating system, Rust and Stellar CLI versions, the command you ran, the network used, and the full error with secrets removed.
