# Support

Thanks for using soropass. This guide explains where to get help and what to include so that passkey, session key and relayer problems can be reproduced safely.

## Before opening an issue

- Read the README, including the threat model and the network notes.
- Check the existing issues to see whether your question has already been answered.
- Try the latest version from the `main` branch, as the problem may already be fixed.
- Use testnet or a local network for reproduction whenever possible.

## Reporting a problem

Open an issue and include:

- The soropass version or commit you used.
- Whether the problem is in the contract, the SDK, the demo or the relayer.
- Your operating system, browser and authenticator type, if relevant.
- The network you used and the contract or transaction identifiers, if they are safe to share.
- The exact steps that reproduce the problem, with secrets removed.
- What you expected, what happened instead, and any error message.

Never share private keys, seed phrases, session key secrets, passkey private material or relayer credentials in an issue.

## Asking a question

For usage questions, open an issue and describe what you are building and the part of the README that was unclear.

## Security reports

Please do not include exploit details or private data in a public issue. Open an issue that only says you have a security concern and ask for a private reporting route.

## Contributing

Fixes and documentation improvements are welcome. Please open an issue first for larger changes so the approach can be discussed.
