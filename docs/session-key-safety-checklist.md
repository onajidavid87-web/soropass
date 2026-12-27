# Session key safety checklist

SoroPass session keys are time bounded and scope limited. This checklist helps integrators keep that boundary clear when they add session keys to an application.

## Before creating a session key

- Use the shortest lifetime that fits the user task.
- Limit the key to the contracts, methods and spending amount the task needs.
- Show the user the scope, expiry time and network before they approve the key.
- Never ask a user to paste a passkey credential, seed phrase or private key into an application.
- Keep testnet and mainnet configuration separate, with different relayer settings and contract addresses.

## While the key is active

- Store session material only where the application needs it, and clear it when the session ends.
- Do not log signatures, credentials, authorisation payloads or relayer secrets.
- Check expiry before each action and ask for fresh approval instead of silently extending a session.
- Treat a relayer as untrusted transport. Verify the transaction the user approved is the transaction that will be submitted.
- Make pending, failed and expired states visible in the user interface.

## Revocation and recovery

- Provide a clear way to revoke a session key before it expires.
- Test revocation, expiry and a lost device path on testnet.
- Tell users what a revoked key can no longer do and whether any pending transaction may still settle.
- Keep an audit trail of session creation, use and revocation without recording secret material.

## Release checks

1. Create a key with a narrow scope and confirm an out of scope call fails.
2. Wait for expiry, or use a short test lifetime, and confirm later calls fail.
3. Revoke the key and confirm later calls fail.
4. Simulate a relayer error and confirm the user sees a safe retry path.
5. Review logs and error reports for credentials or private data before release.
