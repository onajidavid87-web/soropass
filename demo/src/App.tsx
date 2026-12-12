import { useState } from "react";
import {
  createPasskey,
  signWithPasskey,
  toHex,
  type PasskeyAssertionResult,
  type PasskeyCredentialResult,
} from "../../sdk/src/webauthn";

export default function App() {
  const [credential, setCredential] = useState<PasskeyCredentialResult | null>(null);
  const [payloadHex, setPayloadHex] = useState<string>(() =>
    toHex(crypto.getRandomValues(new Uint8Array(32)))
  );
  const [assertion, setAssertion] = useState<PasskeyAssertionResult | null>(null);
  const [verified, setVerified] = useState<boolean | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  function copyValue(key: string, value: string) {
    navigator.clipboard?.writeText(value);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1400);
  }

  async function handleRegister() {
    setError(null);
    setBusy(true);
    try {
      const res = await createPasskey("soropass-user");
      setCredential(res);
      setAssertion(null);
      setVerified(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create passkey.");
    } finally {
      setBusy(false);
    }
  }

  async function handleSign() {
    if (!credential) return;
    setError(null);
    setBusy(true);
    try {
      const payload = new Uint8Array(
        (payloadHex.match(/.{1,2}/g) ?? []).map((b) => parseInt(b, 16))
      );
      if (payload.length !== 32) {
        throw new Error("Payload must be 32 bytes (64 hex characters).");
      }

      const res = await signWithPasskey(credential.credentialId, payload);
      setAssertion(res);

      const clientHash = new Uint8Array(
        await crypto.subtle.digest("SHA-256", res.clientDataJSON.slice().buffer)
      );
      const msg = new Uint8Array(res.authenticatorData.length + clientHash.length);
      msg.set(res.authenticatorData, 0);
      msg.set(clientHash, res.authenticatorData.length);

      const cryptoKey = await crypto.subtle.importKey(
        "raw",
        credential.publicKey65.slice().buffer,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"]
      );

      const ok = await crypto.subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        cryptoKey,
        res.signature64.slice().buffer,
        msg.buffer
      );
      setVerified(ok);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Signing failed.");
    } finally {
      setBusy(false);
    }
  }

  const rows: { key: string; label: string; meta: string; value: string | null }[] = [
    {
      key: "payload",
      label: "signature_payload",
      meta: "32 bytes",
      value: payloadHex,
    },
    {
      key: "key_id",
      label: "owner_key_id",
      meta: credential ? `${credential.credentialId.length} bytes` : "pending",
      value: credential ? toHex(credential.credentialId) : null,
    },
    {
      key: "pubkey",
      label: "owner_pubkey",
      meta: "65 bytes (0x04 || x || y)",
      value: credential ? toHex(credential.publicKey65) : null,
    },
    {
      key: "signature",
      label: "signature",
      meta: "64 bytes (r || s)",
      value: assertion ? toHex(assertion.signature64) : null,
    },
    {
      key: "auth_data",
      label: "authenticator_data",
      meta: assertion ? `${assertion.authenticatorData.length} bytes` : "pending",
      value: assertion ? toHex(assertion.authenticatorData) : null,
    },
    {
      key: "client_data",
      label: "client_data_json",
      meta: "UTF-8",
      value: assertion ? new TextDecoder().decode(assertion.clientDataJSON) : null,
    },
  ];

  return (
    <main className="page">
      <header className="top">
        <h1>SoroPass WebAuthn Test</h1>
        <p>
          Register a browser P-256 passkey and sign a 32-byte Soroban payload for{" "}
          <code>__check_auth</code>.
        </p>
      </header>

      <div className="actions">
        <button
          type="button"
          className="btn btn-solid"
          disabled={busy}
          onClick={handleRegister}
        >
          {credential ? "New Passkey" : "Create Passkey"}
        </button>

        <button
          type="button"
          className="btn"
          disabled={!credential || busy}
          onClick={handleSign}
        >
          Sign Payload
        </button>

        <button
          type="button"
          className="btn"
          onClick={() => {
            setPayloadHex(toHex(crypto.getRandomValues(new Uint8Array(32))));
            setAssertion(null);
            setVerified(null);
          }}
        >
          Randomize Payload
        </button>

        <span
          className={`status-line ${verified === true ? "status-ok" : "status-idle"}`}
        >
          {verified === true
            ? "Verified (WebCrypto P-256)"
            : verified === false
              ? "Verification failed"
              : credential
                ? "Passkey ready"
                : "No passkey"}
        </span>
      </div>

      {error && (
        <div className="error-line" role="alert">
          {error}
        </div>
      )}

      <div className="table">
        {rows.map((row) => (
          <div className="row" key={row.key}>
            <div className="row-head">
              <div>
                <span className="row-label">{row.label}</span>
                <span className="row-meta">{row.meta}</span>
              </div>
              {row.value && (
                <button
                  type="button"
                  className="copy-btn"
                  onClick={() => copyValue(row.key, row.value!)}
                >
                  {copiedKey === row.key ? "Copied" : "Copy"}
                </button>
              )}
            </div>
            {row.value ? (
              <div className="hex">{row.value}</div>
            ) : (
              <div className="empty">—</div>
            )}
          </div>
        ))}
      </div>
    </main>
  );
}
