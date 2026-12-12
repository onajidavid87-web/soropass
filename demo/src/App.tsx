import { useState } from "react";
import { CheckCircle2, Fingerprint, KeyRound, ShieldCheck } from "lucide-react";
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

  async function handleRegister() {
    setError(null);
    setBusy(true);
    try {
      const res = await createPasskey("soropass-demo");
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

      // Verify locally with WebCrypto using the exact same message hash Soroban checks:
      // sha256(authenticatorData || sha256(clientDataJSON))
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

  return (
    <div className="wrap">
      <header className="header">
        <div className="brand">
          <div className="brand-icon" aria-hidden="true">
            <Fingerprint size={19} />
          </div>
          <div>
            <h1>SoroPass WebAuthn Harness</h1>
            <p>Test real browser TouchID / FaceID P-256 signatures for Soroban __check_auth</p>
          </div>
        </div>
      </header>

      <div className="steps">
        <section className="card">
          <div className="card-head">
            <h2 className="card-title">
              <KeyRound size={16} color="#F59E0B" aria-hidden="true" />
              1. Register WebAuthn P-256 Passkey
            </h2>
            {credential && (
              <span className="badge-ok">
                <CheckCircle2 size={12} aria-hidden="true" />
                Passkey ready
              </span>
            )}
          </div>
          <p className="desc">
            Creates a hardware-backed secp256r1 passkey and extracts the 65-byte uncompressed public key for <code>initialize()</code>.
          </p>
          <button
            type="button"
            className="btn btn-primary"
            disabled={busy}
            onClick={handleRegister}
          >
            <Fingerprint size={15} aria-hidden="true" />
            {credential ? "Create Another Passkey" : "Create Passkey (TouchID / FaceID)"}
          </button>

          {credential && (
            <div className="kv">
              <span className="kv-label">owner_key_id ({credential.credentialId.length} bytes)</span>
              {toHex(credential.credentialId)}
              <span className="kv-label" style={{ marginTop: 10 }}>
                owner_pubkey (65-byte uncompressed secp256r1)
              </span>
              {toHex(credential.publicKey65)}
            </div>
          )}
        </section>

        <section className="card">
          <div className="card-head">
            <h2 className="card-title">
              <ShieldCheck size={16} color="#10B981" aria-hidden="true" />
              2. Sign 32-Byte Soroban Payload & Verify
            </h2>
            {verified === true && (
              <span className="badge-ok">
                <CheckCircle2 size={12} aria-hidden="true" />
                P-256 Signature Verified
              </span>
            )}
          </div>
          <p className="desc">
            Signs the 32-byte Soroban <code>signature_payload</code> challenge, normalizes DER → 64-byte <code>(r || s)</code>, and verifies against <code>sha256(authenticatorData || sha256(clientDataJSON))</code>.
          </p>

          <div style={{ display: "flex", gap: 10, flexWrap: "wrap", alignItems: "center" }}>
            <button
              type="button"
              className="btn btn-emerald"
              disabled={!credential || busy}
              onClick={handleSign}
            >
              <Fingerprint size={15} aria-hidden="true" />
              Sign Payload with Passkey
            </button>
            <button
              type="button"
              className="btn"
              style={{ background: "#161B29", color: "#F5F7FC" }}
              onClick={() => setPayloadHex(toHex(crypto.getRandomValues(new Uint8Array(32))))}
            >
              Randomize 32B Payload
            </button>
          </div>

          <div className="kv">
            <span className="kv-label">signature_payload (32-byte Soroban tx hash)</span>
            {payloadHex}
          </div>

          {assertion && (
            <div className="kv">
              <span className="kv-label">signature (64-byte raw r || s for secp256r1_verify)</span>
              {toHex(assertion.signature64)}
              <span className="kv-label" style={{ marginTop: 10 }}>
                authenticator_data ({assertion.authenticatorData.length} bytes)
              </span>
              {toHex(assertion.authenticatorData)}
              <span className="kv-label" style={{ marginTop: 10 }}>
                client_data_json
              </span>
              {new TextDecoder().decode(assertion.clientDataJSON)}
            </div>
          )}

          {error && (
            <div className="error-box" role="alert">
              {error}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
