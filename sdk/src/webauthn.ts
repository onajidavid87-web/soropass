/**
 * Convert an ASN.1 DER-encoded ECDSA P-256 signature (from WebAuthn)
 * into a 64-byte raw (r || s) signature expected by Soroban's secp256r1_verify.
 */
export function derToRawP256Signature(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error("Invalid DER signature: expected SEQUENCE header 0x30.");
  }

  let offset = 2;
  if (der[1] & 0x80) {
    const lenBytes = der[1] & 0x7f;
    offset = 2 + lenBytes;
  }

  if (der[offset] !== 0x02) {
    throw new Error("Invalid DER signature: expected INTEGER tag for r.");
  }
  const rLen = der[offset + 1];
  const rStart = offset + 2;
  const rBytes = der.slice(rStart, rStart + rLen);

  const sOffset = rStart + rLen;
  if (der[sOffset] !== 0x02) {
    throw new Error("Invalid DER signature: expected INTEGER tag for s.");
  }
  const sLen = der[sOffset + 1];
  const sStart = sOffset + 2;
  const sBytes = der.slice(sStart, sStart + sLen);

  const raw = new Uint8Array(64);
  copyScalar32(rBytes, raw, 0);
  copyScalar32(sBytes, raw, 32);
  return raw;
}

function copyScalar32(src: Uint8Array, dest: Uint8Array, destOffset: number) {
  const trimmed = src.length > 32 && src[0] === 0x00 ? src.slice(src.length - 32) : src;
  if (trimmed.length > 32) {
    throw new Error("P-256 scalar exceeds 32 bytes.");
  }
  dest.set(trimmed, destOffset + (32 - trimmed.length));
}

/**
 * Extract the 65-byte uncompressed P-256 public key (0x04 || x || y)
 * from a WebAuthn SPKI SubjectPublicKeyInfo buffer (`getPublicKey()`).
 */
export function extractUncompressedP256FromSpki(spki: Uint8Array): Uint8Array {
  // Standard P-256 SPKI is 91 bytes; the final 65 bytes are 0x04 || x(32) || y(32)
  if (spki.length < 65) {
    throw new Error("SPKI buffer too short for uncompressed P-256 key.");
  }
  const pubkey = spki.slice(spki.length - 65);
  if (pubkey[0] !== 0x04) {
    throw new Error("Expected uncompressed P-256 point starting with 0x04.");
  }
  return pubkey;
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface PasskeyCredentialResult {
  credentialId: Uint8Array;
  publicKey65: Uint8Array;
}

export interface PasskeyAssertionResult {
  keyId: Uint8Array;
  signature64: Uint8Array;
  authenticatorData: Uint8Array;
  clientDataJSON: Uint8Array;
}

/** Register a new WebAuthn P-256 passkey in the browser. */
export async function createPasskey(userName = "soropass-user"): Promise<PasskeyCredentialResult> {
  if (typeof navigator === "undefined" || !navigator.credentials) {
    throw new Error("WebAuthn is only available in a browser context.");
  }

  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));

  const cred = (await navigator.credentials.create({
    publicKey: {
      rp: { name: "SoroPass Smart Account" },
      user: { id: userId, name: userName, displayName: userName },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }], // ES256 (P-256)
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "preferred",
      },
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error("Passkey creation was cancelled.");
  const resp = cred.response as AuthenticatorAttestationResponse;
  const spki = resp.getPublicKey?.();
  if (!spki) {
    throw new Error("Browser did not return SPKI public key (getPublicKey).");
  }

  return {
    credentialId: new Uint8Array(cred.rawId),
    publicKey65: extractUncompressedP256FromSpki(new Uint8Array(spki)),
  };
}

/** Sign a 32-byte Soroban signature_payload hash using an existing WebAuthn passkey. */
export async function signWithPasskey(
  credentialId: Uint8Array,
  payloadHash32: Uint8Array
): Promise<PasskeyAssertionResult> {
  if (typeof navigator === "undefined" || !navigator.credentials) {
    throw new Error("WebAuthn is only available in a browser context.");
  }

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge: payloadHash32.slice().buffer,
      allowCredentials: [{ type: "public-key", id: credentialId.slice().buffer }],
      userVerification: "preferred",
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) throw new Error("Passkey signature was cancelled.");
  const resp = assertion.response as AuthenticatorAssertionResponse;

  return {
    keyId: new Uint8Array(assertion.rawId),
    signature64: derToRawP256Signature(new Uint8Array(resp.signature)),
    authenticatorData: new Uint8Array(resp.authenticatorData),
    clientDataJSON: new Uint8Array(resp.clientDataJSON),
  };
}
