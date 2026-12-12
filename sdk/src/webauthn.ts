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
  // Strip optional leading 0x00 sign-padding byte
  const trimmed = src.length > 32 && src[0] === 0x00 ? src.slice(src.length - 32) : src;
  if (trimmed.length > 32) {
    throw new Error("P-256 scalar exceeds 32 bytes.");
  }
  dest.set(trimmed, destOffset + (32 - trimmed.length));
}
