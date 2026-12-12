import assert from "node:assert/strict";
import test from "node:test";
import { derToRawP256Signature } from "./webauthn.js";

test("derToRawP256Signature normalizes padded ASN.1 DER to 64-byte raw", () => {
  const r = new Uint8Array(33);
  r[0] = 0x00;
  r.fill(0xaa, 1);

  const s = new Uint8Array(32);
  s.fill(0xbb);

  const der = new Uint8Array([
    0x30,
    2 + r.length + 2 + s.length,
    0x02,
    r.length,
    ...r,
    0x02,
    s.length,
    ...s,
  ]);

  const raw = derToRawP256Signature(der);
  assert.equal(raw.length, 64);
  assert.equal(raw[0], 0xaa);
  assert.equal(raw[31], 0xaa);
  assert.equal(raw[32], 0xbb);
  assert.equal(raw[63], 0xbb);
});
