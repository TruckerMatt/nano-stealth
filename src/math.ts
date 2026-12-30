// Edwards25519 scalar/point math and domain-separated BLAKE2b helpers for nano-stealth.

import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519";
import { blake2b, bytesToHex, hexToBytes } from "./blake2b.js";
import { STEALTH_SPEC, StealthError, type HexString } from "./types.js";

export type EdPoint = InstanceType<typeof ed25519.ExtendedPoint>;

export const ExtendedPoint = ed25519.ExtendedPoint;
export const BASE: EdPoint = ExtendedPoint.BASE;
export const IDENTITY: EdPoint = ExtendedPoint.ZERO;
export const CURVE_ORDER: bigint = ed25519.CURVE.n;
export const FIELD_PRIME: bigint = ed25519.CURVE.Fp.ORDER;

const CONTEXT_BYTES = new TextEncoder().encode(STEALTH_SPEC);
const TAG_TWEAK = new TextEncoder().encode("tweak");
const TAG_VTAG = new TextEncoder().encode("vtag");
const TAG_MEMO = new TextEncoder().encode("memo");
const TAG_NONCE_KEY = new TextEncoder().encode("nonce-key");
const TAG_SIG_NONCE = new TextEncoder().encode("sig-nonce");
const TAG_SCAN = new TextEncoder().encode("scan");
const TAG_SPEND = new TextEncoder().encode("spend");

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX128_RE = /^[0-9a-fA-F]{128}$/;

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function uint32BE(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new StealthError("INVALID_OUTPUT_INDEX", `outputIndex must be a uint32 integer, got ${String(n)}`);
  }
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n, false);
  return buf;
}

/** Reduces an arbitrary bigint into [0, L - 1]. */
export function modL(a: bigint): bigint {
  const r = a % CURVE_ORDER;
  return r >= 0n ? r : r + CURVE_ORDER;
}

/** Safe scalar multiplication handling 0 mod L (returns IDENTITY instead of throwing). */
export function scalarMul(point: EdPoint, scalar: bigint): EdPoint {
  const s = modL(scalar);
  if (s === 0n) return IDENTITY;
  return point.multiply(s);
}

/** Safe base-point scalar multiplication handling 0 mod L. */
export function scalarMulBase(scalar: bigint): EdPoint {
  return scalarMul(BASE, scalar);
}

/** Reads an unsigned little-endian byte array into a bigint. */
export function leBytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

/** Parses a strictly canonical 32-byte little-endian scalar (0 <= s < L). */
export function leBytesToScalar(bytes: Uint8Array): bigint {
  if (bytes.length !== 32) {
    throw new StealthError("INVALID_SCALAR_LENGTH", "Scalar must be exactly 32 bytes");
  }
  const s = leBytesToBigInt(bytes);
  if (s >= CURVE_ORDER) {
    throw new StealthError("NON_CANONICAL_SCALAR", "Scalar must be strictly less than curve order L");
  }
  return s;
}

/** Parses a 64-byte digest reduced modulo L (little-endian). */
export function wideBytesToScalar(bytes: Uint8Array): bigint {
  if (bytes.length !== 64) {
    throw new StealthError("INVALID_DIGEST_LENGTH", "Wide scalar input must be exactly 64 bytes");
  }
  return modL(leBytesToBigInt(bytes));
}

/** Serializes a canonical scalar (0 <= s < L) as 32-byte little-endian. */
export function scalarToLeBytes(scalar: bigint): Uint8Array {
  if (scalar < 0n || scalar >= CURVE_ORDER) {
    throw new StealthError("SCALAR_OUT_OF_RANGE", "Scalar must be in [0, L - 1]");
  }
  const out = new Uint8Array(32);
  let tmp = scalar;
  for (let i = 0; i < 32; i++) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return out;
}

/** Serializes a canonical scalar as 64-character lowercase LE hex. */
export function scalarToHex(scalar: bigint): HexString {
  return bytesToHex(scalarToLeBytes(scalar), false);
}

/** Parses a strictly canonical 64-character hex scalar (0 <= s < L). */
export function hexToScalar(hex: string): bigint {
  if (typeof hex !== "string" || !HEX64_RE.test(hex)) {
    throw new StealthError("INVALID_SCALAR_HEX", "Scalar must be a 64-character hex string");
  }
  return leBytesToScalar(hexToBytes(hex));
}

/** Rejection-samples a uniformly random non-zero scalar in [1, L - 1]. */
export function randomScalar(): bigint {
  while (true) {
    const buf = randomBytes(32);
    // Curve order L is ~2^252.0001; masking top 3 bits keeps uniformity with ~2 iterations avg.
    buf[31] &= 0x1f;
    const s = leBytesToBigInt(buf);
    buf.fill(0);
    if (s > 0n && s < CURVE_ORDER) {
      return s;
    }
  }
}

/** Encodes an Ed25519 point to canonical 32-byte compressed representation. */
export function encodePoint(point: EdPoint): Uint8Array {
  return point.toRawBytes();
}

/** Encodes an Ed25519 point to 64-character lowercase hex. */
export function encodePointHex(point: EdPoint): HexString {
  return bytesToHex(point.toRawBytes(), false);
}

/**
 * Strictly decodes an Edwards25519 compressed point:
 * - exact 32 bytes (or 64 hex chars)
 * - canonical y coordinate (y < 2^255 - 19)
 * - rejects y=0 with sign bit set (order-4 point) and x=0 with sign bit set (via fromBytes)
 * - rejects identity point
 * - rejects small-order / non-torsion-free points (requires prime-order subgroup)
 */
export function decodePointStrict(hexOrBytes: string | Uint8Array): EdPoint {
  let bytes: Uint8Array;
  if (typeof hexOrBytes === "string") {
    if (!HEX64_RE.test(hexOrBytes)) {
      throw new StealthError("INVALID_POINT_HEX", "Point must be a 64-character hex string");
    }
    bytes = hexToBytes(hexOrBytes);
  } else {
    if (hexOrBytes.length !== 32) {
      throw new StealthError("INVALID_POINT_LENGTH", "Point must be exactly 32 bytes");
    }
    bytes = new Uint8Array(hexOrBytes);
  }

  const yBytes = new Uint8Array(bytes);
  const signBit = (yBytes[31] & 0x80) !== 0;
  yBytes[31] &= 0x7f;
  const y = leBytesToBigInt(yBytes);
  if (y >= FIELD_PRIME) {
    throw new StealthError("NON_CANONICAL_POINT", "Point y-coordinate is not canonical (< p)");
  }
  if (y === 0n && signBit) {
    throw new StealthError("NON_CANONICAL_POINT", "Point with y=0 and sign bit set is rejected");
  }

  let point: EdPoint;
  try {
    point = ExtendedPoint.fromBytes(bytes);
  } catch (err) {
    throw new StealthError(
      "INVALID_POINT",
      `Failed to decode Ed25519 point: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (point.is0()) {
    throw new StealthError("IDENTITY_POINT", "Identity point is not permitted");
  }
  if (!point.isTorsionFree()) {
    throw new StealthError("SMALL_ORDER_POINT", "Point is not in the prime-order subgroup");
  }

  return point;
}

/** Derives non-zero scan/spend scalars deterministically from a seed buffer (>= 32 bytes). */
export function deriveSeedScalar(seed: Uint8Array, kind: "scan" | "spend"): bigint {
  if (!(seed instanceof Uint8Array) || seed.length < 32) {
    throw new StealthError("INVALID_SEED", "Seed must be a Uint8Array of at least 32 bytes");
  }
  const tag = kind === "scan" ? TAG_SCAN : TAG_SPEND;
  let counter = 0;
  while (true) {
    const input = concatBytes(CONTEXT_BYTES, tag, uint32BE(counter), seed);
    const hash = blake2b(input, 64);
    try {
      const s = wideBytesToScalar(hash);
      if (s !== 0n) return s;
    } finally {
      input.fill(0);
      hash.fill(0);
    }
    counter++;
  }
}

/** Derives the stealth address tweak scalar t = H("tweak" || Q || R_eph || S || B_spend || outputIndex) mod L. */
export function deriveStealthTweak(
  Q: Uint8Array,
  R_eph: Uint8Array,
  S: Uint8Array,
  B_spend: Uint8Array,
  outputIndex: number
): bigint {
  const input = concatBytes(CONTEXT_BYTES, TAG_TWEAK, Q, R_eph, S, B_spend, uint32BE(outputIndex));
  const hash = blake2b(input, 64);
  try {
    return wideBytesToScalar(hash);
  } finally {
    input.fill(0);
    hash.fill(0);
  }
}

/** Derives the 1-byte fast-scan view tag (2 lowercase hex chars) from (Q, R_eph). */
export function deriveViewTag(Q: Uint8Array, R_eph: Uint8Array): string {
  const input = concatBytes(CONTEXT_BYTES, TAG_VTAG, Q, R_eph);
  const tag = blake2b(input, 1);
  try {
    return bytesToHex(tag, false);
  } finally {
    input.fill(0);
    tag.fill(0);
  }
}

/** Derives the 32-byte AES-256-GCM memo encryption key for a stealth output. */
export function deriveMemoKey(
  Q: Uint8Array,
  R_eph: Uint8Array,
  S: Uint8Array,
  B_spend: Uint8Array,
  outputIndex: number
): Buffer {
  const input = concatBytes(CONTEXT_BYTES, TAG_MEMO, Q, R_eph, S, B_spend, uint32BE(outputIndex));
  const key = blake2b(input, 32);
  try {
    return Buffer.from(key);
  } finally {
    input.fill(0);
    key.fill(0);
  }
}

/** Derives a 32-byte deterministic Ed25519 signing nonce seed for a one-time stealth key. */
export function deriveSigNonceKey(
  spendScalarBytes: Uint8Array,
  Q: Uint8Array,
  R_eph: Uint8Array,
  outputIndex: number
): Uint8Array {
  const input = concatBytes(CONTEXT_BYTES, TAG_NONCE_KEY, spendScalarBytes, Q, R_eph, uint32BE(outputIndex));
  try {
    return blake2b(input, 32);
  } finally {
    input.fill(0);
  }
}

/** Derives a deterministic non-zero signing nonce scalar for message hash `msg`. */
export function deriveDeterministicSigNonce(
  nonceKeyBytes: Uint8Array,
  msg: Uint8Array
): bigint {
  let counter = 0;
  while (true) {
    const input = concatBytes(CONTEXT_BYTES, TAG_SIG_NONCE, uint32BE(counter), nonceKeyBytes, msg);
    const hash = blake2b(input, 64);
    try {
      const r = wideBytesToScalar(hash);
      if (r !== 0n) return r;
    } finally {
      input.fill(0);
      hash.fill(0);
    }
    counter++;
  }
}

/**
 * Verifies a standard 64-byte Nano Ed25519-BLAKE2b-512 signature (R || z)
 * using raw prefix-free BLAKE2b-512(R || P || msg) mod L.
 */
export function verifyNanoSignature(
  publicKeyHex: string,
  signatureHex: string,
  message: Uint8Array
): boolean {
  try {
    if (typeof signatureHex !== "string" || !HEX128_RE.test(signatureHex)) {
      return false;
    }
    if (!(message instanceof Uint8Array)) {
      return false;
    }
    const P = decodePointStrict(publicKeyHex);
    const sigBytes = hexToBytes(signatureHex);
    const R = decodePointStrict(sigBytes.subarray(0, 32));
    const z = leBytesToScalar(sigBytes.subarray(32, 64));
    const c = wideBytesToScalar(blake2b(concatBytes(encodePoint(R), encodePoint(P), message), 64));
    const lhs = scalarMulBase(z);
    const rhs = R.add(scalarMul(P, c));
    return lhs.equals(rhs);
  } catch {
    return false;
  }
}

export { blake2b, bytesToHex, hexToBytes };
