// Core non-custodial Stealth Payment Code logic (NANO-STEALTH-ED25519-BLAKE2B-v1).

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { decodeBech32m, encodeBech32m } from "./bech32m.js";
import { blake2b, bytesToHex, publicKeyToNanoAddress } from "./blake2b.js";
import {
  concatBytes,
  decodePointStrict,
  deriveDeterministicSigNonce,
  deriveMemoKey,
  deriveSeedScalar,
  deriveSigNonceKey,
  deriveStealthTweak,
  deriveViewTag,
  encodePoint,
  encodePointHex,
  leBytesToScalar,
  modL,
  randomScalar,
  scalarMul,
  scalarMulBase,
  scalarToLeBytes,
  uint32BE,
  verifyNanoSignature,
  wideBytesToScalar,
  type EdPoint,
} from "./math.js";
import {
  STEALTH_HRP,
  STEALTH_SPEC,
  STEALTH_VERSION,
  StealthError,
  StealthSecretValue,
  type DecodedMetaAddress,
  type DerivedStealthPayment,
  type EncryptedStealthMemo,
  type OneTimeSpendKey,
  type ScannedStealthMatch,
  type StealthAnnouncement,
  type StealthWallet,
  type WatchOnlyStealthKey,
} from "./types.js";

const POINT_HEX_RE = /^[0-9a-fA-F]{64}$/;
const VIEW_TAG_RE = /^[0-9a-f]{2}$/;
const STRICT_B64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MAX_MEMO_BYTES = 256;
const META_PAYLOAD_LEN = 1 + 32 + 32; // version(1B) || S(32B) || B_spend(32B)

export function decodeStrictBase64(value: unknown, field: string, allowEmpty = false): Buffer {
  if (typeof value !== "string" || !STRICT_B64_RE.test(value)) {
    throw new StealthError("INVALID_MEMO", `Memo field ${field} must be valid canonical base64`);
  }
  const buf = Buffer.from(value, "base64");
  if (buf.toString("base64") !== value) {
    throw new StealthError("INVALID_MEMO", `Memo field ${field} must use canonical base64 padding bits`);
  }
  if (!allowEmpty && buf.length === 0) {
    throw new StealthError("INVALID_MEMO", `Memo field ${field} must not be empty`);
  }
  return buf;
}

function buildMemoAad(
  R_eph: Uint8Array,
  S: Uint8Array,
  B_spend: Uint8Array,
  outputIndex: number
): Buffer {
  const versionBytes = Buffer.from("v1", "utf8");
  const idx = uint32BE(outputIndex);
  return Buffer.concat([
    Buffer.from([0, 0, 0, versionBytes.length]),
    versionBytes,
    Buffer.from(R_eph),
    Buffer.from(S),
    Buffer.from(B_spend),
    Buffer.from(idx),
  ]);
}

function readSecretScalar(sv: StealthSecretValue): bigint {
  const bytes = sv.toBytes();
  try {
    const s = leBytesToScalar(bytes);
    if (s === 0n) {
      throw new StealthError("ZERO_SECRET", "Secret scalar must be non-zero");
    }
    return s;
  } finally {
    bytes.fill(0);
  }
}

/** Validates an EncryptedStealthMemo structure and base64 encoding. */
export function validateEncryptedMemoShape(memo: unknown): EncryptedStealthMemo {
  if (!memo || typeof memo !== "object" || Array.isArray(memo)) {
    throw new StealthError("INVALID_MEMO", "encryptedMemo must be an object");
  }
  const m = memo as Record<string, unknown>;
  const iv = decodeStrictBase64(m.iv, "iv");
  const tag = decodeStrictBase64(m.tag, "tag");
  const ct = decodeStrictBase64(m.ciphertext, "ciphertext", true);
  if (iv.length !== 12) {
    throw new StealthError("INVALID_MEMO", "Memo IV must be exactly 12 bytes");
  }
  if (tag.length !== 16) {
    throw new StealthError("INVALID_MEMO", "Memo GCM tag must be exactly 16 bytes");
  }
  if (ct.length > MAX_MEMO_BYTES) {
    throw new StealthError("INVALID_MEMO", `Memo ciphertext exceeds ${MAX_MEMO_BYTES} bytes`);
  }
  return {
    iv: m.iv as string,
    tag: m.tag as string,
    ciphertext: m.ciphertext as string,
  };
}

/**
 * Checks everything about an announcement except that ephemeralPubKey is a valid curve point, which is
 * far slower. Only for announcements that passed validateAnnouncement() before.
 */
export function parseAnnouncementFields(announcement: unknown): StealthAnnouncement {
  if (!announcement || typeof announcement !== "object" || Array.isArray(announcement)) {
    throw new StealthError("INVALID_ANNOUNCEMENT", "Announcement must be an object");
  }
  const a = announcement as Record<string, unknown>;
  if (a.v !== 1) {
    throw new StealthError("INVALID_ANNOUNCEMENT", "Unsupported announcement version (expected 1)");
  }
  if (typeof a.ephemeralPubKey !== "string" || !POINT_HEX_RE.test(a.ephemeralPubKey)) {
    throw new StealthError("INVALID_ANNOUNCEMENT", "ephemeralPubKey must be a 64-character hex string");
  }
  if (typeof a.viewTag !== "string" || !VIEW_TAG_RE.test(a.viewTag)) {
    throw new StealthError(
      "INVALID_ANNOUNCEMENT",
      "viewTag must be exactly 2 lowercase hex characters"
    );
  }
  const outputIndex = a.outputIndex;
  if (
    typeof outputIndex !== "number" ||
    !Number.isInteger(outputIndex) ||
    outputIndex < 0 ||
    outputIndex > 0xffffffff
  ) {
    throw new StealthError(
      "INVALID_ANNOUNCEMENT",
      "outputIndex must be a uint32 integer"
    );
  }

  let encryptedMemo: EncryptedStealthMemo | undefined;
  if (a.encryptedMemo !== undefined) {
    encryptedMemo = validateEncryptedMemoShape(a.encryptedMemo);
  }

  return {
    v: 1,
    ephemeralPubKey: a.ephemeralPubKey.toLowerCase(),
    viewTag: a.viewTag,
    outputIndex,
    ...(encryptedMemo !== undefined ? { encryptedMemo } : {}),
  };
}

/** Validates a StealthAnnouncement structure strictly (canonical point, viewTag, outputIndex, optional memo). */
export function validateAnnouncement(announcement: unknown): {
  parsed: StealthAnnouncement;
  R_ephPoint: EdPoint;
  R_ephBytes: Uint8Array;
} {
  const parsed = parseAnnouncementFields(announcement);
  const R_ephPoint = decodePointStrict(parsed.ephemeralPubKey);
  return { parsed, R_ephPoint, R_ephBytes: encodePoint(R_ephPoint) };
}

/** Encodes scan & spend public keys into a `nano_stealth1...` Bech32m meta-address. */
export function encodeMetaAddress(
  scanPublicKey: string | Uint8Array,
  spendPublicKey: string | Uint8Array
): string {
  const S = decodePointStrict(scanPublicKey);
  const B_spend = decodePointStrict(spendPublicKey);
  const payload = new Uint8Array(META_PAYLOAD_LEN);
  payload[0] = STEALTH_VERSION;
  payload.set(encodePoint(S), 1);
  payload.set(encodePoint(B_spend), 33);
  return encodeBech32m(STEALTH_HRP, payload, 200);
}

/** Decodes and strictly validates a `nano_stealth1...` Bech32m meta-address. */
export function decodeMetaAddress(metaAddress: string): DecodedMetaAddress {
  const { bytes } = decodeBech32m(metaAddress, STEALTH_HRP, 200);
  if (bytes.length !== META_PAYLOAD_LEN) {
    throw new StealthError(
      "INVALID_META_ADDRESS",
      `Expected ${META_PAYLOAD_LEN}-byte stealth meta-address payload, got ${bytes.length}`
    );
  }
  const version = bytes[0];
  if (version !== STEALTH_VERSION) {
    throw new StealthError(
      "UNSUPPORTED_STEALTH_VERSION",
      `Unsupported stealth meta-address version: ${version}`
    );
  }
  const S = decodePointStrict(bytes.subarray(1, 33));
  const B_spend = decodePointStrict(bytes.subarray(33, 65));
  return {
    version,
    scanPublicKey: encodePointHex(S),
    spendPublicKey: encodePointHex(B_spend),
    metaAddress: encodeBech32m(STEALTH_HRP, bytes, 200),
  };
}

/** Generates a new random or seed-derived non-custodial StealthWallet. */
export function generateStealthWallet(seed?: Uint8Array): StealthWallet {
  const sScan = seed !== undefined ? deriveSeedScalar(seed, "scan") : randomScalar();
  const sSpend = seed !== undefined ? deriveSeedScalar(seed, "spend") : randomScalar();

  const S = scalarMulBase(sScan);
  const B_spend = scalarMulBase(sSpend);
  if (S.is0() || B_spend.is0()) {
    throw new StealthError("IDENTITY_KEY", "Derived public key resolved to identity");
  }

  const scanBytes = scalarToLeBytes(sScan);
  const spendBytes = scalarToLeBytes(sSpend);
  let scanSecret: StealthSecretValue;
  let spendSecret: StealthSecretValue;
  try {
    scanSecret = new StealthSecretValue(scanBytes);
    spendSecret = new StealthSecretValue(spendBytes);
  } finally {
    scanBytes.fill(0);
    spendBytes.fill(0);
  }
  const scanPublicKey = encodePointHex(S);
  const spendPublicKey = encodePointHex(B_spend);
  const metaAddress = encodeMetaAddress(scanPublicKey, spendPublicKey);

  return {
    spec: STEALTH_SPEC,
    scanSecret,
    spendSecret,
    scanPublicKey,
    spendPublicKey,
    metaAddress,
    zeroize() {
      scanSecret.zeroize();
      spendSecret.zeroize();
    },
  };
}

/** Creates a watch-only scanner key (can detect payments & decrypt memos, CANNOT spend). */
export function toWatchOnlyKey(wallet: StealthWallet): WatchOnlyStealthKey {
  const scanBytes = wallet.scanSecret.toBytes();
  let scanSecret: StealthSecretValue;
  try {
    scanSecret = new StealthSecretValue(scanBytes);
  } finally {
    scanBytes.fill(0);
  }
  return {
    spec: STEALTH_SPEC,
    scanSecret,
    scanPublicKey: wallet.scanPublicKey,
    spendPublicKey: wallet.spendPublicKey,
    metaAddress: wallet.metaAddress,
    zeroize() {
      scanSecret.zeroize();
    },
  };
}

/**
 * Sender-side derivation: produces a fresh, unlinkable L1 Nano `nano_...`
 * one-time address plus the public `StealthAnnouncement` to publish.
 *
 * The receiver cannot find the payment without the announcement, and it cannot be derived again.
 * Store it (exportPaymentBackup()) and publish it before sending funds.
 */
export function deriveStealthPayment(params: {
  metaAddress: string;
  outputIndex?: number;
  memo?: string;
}): DerivedStealthPayment {
  const { metaAddress, outputIndex = 0, memo } = params;
  // Validate outputIndex early.
  uint32BE(outputIndex);

  let ptBuf: Buffer | undefined;
  let QBytes: Uint8Array | undefined;
  let memoKey: Buffer | undefined;
  try {
    if (memo !== undefined) {
      if (typeof memo !== "string") {
        throw new StealthError("INVALID_MEMO", "memo must be a UTF-8 string");
      }
      if (memo.endsWith("\0")) {
        throw new StealthError("INVALID_MEMO", "memo must not end with a NUL character");
      }
      const memoBytes = Buffer.from(memo, "utf8");
      if (memoBytes.length > MAX_MEMO_BYTES) {
        throw new StealthError("INVALID_MEMO", `memo exceeds ${MAX_MEMO_BYTES} UTF-8 bytes`);
      }
      // Pad to a fixed size so the ciphertext does not reveal the memo's length.
      ptBuf = Buffer.alloc(MAX_MEMO_BYTES);
      memoBytes.copy(ptBuf);
      memoBytes.fill(0);
    }

    const decoded = decodeMetaAddress(metaAddress);
    const S = decodePointStrict(decoded.scanPublicKey);
    const B_spend = decodePointStrict(decoded.spendPublicKey);
    const SBytes = encodePoint(S);
    const BBytes = encodePoint(B_spend);

    let r: bigint;
    let R_eph: EdPoint;
    let R_ephBytes: Uint8Array;
    let P_ot: EdPoint;

    while (true) {
      r = randomScalar();
      R_eph = scalarMulBase(r);
      R_ephBytes = encodePoint(R_eph);
      const Q = scalarMul(S, r);
      if (Q.is0()) continue;
      QBytes = encodePoint(Q);

      const t = deriveStealthTweak(QBytes, R_ephBytes, SBytes, BBytes, outputIndex);
      if (t === 0n) {
        QBytes.fill(0);
        continue;
      }
      P_ot = B_spend.add(scalarMulBase(t));
      if (P_ot.is0() || !P_ot.isTorsionFree()) {
        QBytes.fill(0);
        continue;
      }
      break;
    }

    const viewTag = deriveViewTag(QBytes!, R_ephBytes);
    const P_otBytes = encodePoint(P_ot);
    const oneTimePublicKey = bytesToHex(P_otBytes, false);
    const oneTimeAddress = publicKeyToNanoAddress(P_otBytes);

    let encryptedMemo: EncryptedStealthMemo | undefined;
    if (ptBuf !== undefined) {
      memoKey = deriveMemoKey(QBytes!, R_ephBytes, SBytes, BBytes, outputIndex);
      const iv = randomBytes(12);
      const aad = buildMemoAad(R_ephBytes, SBytes, BBytes, outputIndex);
      const cipher = createCipheriv("aes-256-gcm", memoKey, iv);
      cipher.setAAD(aad);
      const ct = Buffer.concat([cipher.update(ptBuf), cipher.final()]);
      const tag = cipher.getAuthTag();
      encryptedMemo = {
        iv: iv.toString("base64"),
        tag: tag.toString("base64"),
        ciphertext: ct.toString("base64"),
      };
    }

    return {
      oneTimeAddress,
      oneTimePublicKey,
      announcement: {
        v: 1,
        ephemeralPubKey: bytesToHex(R_ephBytes, false),
        viewTag,
        outputIndex,
        ...(encryptedMemo !== undefined ? { encryptedMemo } : {}),
      },
    };
  } finally {
    QBytes?.fill(0);
    memoKey?.fill(0);
    ptBuf?.fill(0);
  }
}

/**
 * Receiver / watch-only scanner: checks the 1-byte view tag first for speed,
 * then derives the one-time address and decrypts any encrypted memo.
 * Returns `null` if the announcement does not belong to this key. A memo that fails authentication is
 * reported as `memoError` and does not hide the match. A match alone is not proof of payment.
 */
export function scanStealthAnnouncement(params: {
  watchKey: WatchOnlyStealthKey | StealthWallet;
  announcement: StealthAnnouncement;
  /** Optional expected one-time `nano_...` address (e.g. from L1 chain) for exact match. */
  expectedAddress?: string;
}): ScannedStealthMatch | null {
  const { watchKey, announcement, expectedAddress } = params;
  const { parsed, R_ephPoint, R_ephBytes } = validateAnnouncement(announcement);

  const S = decodePointStrict(watchKey.scanPublicKey);
  const B_spend = decodePointStrict(watchKey.spendPublicKey);
  const SBytes = encodePoint(S);
  const BBytes = encodePoint(B_spend);

  const sScan = readSecretScalar(watchKey.scanSecret);
  const Q = scalarMul(R_ephPoint, sScan);
  if (Q.is0()) return null;
  const QBytes = encodePoint(Q);

  let memoKey: Buffer | undefined;
  let ptUpdate: Buffer | undefined;
  let ptFinal: Buffer | undefined;
  let pt: Buffer | undefined;
  try {
    // Fast-path 1-byte view tag check (~99.6% rejection before tweak scalar mul).
    const computedTag = deriveViewTag(QBytes, R_ephBytes);
    if (computedTag !== parsed.viewTag) {
      return null;
    }

    const t = deriveStealthTweak(QBytes, R_ephBytes, SBytes, BBytes, parsed.outputIndex);
    if (t === 0n) return null;

    const P_ot = B_spend.add(scalarMulBase(t));
    if (P_ot.is0() || !P_ot.isTorsionFree()) return null;

    const P_otBytes = encodePoint(P_ot);
    const oneTimePublicKey = bytesToHex(P_otBytes, false);
    const oneTimeAddress = publicKeyToNanoAddress(P_otBytes);

    if (expectedAddress !== undefined && oneTimeAddress !== expectedAddress) {
      return null;
    }

    let memo: string | undefined;
    let memoFailed = false;
    if (parsed.encryptedMemo !== undefined) {
      memoKey = deriveMemoKey(QBytes, R_ephBytes, SBytes, BBytes, parsed.outputIndex);
      const iv = decodeStrictBase64(parsed.encryptedMemo.iv, "iv");
      const tag = decodeStrictBase64(parsed.encryptedMemo.tag, "tag");
      const ct = decodeStrictBase64(parsed.encryptedMemo.ciphertext, "ciphertext", true);
      const aad = buildMemoAad(R_ephBytes, SBytes, BBytes, parsed.outputIndex);
      try {
        const decipher = createDecipheriv("aes-256-gcm", memoKey, iv);
        decipher.setAAD(aad);
        decipher.setAuthTag(tag);
        ptUpdate = decipher.update(ct);
        ptFinal = decipher.final();
        pt = Buffer.concat([ptUpdate, ptFinal]);
        let end = pt.length;
        while (end > 0 && pt[end - 1] === 0) end--;
        memo = pt.toString("utf8", 0, end);
      } catch {
        // Either a tampered memo or a 1-byte view tag collision. Only the chain can tell which.
        memoFailed = true;
      }
    }

    return {
      oneTimeAddress,
      oneTimePublicKey,
      ephemeralPubKey: parsed.ephemeralPubKey,
      outputIndex: parsed.outputIndex,
      viewTag: parsed.viewTag,
      ...(memo !== undefined ? { memo } : {}),
      ...(memoFailed ? { memoError: "AUTHENTICATION_FAILED" as const } : {}),
    };
  } finally {
    QBytes.fill(0);
    memoKey?.fill(0);
    ptUpdate?.fill(0);
    ptFinal?.fill(0);
    pt?.fill(0);
  }
}

/**
 * Derives the one-time private signing key for spending funds sent to a stealth output.
 * Requires the full StealthWallet (scan + spend secrets).
 */
export function deriveOneTimeSpendKey(params: {
  wallet: StealthWallet;
  announcement: StealthAnnouncement;
}): OneTimeSpendKey {
  const { wallet, announcement } = params;
  if (
    !wallet ||
    typeof wallet !== "object" ||
    !(wallet.scanSecret instanceof StealthSecretValue) ||
    !(wallet.spendSecret instanceof StealthSecretValue) ||
    typeof wallet.scanPublicKey !== "string" ||
    typeof wallet.spendPublicKey !== "string"
  ) {
    throw new StealthError("INVALID_WALLET", "Malformed StealthWallet object");
  }
  const { parsed, R_ephPoint, R_ephBytes } = validateAnnouncement(announcement);

  const S = decodePointStrict(wallet.scanPublicKey);
  const B_spend = decodePointStrict(wallet.spendPublicKey);
  if (
    typeof wallet.metaAddress === "string" &&
    encodeMetaAddress(wallet.scanPublicKey, wallet.spendPublicKey) !== wallet.metaAddress
  ) {
    throw new StealthError("INVALID_WALLET", "Wallet metaAddress does not match public keys");
  }
  const SBytes = encodePoint(S);
  const BBytes = encodePoint(B_spend);

  const sScan = readSecretScalar(wallet.scanSecret);
  const sSpend = readSecretScalar(wallet.spendSecret);

  // Sanity-check wallet secret/public consistency.
  if (!scalarMulBase(sScan).equals(S) || !scalarMulBase(sSpend).equals(B_spend)) {
    throw new StealthError("INVALID_WALLET", "Wallet secret scalars do not match public keys");
  }

  const Q = scalarMul(R_ephPoint, sScan);
  if (Q.is0()) {
    throw new StealthError("INVALID_SHARED_SECRET", "ECDH shared secret resolved to identity");
  }
  const QBytes = encodePoint(Q);

  let spendScalarBytes: Uint8Array | undefined;
  let nonceKeyBytes: Uint8Array | undefined;
  try {
    const computedTag = deriveViewTag(QBytes, R_ephBytes);
    if (computedTag !== parsed.viewTag) {
      throw new StealthError("VIEW_TAG_MISMATCH", "Announcement viewTag does not match this wallet");
    }

    const t = deriveStealthTweak(QBytes, R_ephBytes, SBytes, BBytes, parsed.outputIndex);
    if (t === 0n) {
      throw new StealthError("ZERO_TWEAK", "Derived stealth tweak is zero");
    }

    const P_ot = B_spend.add(scalarMulBase(t));
    if (P_ot.is0() || !P_ot.isTorsionFree()) {
      throw new StealthError("IDENTITY_KEY", "Derived one-time public key is invalid");
    }

    const xOt = modL(sSpend + t);
    if (xOt === 0n) {
      throw new StealthError("ZERO_SECRET", "Derived one-time spend scalar is zero");
    }
    if (!scalarMulBase(xOt).equals(P_ot)) {
      throw new StealthError("KEY_DERIVATION_MISMATCH", "Derived spend scalar does not match one-time public key");
    }

    const P_otBytes = encodePoint(P_ot);
    const oneTimePublicKey = bytesToHex(P_otBytes, false);
    const oneTimeAddress = publicKeyToNanoAddress(P_otBytes);

    spendScalarBytes = scalarToLeBytes(xOt);
    nonceKeyBytes = deriveSigNonceKey(spendScalarBytes, QBytes, R_ephBytes, parsed.outputIndex);

    const spendScalar = new StealthSecretValue(spendScalarBytes);
    const nonceKey = new StealthSecretValue(nonceKeyBytes);

    return {
      oneTimeAddress,
      oneTimePublicKey,
      spendScalar,
      nonceKey,
      zeroize() {
        spendScalar.zeroize();
        nonceKey.zeroize();
      },
    };
  } finally {
    QBytes.fill(0);
    spendScalarBytes?.fill(0);
    nonceKeyBytes?.fill(0);
  }
}

/**
 * Signs a 32-byte Nano state block hash using a derived OneTimeSpendKey.
 * Uses deterministic Ed25519-BLAKE2b-512 with raw prefix-free challenge hash H(R || P || hash).
 */
export function signStealthHash(hash32Bytes: Uint8Array, oneTimeKey: OneTimeSpendKey): string {
  if (!(hash32Bytes instanceof Uint8Array) || hash32Bytes.length !== 32) {
    throw new StealthError("INVALID_HASH", "Block hash must be a 32-byte Uint8Array");
  }
  const xBytes = oneTimeKey.spendScalar.toBytes();
  const nonceKeyBytes = oneTimeKey.nonceKey.toBytes();
  try {
    const xOt = leBytesToScalar(xBytes);
    if (xOt === 0n) {
      throw new StealthError("ZERO_SECRET", "One-time spend scalar is zero");
    }
    const P_ot = decodePointStrict(oneTimeKey.oneTimePublicKey);
    const P_otBytes = encodePoint(P_ot);

    const r = deriveDeterministicSigNonce(nonceKeyBytes, hash32Bytes);
    const R = scalarMulBase(r);
    const RBytes = encodePoint(R);

    // Raw prefix-free BLAKE2b-512(R || P || msg) mod L for Nano L1 compatibility.
    const c = wideBytesToScalar(blake2b(concatBytes(RBytes, P_otBytes, hash32Bytes), 64));
    const z = modL(r + modL(c * xOt));
    const sigHex = bytesToHex(concatBytes(RBytes, scalarToLeBytes(z)), true);

    if (!verifyNanoSignature(oneTimeKey.oneTimePublicKey, sigHex, hash32Bytes)) {
      throw new StealthError("SIGNATURE_VERIFY_FAILED", "Generated signature failed self-verification");
    }
    return sigHex;
  } finally {
    xBytes.fill(0);
    nonceKeyBytes.fill(0);
  }
}
