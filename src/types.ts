// Core types and secret containers for NANO-STEALTH-ED25519-BLAKE2B-v1.

export const STEALTH_SPEC = "NANO-STEALTH-ED25519-BLAKE2B-v1" as const;
export const STEALTH_HRP = "nano_stealth" as const;
export const STEALTH_VERSION = 1 as const;

export type StealthSpec = typeof STEALTH_SPEC;
export type HexString = string;

/** Structured error for all nano-stealth validation and cryptographic failures. */
export class StealthError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "StealthError";
    this.code = code;
  }
}

/** Secret 32-byte container that redacts itself in JSON serialization and util.inspect. */
export class StealthSecretValue {
  #bytes: Uint8Array;
  #zeroed = false;

  constructor(bytes: Uint8Array) {
    if (bytes.length !== 32) {
      throw new StealthError("INVALID_SECRET_LENGTH", "Secret value must be exactly 32 bytes");
    }
    this.#bytes = new Uint8Array(bytes);
  }

  /** Returns a defensive copy of the 32-byte secret. */
  toBytes(): Uint8Array {
    if (this.#zeroed) {
      throw new StealthError("SECRET_ZEROED", "Secret value has been zeroed");
    }
    return new Uint8Array(this.#bytes);
  }

  /** Exports raw lowercase hex explicitly when the caller opts in. */
  exportHex(): HexString {
    const b = this.toBytes();
    let out = "";
    for (let i = 0; i < b.length; i++) {
      out += b[i].toString(16).padStart(2, "0");
    }
    b.fill(0);
    return out;
  }

  /** Zeroes internal bytes in-place. */
  zeroize(): void {
    this.#bytes.fill(0);
    this.#zeroed = true;
  }

  toJSON(): string {
    return "[REDACTED]";
  }

  toString(): string {
    return "StealthSecretValue([REDACTED])";
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return "StealthSecretValue([REDACTED])";
  }
}

/** Full receiver stealth wallet holding both scan and spend secret keys. */
export interface StealthWallet {
  readonly spec: StealthSpec;
  readonly scanSecret: StealthSecretValue;
  readonly spendSecret: StealthSecretValue;
  /** Scan public key S = [s_scan]B (32B compressed hex). */
  readonly scanPublicKey: HexString;
  /** Spend public key B_spend = [s_spend]B (32B compressed hex). */
  readonly spendPublicKey: HexString;
  /** Reusable Bech32m stealth payment code (`nano_stealth1...`). */
  readonly metaAddress: string;
  /** Zeroes both scan and spend secret keys. */
  zeroize(): void;
}

/**
 * Watch-only stealth key allowing a server/scanner to detect incoming payments
 * and decrypt memos WITHOUT being able to spend any funds.
 */
export interface WatchOnlyStealthKey {
  readonly spec: StealthSpec;
  readonly scanSecret: StealthSecretValue;
  readonly scanPublicKey: HexString;
  readonly spendPublicKey: HexString;
  readonly metaAddress: string;
  /** Zeroes the scan secret key. */
  zeroize(): void;
}

/** Decoded public payload of a `nano_stealth1...` meta-address. */
export interface DecodedMetaAddress {
  readonly version: number;
  readonly scanPublicKey: HexString;
  readonly spendPublicKey: HexString;
  readonly metaAddress: string;
}

/** AES-256-GCM encrypted memo attached to a stealth announcement. */
export interface EncryptedStealthMemo {
  /** 12-byte random IV (canonical base64). */
  readonly iv: string;
  /** 16-byte authentication tag (canonical base64). */
  readonly tag: string;
  /** Ciphertext bytes (canonical base64). */
  readonly ciphertext: string;
}

/** Public announcement published so a receiver can scan and derive their one-time key. */
export interface StealthAnnouncement {
  readonly v: 1;
  /** Sender ephemeral public key R_eph = [r]B (32B compressed lowercase hex). */
  readonly ephemeralPubKey: HexString;
  /** 1-byte BLAKE2b view tag (2 lowercase hex chars) for fast scanning rejection. */
  readonly viewTag: string;
  /**
   * Sender-chosen uint32 mixed into the derivation (0 unless the sender numbers its payments).
   * deriveStealthPayment() uses a fresh ephemeral key per call, so outputs never share one.
   */
  readonly outputIndex: number;
  /** Optional AES-256-GCM encrypted UTF-8 memo (<= 256 bytes, zero-padded to 256 before encryption). */
  readonly encryptedMemo?: EncryptedStealthMemo;
}

/** Output of deriveStealthPayment() on the sender side. */
export interface DerivedStealthPayment {
  /** Fresh unlinkable L1 Nano destination address (`nano_...`). */
  readonly oneTimeAddress: string;
  /** Compressed 32-byte public key hex matching oneTimeAddress. */
  readonly oneTimePublicKey: HexString;
  /** Public announcement to publish to the announcement relay / Nostr / out-of-band. */
  readonly announcement: StealthAnnouncement;
}

/**
 * Match returned by scanStealthAnnouncement() for the receiver.
 *
 * A match is NOT proof of payment. Anyone can publish an announcement without sending anything, and
 * about 1 in 256 unrelated announcements passes the view tag. Check that oneTimeAddress holds a
 * confirmed receivable or balance of the expected amount before treating it as paid.
 */
export interface ScannedStealthMatch {
  readonly oneTimeAddress: string;
  readonly oneTimePublicKey: HexString;
  readonly ephemeralPubKey: HexString;
  readonly outputIndex: number;
  readonly viewTag: string;
  readonly memo?: string;
  /**
   * Set when a memo is attached but fails authentication: either the memo was altered or this is an
   * unrelated announcement. The address is still derived correctly, so check it for funds.
   */
  readonly memoError?: "AUTHENTICATION_FAILED";
}

/** Derived one-time private signing material for spending from a stealth output. */
export interface OneTimeSpendKey {
  readonly oneTimeAddress: string;
  readonly oneTimePublicKey: HexString;
  /**
   * One-time signing scalar x_ot = (s_spend + t) mod L (32B LE).
   *
   * DANGER: protect this like the wallet's spend key. Anyone who knows it and the tweak t recovers
   * s_spend = x_ot - t, and with it every payment to the wallet. Holders of the scan key know t for all
   * payments, and each sender knows t for its own. Never export or hand over a single one-time key.
   */
  readonly spendScalar: StealthSecretValue;
  /** Deterministic Ed25519-BLAKE2b nonce seed derived for this output. */
  readonly nonceKey: StealthSecretValue;
  /** Zeroes both spendScalar and nonceKey. */
  zeroize(): void;
}

/** Unsigned Nano state block fields (matching Nano RPC & nanocurrency-web). */
export interface UnsignedNanoStateBlock {
  readonly type: "state";
  readonly account: string;
  readonly previous: string;
  readonly representative: string;
  readonly balance: string;
  readonly link: string;
}

/** Prepared Nano state block ready for signing. */
export interface PreparedNanoStateBlock {
  readonly block: UnsignedNanoStateBlock;
  /** Canonical 32-byte uppercase hex state block hash. */
  readonly hash: string;
  /** Raw 32-byte hash bytes signed by Ed25519-BLAKE2b-512. */
  readonly message: Uint8Array;
  readonly work?: string;
}

/** Standard signed Nano state block ready for L1 `process` RPC broadcast. */
export interface SignedNanoStateBlock extends UnsignedNanoStateBlock {
  readonly hash: string;
  readonly signature: string;
  readonly work?: string;
}

/** Stored announcement record returned by the announcement relay. */
export interface StoredAnnouncementRecord extends StealthAnnouncement {
  readonly seq: number;
  /** Publication time rounded down to the hour. */
  readonly createdAt: string;
}
