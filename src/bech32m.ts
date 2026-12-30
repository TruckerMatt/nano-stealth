// Pure TypeScript BIP-350 Bech32m encoder/decoder for `nano_stealth1...` meta-addresses.

import { StealthError } from "./types.js";

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST = 0x2bc830a3;
const GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

const CHARSET_MAP = new Map<string, number>();
for (let i = 0; i < CHARSET.length; i++) {
  CHARSET_MAP.set(CHARSET[i], i);
}

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) {
      if ((top >>> i) & 1) {
        chk ^= GENERATORS[i];
      }
    }
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < hrp.length; i++) {
    out.push(hrp.charCodeAt(i) >>> 5);
  }
  out.push(0);
  for (let i = 0; i < hrp.length; i++) {
    out.push(hrp.charCodeAt(i) & 31);
  }
  return out;
}

function createChecksum(hrp: string, data: number[]): number[] {
  const values = hrpExpand(hrp).concat(data, [0, 0, 0, 0, 0, 0]);
  const mod = (polymod(values) ^ BECH32M_CONST) >>> 0;
  const out: number[] = [];
  for (let p = 0; p < 6; p++) {
    out.push((mod >>> (5 * (5 - p))) & 31);
  }
  return out;
}

function convertBits(data: ArrayLike<number>, fromBits: number, toBits: number, pad: boolean): number[] {
  let acc = 0;
  let bits = 0;
  const ret: number[] = [];
  const maxv = (1 << toBits) - 1;
  const maxAcc = (1 << (fromBits + toBits - 1)) - 1;

  for (let i = 0; i < data.length; i++) {
    const value = data[i];
    if (value < 0 || value >>> fromBits !== 0) {
      throw new StealthError("INVALID_BECH32M", "Invalid bit group value");
    }
    acc = ((acc << fromBits) | value) & maxAcc;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      ret.push((acc >>> bits) & maxv);
    }
  }

  if (pad) {
    if (bits > 0) {
      ret.push((acc << (toBits - bits)) & maxv);
    }
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new StealthError("INVALID_BECH32M", "Invalid Bech32m padding bits");
  }

  return ret;
}

function assertValidHrp(hrp: string): void {
  if (typeof hrp !== "string" || hrp.length === 0 || hrp !== hrp.toLowerCase()) {
    throw new StealthError("INVALID_BECH32M", "HRP must be a non-empty lowercase string");
  }
  for (let i = 0; i < hrp.length; i++) {
    const c = hrp.charCodeAt(i);
    if (c < 33 || c > 126) {
      throw new StealthError("INVALID_BECH32M", "HRP contains invalid ASCII character");
    }
  }
}

/** Encodes raw bytes with the given lowercase HRP using BIP-350 Bech32m. */
export function encodeBech32m(hrp: string, bytes: Uint8Array, maxLen = 200): string {
  assertValidHrp(hrp);
  const words = convertBits(bytes, 8, 5, true);
  const checksum = createChecksum(hrp, words);
  let out = `${hrp}1`;
  for (const w of words) out += CHARSET[w];
  for (const c of checksum) out += CHARSET[c];
  if (out.length > maxLen) {
    throw new StealthError("INVALID_BECH32M", `Encoded Bech32m exceeds max length ${maxLen}`);
  }
  return out;
}

/** Decodes raw 5-bit Bech32m words without byte conversion (for arbitrary BIP-350 vectors). */
export function decodeBech32mWords(
  input: string,
  expectedHrp?: string,
  maxLen = 200
): { hrp: string; words: number[] } {
  if (typeof input !== "string" || input.length < 8 || input.length > maxLen) {
    throw new StealthError("INVALID_BECH32M", "Invalid Bech32m string length");
  }
  let hasLower = false;
  let hasUpper = false;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c < 33 || c > 126) {
      throw new StealthError("INVALID_BECH32M", "Bech32m string contains invalid character");
    }
    if (c >= 97 && c <= 122) hasLower = true;
    if (c >= 65 && c <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) {
    throw new StealthError("INVALID_BECH32M", "Mixed-case Bech32m string is forbidden");
  }

  const lower = input.toLowerCase();
  const pos = lower.lastIndexOf("1");
  if (pos < 1 || pos + 7 > lower.length) {
    throw new StealthError("INVALID_BECH32M", "Missing or misplaced Bech32m separator");
  }
  const hrp = lower.slice(0, pos);
  if (expectedHrp !== undefined && hrp !== expectedHrp) {
    throw new StealthError(
      "INVALID_BECH32M_HRP",
      `Expected Bech32m HRP "${expectedHrp}", got "${hrp}"`
    );
  }

  const dataStr = lower.slice(pos + 1);
  const data: number[] = [];
  for (let i = 0; i < dataStr.length; i++) {
    const v = CHARSET_MAP.get(dataStr[i]);
    if (v === undefined) {
      throw new StealthError("INVALID_BECH32M", `Invalid Bech32m character "${dataStr[i]}"`);
    }
    data.push(v);
  }

  if (polymod(hrpExpand(hrp).concat(data)) !== BECH32M_CONST) {
    throw new StealthError("INVALID_BECH32M_CHECKSUM", "Invalid Bech32m checksum");
  }

  return { hrp, words: data.slice(0, data.length - 6) };
}

/** Encodes raw 5-bit Bech32m words directly (for arbitrary BIP-350 vectors). */
export function encodeBech32mWords(hrp: string, words: number[], maxLen = 200): string {
  assertValidHrp(hrp);
  const checksum = createChecksum(hrp, words);
  let out = `${hrp}1`;
  for (const w of words) {
    if (!Number.isInteger(w) || w < 0 || w > 31) {
      throw new StealthError("INVALID_BECH32M", "Invalid 5-bit Bech32m word");
    }
    out += CHARSET[w];
  }
  for (const c of checksum) out += CHARSET[c];
  if (out.length > maxLen) {
    throw new StealthError("INVALID_BECH32M", `Encoded Bech32m exceeds max length ${maxLen}`);
  }
  return out;
}

/** Decodes a BIP-350 Bech32m string, strictly enforcing checksum, case, HRP, and padding bits. */
export function decodeBech32m(
  input: string,
  expectedHrp?: string,
  maxLen = 200
): { hrp: string; bytes: Uint8Array } {
  const { hrp, words } = decodeBech32mWords(input, expectedHrp, maxLen);
  const bytes = new Uint8Array(convertBits(words, 5, 8, false));
  return { hrp, bytes };
}
