import { describe, expect, it } from "vitest";
import {
  CURVE_ORDER,
  FIELD_PRIME,
  STEALTH_HRP,
  StealthError,
  StealthSecretValue,
  decodeMetaAddress,
  decodePointStrict,
  encodeBech32m,
  encodeMetaAddress,
  generateStealthWallet,
  leBytesToScalar,
  scalarToLeBytes,
  toWatchOnlyKey,
} from "../src/index.js";
import { decodeBech32mWords, encodeBech32mWords } from "../src/bech32m.js";

describe("BIP-350 Bech32m & stealth meta-addresses", () => {
  it("matches official BIP-350 Bech32m round-trip vectors", () => {
    const vectors = [
      "a1lqfn3a",
      "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
      "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
      "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    ];
    for (const v of vectors) {
      const decoded = decodeBech32mWords(v);
      const reencoded = encodeBech32mWords(decoded.hrp, decoded.words);
      expect(reencoded).toBe(v);
    }
  });

  it("encodes and decodes nano_stealth1... meta-addresses strictly (123 chars)", () => {
    const wallet = generateStealthWallet();
    expect(wallet.metaAddress.startsWith(`${STEALTH_HRP}1`)).toBe(true);
    expect(wallet.metaAddress.length).toBe(123);

    const decoded = decodeMetaAddress(wallet.metaAddress);
    expect(decoded.version).toBe(1);
    expect(decoded.scanPublicKey).toBe(wallet.scanPublicKey);
    expect(decoded.spendPublicKey).toBe(wallet.spendPublicKey);

    // Mixed case rejected
    const mixed = wallet.metaAddress.slice(0, 12).toUpperCase() + wallet.metaAddress.slice(12);
    expect(() => decodeMetaAddress(mixed)).toThrow(StealthError);

    // Uppercase uniform accepted and normalized to lowercase
    expect(decodeMetaAddress(wallet.metaAddress.toUpperCase()).metaAddress).toBe(wallet.metaAddress);

    // Bad checksum rejected
    const lastChar = wallet.metaAddress.at(-1)!;
    const flipped = lastChar === "q" ? "p" : "q";
    expect(() => decodeMetaAddress(wallet.metaAddress.slice(0, -1) + flipped)).toThrow(
      /checksum/i
    );

    // Wrong HRP rejected
    const wrongHrp = encodeBech32m("other", new Uint8Array(65));
    expect(() => decodeMetaAddress(wrongHrp)).toThrow(/HRP/i);

    // Wrong version byte rejected
    const badVerPayload = new Uint8Array(65);
    badVerPayload[0] = 0x02;
    expect(() => decodeMetaAddress(encodeBech32m(STEALTH_HRP, badVerPayload))).toThrow(/version/i);

    // Wrong payload length rejected
    expect(() => decodeMetaAddress(encodeBech32m(STEALTH_HRP, new Uint8Array(64)))).toThrow(
      /65-byte/i
    );

    // Identity point in meta-address rejected
    const idBytes = new Uint8Array(32);
    idBytes[0] = 0x01;
    expect(() => encodeMetaAddress(idBytes, wallet.spendPublicKey)).toThrow(StealthError);
  });

  it("rejects non-canonical scalars and invalid curve points", () => {
    const LBytes = new Uint8Array(32);
    let tmp = CURVE_ORDER;
    for (let i = 0; i < 32; i++) {
      LBytes[i] = Number(tmp & 0xffn);
      tmp >>= 8n;
    }
    expect(() => leBytesToScalar(LBytes)).toThrow(StealthError);

    // y = p (non-canonical)
    const pBytes = new Uint8Array(32);
    let p = FIELD_PRIME;
    for (let i = 0; i < 32; i++) {
      pBytes[i] = Number(p & 0xffn);
      p >>= 8n;
    }
    expect(() => decodePointStrict(pBytes)).toThrow(StealthError);

    // y = 0, sign = 1 (order-4 point)
    const y0Sign1 = new Uint8Array(32);
    y0Sign1[31] = 0x80;
    expect(() => decodePointStrict(y0Sign1)).toThrow(StealthError);

    // Order-2 point y = p - 1
    const order2 = new Uint8Array(32);
    let pm1 = FIELD_PRIME - 1n;
    for (let i = 0; i < 32; i++) {
      order2[i] = Number(pm1 & 0xffn);
      pm1 >>= 8n;
    }
    expect(() => decodePointStrict(order2)).toThrow(StealthError);
  });

  it("derives wallets deterministically from a seed and redacts secrets", () => {
    const seed = new Uint8Array(32).fill(0x42);
    const w1 = generateStealthWallet(seed);
    const w2 = generateStealthWallet(seed);
    expect(w1.metaAddress).toBe(w2.metaAddress);
    expect(w1.scanPublicKey).toBe(w2.scanPublicKey);
    expect(w1.spendPublicKey).toBe(w2.spendPublicKey);

    const watch = toWatchOnlyKey(w1);
    expect("spendSecret" in watch).toBe(false);
    expect(JSON.stringify(watch)).toContain("[REDACTED]");
    expect(String(new StealthSecretValue(scalarToLeBytes(7n)))).toContain("REDACTED");

    watch.zeroize();
    expect(() => watch.scanSecret.toBytes()).toThrow(StealthError);
    // Original wallet still valid after watch zeroize
    expect(w1.scanSecret.toBytes().length).toBe(32);
    w1.zeroize();
    expect(() => w1.spendSecret.toBytes()).toThrow(StealthError);

    // Short seed rejected
    expect(() => generateStealthWallet(new Uint8Array(16))).toThrow(StealthError);
  });
});
