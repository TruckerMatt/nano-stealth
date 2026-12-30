import { describe, expect, it } from "vitest";
import { tools } from "../src/nano-web.js";
import {
  StealthError,
  createStealthReceiveBlock,
  createStealthSweepBlock,
  deriveOneTimeSpendKey,
  deriveStealthPayment,
  generateStealthWallet,
  prepareNanoStateBlock,
  scanStealthAnnouncement,
  signStealthStateBlock,
  toWatchOnlyKey,
  verifySignedNanoStateBlock,
} from "../src/index.js";

const KNOWN_REP = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";

describe("Stealth derivation, watch-only scanning & Nano L1 oracle", () => {
  it("derives 5 unlinkable addresses, scans with watch-only key, and verifies open/sweep blocks with tools.verifyBlock", () => {
    const wallet = generateStealthWallet();
    const otherWallet = generateStealthWallet();
    const watchKey = toWatchOnlyKey(wallet);
    const otherWatch = toWatchOnlyKey(otherWallet);
    const seenAddresses = new Set<string>();

    for (let i = 0; i < 5; i++) {
      const memo = i % 2 === 0 ? `stealth payment #${i}` : undefined;
      const derived = deriveStealthPayment({
        metaAddress: wallet.metaAddress,
        outputIndex: i,
        memo,
      });

      expect(derived.oneTimeAddress.startsWith("nano_")).toBe(true);
      expect(seenAddresses.has(derived.oneTimeAddress)).toBe(false);
      seenAddresses.add(derived.oneTimeAddress);

      // Watch-only scan succeeds and decrypts memo
      const match = scanStealthAnnouncement({
        watchKey,
        announcement: derived.announcement,
      });
      expect(match).not.toBeNull();
      expect(match!.oneTimeAddress).toBe(derived.oneTimeAddress);
      expect(match!.memo).toBe(memo);

      // Expected-address mismatch returns null
      expect(
        scanStealthAnnouncement({
          watchKey,
          announcement: derived.announcement,
          expectedAddress: KNOWN_REP,
        })
      ).toBeNull();

      // Unrelated wallet rejects announcement
      const wrongMatch = scanStealthAnnouncement({
        watchKey: otherWatch,
        announcement: derived.announcement,
      });
      if (wrongMatch !== null) {
        expect(wrongMatch.oneTimeAddress).not.toBe(derived.oneTimeAddress);
      }

      // Derive spend key and sign Nano open + sweep blocks
      const spendKey = deriveOneTimeSpendKey({ wallet, announcement: derived.announcement });
      expect(spendKey.oneTimeAddress).toBe(derived.oneTimeAddress);

      const amountRaw = `${BigInt(i + 1) * 1000000000000000000000000n}`;
      const openBlock = createStealthReceiveBlock({
        oneTimeKey: spendKey,
        representative: KNOWN_REP,
        amountRaw,
        sourceBlockHash: `${(i + 1).toString(16)}`.repeat(64).slice(0, 64),
      });
      expect(verifySignedNanoStateBlock(openBlock)).toBe(true);
      expect(
        tools.verifyBlock(spendKey.oneTimePublicKey.toUpperCase(), {
          ...openBlock,
          work: "",
        })
      ).toBe(true);

      const sweepBlock = createStealthSweepBlock({
        oneTimeKey: spendKey,
        previous: openBlock.hash,
        representative: KNOWN_REP,
        currentBalanceRaw: openBlock.balance,
        destination: KNOWN_REP,
      });
      expect(verifySignedNanoStateBlock(sweepBlock)).toBe(true);
      expect(
        tools.verifyBlock(spendKey.oneTimePublicKey.toUpperCase(), {
          ...sweepBlock,
          work: "",
        })
      ).toBe(true);

      // Tampered balance must fail both verifiers
      const tampered = { ...sweepBlock, balance: "1" };
      expect(verifySignedNanoStateBlock(tampered)).toBe(false);
      expect(
        tools.verifyBlock(spendKey.oneTimePublicKey.toUpperCase(), {
          ...tampered,
          work: "",
        })
      ).toBe(false);

      spendKey.zeroize();
    }

    expect(seenAddresses.size).toBe(5);
    watchKey.zeroize();
    otherWatch.zeroize();
    wallet.zeroize();
    otherWallet.zeroize();
  });

  it("handles tampered encrypted memos, oversized memos, and invalid state block inputs", () => {
    const wallet = generateStealthWallet();
    const watchKey = toWatchOnlyKey(wallet);

    // Oversized memo rejected
    expect(() =>
      deriveStealthPayment({
        metaAddress: wallet.metaAddress,
        memo: "x".repeat(257),
      })
    ).toThrow(StealthError);

    // Tampered memo is reported without hiding the payment
    const derived = deriveStealthPayment({
      metaAddress: wallet.metaAddress,
      memo: "private-note",
    });
    const ct = Buffer.from(derived.announcement.encryptedMemo!.ciphertext, "base64");
    ct[0] ^= 0xff;
    const tamperedAnn = {
      ...derived.announcement,
      encryptedMemo: {
        ...derived.announcement.encryptedMemo!,
        ciphertext: ct.toString("base64"),
      },
    };
    const tamperedMatch = scanStealthAnnouncement({ watchKey, announcement: tamperedAnn });
    expect(tamperedMatch?.oneTimeAddress).toBe(derived.oneTimeAddress);
    expect(tamperedMatch?.memoError).toBe("AUTHENTICATION_FAILED");
    expect(tamperedMatch?.memo).toBeUndefined();

    // A changed outputIndex derives a different address and fails memo authentication
    const wrongIndex = {
      watchKey,
      announcement: { ...derived.announcement, outputIndex: 99 },
    };
    expect(scanStealthAnnouncement(wrongIndex)?.memoError).toBe("AUTHENTICATION_FAILED");
    expect(
      scanStealthAnnouncement({ ...wrongIndex, expectedAddress: derived.oneTimeAddress })
    ).toBeNull();

    // Leading-zero balance and numeric balance rejected
    expect(() =>
      prepareNanoStateBlock({
        account: derived.oneTimeAddress,
        previous: "0".repeat(64),
        representative: KNOWN_REP,
        balance: "00100",
        link: "A".repeat(64),
      })
    ).toThrow(StealthError);
    expect(() =>
      prepareNanoStateBlock({
        account: derived.oneTimeAddress,
        previous: "0".repeat(64),
        representative: KNOWN_REP,
        balance: 100 as unknown as string,
        link: "A".repeat(64),
      })
    ).toThrow(StealthError);

    // Account mismatch & mutated prepared block rejected
    const spendKey = deriveOneTimeSpendKey({ wallet, announcement: derived.announcement });
    const prepared = prepareNanoStateBlock({
      account: derived.oneTimeAddress,
      previous: "0".repeat(64),
      representative: KNOWN_REP,
      balance: "1000",
      link: "A".repeat(64),
    });
    expect(() =>
      signStealthStateBlock({ ...prepared, block: { ...prepared.block, balance: "1001" } }, spendKey)
    ).toThrow(/does not match recomputed/i);
    expect(() =>
      signStealthStateBlock({ ...prepared, block: { ...prepared.block, account: KNOWN_REP } }, spendKey)
    ).toThrow(/ACCOUNT_MISMATCH|does not match/i);

    const signed = signStealthStateBlock(prepared, spendKey);
    expect(verifySignedNanoStateBlock({ ...signed, hash: "" })).toBe(false);
    expect(verifySignedNanoStateBlock({ ...signed, work: "XYZ" })).toBe(false);

    // Zero sourceBlockHash / non-zero opening balance / zero sweep previous rejected
    expect(() =>
      createStealthReceiveBlock({
        oneTimeKey: spendKey,
        representative: KNOWN_REP,
        amountRaw: "100",
        sourceBlockHash: "0".repeat(64),
      })
    ).toThrow(StealthError);
    expect(() =>
      createStealthReceiveBlock({
        oneTimeKey: spendKey,
        representative: KNOWN_REP,
        currentBalanceRaw: "5",
        amountRaw: "100",
        sourceBlockHash: "A".repeat(64),
      })
    ).toThrow(StealthError);
    expect(() =>
      createStealthSweepBlock({
        oneTimeKey: spendKey,
        previous: "0".repeat(64),
        representative: KNOWN_REP,
        currentBalanceRaw: "100",
        destination: KNOWN_REP,
      })
    ).toThrow(StealthError);
    expect(() =>
      createStealthSweepBlock({
        oneTimeKey: spendKey,
        previous: "1".repeat(64),
        representative: KNOWN_REP,
        currentBalanceRaw: ((1n << 128n) + 1n).toString(10),
        amountRaw: "100",
        destination: KNOWN_REP,
      })
    ).toThrow(/uint128/i);

    // Malformed wallet throws StealthError instead of TypeError
    expect(() =>
      deriveOneTimeSpendKey({
        wallet: null as unknown as typeof wallet,
        announcement: derived.announcement,
      })
    ).toThrow(StealthError);

    spendKey.zeroize();
    watchKey.zeroize();
    wallet.zeroize();
  });
});
