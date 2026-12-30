import { appendFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ClientRateLimiter, normalizeClientIp } from "../src/announcement-relay.js";
import { AnnouncementStore } from "../src/announcement-store.js";
import {
  StealthError,
  checkAnnouncementPage,
  createAnnouncementRelay,
  createStealthReceiveBlock,
  createStealthSweepBlock,
  deriveOneTimeSpendKey,
  deriveStealthPayment,
  exportPaymentBackup,
  generateStealthWallet,
  importPaymentBackup,
  scanStealthAnnouncement,
  type AnnouncementPage,
  type StealthAnnouncement,
} from "../src/index.js";

const REP = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (err) {
    if (err instanceof StealthError) return err.code;
    throw err;
  }
  return "NO_ERROR";
}

async function post(url: string, announcement: StealthAnnouncement): Promise<number> {
  const res = await fetch(`${url}/announcements`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(announcement),
  });
  await res.arrayBuffer();
  return res.status;
}

async function page(url: string, since: number, limit = 100): Promise<AnnouncementPage> {
  return (await fetch(`${url}/announcements?since=${since}&limit=${limit}`)).json() as Promise<AnnouncementPage>;
}

const wallet = generateStealthWallet(new Uint8Array(32).fill(7));
const pay = (memo?: string) => deriveStealthPayment({ metaAddress: wallet.metaAddress, memo });

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "nano-stealth-test-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("S1: announcements survive and losses are detected", () => {
  it("keeps announcements, sequence numbers, and epoch across a relay restart", async () => {
    const dataFile = join(dir, "log.jsonl");
    const payments = [pay("a"), pay(), pay("c")];
    const first = await createAnnouncementRelay({ dataFile });
    for (const p of payments.slice(0, 2)) expect(await post(first.url, p.announcement)).toBe(201);
    const before = checkAnnouncementPage(null, await page(first.url, 0));
    await first.close();

    const second = await createAnnouncementRelay({ dataFile });
    try {
      expect(await post(second.url, payments[0].announcement)).toBe(409);
      expect(await post(second.url, payments[2].announcement)).toBe(201);
      const next = await page(second.url, before.cursor.since);
      expect(checkAnnouncementPage(before.cursor, next)).toEqual({
        status: "ok",
        cursor: { epoch: before.cursor.epoch, since: 3 },
      });
      const all = await page(second.url, 0);
      const found = all.announcements.map(
        (announcement) => scanStealthAnnouncement({ watchKey: wallet, announcement })?.oneTimeAddress
      );
      expect(found).toEqual(payments.map((p) => p.oneTimeAddress));
    } finally {
      await second.close();
    }
  });

  it("tells clients to rescan when a memory-only relay restarts", async () => {
    const relayA = await createAnnouncementRelay();
    await post(relayA.url, pay().announcement);
    const { cursor } = checkAnnouncementPage(null, await page(relayA.url, 0));
    await relayA.close();
    const relayB = await createAnnouncementRelay();
    try {
      await post(relayB.url, pay().announcement);
      const result = checkAnnouncementPage(cursor, await page(relayB.url, cursor.since));
      expect(result.status).toBe("reset");
      expect(result.cursor.since).toBe(0);
    } finally {
      await relayB.close();
    }
  });

  it("reports announcements evicted before they were read", async () => {
    const relay = await createAnnouncementRelay({ maxAnnouncements: 2 });
    try {
      await post(relay.url, pay().announcement);
      const { cursor } = checkAnnouncementPage(null, await page(relay.url, 0));
      for (let i = 0; i < 4; i++) await post(relay.url, pay().announcement);
      const result = checkAnnouncementPage(cursor, await page(relay.url, cursor.since));
      expect(result).toMatchObject({ status: "gap", missed: { from: 2, to: 3 }, cursor: { since: 5 } });
      expect(checkAnnouncementPage(result.cursor, await page(relay.url, 5)).status).toBe("ok");
    } finally {
      await relay.close();
    }
  });

  it("rejects pages that skip records or lack an epoch", () => {
    const store = new AnnouncementStore(10);
    for (let i = 0; i < 3; i++) store.add(pay().announcement);
    const make = (o: object): AnnouncementPage => ({
      announcements: store.list(0, 10),
      nextSince: 3,
      epoch: store.epoch,
      oldestSeq: 1,
      nextSeq: 4,
      ...o,
    });
    expect(checkAnnouncementPage(null, make({})).status).toBe("ok");
    const [a, , c] = store.list(0, 10);
    for (const bad of [{ announcements: [a, c] }, { announcements: [], nextSince: 0 }, { epoch: undefined }]) {
      expect(codeOf(() => checkAnnouncementPage(null, make(bad)))).toBe("INVALID_RELAY_RESPONSE");
    }
  });

  it("drops a half-written last line, compacts, and refuses a corrupt file", () => {
    const file = join(dir, "store.jsonl");
    let store = new AnnouncementStore(3, file);
    const { epoch } = store;
    for (let i = 0; i < 5; i++) store.add(pay("x").announcement);
    store.close();
    appendFileSync(file, '{"seq":6,"createdAt":"20');

    store = new AnnouncementStore(3, file);
    expect([store.epoch, store.oldestSeq, store.nextSeq]).toEqual([epoch, 3, 6]);
    expect(readFileSync(file, "utf8").trimEnd().split("\n")).toHaveLength(4);
    expect(store.add(pay().announcement)?.seq).toBe(6);
    store.close();

    const lines = readFileSync(file, "utf8").split("\n");
    lines.splice(2, 1);
    writeFileSync(file, lines.join("\n"));
    expect(codeOf(() => new AnnouncementStore(3, file))).toBe("CORRUPT_DATA_FILE");
    expect(readFileSync(file, "utf8")).toBe(lines.join("\n"));
  });

  it("restores a payment from the seed plus a sender or receiver backup", () => {
    const p = pay("invoice");
    const restored = importPaymentBackup(exportPaymentBackup({ metaAddress: wallet.metaAddress, payments: [p] }));
    expect(restored.metaAddress).toBe(wallet.metaAddress);
    const fresh = generateStealthWallet(new Uint8Array(32).fill(7));
    const [{ announcement, oneTimeAddress }] = restored.payments;
    expect(
      scanStealthAnnouncement({ watchKey: fresh, announcement, expectedAddress: oneTimeAddress })?.memo
    ).toBe("invoice");
    expect(deriveOneTimeSpendKey({ wallet: fresh, announcement }).oneTimeAddress).toBe(p.oneTimeAddress);
    expect(codeOf(() => importPaymentBackup("{}"))).toBe("INVALID_BACKUP");
    expect(codeOf(() => importPaymentBackup("nope"))).toBe("INVALID_BACKUP");
  });
});

describe("S3: receive and partial send need a verified balance", () => {
  const { announcement } = pay();
  const oneTimeKey = deriveOneTimeSpendKey({ wallet, announcement });
  const open = createStealthReceiveBlock({
    oneTimeKey,
    representative: REP,
    amountRaw: "1000",
    sourceBlockHash: "A".repeat(64),
  });
  const receive = {
    oneTimeKey,
    previous: open.hash,
    representative: REP,
    amountRaw: "1",
    sourceBlockHash: "B".repeat(64),
  };

  it("never signs a receive that lowers the balance", () => {
    expect(codeOf(() => createStealthReceiveBlock(receive))).toBe("PREVIOUS_BLOCK_REQUIRED");
    expect(codeOf(() => createStealthReceiveBlock({ ...receive, currentBalanceRaw: "0" }))).toBe(
      "PREVIOUS_BLOCK_REQUIRED"
    );
    expect(
      codeOf(() => createStealthReceiveBlock({ ...receive, previousBlock: { ...open, balance: "5" } }))
    ).toBe("PREVIOUS_BLOCK_MISMATCH");
    expect(
      codeOf(() => createStealthReceiveBlock({ ...receive, previousBlock: open, currentBalanceRaw: "5" }))
    ).toBe("INVALID_BALANCE");
    expect(createStealthReceiveBlock({ ...receive, previousBlock: open }).balance).toBe("1001");
  });

  it("does not send more than requested when the balance is understated", () => {
    const send = {
      oneTimeKey,
      previous: open.hash,
      representative: REP,
      currentBalanceRaw: "100",
      amountRaw: "10",
      destination: REP,
    };
    expect(codeOf(() => createStealthSweepBlock(send))).toBe("PREVIOUS_BLOCK_REQUIRED");
    expect(codeOf(() => createStealthSweepBlock({ ...send, previousBlock: open }))).toBe("INVALID_BALANCE");
    expect(
      createStealthSweepBlock({ ...send, currentBalanceRaw: "1000", previousBlock: open }).balance
    ).toBe("990");
  });
});

describe("S4: tampered copies cannot hide a payment", () => {
  it("accepts the genuine announcement after an altered copy and flags the altered memo", async () => {
    const p = pay("real memo");
    const memo = p.announcement.encryptedMemo!;
    const altered = {
      ...p.announcement,
      encryptedMemo: { ...memo, tag: Buffer.alloc(16).toString("base64") },
    };
    const relay = await createAnnouncementRelay();
    try {
      expect(await post(relay.url, altered)).toBe(201);
      expect(await post(relay.url, p.announcement)).toBe(201);
      expect(await post(relay.url, p.announcement)).toBe(409);
      const { announcements } = await page(relay.url, 0);
      const matches = announcements.map((a) => scanStealthAnnouncement({ watchKey: wallet, announcement: a }));
      expect(matches.map((m) => m?.oneTimeAddress)).toEqual([p.oneTimeAddress, p.oneTimeAddress]);
      expect(matches.map((m) => m?.memoError)).toEqual(["AUTHENTICATION_FAILED", undefined]);
      expect(matches[1]?.memo).toBe("real memo");
    } finally {
      await relay.close();
    }
  });
});

describe("S6: metadata", () => {
  it("hides the memo length and round-trips every length", () => {
    for (const memo of ["", "a", "é".repeat(128), "x".repeat(255)]) {
      const { announcement } = pay(memo);
      expect(Buffer.from(announcement.encryptedMemo!.ciphertext, "base64")).toHaveLength(256);
      expect(scanStealthAnnouncement({ watchKey: wallet, announcement })?.memo).toBe(memo);
    }
    expect(() => pay("a\0")).toThrow(StealthError);
  });

  it("publishes only the hour of an announcement", () => {
    expect(new AnnouncementStore(1).add(pay().announcement)?.createdAt).toMatch(/T\d\d:00:00\.000Z$/);
  });
});

describe("S7/S8: relay lifecycle and limits", () => {
  it("rejects instead of crashing when the port is in use", async () => {
    const dataFile = join(dir, "log.jsonl");
    const first = await createAnnouncementRelay({ dataFile });
    try {
      await expect(createAnnouncementRelay({ port: first.port, dataFile })).rejects.toMatchObject({
        code: "EADDRINUSE",
      });
      // The failed start must not have replaced the running relay's file.
      expect(await post(first.url, pay().announcement)).toBe(201);
      expect(readFileSync(dataFile, "utf8").trimEnd().split("\n")).toHaveLength(2);
    } finally {
      await first.close();
    }
    writeFileSync(dataFile, "garbage\n");
    await expect(createAnnouncementRelay({ dataFile })).rejects.toMatchObject({ code: "CORRUPT_DATA_FILE" });
  });

  it("limits a client rotating through the /64s of one /48, and all clients together", () => {
    const limiter = new ClientRateLimiter(10, 4096);
    const allowed = (prefix: string) =>
      Array.from({ length: 500 }, (_, i) =>
        limiter.allow(normalizeClientIp(`${prefix}:${i.toString(16)}::1`, true))
      ).filter(Boolean).length;
    expect(allowed("2001:db8:1")).toBeLessThanOrEqual(41);
    expect(allowed("2001:db8:2")).toBeGreaterThanOrEqual(40);

    const capped = new ClientRateLimiter(10, 4096, 25);
    const total = Array.from({ length: 100 }, (_, i) => capped.allow(`198.51.100.${i}`)).filter(Boolean);
    expect(total.length).toBeLessThanOrEqual(26);
  });
});
