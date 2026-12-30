import { spawn } from "node:child_process";
import { once } from "node:events";
import { appendFileSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildSync } from "esbuild";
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
  prepareNanoStateBlock,
  publicKeyToNanoAddress,
  scanStealthAnnouncement,
  validateAnnouncement,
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

  it("drops a half-written last line, compacts, and refuses a corrupt file", async () => {
    const file = join(dir, "store.jsonl");
    let store = await AnnouncementStore.open(3, file);
    const { epoch } = store;
    for (let i = 0; i < 5; i++) store.add(pay("x").announcement);
    await store.close();
    appendFileSync(file, '{"seq":6,"createdAt":"20');

    store = await AnnouncementStore.open(3, file);
    expect([store.epoch, store.oldestSeq, store.nextSeq]).toEqual([epoch, 3, 6]);
    expect(readFileSync(file, "utf8").trimEnd().split("\n")).toHaveLength(4);
    expect(store.add(pay().announcement)?.seq).toBe(6);
    await store.close();

    const lines = readFileSync(file, "utf8").split("\n");
    lines.splice(2, 1);
    writeFileSync(file, lines.join("\n"));
    // Twice: a failed start must release the lock and the file.
    for (let i = 0; i < 2; i++) {
      await expect(AnnouncementStore.open(3, file)).rejects.toMatchObject({ code: "CORRUPT_DATA_FILE" });
    }
    expect(readFileSync(file, "utf8")).toBe(lines.join("\n"));
  });

  it("accepts a missing final newline, a byte order mark, and an empty file", async () => {
    const file = join(dir, "edited.jsonl");
    let store = await AnnouncementStore.open(10, file);
    const { epoch } = store;
    store.add(pay().announcement);
    store.add(pay("last").announcement);
    await store.close();
    writeFileSync(file, `\uFEFF${readFileSync(file, "utf8").trimEnd()}`);
    store = await AnnouncementStore.open(10, file);
    expect([store.epoch, store.count, store.nextSeq]).toEqual([epoch, 2, 3]);
    await store.close();

    for (const empty of ["", "\uFEFF"]) {
      writeFileSync(file, empty);
      store = await AnnouncementStore.open(10, file);
      expect([store.count, store.nextSeq]).toEqual([0, 1]);
      expect(store.epoch).not.toBe(epoch);
      await store.close();
    }
  });

  it("loads without repeating curve checks, across read chunks, and keeps structural checks", async () => {
    const file = join(dir, "big.jsonl");
    const header = JSON.stringify({ format: "nano-stealth-announcements", v: 1, epoch: "ab".repeat(16) });
    // y = 2 is not on the curve, so a full point check would reject every line.
    const line = (seq: number, viewTag = "00") =>
      JSON.stringify({
        seq,
        createdAt: "2026-01-01T00:00:00.000Z",
        v: 1,
        ephemeralPubKey: "02".padEnd(64, "0"),
        viewTag,
        outputIndex: seq,
      });
    const lines = Array.from({ length: 12_000 }, (_, i) => line(i + 1));
    writeFileSync(file, `${[header, ...lines].join("\n")}\n`);
    const store = await AnnouncementStore.open(100_000, file);
    expect([store.count, store.nextSeq]).toEqual([12_000, 12_001]);
    expect(store.list(11_999, 5)).toMatchObject([{ seq: 12_000, outputIndex: 12_000 }]);
    await store.close();
    writeFileSync(file, `${header}\n${line(1, "XX")}\n`);
    await expect(AnnouncementStore.open(10, file)).rejects.toMatchObject({ code: "CORRUPT_DATA_FILE" });
  });

  it("trims a long log on load exactly as if records had been evicted one by one", async () => {
    const file = join(dir, "long.jsonl");
    // The first announcement is evicted and stored again later; the second is evicted for good.
    const [again, gone, ...rest] = Array.from({ length: 7 }, () => pay().announcement);
    const live = new AnnouncementStore(3);
    const written = await AnnouncementStore.open(100, file);
    const epoch = written.epoch;
    await written.close();
    for (const a of [again, gone, ...rest, again]) appendFileSync(file, `${JSON.stringify(live.add(a))}\n`);
    appendFileSync(file, '{"seq":9'); // Trimming must also happen after a partial last line.

    const store = await AnnouncementStore.open(3, file);
    expect([store.epoch, store.count, store.oldestSeq, store.nextSeq]).toEqual([epoch, 3, 6, 9]);
    expect(store.list(0, 10)).toEqual(live.list(0, 10));
    expect(store.add(again)).toBeNull();
    expect(store.add(gone)?.seq).toBe(9);
    await store.close();
  });

  it("lets a client skip a damaged record without hiding other errors", () => {
    const good = pay();
    const damaged = { ...good.announcement, ephemeralPubKey: "02".padEnd(64, "0") };
    expect(codeOf(() => validateAnnouncement(damaged))).toBe("INVALID_POINT");
    expect(codeOf(() => validateAnnouncement(good.announcement))).toBe("NO_ERROR");
    const watchKey = { ...wallet, scanPublicKey: damaged.ephemeralPubKey };
    expect(codeOf(() => scanStealthAnnouncement({ watchKey, announcement: good.announcement }))).toBe("INVALID_POINT");
  });

  it("bounds maxAnnouncements", async () => {
    await expect(
      createAnnouncementRelay({ maxAnnouncements: 500_001 }).then((relay) => relay.close())
    ).rejects.toMatchObject({ code: "INVALID_OPTION" });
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

  it("refuses a previous block of another account even when its hash matches", () => {
    const foreign = prepareNanoStateBlock({ ...open, account: REP });
    const params = { ...receive, previous: foreign.hash, previousBlock: foreign.block };
    expect(codeOf(() => createStealthReceiveBlock(params))).toBe("PREVIOUS_BLOCK_MISMATCH");
  });

  it("sweeps only to a checksummed address that is not the burn address", () => {
    const sweep = (destination: string) =>
      createStealthSweepBlock({
        oneTimeKey,
        previous: open.hash,
        representative: REP,
        currentBalanceRaw: "1000",
        destination,
      });
    const burn = publicKeyToNanoAddress("0".repeat(64));
    const typo = `${REP.slice(0, -1)}${REP.endsWith("1") ? "3" : "1"}`;
    for (const bad of ["AB".repeat(32), "0".repeat(64), burn, burn.replace("nano_", "xrb_"), typo, ""]) {
      expect(codeOf(() => sweep(bad))).toBe("INVALID_DESTINATION");
    }
    expect(sweep(REP.replace("nano_", "xrb_")).link).toBe(sweep(REP).link);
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
  it("rejects instead of crashing when the port is in use, and releases the data file", async () => {
    const dataFile = join(dir, "log.jsonl");
    const first = await createAnnouncementRelay();
    try {
      for (let i = 0; i < 2; i++) {
        await expect(createAnnouncementRelay({ port: first.port, dataFile })).rejects.toMatchObject({
          code: "EADDRINUSE",
        });
      }
    } finally {
      await first.close();
    }
  });

  it("limits a client rotating through the /64s of one /48", () => {
    const limiter = new ClientRateLimiter(10, 4096);
    const allowed = (prefix: string) =>
      Array.from({ length: 500 }, (_, i) =>
        limiter.allow(normalizeClientIp(`${prefix}:${i.toString(16)}::1`, true))
      ).filter(Boolean).length;
    expect(allowed("2001:db8:1")).toBeLessThanOrEqual(41);
    expect(allowed("2001:db8:2")).toBeGreaterThanOrEqual(40);
  });

  it("charges the shared budget only for new announcements", async () => {
    const relay = await createAnnouncementRelay({ maxPostsPerMinTotal: 2 });
    try {
      const [a, b, c] = [pay().announcement, pay().announcement, pay().announcement];
      const invalid = { ...a, ephemeralPubKey: "02".padEnd(64, "0") };
      expect(await post(relay.url, a)).toBe(201);
      for (let i = 0; i < 4; i++) {
        expect(await post(relay.url, invalid)).toBe(400);
        expect(await post(relay.url, a)).toBe(409);
      }
      expect(await post(relay.url, b)).toBe(201);
      expect(await post(relay.url, c)).toBe(429);
    } finally {
      await relay.close();
    }
  });
});

describe("Data file lock", () => {
  it("refuses a second relay on the same file until the first one closes", async () => {
    const dataFile = join(dir, "log.jsonl");
    const first = await createAnnouncementRelay({ dataFile });
    const sameFile = join(dir, ".", "sub", "..", "log.jsonl");
    try {
      await expect(createAnnouncementRelay({ dataFile: sameFile })).rejects.toMatchObject({
        code: "DATA_FILE_LOCKED",
      });
      expect(await post(first.url, pay().announcement)).toBe(201);
      expect(readFileSync(dataFile, "utf8").trimEnd().split("\n")).toHaveLength(2);
    } finally {
      await first.close();
    }
    const second = await createAnnouncementRelay({ dataFile });
    expect((await page(second.url, 0)).announcements).toHaveLength(1);
    await second.close();
  });

  it("is held against another process and freed when that process is killed", async () => {
    const file = join(dir, "crash.jsonl");
    const bundle = buildSync({
      stdin: {
        contents: `import { AnnouncementStore } from "./src/announcement-store.ts";
          await AnnouncementStore.open(10, ${JSON.stringify(file)});
          console.log("locked");
          setInterval(() => {}, 1000);`,
        resolveDir: process.cwd(),
      },
      bundle: true,
      write: false,
      format: "esm",
      platform: "node",
      packages: "external",
    }).outputFiles[0].text;
    const child = spawn(process.execPath, ["--input-type=module", "-"], { stdio: ["pipe", "pipe", "inherit"] });
    try {
      child.stdin.end(bundle);
      await once(child.stdout, "data");
      await expect(AnnouncementStore.open(10, file)).rejects.toMatchObject({ code: "DATA_FILE_LOCKED" });
    } finally {
      child.kill("SIGKILL");
      await once(child, "exit");
    }
    const store = await AnnouncementStore.open(10, file);
    await store.close();
  });

  it("locks the resolved path, however the file is named", async () => {
    mkdirSync(join(dir, "sub"));
    // Built by hand because join() would normalise it. The file does not exist yet.
    const first = await AnnouncementStore.open(10, `${dir}/sub/.././log.jsonl`);
    await expect(AnnouncementStore.open(10, join(dir, "log.jsonl"))).rejects.toMatchObject({
      code: "DATA_FILE_LOCKED",
    });
    await expect(AnnouncementStore.open(10, `${dir}/./log.jsonl`)).rejects.toMatchObject({
      code: "DATA_FILE_LOCKED",
    });
    await first.close();
  });

  it("refuses a dangling symlink instead of replacing it", async () => {
    const link = join(dir, "link.jsonl");
    symlinkSync(join(dir, "missing"), link, "junction"); // Needs no privileges on Windows.
    await expect(AnnouncementStore.open(10, link)).rejects.toMatchObject({ code: "DANGLING_DATA_FILE_LINK" });
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
  });

  it("reports a storage failure in /health until a write succeeds", async () => {
    const dataFile = join(dir, "log.jsonl");
    const relay = await createAnnouncementRelay({ dataFile });
    const health = async () => {
      const res = await fetch(`${relay.url}/health`);
      return [res.status, ((await res.json()) as { ok: boolean }).ok];
    };
    try {
      expect(await post(relay.url, pay().announcement)).toBe(201);
      expect(await health()).toEqual([200, true]);
      renameSync(dataFile, `${dataFile}.old`);
      expect(await post(relay.url, pay().announcement)).toBe(500);
      expect(await health()).toEqual([200, false]);
      renameSync(`${dataFile}.old`, dataFile);
      expect(await health()).toEqual([200, false]);
      expect(await post(relay.url, pay().announcement)).toBe(201);
      expect(await health()).toEqual([200, true]);
    } finally {
      await relay.close();
    }
  });

  it("does not acknowledge writes to a file that was moved away", async () => {
    const file = join(dir, "moved.jsonl");
    const store = await AnnouncementStore.open(10, file);
    store.add(pay().announcement);
    renameSync(file, `${file}.old`);
    expect(codeOf(() => store.add(pay().announcement))).toBe("DATA_FILE_REPLACED");
    writeFileSync(file, "other");
    expect(codeOf(() => store.add(pay().announcement))).toBe("DATA_FILE_REPLACED");
    expect(store.nextSeq).toBe(2);
    await store.close();
  });
});
