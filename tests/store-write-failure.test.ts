import * as fs from "node:fs";
import { existsSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { AnnouncementStore } from "../src/announcement-store.js";
import { deriveStealthPayment, generateStealthWallet } from "../src/index.js";

vi.mock("node:fs", async (importOriginal) => {
  const real = await importOriginal<typeof fs>();
  return { ...real, writeSync: vi.fn(real.writeSync), fsyncSync: vi.fn(real.fsyncSync) };
});

const { metaAddress } = generateStealthWallet();
const announcement = () => deriveStealthPayment({ metaAddress }).announcement;
const noSpace = () => {
  throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
};

it("removes a partly written record after a failed write or flush", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nano-stealth-test-"));
  try {
    const file = join(dir, "log.jsonl");
    const store = await AnnouncementStore.open(10, file);
    store.add(announcement());
    const before = readFileSync(file, "utf8");

    // The disk fills up in the middle of the record.
    const { writeSync } = await vi.importActual<typeof fs>("node:fs");
    vi.mocked(fs.writeSync)
      .mockImplementationOnce(((fd: number, buf: Buffer, offset: number, _length: number, position: number) =>
        writeSync(fd, buf, offset, 40, position)) as typeof fs.writeSync)
      .mockImplementationOnce(noSpace);
    expect(() => store.add(announcement())).toThrow("ENOSPC");
    expect(readFileSync(file, "utf8")).toBe(before);

    // The record is complete but could not be flushed.
    vi.mocked(fs.fsyncSync).mockImplementationOnce(noSpace);
    expect(() => store.add(announcement())).toThrow("ENOSPC");
    expect(readFileSync(file, "utf8")).toBe(before);

    expect(store.add(announcement())?.seq).toBe(2);
    await store.close();
    const reopened = await AnnouncementStore.open(10, file);
    expect(reopened.count).toBe(2);
    await reopened.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

it("does not overwrite a file that replaced the log just before compaction", async () => {
  const dir = mkdtempSync(join(tmpdir(), "nano-stealth-test-"));
  const logged = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    const file = join(dir, "log.jsonl");
    const store = await AnnouncementStore.open(1, file);
    const base = announcement();
    vi.mocked(fs.fsyncSync).mockImplementation(() => {}); // Speed only.
    for (let i = 0; i < 1000; i++) store.add({ ...base, outputIndex: i });

    // The next record triggers compaction: the first flush is the record, the second the new file.
    vi.mocked(fs.fsyncSync)
      .mockImplementationOnce(() => {})
      .mockImplementationOnce(() => {
        renameSync(file, `${file}.old`);
        writeFileSync(file, "other");
      });
    expect(store.add({ ...base, outputIndex: 1000 })?.seq).toBe(1001);
    expect(logged).toHaveBeenCalledWith(expect.stringContaining("replaced"));
    expect(readFileSync(file, "utf8")).toBe("other");
    expect(existsSync(`${file}.tmp`)).toBe(false);
    expect(store.healthy).toBe(false);
    expect(() => store.add({ ...base, outputIndex: 1001 })).toThrow("replaced");
    await store.close();
  } finally {
    vi.mocked(fs.fsyncSync).mockReset();
    logged.mockRestore();
    rmSync(dir, { recursive: true, force: true });
  }
});
