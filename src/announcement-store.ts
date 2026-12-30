// Announcement log behind the relay: bounded in memory, optionally durable on disk.
//
// File format: JSON lines. The first line is a header holding the epoch, every further line one record.
// Records are fsynced before the relay acknowledges them, so an incomplete last line was never acknowledged.

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  ftruncateSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import { validateAnnouncement } from "./stealth.js";
import { StealthError, type StealthAnnouncement, type StoredAnnouncementRecord } from "./types.js";

const FILE_FORMAT = "nano-stealth-announcements";
const EPOCH_RE = /^[0-9a-f]{32}$/;

function contentKey(a: StealthAnnouncement): string {
  const m = a.encryptedMemo;
  return createHash("sha256")
    .update(
      JSON.stringify([a.ephemeralPubKey, a.outputIndex, a.viewTag, m ? [m.iv, m.tag, m.ciphertext] : null])
    )
    .digest("base64");
}

/** Hour precision: exact publication times would help link announcements to on-chain sends. */
function coarseTimestamp(): string {
  const hour = 3_600_000;
  return new Date(Math.floor(Date.now() / hour) * hour).toISOString();
}

/** Writes `text` at `position` and returns the position after it. */
function writeAt(fd: number, text: string, position: number): number {
  const buf = Buffer.from(text, "utf8");
  let offset = 0;
  while (offset < buf.length) {
    offset += writeSync(fd, buf, offset, buf.length - offset, position + offset);
  }
  return position + buf.length;
}

function syncDirectory(path: string): void {
  try {
    const fd = openSync(dirname(path), "r");
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
  } catch {
    // Directory fsync is not supported on Windows.
  }
}

export class AnnouncementStore {
  /** Changes whenever sequence numbers restart, which tells clients to rescan from 0. */
  readonly epoch: string;
  readonly #max: number;
  readonly #path: string | undefined;
  readonly #records: StoredAnnouncementRecord[] = [];
  readonly #seen = new Set<string>();
  #nextSeq = 1;
  #fd: number | undefined;
  #fileSize = 0;
  #linesInFile = 0;

  constructor(maxAnnouncements: number, dataFile?: string) {
    this.#max = maxAnnouncements;
    this.#path = dataFile;
    let epoch: string | undefined;
    if (dataFile !== undefined && existsSync(dataFile)) epoch = this.#load(dataFile);
    this.epoch = epoch ?? randomBytes(16).toString("hex");
    if (dataFile !== undefined) this.#rewrite();
  }

  get count(): number {
    return this.#records.length;
  }

  get nextSeq(): number {
    return this.#nextSeq;
  }

  /** Oldest sequence number still available (equals nextSeq when nothing is stored). */
  get oldestSeq(): number {
    return this.#records.length > 0 ? this.#records[0].seq : this.#nextSeq;
  }

  /** Records after `since`, oldest first. Sequence numbers are contiguous. */
  list(since: number, limit: number): StoredAnnouncementRecord[] {
    const start = Math.max(0, since + 1 - this.oldestSeq);
    return this.#records.slice(start, start + limit);
  }

  /**
   * Stores an announcement, or returns null if an identical one is already stored. Only exact copies
   * are duplicates: a tampered copy posted first must not block the genuine announcement.
   */
  add(announcement: StealthAnnouncement): StoredAnnouncementRecord | null {
    const key = contentKey(announcement);
    if (this.#seen.has(key)) return null;
    const m = announcement.encryptedMemo;
    const record: StoredAnnouncementRecord = {
      seq: this.#nextSeq,
      createdAt: coarseTimestamp(),
      v: 1,
      ephemeralPubKey: announcement.ephemeralPubKey,
      viewTag: announcement.viewTag,
      outputIndex: announcement.outputIndex,
      ...(m !== undefined ? { encryptedMemo: { iv: m.iv, tag: m.tag, ciphertext: m.ciphertext } } : {}),
    };
    this.#append(record);
    this.#insert(record, key);
    if (this.#path !== undefined && this.#linesInFile >= 2 * this.#max + 1000) {
      try {
        this.#rewrite();
      } catch (err) {
        // The record itself is already stored; compaction is tried again on the next one.
        console.error(`Announcement log compaction failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return record;
  }

  close(): void {
    if (this.#fd !== undefined) closeSync(this.#fd);
    this.#fd = undefined;
  }

  #insert(record: StoredAnnouncementRecord, key: string): void {
    this.#records.push(record);
    this.#seen.add(key);
    this.#nextSeq = record.seq + 1;
    if (this.#records.length > this.#max) this.#seen.delete(contentKey(this.#records.shift()!));
  }

  #append(record: StoredAnnouncementRecord): void {
    if (this.#path === undefined) return;
    if (this.#fd === undefined) throw new StealthError("STORAGE_CLOSED", "Announcement storage is not open");
    let end: number;
    try {
      end = writeAt(this.#fd, `${JSON.stringify(record)}\n`, this.#fileSize);
      fsyncSync(this.#fd);
    } catch (err) {
      // Remove a partial line so later records stay readable.
      ftruncateSync(this.#fd, this.#fileSize);
      throw err;
    }
    this.#fileSize = end;
    this.#linesInFile++;
  }

  #load(path: string): string {
    const text = readFileSync(path, "utf8");
    const lines = text.split("\n");
    lines.pop(); // Empty after a final newline, otherwise an unacknowledged partial line.
    const corrupt = (line: number) =>
      new StealthError("CORRUPT_DATA_FILE", `Announcement data file ${path} is corrupt at line ${line}`);
    const parse = (index: number): Record<string, unknown> => {
      try {
        const value: unknown = JSON.parse(lines[index]);
        if (value && typeof value === "object") return value as Record<string, unknown>;
      } catch {
        // Reported below.
      }
      throw corrupt(index + 1);
    };

    if (lines.length === 0) throw corrupt(1);
    const header = parse(0);
    if (
      header.format !== FILE_FORMAT ||
      header.v !== 1 ||
      typeof header.epoch !== "string" ||
      !EPOCH_RE.test(header.epoch)
    ) {
      throw corrupt(1);
    }
    for (let i = 1; i < lines.length; i++) {
      const raw = parse(i);
      const { seq, createdAt } = raw;
      if (
        typeof seq !== "number" ||
        !Number.isSafeInteger(seq) ||
        seq < 1 ||
        (i > 1 && seq !== this.#nextSeq) ||
        typeof createdAt !== "string"
      ) {
        throw corrupt(i + 1);
      }
      let parsed: StealthAnnouncement;
      try {
        parsed = validateAnnouncement(raw).parsed;
      } catch {
        throw corrupt(i + 1);
      }
      this.#insert({ seq, createdAt, ...parsed }, contentKey(parsed));
    }
    return header.epoch;
  }

  /** Atomically replaces the file with the header and the retained records, then reopens it. */
  #rewrite(): void {
    const path = this.#path!;
    const tmp = `${path}.tmp`;
    const out = openSync(tmp, "w", 0o600);
    let size = 0;
    try {
      size = writeAt(out, `${JSON.stringify({ format: FILE_FORMAT, v: 1, epoch: this.epoch })}\n`, size);
      for (const r of this.#records) size = writeAt(out, `${JSON.stringify(r)}\n`, size);
      fsyncSync(out);
    } finally {
      closeSync(out);
    }
    this.close();
    let replaced = false;
    try {
      renameSync(tmp, path);
      replaced = true;
      syncDirectory(path);
    } finally {
      // After a failed rename keep appending to the old file, if there is one.
      if (replaced || existsSync(path)) this.#fd = openSync(path, "r+");
    }
    this.#fileSize = size;
    this.#linesInFile = this.#records.length + 1;
  }
}
