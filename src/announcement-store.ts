// Announcement log behind the relay: bounded in memory, optionally durable on disk.
//
// File format: JSON lines. The first line is a header holding the epoch, every further line one record.
// Records are fsynced before the relay acknowledges them, so an incomplete last line was never acknowledged.
// Records are fully validated before they are written; loading repeats only the cheap structural checks.

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import { acquireDataFileLock } from "./data-file-lock.js";
import { parseAnnouncementFields } from "./stealth.js";
import { StealthError, type StealthAnnouncement, type StoredAnnouncementRecord } from "./types.js";

const FILE_FORMAT = "nano-stealth-announcements";
const EPOCH_RE = /^[0-9a-f]{32}$/;
const READ_CHUNK_BYTES = 1024 * 1024;
/** Far above the longest record (about 750 bytes). */
const MAX_LINE_BYTES = 64 * 1024;
/** Everything stored is also held in memory. */
export const MAX_ANNOUNCEMENTS_LIMIT = 500_000;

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

/** Yields the lines of a file without loading it whole. `complete` is false for an unterminated last line. */
function* readLines(path: string): Generator<{ text: string; complete: boolean }> {
  const fd = openSync(path, "r");
  try {
    const chunk = Buffer.alloc(READ_CHUNK_BYTES);
    let rest: Buffer = Buffer.alloc(0);
    let n: number;
    while ((n = readSync(fd, chunk, 0, chunk.length, null)) > 0) {
      let data = Buffer.concat([rest, chunk.subarray(0, n)]);
      let newline: number;
      while ((newline = data.indexOf(0x0a)) !== -1) {
        yield { text: data.toString("utf8", 0, newline), complete: true };
        data = data.subarray(newline + 1);
      }
      if (data.length > MAX_LINE_BYTES) {
        throw new StealthError("CORRUPT_DATA_FILE", `Announcement data file ${path} has an overlong line`);
      }
      rest = data;
    }
    if (rest.length > 0) yield { text: rest.toString("utf8"), complete: false };
  } finally {
    closeSync(fd);
  }
}

/** Follows symlinks, so that every way of naming the file leads to the same lock and rename target. */
function resolveDataFile(path: string): string {
  try {
    return realpathSync(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  if (lstatSync(path, { throwIfNoEntry: false })) {
    throw new StealthError("DANGLING_DATA_FILE_LINK", `Announcement data file ${path} links to a missing file`);
  }
  return join(realpathSync(dirname(path)), basename(path));
}

export class AnnouncementStore {
  /** Changes whenever sequence numbers restart, which tells clients to rescan from 0. */
  epoch: string = randomBytes(16).toString("hex");
  readonly #max: number;
  #path: string | undefined;
  #releaseLock: (() => Promise<void>) | undefined;
  readonly #records: StoredAnnouncementRecord[] = [];
  readonly #seen = new Set<string>();
  #nextSeq = 1;
  #fd: number | undefined;
  #fileSize = 0;
  #linesInFile = 0;
  #healthy = true;

  /** Creates a memory-only store. Use open() for a durable one. */
  constructor(maxAnnouncements: number) {
    if (!Number.isInteger(maxAnnouncements) || maxAnnouncements < 1 || maxAnnouncements > MAX_ANNOUNCEMENTS_LIMIT) {
      throw new StealthError(
        "INVALID_OPTION",
        `maxAnnouncements must be an integer from 1 to ${MAX_ANNOUNCEMENTS_LIMIT}`
      );
    }
    this.#max = maxAnnouncements;
  }

  /** Opens a durable store. Only one process can have a data file open; others get DATA_FILE_LOCKED. */
  static async open(maxAnnouncements: number, dataFile: string): Promise<AnnouncementStore> {
    const store = new AnnouncementStore(maxAnnouncements);
    const path = resolveDataFile(dataFile);
    store.#releaseLock = await acquireDataFileLock(path);
    try {
      store.#path = path;
      if (existsSync(path)) store.#load(path);
      store.#rewrite();
      return store;
    } catch (err) {
      await store.close();
      throw err;
    }
  }

  get count(): number {
    return this.#records.length;
  }

  get nextSeq(): number {
    return this.#nextSeq;
  }

  /** False after a storage failure, until a write succeeds again. */
  get healthy(): boolean {
    return this.#healthy;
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

  /** True if an identical announcement is stored. */
  has(announcement: StealthAnnouncement): boolean {
    return this.#seen.has(contentKey(announcement));
  }

  /**
   * Stores an announcement that passed validateAnnouncement(), or returns null if an identical one is
   * already stored. Only exact copies are duplicates: a tampered copy posted first must not block the
   * genuine announcement.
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
    this.#healthy = false;
    this.#append(record);
    this.#healthy = true;
    this.#insert(record, key);
    if (this.#records.length > this.#max) this.#seen.delete(contentKey(this.#records.shift()!));
    if (this.#path !== undefined && this.#linesInFile >= 2 * this.#max + 1000) {
      try {
        this.#rewrite();
      } catch (err) {
        // The record itself is already stored; compaction is tried again on the next one.
        this.#healthy = false;
        console.error(`Announcement log compaction failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
    return record;
  }

  async close(): Promise<void> {
    this.#closeFile();
    const release = this.#releaseLock;
    this.#releaseLock = undefined;
    await release?.();
  }

  #closeFile(): void {
    if (this.#fd !== undefined) closeSync(this.#fd);
    this.#fd = undefined;
  }

  /** The lock cannot cover everything (other machines or containers), so never write to a replaced file. */
  #assertFileNotReplaced(): void {
    const open = fstatSync(this.#fd!, { bigint: true });
    let current: typeof open | undefined;
    try {
      current = statSync(this.#path!, { bigint: true });
    } catch {
      // Reported below.
    }
    if (!current || current.ino !== open.ino || current.dev !== open.dev) {
      throw new StealthError("DATA_FILE_REPLACED", "Announcement data file was moved, deleted, or replaced");
    }
  }

  #insert(record: StoredAnnouncementRecord, key: string): void {
    this.#records.push(record);
    this.#seen.add(key);
    this.#nextSeq = record.seq + 1;
  }

  #append(record: StoredAnnouncementRecord): void {
    if (this.#path === undefined) return;
    if (this.#fd === undefined) throw new StealthError("STORAGE_CLOSED", "Announcement storage is not open");
    this.#assertFileNotReplaced();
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

  #load(path: string): void {
    const corrupt = (line: number) =>
      new StealthError("CORRUPT_DATA_FILE", `Announcement data file ${path} is corrupt at line ${line}`);
    let lineNumber = 0;
    let evicted = 0; // Removed in one go at the end: shifting a large array per record is slow.
    for (const { text, complete } of readLines(path)) {
      lineNumber++;
      const line = lineNumber === 1 ? text.replace(/^\uFEFF/, "") : text;
      if (lineNumber === 1 && line === "" && !complete) return; // Nothing but a byte order mark.
      let raw: Record<string, unknown>;
      try {
        raw = JSON.parse(line);
      } catch {
        // A crash can leave an unacknowledged partial record at the end, but nothing else.
        if (!complete && lineNumber > 1) break;
        throw corrupt(lineNumber);
      }
      if (!raw || typeof raw !== "object") throw corrupt(lineNumber);

      if (lineNumber === 1) {
        const { format, v, epoch } = raw;
        if (format !== FILE_FORMAT || v !== 1 || typeof epoch !== "string" || !EPOCH_RE.test(epoch)) {
          throw corrupt(lineNumber);
        }
        this.epoch = epoch;
        continue;
      }
      const { seq, createdAt } = raw;
      if (
        typeof seq !== "number" ||
        !Number.isSafeInteger(seq) ||
        seq < 1 ||
        (lineNumber > 2 && seq !== this.#nextSeq) ||
        typeof createdAt !== "string"
      ) {
        throw corrupt(lineNumber);
      }
      let parsed: StealthAnnouncement;
      try {
        parsed = parseAnnouncementFields(raw);
      } catch {
        throw corrupt(lineNumber);
      }
      this.#insert({ seq, createdAt, ...parsed }, contentKey(parsed));
      if (this.#records.length - evicted > this.#max) this.#seen.delete(contentKey(this.#records[evicted++]));
    }
    this.#records.splice(0, evicted);
  }

  /** Atomically replaces the file with the header and the retained records, then reopens it. */
  #rewrite(): void {
    const path = this.#path!;
    const tmp = `${path}.tmp`;
    let size = 0;
    try {
      const out = openSync(tmp, "w", 0o600);
      try {
        size = writeAt(out, `${JSON.stringify({ format: FILE_FORMAT, v: 1, epoch: this.epoch })}\n`, size);
        for (const r of this.#records) size = writeAt(out, `${JSON.stringify(r)}\n`, size);
        fsyncSync(out);
      } finally {
        closeSync(out);
      }
      if (this.#fd !== undefined) this.#assertFileNotReplaced();
    } catch (err) {
      try {
        unlinkSync(tmp);
      } catch {
        // It may not exist.
      }
      throw err;
    }
    this.#closeFile();
    try {
      renameSync(tmp, path);
    } catch (err) {
      // Keep appending to the old file, if there is one. Its size and line count are unchanged.
      if (existsSync(path)) this.#fd = openSync(path, "r+");
      throw err;
    }
    syncDirectory(path);
    this.#fd = openSync(path, "r+");
    this.#fileSize = size;
    this.#linesInFile = this.#records.length + 1;
  }
}
