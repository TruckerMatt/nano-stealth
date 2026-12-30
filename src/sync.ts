// Client-side cursor handling for announcement relays.

import { StealthError, type StoredAnnouncementRecord } from "./types.js";

/** Persist this next to the wallet, one per relay. */
export interface AnnouncementCursor {
  readonly epoch: string;
  /** Last processed sequence number. */
  readonly since: number;
}

/** Body of GET /announcements. */
export interface AnnouncementPage {
  readonly announcements: readonly StoredAnnouncementRecord[];
  readonly nextSince: number;
  readonly epoch: string;
  /** Oldest sequence number the relay still has. */
  readonly oldestSeq: number;
  /** Sequence number the next announcement will get. */
  readonly nextSeq: number;
}

export interface AnnouncementPageResult {
  /**
   * - "ok": process the announcements and store the cursor.
   * - "gap": same, but the relay dropped announcements `missed.from..missed.to` before they were read.
   *   Payments may be missing: ask senders to publish again or import their payment backup.
   * - "reset": the relay's log restarted, so this page is meaningless for the old cursor. Discard it and
   *   fetch again with the returned cursor (since 0).
   */
  readonly status: "ok" | "gap" | "reset";
  readonly cursor: AnnouncementCursor;
  readonly missed?: { readonly from: number; readonly to: number };
}

function isSeq(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
}

/**
 * Checks a page against the cursor used to request it (null for the first request, with since=0).
 * It detects restarts and evictions of an honest relay; a dishonest relay can still withhold records.
 */
export function checkAnnouncementPage(
  cursor: AnnouncementCursor | null,
  page: AnnouncementPage
): AnnouncementPageResult {
  if (
    !page ||
    typeof page.epoch !== "string" ||
    page.epoch.length === 0 ||
    !Array.isArray(page.announcements) ||
    !isSeq(page.nextSince) ||
    !isSeq(page.oldestSeq) ||
    !isSeq(page.nextSeq)
  ) {
    throw new StealthError("INVALID_RELAY_RESPONSE", "Relay response lacks epoch or sequence information");
  }
  if (cursor && (cursor.epoch !== page.epoch || cursor.since >= page.nextSeq)) {
    return { status: "reset", cursor: { epoch: page.epoch, since: 0 } };
  }
  const since = cursor?.since ?? 0;
  const first = Math.max(since + 1, page.oldestSeq);
  const contiguous = page.announcements.every((a, i) => a?.seq === first + i);
  const last = page.announcements.length > 0 ? first + page.announcements.length - 1 : since;
  if (!contiguous || page.nextSince !== last || (last === since && first < page.nextSeq)) {
    throw new StealthError("INVALID_RELAY_RESPONSE", "Relay returned inconsistent sequence numbers");
  }
  const next = { epoch: page.epoch, since: last };
  if (page.oldestSeq > since + 1) {
    return { status: "gap", cursor: next, missed: { from: since + 1, to: page.oldestSeq - 1 } };
  }
  return { status: "ok", cursor: next };
}
