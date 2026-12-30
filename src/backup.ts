// Payment backups. Keys alone cannot find stealth payments: the announcement is needed as well.

import { nanoAddressToPublicKey, publicKeyToNanoAddress } from "./blake2b.js";
import { decodeMetaAddress, validateAnnouncement } from "./stealth.js";
import { StealthError, type StealthAnnouncement } from "./types.js";

const BACKUP_FORMAT = "nano-stealth-payments";

/** What must be kept per payment. DerivedStealthPayment fits; receivers add the scanned announcement. */
export interface StealthPaymentRecord {
  readonly oneTimeAddress: string;
  readonly announcement: StealthAnnouncement;
}

function normalizeRecord(record: unknown): StealthPaymentRecord {
  const r = record as Partial<StealthPaymentRecord> | null;
  const key = typeof r?.oneTimeAddress === "string" ? nanoAddressToPublicKey(r.oneTimeAddress) : null;
  if (!key) throw new StealthError("INVALID_BACKUP", "Payment record has an invalid oneTimeAddress");
  return {
    oneTimeAddress: publicKeyToNanoAddress(key),
    announcement: validateAnnouncement(r!.announcement).parsed,
  };
}

/**
 * Serializes payments made to (sender) or received by (receiver) one payment code.
 * It contains no spending keys, but it links the payment code to its addresses: store it encrypted.
 */
export function exportPaymentBackup(params: {
  metaAddress: string;
  payments: readonly StealthPaymentRecord[];
}): string {
  return JSON.stringify({
    format: BACKUP_FORMAT,
    v: 1,
    metaAddress: decodeMetaAddress(params.metaAddress).metaAddress,
    payments: params.payments.map(normalizeRecord),
  });
}

/**
 * Parses and validates a payment backup. Receivers pass each announcement to
 * scanStealthAnnouncement() with `expectedAddress`; senders can publish the announcements again.
 */
export function importPaymentBackup(json: string): {
  metaAddress: string;
  payments: StealthPaymentRecord[];
} {
  let data: { format?: unknown; v?: unknown; metaAddress?: unknown; payments?: unknown } | null;
  try {
    data = JSON.parse(json);
  } catch {
    throw new StealthError("INVALID_BACKUP", "Payment backup is not valid JSON");
  }
  if (
    !data ||
    data.format !== BACKUP_FORMAT ||
    data.v !== 1 ||
    typeof data.metaAddress !== "string" ||
    !Array.isArray(data.payments)
  ) {
    throw new StealthError("INVALID_BACKUP", "Not a supported nano-stealth payment backup");
  }
  return {
    metaAddress: decodeMetaAddress(data.metaAddress).metaAddress,
    payments: data.payments.map(normalizeRecord),
  };
}
