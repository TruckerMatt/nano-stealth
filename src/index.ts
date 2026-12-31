// Public API for nano-stealth (NANO-STEALTH-ED25519-BLAKE2B-v1).

export {
  STEALTH_HRP,
  STEALTH_SPEC,
  STEALTH_VERSION,
  StealthError,
  StealthSecretValue,
  type DecodedMetaAddress,
  type DerivedStealthPayment,
  type EncryptedStealthMemo,
  type HexString,
  type OneTimeSpendKey,
  type PreparedNanoStateBlock,
  type ScannedStealthMatch,
  type SignedNanoStateBlock,
  type StealthAnnouncement,
  type StealthSpec,
  type StealthWallet,
  type StoredAnnouncementRecord,
  type UnsignedNanoStateBlock,
  type WatchOnlyStealthKey,
} from "./types.js";

export { decodeBech32m, encodeBech32m } from "./bech32m.js";

export {
  decodeMetaAddress,
  deriveOneTimeSpendKey,
  deriveStealthPayment,
  encodeMetaAddress,
  generateStealthWallet,
  scanStealthAnnouncement,
  signStealthHash,
  toWatchOnlyKey,
  validateAnnouncement,
  validateEncryptedMemoShape,
} from "./stealth.js";

export {
  createStealthReceiveBlock,
  createStealthSweepBlock,
  prepareNanoStateBlock,
  signStealthStateBlock,
  verifySignedNanoStateBlock,
  type PrepareNanoStateBlockInput,
} from "./nano-block.js";

export {
  createAnnouncementRelay,
  type AnnouncementRelayHandle,
  type AnnouncementRelayOptions,
} from "./announcement-relay.js";

export {
  checkAnnouncementPage,
  type AnnouncementCursor,
  type AnnouncementPage,
  type AnnouncementPageResult,
} from "./sync.js";

export {
  exportPaymentBackup,
  importPaymentBackup,
  type StealthPaymentRecord,
} from "./backup.js";

export {
  BASE,
  CURVE_ORDER,
  FIELD_PRIME,
  IDENTITY,
  decodePointStrict,
  deriveMemoKey,
  deriveStealthTweak,
  deriveViewTag,
  encodePoint,
  encodePointHex,
  hexToScalar,
  leBytesToScalar,
  modL,
  randomScalar,
  scalarMul,
  scalarMulBase,
  scalarToHex,
  scalarToLeBytes,
  verifyNanoSignature,
} from "./math.js";

export {
  blake2b,
  bytesToHex,
  computeStateBlockHash,
  hexToBytes,
  nanoAddressToPublicKey,
  publicKeyToNanoAddress,
} from "./blake2b.js";
