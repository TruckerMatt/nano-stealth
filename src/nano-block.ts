// Nano state block preparation, stealth signing, receive/sweep helpers, and verification.

import {
  bytesToHex,
  computeStateBlockHash,
  hexToBytes,
  nanoAddressToPublicKey,
  publicKeyToNanoAddress,
} from "./blake2b.js";
import { verifyNanoSignature } from "./math.js";
import { signStealthHash } from "./stealth.js";
import {
  StealthError,
  type OneTimeSpendKey,
  type PreparedNanoStateBlock,
  type SignedNanoStateBlock,
  type UnsignedNanoStateBlock,
} from "./types.js";

const HEX64_RE = /^[0-9a-fA-F]{64}$/;
const HEX16_RE = /^[0-9a-fA-F]{16}$/;
const UINT_RE = /^(?:0|[1-9]\d{0,38})$/;
const UINT128_MAX = (1n << 128n) - 1n;
const ZERO_HASH = "0".repeat(64);

export interface PrepareNanoStateBlockInput {
  account: string;
  previous: string;
  representative: string;
  /** Balance in raw (canonical unsigned decimal integer string, no leading zeros). */
  balance: string;
  /** Either a 64-char hex link or a destination `nano_...` address. */
  link: string;
  /** Optional 16-char PoW work nonce. */
  work?: string;
}

/** Validates and hashes a Nano state block into a PreparedNanoStateBlock. */
export function prepareNanoStateBlock(
  input: PrepareNanoStateBlockInput
): PreparedNanoStateBlock {
  const accountPk = nanoAddressToPublicKey(input.account);
  if (!accountPk) {
    throw new StealthError("INVALID_ACCOUNT", `Invalid Nano account address: ${input.account}`);
  }
  const repPk = nanoAddressToPublicKey(input.representative);
  if (!repPk) {
    throw new StealthError(
      "INVALID_REPRESENTATIVE",
      `Invalid Nano representative address: ${input.representative}`
    );
  }
  if (typeof input.previous !== "string" || !HEX64_RE.test(input.previous)) {
    throw new StealthError("INVALID_PREVIOUS", "previous must be a 64-character hex string");
  }
  if (typeof input.balance !== "string" || !UINT_RE.test(input.balance)) {
    throw new StealthError("INVALID_BALANCE", "balance must be a canonical unsigned integer string");
  }
  const bal = BigInt(input.balance);
  if (bal < 0n || bal > UINT128_MAX) {
    throw new StealthError("INVALID_BALANCE", "balance exceeds uint128 maximum");
  }

  let linkHex: string;
  if (typeof input.link !== "string") {
    throw new StealthError("INVALID_LINK", "link must be a string");
  }
  if (HEX64_RE.test(input.link)) {
    linkHex = input.link.toUpperCase();
  } else {
    const destPk = nanoAddressToPublicKey(input.link);
    if (!destPk) {
      throw new StealthError(
        "INVALID_LINK",
        `link must be a 64-char hex string or valid Nano address, got ${input.link}`
      );
    }
    linkHex = bytesToHex(destPk, true);
  }

  if (input.work !== undefined && (typeof input.work !== "string" || !HEX16_RE.test(input.work))) {
    throw new StealthError("INVALID_WORK", "work must be a 16-character hex string");
  }

  const block: UnsignedNanoStateBlock = {
    type: "state",
    account: input.account,
    previous: input.previous.toUpperCase(),
    representative: input.representative,
    balance: input.balance,
    link: linkHex,
  };

  const hash = computeStateBlockHash(block);
  if (!hash) {
    throw new StealthError("BLOCK_HASH_FAILED", "Failed to compute canonical Nano state block hash");
  }

  return {
    block,
    hash,
    message: hexToBytes(hash),
    ...(input.work !== undefined ? { work: input.work.toUpperCase() } : {}),
  };
}

/**
 * Signs a PreparedNanoStateBlock using a derived OneTimeSpendKey, verifying
 * account/hash/message consistency before returning a standard L1 Nano state block.
 */
export function signStealthStateBlock(
  prepared: PreparedNanoStateBlock,
  oneTimeKey: OneTimeSpendKey
): SignedNanoStateBlock {
  if (!prepared?.block || prepared.block.type !== "state") {
    throw new StealthError("INVALID_BLOCK_TYPE", 'Prepared block must have type "state"');
  }
  if (prepared.block.account !== oneTimeKey.oneTimeAddress) {
    throw new StealthError(
      "ACCOUNT_MISMATCH",
      "Prepared block account does not match derived one-time stealth address"
    );
  }
  const computedHash = computeStateBlockHash(prepared.block);
  if (!computedHash) {
    throw new StealthError("BLOCK_HASH_FAILED", "Failed to recompute canonical state block hash");
  }
  if (typeof prepared.hash !== "string" || prepared.hash.toUpperCase() !== computedHash) {
    throw new StealthError("BLOCK_HASH_MISMATCH", "prepared.hash does not match recomputed block hash");
  }
  if (
    !(prepared.message instanceof Uint8Array) ||
    prepared.message.length !== 32 ||
    bytesToHex(prepared.message, true) !== computedHash
  ) {
    throw new StealthError(
      "BLOCK_MESSAGE_MISMATCH",
      "prepared.message does not match recomputed block hash"
    );
  }
  if (prepared.work !== undefined && (typeof prepared.work !== "string" || !HEX16_RE.test(prepared.work))) {
    throw new StealthError("INVALID_WORK", "work must be a 16-character hex string");
  }

  const signature = signStealthHash(prepared.message, oneTimeKey);
  const linkNormalized = HEX64_RE.test(prepared.block.link)
    ? prepared.block.link.toUpperCase()
    : bytesToHex(nanoAddressToPublicKey(prepared.block.link)!, true);

  return {
    type: "state",
    account: prepared.block.account,
    previous: prepared.block.previous.toUpperCase(),
    representative: prepared.block.representative,
    balance: prepared.block.balance,
    link: linkNormalized,
    hash: computedHash,
    signature,
    ...(prepared.work !== undefined ? { work: prepared.work.toUpperCase() } : {}),
  };
}

/**
 * Returns the balance held at `previous`, taken from the frontier block itself. Its hash must equal
 * `previous`, so a stale or false balance reported by a node cannot turn into a wrong amount.
 */
function verifiedBalance(params: {
  account: string;
  previous: string;
  previousBlock: PrepareNanoStateBlockInput | undefined;
  currentBalanceRaw: string | undefined;
}): bigint {
  if (!params.previousBlock) {
    throw new StealthError(
      "PREVIOUS_BLOCK_REQUIRED",
      "previousBlock (the account's frontier state block) is required to verify the current balance"
    );
  }
  const prev = prepareNanoStateBlock({ ...params.previousBlock });
  if (prev.hash !== params.previous.toUpperCase()) {
    throw new StealthError("PREVIOUS_BLOCK_MISMATCH", "previousBlock does not hash to previous");
  }
  if (publicKeyToNanoAddress(nanoAddressToPublicKey(prev.block.account)!) !== params.account) {
    throw new StealthError("PREVIOUS_BLOCK_MISMATCH", "previousBlock belongs to a different account");
  }
  if (params.currentBalanceRaw !== undefined && params.currentBalanceRaw !== prev.block.balance) {
    throw new StealthError("INVALID_BALANCE", "currentBalanceRaw does not match the balance in previousBlock");
  }
  return BigInt(prev.block.balance);
}

/**
 * Convenience helper to build & sign a Nano state `receive` / `open` block for a stealth address.
 *
 * On an opened account `previousBlock` is required. A receive built on a balance that is too low is a
 * valid SEND of the difference to the source block hash, which nobody can spend.
 * `amountRaw` must be the exact amount of the source block; the network rejects any other value.
 */
export function createStealthReceiveBlock(params: {
  oneTimeKey: OneTimeSpendKey;
  /** Previous frontier hash (omit or pass 64 zeros for an `open` block). */
  previous?: string;
  representative: string;
  /** The account's frontier state block. Required when `previous` is non-zero; must hash to it. */
  previousBlock?: PrepareNanoStateBlockInput;
  /** Current balance in raw. Optional cross-check against previousBlock ("0" for open). */
  currentBalanceRaw?: string;
  /** Incoming receivable amount in raw. */
  amountRaw: string;
  /** Confirmed send block hash being received. */
  sourceBlockHash: string;
  work?: string;
}): SignedNanoStateBlock {
  const previous = params.previous ?? ZERO_HASH;
  if (typeof previous !== "string" || !HEX64_RE.test(previous)) {
    throw new StealthError("INVALID_PREVIOUS", "previous must be a 64-character hex string");
  }
  if (typeof params.sourceBlockHash !== "string" || !HEX64_RE.test(params.sourceBlockHash)) {
    throw new StealthError("INVALID_LINK", "sourceBlockHash must be a 64-character hex send block hash");
  }
  if (params.sourceBlockHash === ZERO_HASH) {
    throw new StealthError("INVALID_LINK", "sourceBlockHash must not be all zeros");
  }
  const { currentBalanceRaw, previousBlock } = params;
  if (
    currentBalanceRaw !== undefined &&
    (typeof currentBalanceRaw !== "string" || !UINT_RE.test(currentBalanceRaw))
  ) {
    throw new StealthError("INVALID_BALANCE", "currentBalanceRaw must be a canonical integer string");
  }
  let current = 0n;
  if (previous === ZERO_HASH) {
    if ((currentBalanceRaw ?? "0") !== "0") {
      throw new StealthError("INVALID_BALANCE", "Opening block (zero previous) must have currentBalanceRaw of 0");
    }
    if (previousBlock !== undefined) {
      throw new StealthError("PREVIOUS_BLOCK_MISMATCH", "An opening block has no previousBlock");
    }
  } else {
    current = verifiedBalance({
      account: params.oneTimeKey.oneTimeAddress,
      previous,
      previousBlock,
      currentBalanceRaw,
    });
  }
  if (typeof params.amountRaw !== "string" || !UINT_RE.test(params.amountRaw)) {
    throw new StealthError("INVALID_AMOUNT", "amountRaw must be a canonical integer string");
  }
  const amount = BigInt(params.amountRaw);
  if (amount <= 0n) {
    throw new StealthError("INVALID_AMOUNT", "amountRaw must be greater than zero");
  }
  const newBalance = current + amount;
  if (newBalance > UINT128_MAX) {
    throw new StealthError("INVALID_BALANCE", "Resulting balance exceeds uint128 maximum");
  }
  const prepared = prepareNanoStateBlock({
    account: params.oneTimeKey.oneTimeAddress,
    previous,
    representative: params.representative,
    balance: newBalance.toString(10),
    link: params.sourceBlockHash,
    work: params.work,
  });
  return signStealthStateBlock(prepared, params.oneTimeKey);
}

/**
 * Convenience helper to build & sign a Nano state `send` block sweeping a stealth balance to `destination`.
 * Without `amountRaw` it sends the entire balance. With it, `previousBlock` is required, because
 * understating the balance would send more than `amountRaw`.
 */
export function createStealthSweepBlock(params: {
  oneTimeKey: OneTimeSpendKey;
  previous: string;
  representative: string;
  currentBalanceRaw: string;
  /** The account's frontier state block; must hash to `previous`. Required with `amountRaw`. */
  previousBlock?: PrepareNanoStateBlockInput;
  /** Amount to send in raw (defaults to the entire balance). */
  amountRaw?: string;
  /** Checksummed `nano_` or `xrb_` address. Raw hex keys and the burn address are refused. */
  destination: string;
  work?: string;
}): SignedNanoStateBlock {
  if (typeof params.previous !== "string" || !HEX64_RE.test(params.previous) || params.previous === ZERO_HASH) {
    throw new StealthError("INVALID_PREVIOUS", "Sweep block requires a non-zero previous frontier hash");
  }
  const destinationKey =
    typeof params.destination === "string" ? nanoAddressToPublicKey(params.destination) : null;
  if (!destinationKey) {
    throw new StealthError("INVALID_DESTINATION", "destination must be a valid nano_ or xrb_ address");
  }
  if (destinationKey.every((b) => b === 0)) {
    throw new StealthError("INVALID_DESTINATION", "destination is the burn address: funds sent there are lost");
  }
  if (typeof params.currentBalanceRaw !== "string" || !UINT_RE.test(params.currentBalanceRaw)) {
    throw new StealthError("INVALID_BALANCE", "currentBalanceRaw must be a canonical integer string");
  }
  const current = BigInt(params.currentBalanceRaw);
  if (current > UINT128_MAX) {
    throw new StealthError("INVALID_BALANCE", "currentBalanceRaw exceeds uint128 maximum");
  }
  if (params.amountRaw !== undefined || params.previousBlock !== undefined) {
    verifiedBalance({
      account: params.oneTimeKey.oneTimeAddress,
      previous: params.previous,
      previousBlock: params.previousBlock,
      currentBalanceRaw: params.currentBalanceRaw,
    });
  }
  const amountStr = params.amountRaw ?? params.currentBalanceRaw;
  if (typeof amountStr !== "string" || !UINT_RE.test(amountStr)) {
    throw new StealthError("INVALID_AMOUNT", "amountRaw must be a canonical integer string");
  }
  const amount = BigInt(amountStr);
  if (amount <= 0n || amount > current) {
    throw new StealthError("INVALID_AMOUNT", "amountRaw must be in (0, currentBalanceRaw]");
  }
  const newBalance = current - amount;
  const prepared = prepareNanoStateBlock({
    account: params.oneTimeKey.oneTimeAddress,
    previous: params.previous,
    representative: params.representative,
    balance: newBalance.toString(10),
    link: params.destination,
    work: params.work,
  });
  return signStealthStateBlock(prepared, params.oneTimeKey);
}

/** Recomputes canonical state block hash and verifies its Ed25519-BLAKE2b-512 signature. */
export function verifySignedNanoStateBlock(block: SignedNanoStateBlock): boolean {
  try {
    if (!block || typeof block !== "object" || block.type !== "state") return false;
    const accountPk = nanoAddressToPublicKey(block.account);
    if (!accountPk) return false;
    if (block.work !== undefined && (typeof block.work !== "string" || !HEX16_RE.test(block.work))) {
      return false;
    }
    const computedHash = computeStateBlockHash(block);
    if (!computedHash) return false;
    if (typeof block.hash !== "string" || block.hash.toUpperCase() !== computedHash) return false;
    return verifyNanoSignature(
      bytesToHex(accountPk, false),
      block.signature,
      hexToBytes(computedHash)
    );
  } catch {
    return false;
  }
}
