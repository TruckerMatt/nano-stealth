# nano-stealth

**Non-Custodial, L1-Compatible Reusable Stealth Payment Codes (`nano_stealth1...`) for Nano (XNO).**

Publish one static `nano_stealth1...` address on your site, tip jar, or invoice page. Every sender derives a **fresh, unlinkable one-time `nano_...` address** using Ed25519-BLAKE2b-512 ECDH—preventing bystanders from scraping your total balance or payment history.

- **100% Non-Custodial:** Zero mixing, zero pooling, zero custodians. (Chaumian eCash / mints are intentionally excluded.)
- **Zero L1 Protocol Changes:** Standard `nano_...` addresses and standard 64-byte Nano Ed25519-BLAKE2b-512 state block signatures.
- **Watch-Only Scanning + 1-Byte View Tags:** Give servers your `scanSecret` only to detect incoming payments and decrypt memos without spend authority (see the one-time key warning below).
- **AES-256-GCM Encrypted Memos:** Optional authenticated private memos up to 256 UTF-8 bytes bound to `(R_eph, S, B_spend, outputIndex)`, padded so their length stays hidden.
- **Hardened Announcement Relay:** Minimal non-custodial HTTP + WebSocket bulletin board (`127.0.0.1` default, strict Host/Origin/auth/rate/size caps, optional durable storage).

> [!WARNING]
> **Security Disclaimer:** This library has undergone two automated cryptographic and security review passes, but has **not** received a formal third-party cryptographic audit. Review carefully before using with high-value mainnet balances.

## Back Up More Than the Seed

**A seed alone does not recover your funds.** Every payment goes to a fresh address that can only be found with that payment's announcement. If the announcement is lost, so is the money, even with the seed.

- **Receivers:** store every matched announcement together with its address (`exportPaymentBackup()`) as soon as it is found, next to the seed backup. Keep the relay cursor too.
- **Senders:** store the payment and publish its announcement **before** sending funds, and keep the record. It cannot be derived again, and you may be the only one who can still supply it.
- **Relays** are a delivery channel, not a backup. They drop their oldest announcements when full, and anyone allowed to post can speed that up. Without `--data-file` they forget everything on exit.

A backup holds no spending keys, but it links your payment code to its addresses, so encrypt it.

## Quick Start

```bash
npm install
npm run build
npm test
```

### CLI Examples

```bash
node dist/cli.js demo
node dist/cli.js keygen
node dist/cli.js derive --meta nano_stealth1... --memo "thanks!"
node dist/cli.js relay --port 8788 --data-file announcements.jsonl
```

### Library Usage

```ts
import {
  generateStealthWallet,
  toWatchOnlyKey,
  deriveStealthPayment,
  scanStealthAnnouncement,
  deriveOneTimeSpendKey,
  createStealthReceiveBlock,
  createStealthSweepBlock,
  exportPaymentBackup,
} from "nano-stealth";

// 1. Receiver creates wallet and publishes wallet.metaAddress (`nano_stealth1...`).
const wallet = generateStealthWallet();
const watchKey = toWatchOnlyKey(wallet); // safe for watch-only scanners

// 2. Sender derives a unique one-time nano_... address + public announcement.
const payment = deriveStealthPayment({
  metaAddress: wallet.metaAddress,
  memo: "invoice #42",
});
// -> Store it, publish payment.announcement, and only then send XNO to payment.oneTimeAddress.
const senderBackup = exportPaymentBackup({ metaAddress: wallet.metaAddress, payments: [payment] });

// 3. Receiver scans announcements using watchKey (1-byte view tag fast reject).
const match = scanStealthAnnouncement({ watchKey, announcement: payment.announcement });
// -> match.oneTimeAddress === payment.oneTimeAddress, match.memo === "invoice #42"
//    A match is NOT a payment: anyone can publish an announcement without sending anything.
//    Check that match.oneTimeAddress has a confirmed receivable of the expected amount.
//    match.memoError means the memo was altered (or the match is a coincidence): still check the address.
const receiverBackup = exportPaymentBackup({
  metaAddress: wallet.metaAddress,
  payments: [{ oneTimeAddress: match!.oneTimeAddress, announcement: payment.announcement }],
});

// 4. Receiver derives one-time spend key and signs standard Nano L1 blocks.
const spendKey = deriveOneTimeSpendKey({ wallet, announcement: payment.announcement });
const openBlock = createStealthReceiveBlock({
  oneTimeKey: spendKey,
  representative: "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d",
  amountRaw: "1000000000000000000000000000000",
  sourceBlockHash: "AB".repeat(32), // hash of the confirmed send block, amountRaw its exact amount
});
const sweepBlock = createStealthSweepBlock({
  oneTimeKey: spendKey,
  previous: openBlock.hash,
  representative: openBlock.representative,
  currentBalanceRaw: openBlock.balance,
  destination, // see "Privacy" before sweeping several payments to one address
});
spendKey.zeroize();
```

To receive again on an address that is already open, pass `previous` and `previousBlock` (the account's frontier block). The library takes the balance from that block after checking its hash. A receive built on too low a balance would be a valid send that destroys the difference. Partial sends (`amountRaw`) need `previousBlock` for the same reason.

### Reading a Relay

```ts
import {
  StealthError,
  checkAnnouncementPage,
  scanStealthAnnouncement,
  validateAnnouncement,
  type AnnouncementCursor,
} from "nano-stealth";

let cursor: AnnouncementCursor | null = null; // load the stored cursor for this relay
for (;;) {
  const res = await fetch(`${relayUrl}/announcements?since=${cursor?.since ?? 0}&limit=500`);
  const page = await res.json();
  const result = checkAnnouncementPage(cursor, page);
  cursor = result.cursor;
  if (result.status === "reset") continue; // the relay's log restarted: rescan from the beginning
  if (result.status === "gap") console.warn("Announcements were dropped unread", result.missed);
  for (const announcement of page.announcements) {
    try {
      validateAnnouncement(announcement);
    } catch (err) {
      if (!(err instanceof StealthError)) throw err;
      console.warn(`Skipping damaged announcement ${announcement.seq}: ${err.code}`);
      continue; // one bad record must not stop the scan for good
    }
    // Outside the try block: an error here is a problem with your key, not with the record.
    const match = scanStealthAnnouncement({ watchKey, announcement });
    if (match) await backUpMatch(match, announcement); // your code
  }
  // now store the cursor
  if (page.announcements.length === 0) break;
}
```

`GET /announcements` and `/health` return `epoch`, `oldestSeq`, and `nextSeq`; WebSocket events carry `epoch`. After a storage failure `/health` reports `ok: false` until a write succeeds. The HTTP status stays 200, so monitor the `ok` field. The check finds restarts and evictions of an honest relay. A dishonest relay can still withhold announcements, so publish to more than one or deliver them directly. The same payment can appear more than once, for example with an altered memo; prefer the copy without `memoError`.

Relay operators: the data file is locked while a relay runs, and a crash releases the lock. The lock works within one machine (on Linux, one network namespace), so do not share the file between machines or containers. A symlink to a missing file is refused. If another program moves or replaces the file, the running relay stops accepting announcements. If you restore an older copy of the file, replace the `epoch` value in its first line with 32 new random hex digits so clients rescan. Behind a reverse proxy all clients share one address and therefore one rate limit, so limit clients at the proxy.

## Never Share a One-Time Key

`OneTimeSpendKey.spendScalar` is as sensitive as the wallet's spend key. The one-time key is `spend key + t`, and `t` is known to everyone who holds the scan key and to the sender of that payment. **One leaked one-time key plus the scan key (or a cooperating sender) reveals the spend key and with it every payment.** This is inherent to this kind of stealth address. Do not export a one-time key to another wallet; send the funds there instead.

## Privacy

- Sweeping several payments into one address links them all, whatever the timing. Spend directly from the one-time accounts, or use separate destinations.
- Using the same unusual representative on all one-time accounts links them too. Pick a widely used one, or vary it.
- Posting an announcement at the moment of the payment links the two. The relay stores only the hour of publication, but anyone watching it live sees the exact time.

## Upgrading from 0.1.0

- `createStealthReceiveBlock()` requires `previousBlock` when `previous` is non-zero, and `createStealthSweepBlock()` requires it with `amountRaw`.
- `createStealthSweepBlock()` accepts only a checksummed `nano_` or `xrb_` destination, not raw hex, and refuses the burn address.
- `scanStealthAnnouncement()` returns a match with `memoError` where it used to return `null` for a memo that fails authentication.
- Memos are zero-padded to 256 bytes before encryption. The announcement format is unchanged, but 0.1.0 receivers see trailing NUL characters. A memo must not end with NUL.
- The relay keeps 100,000 announcements by default (was 10,000) and at most 500,000, rounds `createdAt` down to the hour, treats only exact copies as duplicates, and accepts at most 600 new announcements per minute in total (`maxPostsPerMinTotal`).
- Payment codes, one-time addresses, keys, and signatures are unchanged.

## Specification

See [SPEC.md](./SPEC.md) for the full `NANO-STEALTH-ED25519-BLAKE2B-v1` specification and operational privacy advice.

## License

MIT © 2026 TruckerMatt
