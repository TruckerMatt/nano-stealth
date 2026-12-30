# nano-stealth

**Non-Custodial, L1-Compatible Reusable Stealth Payment Codes (`nano_stealth1...`) for Nano (XNO).**

Publish one static `nano_stealth1...` address on your site, tip jar, or invoice page. Every sender derives a **fresh, unlinkable one-time `nano_...` address** using Ed25519-BLAKE2b-512 ECDH—preventing bystanders from scraping your total balance or payment history.

- **100% Non-Custodial:** Zero mixing, zero pooling, zero custodians. (Chaumian eCash / mints are intentionally excluded.)
- **Zero L1 Protocol Changes:** Standard `nano_...` addresses and standard 64-byte Nano Ed25519-BLAKE2b-512 state block signatures.
- **Watch-Only Scanning + 1-Byte View Tags:** Give servers your `scanSecret` only to detect incoming payments and decrypt memos without spend authority.
- **AES-256-GCM Encrypted Memos:** Optional authenticated private memos up to 256 UTF-8 bytes bound to `(R_eph, S, B_spend, outputIndex)`.
- **Hardened Announcement Relay:** Minimal non-custodial HTTP + WebSocket bulletin board (`127.0.0.1` default, strict Host/Origin/auth/rate/size caps).

> [!WARNING]
> **Security Disclaimer:** This library has undergone two automated cryptographic and security review passes, but has **not** received a formal third-party cryptographic audit. Review carefully before using with high-value mainnet balances.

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
node dist/cli.js relay --port 8788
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
} from "nano-stealth";

// 1. Receiver creates wallet and publishes wallet.metaAddress (`nano_stealth1...`).
const wallet = generateStealthWallet();
const watchKey = toWatchOnlyKey(wallet); // safe for watch-only scanners

// 2. Sender derives a unique one-time nano_... address + public announcement.
const payment = deriveStealthPayment({
  metaAddress: wallet.metaAddress,
  memo: "invoice #42",
});
// -> Send XNO to payment.oneTimeAddress, publish payment.announcement.

// 3. Receiver scans announcements using watchKey (1-byte view tag fast reject).
const match = scanStealthAnnouncement({ watchKey, announcement: payment.announcement });
// -> match.oneTimeAddress === payment.oneTimeAddress, match.memo === "invoice #42"

// 4. Receiver derives one-time spend key and signs standard Nano L1 blocks.
const spendKey = deriveOneTimeSpendKey({ wallet, announcement: payment.announcement });
const openBlock = createStealthReceiveBlock({
  oneTimeKey: spendKey,
  representative: "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d",
  amountRaw: "1000000000000000000000000000000",
  sourceBlockHash: "<confirmed-send-block-hash>",
});
const sweepBlock = createStealthSweepBlock({
  oneTimeKey: spendKey,
  previous: openBlock.hash,
  representative: openBlock.representative,
  currentBalanceRaw: openBlock.balance,
  destination: "<your-cold-address>",
});
spendKey.zeroize();
```

## Specification

See [SPEC.md](./SPEC.md) for the full `NANO-STEALTH-ED25519-BLAKE2B-v1` specification and operational privacy advice.

## License

MIT © 2026 TruckerMatt
