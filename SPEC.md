# `NANO-STEALTH-ED25519-BLAKE2B-v1` Specification

This document specifies **Reusable Stealth Payment Codes** (`nano_stealth1...`) for **Nano (XNO)**—conceptually equivalent to Bitcoin Silent Payments (BIP-352) / dual-key stealth addresses, adapted to Nano's **Ed25519 + BLAKE2b-512** cryptography.

## 1. Design Goals

- **100% Non-Custodial & L1-Compatible:** No mixing, no pooling, no custodians, and zero L1 protocol changes. Every payment settles to a standard `nano_...` address.
- **Unlinkable Receiving:** Publish one static `nano_stealth1...` code on a profile, invoice, or tip page; every sender derives a fresh, unlinkable one-time `nano_...` address.
- **Watch-Only Scanning:** Servers/indexers can hold `(s_scan, B_spend)` to detect payments and decrypt memos **without** being able to spend funds.
- **Fast Scanning:** 1-byte BLAKE2b view tag rejects ~99.6% of unrelated announcements before computing the tweak scalar multiplication.

> **Scope note:** Chaumian eCash / custodial mints are intentionally excluded from this spec and repository so the entire protocol remains strictly non-custodial.

## 2. Meta-Address Format (`nano_stealth1...`)

Encoded with **BIP-350 Bech32m** (`BECH32M_CONST = 0x2bc830a3`), lowercase HRP `"nano_stealth"`, separator `"1"`, and a 65-byte payload:

```text
version (1 byte = 0x01) || S (32 bytes compressed) || B_spend (32 bytes compressed)
```

Total encoded length: **123 characters**. Both `S` and `B_spend` must be canonical, non-identity, prime-order subgroup Ed25519 points.

## 3. Domain-Separated BLAKE2b Hashes

Let `CTX = utf8("NANO-STEALTH-ED25519-BLAKE2B-v1")`.

| Function | Definition | Output |
|---|---|---|
| `t` (tweak) | `LE_mod_L(BLAKE2b-512(CTX \|\| "tweak" \|\| Q \|\| R_eph \|\| S \|\| B_spend \|\| BE32(outputIndex)))` | Scalar in `[1, L-1]` |
| `viewTag` | `BLAKE2b-8(CTX \|\| "vtag" \|\| Q \|\| R_eph)` | 1 byte (2 lowercase hex chars) |
| `memoKey` | `BLAKE2b-256(CTX \|\| "memo" \|\| Q \|\| R_eph \|\| S \|\| B_spend \|\| BE32(outputIndex))` | 32-byte AES-256-GCM key |
| `nonceKey` | `BLAKE2b-256(CTX \|\| "nonce-key" \|\| x_ot \|\| Q \|\| R_eph \|\| BE32(outputIndex))` | 32-byte signing nonce seed |
| `sigChallenge` | **`LE_mod_L(BLAKE2b-512(R \|\| P_ot \|\| hash))` (NO prefix!)** | Scalar in `[0, L-1]` |

## 4. Protocol Flow

### 4.1 Sender Derivation
1. Decode `(S, B_spend)` from `nano_stealth1...`.
2. Sample random scalar $r \in [1, L-1]$; compute $R_{\text{eph}} = [r]B$ and $Q = [r]S$.
3. Compute `t = deriveStealthTweak(Q, R_eph, S, B_spend, outputIndex)` (resample if $t = 0$).
4. Compute one-time public key $P_{\text{ot}} = B_{\text{spend}} + [t]B$ (resample if identity or not torsion-free) and encode to `nano_...`.
5. Compute 1-byte `viewTag`. Optionally encrypt a UTF-8 memo ($\le 256$ bytes) with AES-256-GCM using `memoKey`, random 12-byte IV, and length-prefixed AAD `("v1", R_eph, S, B_spend, outputIndex)`.
6. Send XNO to `nano_...` and publish `{ v: 1, ephemeralPubKey, viewTag, outputIndex, encryptedMemo? }`.

### 4.2 Receiver / Watch-Only Scanning
1. Validate announcement point and fields strictly.
2. Compute $Q = [s_{\text{scan}}]R_{\text{eph}}$ and check `deriveViewTag(Q, R_eph) === viewTag`. Reject immediately on mismatch.
3. Recompute `t` and $P_{\text{ot}} = B_{\text{spend}} + [t]B$.
4. If `encryptedMemo` is present, verify & decrypt with AES-256-GCM; treat tag authentication failure as a 1/256 false-positive view tag collision and ignore.

### 4.3 Spending
1. Using the full wallet (`s_scan`, `s_spend`), recompute $Q$ and $t$, then derive $x_{\text{ot}} = (s_{\text{spend}} + t) \bmod L$.
2. Verify $[x_{\text{ot}}]B = P_{\text{ot}}$.
3. Sign standard Nano 32-byte state block hashes with deterministic Ed25519-BLAKE2b-512 (`sigChallenge` has **no** domain prefix so Nano nodes verify every block natively).

## 5. Operational Privacy Notes

- **Sweep timing:** Sweeping multiple one-time stealth addresses into the same destination account at the same instant links them together on-chain. Wait/stagger sweeps or spend directly from one-time accounts when privacy matters.
- **Announcement metadata:** Use Tor/VPN/proxy when posting or polling public announcement relays so IP addresses aren't correlated with payment timestamps.
- **Backups:** Back up both `s_scan` and `s_spend` (or the 32+ byte wallet seed). Anyone holding `s_scan` alone can only watch incoming payments, not spend them.
