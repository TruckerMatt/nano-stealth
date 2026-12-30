// CLI for nano-stealth: demo, keygen, derive, verify, relay.

import { readFileSync, statSync } from "node:fs";
import { createAnnouncementRelay } from "./announcement-relay.js";
import {
  createStealthReceiveBlock,
  createStealthSweepBlock,
  verifySignedNanoStateBlock,
} from "./nano-block.js";
import {
  deriveOneTimeSpendKey,
  deriveStealthPayment,
  generateStealthWallet,
  scanStealthAnnouncement,
  toWatchOnlyKey,
} from "./stealth.js";
import type { SignedNanoStateBlock } from "./types.js";

const VERSION = "0.2.0";
const MAX_BLOCK_FILE_BYTES = 64 * 1024;

interface ParsedFlags {
  values: Map<string, string>;
  bools: Set<string>;
}

function parseFlags(
  args: string[],
  valueFlags: readonly string[],
  boolFlags: readonly string[] = []
): ParsedFlags {
  const valSet = new Set(valueFlags);
  const boolSet = new Set(boolFlags);
  const values = new Map<string, string>();
  const bools = new Set<string>();

  for (let i = 1; i < args.length; i++) {
    const arg = args[i];
    if (boolSet.has(arg)) {
      bools.add(arg);
      continue;
    }
    const eqIdx = arg.indexOf("=");
    const flagName = eqIdx === -1 ? arg : arg.slice(0, eqIdx);
    if (!valSet.has(flagName)) {
      throw new Error(`Unknown flag: ${arg}. Run with --help for usage.`);
    }
    if (values.has(flagName)) {
      throw new Error(`Duplicate flag: ${flagName}`);
    }
    if (eqIdx !== -1) {
      const val = arg.slice(eqIdx + 1);
      if (val.length === 0) throw new Error(`Flag ${flagName} requires a non-empty value`);
      values.set(flagName, val);
    } else {
      if (i + 1 >= args.length || args[i + 1].startsWith("--")) {
        throw new Error(`Flag ${flagName} requires a value`);
      }
      values.set(flagName, args[++i]);
    }
  }
  return { values, bools };
}

function parseIntValue(flags: ParsedFlags, name: string, fallback: number): number {
  const raw = flags.values.get(name);
  if (raw === undefined) return fallback;
  if (!/^\d+$/.test(raw)) {
    throw new Error(`Invalid unsigned integer for ${name}: ${raw}`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n)) {
    throw new Error(`Integer out of range for ${name}: ${raw}`);
  }
  return n;
}

function printHelp(): void {
  console.log(`nano-stealth v${VERSION} — Non-custodial Stealth Payment Codes (nano_stealth1...) for Nano (XNO)

Usage:
  nano-stealth <command> [options]

Commands:
  demo
      Run an end-to-end stealth demo (keygen -> derive -> watch-only scan -> open + sweep blocks).
  keygen
      Generate a demo stealth meta-address (public output only; secrets omitted from stdout).
  derive --meta <nano_stealth1...> [--index 0] [--memo "text"]
      Derive a fresh unlinkable one-time nano_... address and public announcement.
      (Note: --memo passed on the command line may be visible in OS process listings.)
  verify --block <file.json>
      Verify a signed Nano state block JSON file (max 64 KiB).
  relay [--host 127.0.0.1] [--port 8788] [--allow-non-loopback] [--allowed-origins a,b]
        [--data-file announcements.jsonl] [--max-announcements 100000 (max 500000)]
      Start a hardened non-custodial HTTP + WebSocket announcement bulletin board.
      Without --data-file all announcements are lost when the relay stops.
      Set NANO_STEALTH_AUTH_TOKEN env var to require bearer authentication.

Options:
  -v, --version    Show version
  -h, --help       Show help`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args[0] === "-h" || args[0] === "--help") {
    printHelp();
    return;
  }
  if (args[0] === "-v" || args[0] === "--version") {
    console.log(VERSION);
    return;
  }

  const cmd = args[0];
  if (cmd === "demo") {
    parseFlags(args, []);
    const wallet = generateStealthWallet();
    const watchKey = toWatchOnlyKey(wallet);
    try {
      const payment = deriveStealthPayment({
        metaAddress: wallet.metaAddress,
        outputIndex: 0,
        memo: "stealth-coffee-tip",
      });
      const match = scanStealthAnnouncement({
        watchKey,
        announcement: payment.announcement,
      });
      if (!match || match.oneTimeAddress !== payment.oneTimeAddress) {
        throw new Error("Watch-only scan failed to match derived stealth payment");
      }

      const spendKey = deriveOneTimeSpendKey({ wallet, announcement: payment.announcement });
      try {
        const rep = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
        const openBlock = createStealthReceiveBlock({
          oneTimeKey: spendKey,
          representative: rep,
          amountRaw: "1000000000000000000000000000000",
          sourceBlockHash: "A".repeat(64),
        });
        const sweepBlock = createStealthSweepBlock({
          oneTimeKey: spendKey,
          previous: openBlock.hash,
          representative: rep,
          currentBalanceRaw: openBlock.balance,
          destination: rep,
        });
        const openValid = verifySignedNanoStateBlock(openBlock);
        const sweepValid = verifySignedNanoStateBlock(sweepBlock);
        console.log(
          JSON.stringify(
            {
              spec: wallet.spec,
              metaAddress: wallet.metaAddress,
              oneTimeAddress: payment.oneTimeAddress,
              viewTag: payment.announcement.viewTag,
              decryptedMemo: match.memo,
              openBlockVerified: openValid,
              sweepBlockVerified: sweepValid,
            },
            null,
            2
          )
        );
        if (!openValid || !sweepValid) process.exitCode = 1;
      } finally {
        spendKey.zeroize();
      }
    } finally {
      watchKey.zeroize();
      wallet.zeroize();
    }
    return;
  }

  if (cmd === "keygen") {
    parseFlags(args, []);
    const wallet = generateStealthWallet();
    try {
      console.log(
        JSON.stringify(
          {
            warning:
              "Demo summary only: secret scan/spend keys are intentionally omitted from stdout. Use the library API with encrypted storage for real wallets.",
            spec: wallet.spec,
            metaAddress: wallet.metaAddress,
            scanPublicKey: wallet.scanPublicKey,
            spendPublicKey: wallet.spendPublicKey,
          },
          null,
          2
        )
      );
    } finally {
      wallet.zeroize();
    }
    return;
  }

  if (cmd === "derive") {
    const flags = parseFlags(args, ["--meta", "--index", "--memo"]);
    const metaAddress = flags.values.get("--meta");
    if (!metaAddress) throw new Error("derive requires --meta <nano_stealth1...>");
    const outputIndex = parseIntValue(flags, "--index", 0);
    const memo = flags.values.get("--memo");
    const derived = deriveStealthPayment({ metaAddress, outputIndex, memo });
    console.log(JSON.stringify(derived, null, 2));
    return;
  }

  if (cmd === "verify") {
    const flags = parseFlags(args, ["--block"]);
    const blockPath = flags.values.get("--block");
    if (!blockPath) throw new Error("verify requires --block <file.json>");
    const st = statSync(blockPath);
    if (!st.isFile() || st.size > MAX_BLOCK_FILE_BYTES) {
      throw new Error(`Block file must be a regular file <= ${MAX_BLOCK_FILE_BYTES} bytes`);
    }
    const parsed: unknown = JSON.parse(readFileSync(blockPath, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Block JSON must be an object");
    }
    const block = parsed as SignedNanoStateBlock;
    const valid = verifySignedNanoStateBlock(block);
    console.log(JSON.stringify({ valid, account: block.account, hash: block.hash }));
    if (!valid) process.exitCode = 1;
    return;
  }

  if (cmd === "relay") {
    const flags = parseFlags(args, [
      "--host",
      "--port",
      "--allowed-origins",
      "--data-file",
      "--max-announcements",
    ], ["--allow-non-loopback"]);
    const host = flags.values.get("--host") ?? "127.0.0.1";
    const port = parseIntValue(flags, "--port", 8788);
    if (port < 0 || port > 65535) {
      throw new Error(`Invalid port: ${port} (expected 0..65535)`);
    }
    const allowNonLoopback = flags.bools.has("--allow-non-loopback");
    const originsRaw = flags.values.get("--allowed-origins");
    const allowedOrigins = originsRaw
      ? originsRaw.split(",").map((s) => s.trim()).filter(Boolean)
      : undefined;
    const authToken = process.env.NANO_STEALTH_AUTH_TOKEN;
    const relay = await createAnnouncementRelay({
      host,
      port,
      allowNonLoopback,
      allowedOrigins,
      authToken,
      dataFile: flags.values.get("--data-file"),
      maxAnnouncements: parseIntValue(flags, "--max-announcements", 100_000),
    });
    if (!flags.values.has("--data-file")) {
      console.error("Warning: no --data-file given. Announcements are kept in memory and lost on exit.");
    }
    console.log(`nano-stealth announcement relay listening on ${relay.url} (ws: ${relay.wsUrl})`);
    let shuttingDown = false;
    const shutdown = async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      try {
        await relay.close();
      } catch (err) {
        console.error(`Shutdown error: ${err instanceof Error ? err.message : String(err)}`);
        process.exitCode = 1;
      }
      process.exit();
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  throw new Error(`Unknown command: ${cmd}. Run with --help for usage.`);
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
