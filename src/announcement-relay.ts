// Hardened non-custodial HTTP + WebSocket announcement bulletin board for nano-stealth.
// Stores ONLY public ephemeral announcements (never funds, keys, or destination addresses).

import { createHash, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { WebSocket, WebSocketServer } from "ws";
import { AnnouncementStore } from "./announcement-store.js";
import { validateAnnouncement } from "./stealth.js";
import {
  StealthError,
  type StoredAnnouncementRecord,
} from "./types.js";

export interface AnnouncementRelayOptions {
  /** Listening interface (defaults to loopback 127.0.0.1). */
  host?: string;
  /** Listening port (0 = ephemeral). */
  port?: number;
  /** Allow non-loopback bind/Host headers (defaults to false). */
  allowNonLoopback?: boolean;
  /** Optional explicit Origin allowlist (required for browser Origins when allowNonLoopback is true). */
  allowedOrigins?: readonly string[];
  /** Optional non-empty bearer token for POST, WS, and (by default) GET /announcements. */
  authToken?: string;
  /** Require authToken on GET /announcements when authToken is configured (default true). */
  requireAuthOnRead?: boolean;
  /** Allow passing authToken via WS ?token=... query param (defaults to !allowNonLoopback). */
  allowQueryToken?: boolean;
  /**
   * File that keeps announcements, sequence numbers, and the epoch across restarts. Without it
   * everything is lost when the process ends. It is locked while the relay runs, so a second relay on
   * the same machine is refused.
   */
  dataFile?: string;
  /** Max stored announcements; the oldest are dropped first (default 100_000, at most 500_000). */
  maxAnnouncements?: number;
  /** Max HTTP POST JSON body size in bytes (default 4 KiB). */
  maxBodyBytes?: number;
  /** Max concurrent WebSocket connections per client IP or IPv6 /64 (default 10). An IPv6 /48 gets 4 times this. */
  maxConnectionsPerIp?: number;
  /** Global max concurrent WebSocket connections (default 1000). */
  maxTotalConnections?: number;
  /** Max outbound buffered bytes per WebSocket client (default 256 KiB). */
  maxBufferedBytes?: number;
  /** Max POST requests per minute per client IP or IPv6 /64 (default 60). An IPv6 /48 gets 4 times this. */
  maxPostsPerMinPerIp?: number;
  /** Max new announcements per minute from all clients together (default 600). Rejected posts do not count. */
  maxPostsPerMinTotal?: number;
  /** Max GET /announcements requests per minute per client IP or IPv6 /64 (default 300). An IPv6 /48 gets 4 times this. */
  maxReadsPerMinPerIp?: number;
  /** Max tracked rate-limit buckets per map (LRU evicted, default 4096). */
  maxRateBuckets?: number;
  /** Heartbeat ping/pong interval in ms (default 30_000). */
  heartbeatIntervalMs?: number;
}

export interface AnnouncementRelayHandle {
  readonly url: string;
  readonly wsUrl: string;
  readonly host: string;
  readonly port: number;
  close(): Promise<void>;
}

const BODY_READ_TIMEOUT_MS = 5_000;

function assertPositiveInt(value: number, name: string): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new StealthError("INVALID_OPTION", `${name} must be a positive integer, got ${String(value)}`);
  }
  return value;
}

function isLoopbackHostname(hostname: string): boolean {
  const h = hostname.toLowerCase();
  return h === "127.0.0.1" || h === "localhost" || h === "::1" || h === "[::1]";
}

function expandIpv6Hextets(addr: string): string[] | null {
  const noZone = addr.split("%", 1)[0];
  if (!noZone.includes(":")) return null;

  const parts = noZone.split("::");
  if (parts.length > 2) return null;

  const expandSide = (side: string): string[] | null => {
    if (side === "") return [];
    const tokens = side.split(":");
    const out: string[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        // Embedded IPv4 dotted quad (allowed only as last token).
        if (i !== tokens.length - 1) return null;
        const octs = tok.split(".");
        if (octs.length !== 4 || !octs.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255)) {
          return null;
        }
        const hi = ((Number(octs[0]) << 8) | Number(octs[1])).toString(16);
        const lo = ((Number(octs[2]) << 8) | Number(octs[3])).toString(16);
        out.push(hi, lo);
      } else if (/^[0-9a-f]{1,4}$/.test(tok)) {
        out.push(tok.replace(/^0+/, "") || "0");
      } else {
        return null;
      }
    }
    return out;
  };

  const left = expandSide(parts[0]);
  if (!left) return null;
  if (parts.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = expandSide(parts[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array<string>(missing).fill("0"), ...right];
}

export function normalizeClientIp(remoteAddress: string | undefined, allowNonLoopback = false): string {
  const raw = (remoteAddress ?? "unknown").trim().toLowerCase().split("%", 1)[0];
  const unbracketed = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  if (unbracketed.startsWith("::ffff:")) return unbracketed.slice(7);
  if (unbracketed === "::1") return "127.0.0.1";
  const hextets = expandIpv6Hextets(unbracketed);
  if (hextets) {
    // Detect expanded IPv4-mapped IPv6 (::ffff:a.b.c.d) and ::1.
    if (hextets.slice(0, 7).every((h) => h === "0") && hextets[7] === "1") {
      return "127.0.0.1";
    }
    if (hextets.slice(0, 5).every((h) => h === "0") && hextets[5] === "ffff") {
      const a = parseInt(hextets[6], 16);
      const b = parseInt(hextets[7], 16);
      return `${a >> 8}.${a & 0xff}.${b >> 8}.${b & 0xff}`;
    }
    if (allowNonLoopback) {
      return `${hextets[0]}:${hextets[1]}:${hextets[2]}:${hextets[3]}::/64`;
    }
    return hextets.join(":");
  }
  return unbracketed;
}

function isValidLoopbackHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader || /[\s/?#@]/.test(hostHeader)) return false;
  try {
    const parsed = new URL(`http://${hostHeader}`);
    if (
      parsed.pathname !== "/" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.username !== "" ||
      parsed.password !== ""
    ) {
      return false;
    }
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

function isAllowedOrigin(
  origin: string | undefined,
  allowNonLoopback: boolean,
  allowedOrigins?: readonly string[]
): boolean {
  if (origin === undefined) return true;
  if (allowedOrigins !== undefined) {
    return allowedOrigins.includes(origin);
  }
  if (allowNonLoopback) return false;
  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a, "utf8").digest();
  const hb = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
}

function extractAuthToken(req: IncomingMessage, queryToken: string | null): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    return authHeader.slice(7);
  }
  return queryToken;
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  origin?: string
): void {
  if (res.headersSent || res.destroyed) return;
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  };
  if (origin) {
    headers["Access-Control-Allow-Origin"] = origin;
    headers["Vary"] = "Origin";
  }
  res.writeHead(status, headers);
  res.end(JSON.stringify(body));
}

function closeAfterResponse(
  req: IncomingMessage,
  res: ServerResponse,
  status: number,
  body: unknown,
  origin?: string
): void {
  req.pause();
  if (!res.headersSent && !res.destroyed) {
    res.setHeader("Connection", "close");
    sendJson(res, status, body, origin);
  }
  const timer = setTimeout(() => {
    req.socket?.destroy();
  }, 1000);
  timer.unref?.();
  const done = () => {
    clearTimeout(timer);
    req.destroy();
  };
  res.once("finish", done);
  res.once("close", done);
}

function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      req.off("data", onData);
      req.off("end", onEnd);
      req.off("error", onError);
      req.off("aborted", onAborted);
      req.off("close", onClose);
    };

    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    const timer = setTimeout(() => {
      req.pause();
      fail(new StealthError("REQUEST_TIMEOUT", "Request body read timed out"));
    }, BODY_READ_TIMEOUT_MS);
    timer.unref?.();

    const onData = (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        req.pause();
        fail(new StealthError("PAYLOAD_TOO_LARGE", `Request body exceeds ${maxBytes} bytes`));
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve(JSON.parse(text));
      } catch {
        reject(new StealthError("INVALID_JSON", "Request body must be valid JSON"));
      }
    };

    const onError = (err: Error) => fail(err);
    const onAborted = () => fail(new StealthError("REQUEST_ABORTED", "Client aborted request"));
    const onClose = () => {
      if (!settled) fail(new StealthError("REQUEST_ABORTED", "Connection closed before body finished"));
    };

    req.on("data", onData);
    req.on("end", onEnd);
    req.on("error", onError);
    req.on("aborted", onAborted);
    req.on("close", onClose);
  });
}

class LruRateLimiter {
  readonly #buckets = new Map<string, { tokens: number; lastRefillMs: number }>();
  readonly #maxPerMin: number;
  readonly #maxBuckets: number;

  constructor(maxPerMin: number, maxBuckets: number) {
    this.#maxPerMin = maxPerMin;
    this.#maxBuckets = maxBuckets;
  }

  allow(ip: string): boolean {
    const now = Date.now();
    let bucket = this.#buckets.get(ip);
    if (bucket) {
      // Refresh LRU insertion order in O(1).
      this.#buckets.delete(ip);
      const elapsedMin = Math.max(0, (now - bucket.lastRefillMs) / 60_000);
      bucket.lastRefillMs = now;
      bucket.tokens = Math.min(this.#maxPerMin, bucket.tokens + elapsedMin * this.#maxPerMin);
    } else {
      if (this.#buckets.size >= this.#maxBuckets) {
        const oldestKey = this.#buckets.keys().next().value;
        if (oldestKey !== undefined) this.#buckets.delete(oldestKey);
      }
      bucket = { tokens: this.#maxPerMin, lastRefillMs: now };
    }
    this.#buckets.set(ip, bucket);
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }
}

const SITE_FACTOR = 4;

/** The /48 containing a normalized /64, or null for other clients. One customer often gets a whole /48. */
function sitePrefix(ip: string): string | null {
  const m = /^((?:[0-9a-f]+:){3})[0-9a-f]+::\/64$/.exec(ip);
  return m ? `${m[1]}:/48` : null;
}

/** Rate limits per client and per IPv6 /48. */
export class ClientRateLimiter {
  readonly #perClient: LruRateLimiter;
  readonly #perSite: LruRateLimiter;

  constructor(maxPerMin: number, maxBuckets: number) {
    this.#perClient = new LruRateLimiter(maxPerMin, maxBuckets);
    this.#perSite = new LruRateLimiter(maxPerMin * SITE_FACTOR, maxBuckets);
  }

  allow(ip: string): boolean {
    const site = sitePrefix(ip);
    return this.#perClient.allow(ip) && (site === null || this.#perSite.allow(site));
  }
}

interface WsClientState {
  socket: WebSocket;
  ip: string;
  alive: boolean;
}

/**
 * Starts a hardened non-custodial announcement relay for publishing and scanning
 * `nano_stealth1...` ephemeral announcements over HTTP + WebSocket (`/ws`).
 */
export async function createAnnouncementRelay(
  options: AnnouncementRelayOptions = {}
): Promise<AnnouncementRelayHandle> {
  const rawHost = options.host ?? "127.0.0.1";
  const host =
    rawHost.startsWith("[") && rawHost.endsWith("]") ? rawHost.slice(1, -1) : rawHost;
  const port = options.port ?? 0;
  const allowNonLoopback = options.allowNonLoopback ?? false;
  const authToken = options.authToken;
  const requireAuthOnRead = options.requireAuthOnRead ?? authToken !== undefined;
  const allowQueryToken = options.allowQueryToken ?? !allowNonLoopback;

  if (authToken !== undefined && authToken.length === 0) {
    throw new StealthError("INVALID_OPTION", "authToken must not be empty");
  }
  if (!allowNonLoopback && !isLoopbackHostname(host)) {
    throw new StealthError(
      "NON_LOOPBACK_REFUSED",
      `Refusing to bind announcement relay to non-loopback host "${host}" without allowNonLoopback: true`
    );
  }
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new StealthError("INVALID_OPTION", `port must be an integer in [0, 65535], got ${String(port)}`);
  }

  const maxAnnouncements = assertPositiveInt(options.maxAnnouncements ?? 100_000, "maxAnnouncements");
  const maxBodyBytes = assertPositiveInt(options.maxBodyBytes ?? 4096, "maxBodyBytes");
  const maxConnectionsPerIp = assertPositiveInt(options.maxConnectionsPerIp ?? 10, "maxConnectionsPerIp");
  const maxTotalConnections = assertPositiveInt(options.maxTotalConnections ?? 1000, "maxTotalConnections");
  const maxBufferedBytes = assertPositiveInt(options.maxBufferedBytes ?? 256 * 1024, "maxBufferedBytes");
  const maxPostsPerMinPerIp = assertPositiveInt(options.maxPostsPerMinPerIp ?? 60, "maxPostsPerMinPerIp");
  const maxPostsPerMinTotal = assertPositiveInt(options.maxPostsPerMinTotal ?? 600, "maxPostsPerMinTotal");
  const maxReadsPerMinPerIp = assertPositiveInt(options.maxReadsPerMinPerIp ?? 300, "maxReadsPerMinPerIp");
  const maxRateBuckets = assertPositiveInt(options.maxRateBuckets ?? 4096, "maxRateBuckets");
  const heartbeatIntervalMs = assertPositiveInt(options.heartbeatIntervalMs ?? 30_000, "heartbeatIntervalMs");

  // Loaded completely before the port is bound, so clients never see a half-loaded log.
  const store =
    options.dataFile === undefined
      ? new AnnouncementStore(maxAnnouncements)
      : await AnnouncementStore.open(maxAnnouncements, options.dataFile);
  const connsByIp = new Map<string, number>();
  const postLimiter = new ClientRateLimiter(maxPostsPerMinPerIp, maxRateBuckets);
  const newAnnouncementBudget = new LruRateLimiter(maxPostsPerMinTotal, 1);
  const readLimiter = new ClientRateLimiter(maxReadsPerMinPerIp, maxRateBuckets);
  const wsClients = new Set<WsClientState>();

  function adjustConnections(ip: string, delta: 1 | -1): void {
    for (const key of [ip, sitePrefix(ip)]) {
      if (key === null) continue;
      const count = (connsByIp.get(key) ?? 0) + delta;
      if (count <= 0) connsByIp.delete(key);
      else connsByIp.set(key, count);
    }
  }

  function atConnectionLimit(ip: string): boolean {
    const site = sitePrefix(ip);
    return (
      (connsByIp.get(ip) ?? 0) >= maxConnectionsPerIp ||
      (site !== null && (connsByIp.get(site) ?? 0) >= maxConnectionsPerIp * SITE_FACTOR)
    );
  }

  function broadcastWs(record: StoredAnnouncementRecord): void {
    const payload = JSON.stringify({ type: "announcement", epoch: store.epoch, data: record });
    const payloadBytes = Buffer.byteLength(payload, "utf8");
    for (const client of wsClients) {
      if (client.socket.readyState !== WebSocket.OPEN) continue;
      if (client.socket.bufferedAmount + payloadBytes > maxBufferedBytes) {
        client.socket.terminate();
        continue;
      }
      client.socket.send(payload, (err) => {
        if (err) client.socket.terminate();
      });
    }
  }

  const server: Server = createServer(async (req, res) => {
    try {
      const rawUrl = req.url ?? "";
      const originHeader = typeof req.headers.origin === "string" ? req.headers.origin : undefined;

      if (!allowNonLoopback && !isValidLoopbackHostHeader(req.headers.host)) {
        sendJson(res, 403, { error: "Forbidden Host header" });
        return;
      }
      if (!isAllowedOrigin(originHeader, allowNonLoopback, options.allowedOrigins)) {
        sendJson(res, 403, { error: "Forbidden Origin header" });
        return;
      }
      const corsOrigin = originHeader;

      if (!rawUrl.startsWith("/") || rawUrl.startsWith("//") || rawUrl.length > 512) {
        sendJson(res, 400, { error: "Malformed request URL" }, corsOrigin);
        return;
      }
      let parsed: URL;
      try {
        parsed = new URL(rawUrl, "http://127.0.0.1");
      } catch {
        sendJson(res, 400, { error: "Malformed request URL" }, corsOrigin);
        return;
      }

      if (req.method === "OPTIONS") {
        const headers: Record<string, string> = {
          "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, Authorization",
          "Access-Control-Max-Age": "600",
        };
        if (corsOrigin) {
          headers["Access-Control-Allow-Origin"] = corsOrigin;
          headers["Vary"] = "Origin";
        }
        res.writeHead(204, headers);
        res.end();
        return;
      }

      const ip = normalizeClientIp(req.socket.remoteAddress, allowNonLoopback);

      if (req.method === "GET" && parsed.pathname === "/health") {
        // Always 200: a load balancer that stopped sending posts would block the write that clears this.
        sendJson(res, 200, {
          ok: store.healthy,
          count: store.count,
          epoch: store.epoch,
          oldestSeq: store.oldestSeq,
          nextSeq: store.nextSeq,
        }, corsOrigin);
        return;
      }

      if (req.method === "GET" && parsed.pathname === "/announcements") {
        if (authToken !== undefined && requireAuthOnRead) {
          const provided = extractAuthToken(req, null);
          if (!provided || !constantTimeStringEqual(provided, authToken)) {
            sendJson(res, 401, { error: "Unauthorized" }, corsOrigin);
            return;
          }
        }
        if (!readLimiter.allow(ip)) {
          sendJson(res, 429, { error: "Rate limit exceeded" }, corsOrigin);
          return;
        }
        const sinceValues = parsed.searchParams.getAll("since");
        const limitValues = parsed.searchParams.getAll("limit");
        if (sinceValues.length > 1 || limitValues.length > 1) {
          sendJson(res, 400, { error: "Duplicate query parameter" }, corsOrigin);
          return;
        }
        const sinceRaw = sinceValues[0] ?? "0";
        const limitRaw = limitValues[0] ?? "100";
        if (!/^\d+$/.test(sinceRaw) || !/^\d+$/.test(limitRaw)) {
          sendJson(res, 400, { error: "since and limit must be unsigned integers" }, corsOrigin);
          return;
        }
        const since = Number(sinceRaw);
        const limitNum = Number(limitRaw);
        if (!Number.isSafeInteger(since) || !Number.isSafeInteger(limitNum)) {
          sendJson(res, 400, { error: "since and limit must be safe integers" }, corsOrigin);
          return;
        }
        const limit = Math.min(500, Math.max(1, limitNum));
        const matches = store.list(since, limit);
        const nextSince = matches.length > 0 ? matches[matches.length - 1].seq : since;
        sendJson(
          res,
          200,
          {
            announcements: matches,
            nextSince,
            epoch: store.epoch,
            oldestSeq: store.oldestSeq,
            nextSeq: store.nextSeq,
          },
          corsOrigin
        );
        return;
      }

      if (req.method === "POST" && parsed.pathname === "/announcements") {
        if (authToken !== undefined) {
          const provided = extractAuthToken(req, null);
          if (!provided || !constantTimeStringEqual(provided, authToken)) {
            sendJson(res, 401, { error: "Unauthorized" }, corsOrigin);
            return;
          }
        }

        if (!postLimiter.allow(ip)) {
          sendJson(res, 429, { error: "Rate limit exceeded" }, corsOrigin);
          return;
        }

        const contentType = req.headers["content-type"] ?? "";
        const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
        if (mediaType !== "application/json") {
          sendJson(res, 415, { error: "Content-Type must be application/json" }, corsOrigin);
          return;
        }

        const contentLengthHeader = req.headers["content-length"];
        if (typeof contentLengthHeader === "string" && /^\d+$/.test(contentLengthHeader)) {
          if (Number(contentLengthHeader) > maxBodyBytes) {
            closeAfterResponse(
              req,
              res,
              413,
              { error: `Request body exceeds ${maxBodyBytes} bytes` },
              corsOrigin
            );
            return;
          }
        }

        let rawBody: unknown;
        try {
          rawBody = await readJsonBody(req, maxBodyBytes);
        } catch (err) {
          if (err instanceof StealthError && err.code === "PAYLOAD_TOO_LARGE") {
            closeAfterResponse(req, res, 413, { error: err.message }, corsOrigin);
            return;
          }
          if (err instanceof StealthError && err.code === "REQUEST_TIMEOUT") {
            closeAfterResponse(req, res, 408, { error: err.message }, corsOrigin);
            return;
          }
          sendJson(res, 400, { error: err instanceof Error ? err.message : "Invalid body" }, corsOrigin);
          return;
        }

        let validated;
        try {
          validated = validateAnnouncement(rawBody).parsed;
        } catch (err) {
          sendJson(
            res,
            400,
            { error: err instanceof Error ? err.message : "Invalid announcement" },
            corsOrigin
          );
          return;
        }

        if (store.has(validated)) {
          sendJson(res, 409, { error: "Duplicate announcement" }, corsOrigin);
          return;
        }
        // Shared by everyone, so only announcements that will be stored may use it up.
        if (!newAnnouncementBudget.allow("*")) {
          sendJson(res, 429, { error: "Relay is busy, try again later" }, corsOrigin);
          return;
        }
        let record: StoredAnnouncementRecord | null;
        try {
          record = store.add(validated);
        } catch (err) {
          console.error(`Storing an announcement failed: ${err instanceof Error ? err.message : String(err)}`);
          sendJson(res, 500, { error: "Storage failure" }, corsOrigin);
          return;
        }
        if (!record) {
          sendJson(res, 409, { error: "Duplicate announcement" }, corsOrigin);
          return;
        }

        broadcastWs(record);
        sendJson(res, 201, { announcement: record }, corsOrigin);
        return;
      }

      sendJson(res, 404, { error: "Not found" }, corsOrigin);
    } catch {
      if (!res.headersSent && !res.destroyed) {
        sendJson(res, 500, { error: "Internal server error" });
      } else {
        res.destroy();
      }
    }
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = 15_000;

  const wss = new WebSocketServer({
    server,
    path: "/ws",
    maxPayload: 1024,
    verifyClient: (
      info: { req: IncomingMessage; origin: string; secure: boolean },
      cb: (result: boolean, code?: number, message?: string) => void
    ) => {
      const req = info.req;
      if (!allowNonLoopback && !isValidLoopbackHostHeader(req.headers.host)) {
        cb(false, 403, "Forbidden Host header");
        return;
      }
      if (!isAllowedOrigin(req.headers.origin, allowNonLoopback, options.allowedOrigins)) {
        cb(false, 403, "Forbidden Origin header");
        return;
      }
      const rawUrl = req.url ?? "";
      if (!rawUrl.startsWith("/") || rawUrl.startsWith("//") || rawUrl.length > 512) {
        cb(false, 400, "Invalid WebSocket URL");
        return;
      }
      let parsed: URL;
      try {
        parsed = new URL(rawUrl, "http://127.0.0.1");
      } catch {
        cb(false, 400, "Invalid WebSocket URL");
        return;
      }
      if (authToken !== undefined) {
        const tokens = parsed.searchParams.getAll("token");
        if (tokens.length > 1) {
          cb(false, 400, "Duplicate token parameter");
          return;
        }
        const queryToken = allowQueryToken ? (tokens[0] ?? null) : null;
        const provided = extractAuthToken(req, queryToken);
        if (!provided || !constantTimeStringEqual(provided, authToken)) {
          cb(false, 401, "Unauthorized");
          return;
        }
      }
      if (wsClients.size >= maxTotalConnections) {
        cb(false, 503, "Server connection limit reached");
        return;
      }
      const ip = normalizeClientIp(req.socket.remoteAddress, allowNonLoopback);
      if (atConnectionLimit(ip)) {
        cb(false, 429, "Too many connections from IP");
        return;
      }
      cb(true);
    },
  });

  // ws re-emits HTTP server errors here; without a listener they would crash the process.
  let listening = false;
  wss.on("error", (err) => {
    if (listening) console.error(`Announcement relay server error: ${err.message}`);
  });

  const heartbeatTimer = setInterval(() => {
    for (const client of wsClients) {
      if (!client.alive) {
        client.socket.terminate();
        continue;
      }
      client.alive = false;
      if (client.socket.readyState === WebSocket.OPEN) {
        client.socket.ping();
      }
    }
  }, heartbeatIntervalMs);
  heartbeatTimer.unref?.();

  wss.on("connection", (socket: WebSocket, req: IncomingMessage) => {
    if (wsClients.size >= maxTotalConnections) {
      socket.close(1013, "Server connection limit reached");
      return;
    }
    const ip = normalizeClientIp(req.socket.remoteAddress, allowNonLoopback);
    if (atConnectionLimit(ip)) {
      socket.close(1008, "Too many connections from IP");
      return;
    }

    const client: WsClientState = { socket, ip, alive: true };
    wsClients.add(client);
    adjustConnections(ip, 1);

    socket.on("pong", () => {
      client.alive = true;
    });
    socket.on("message", () => {
      socket.close(1003, "Announcement stream is read-only");
    });

    let cleaned = false;
    const cleanup = () => {
      if (cleaned) return;
      cleaned = true;
      wsClients.delete(client);
      adjustConnections(ip, -1);
    };
    socket.on("close", cleanup);
    socket.on("error", cleanup);
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      clearInterval(heartbeatTimer);
      wss.close();
      store.close().then(() => reject(err), () => reject(err));
    };
    server.once("error", onError);
    server.listen(port, host, () => {
      server.off("error", onError);
      listening = true;
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const formattedHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const url = `http://${formattedHost}:${actualPort}`;
  const wsUrl = `ws://${formattedHost}:${actualPort}/ws`;

  return {
    url,
    wsUrl,
    host,
    port: actualPort,
    async close() {
      clearInterval(heartbeatTimer);
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
      server.closeAllConnections?.();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await store.close();
    },
  };
}
