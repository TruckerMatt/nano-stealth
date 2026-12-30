import { describe, expect, it } from "vitest";
import { normalizeClientIp } from "../src/announcement-relay.js";
import WebSocket from "ws";
import {
  StealthError,
  createAnnouncementRelay,
  deriveStealthPayment,
  generateStealthWallet,
  scanStealthAnnouncement,
  toWatchOnlyKey,
  type StoredAnnouncementRecord,
} from "../src/index.js";

function waitForOpen(ws: WebSocket): Promise<void> {
  return new Promise((resolve, reject) => {
    ws.once("open", () => resolve());
    ws.once("error", reject);
  });
}

function nextJson(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const onMsg = (data: WebSocket.RawData) => {
      cleanup();
      resolve(JSON.parse(data.toString("utf8")) as Record<string, unknown>);
    };
    const onErr = (err: Error) => {
      cleanup();
      reject(err);
    };
    const cleanup = () => {
      ws.off("message", onMsg);
      ws.off("error", onErr);
    };
    ws.on("message", onMsg);
    ws.on("error", onErr);
  });
}

describe("Non-custodial announcement relay (HTTP + WebSocket)", () => {
  it("publishes, deduplicates, streams live via WS, and scans end-to-end", async () => {
    const relay = await createAnnouncementRelay({
      host: "127.0.0.1",
      port: 0,
      maxAnnouncements: 2,
    });
    const ws = new WebSocket(relay.wsUrl);
    try {
      await waitForOpen(ws);
      const wsPromise = nextJson(ws);

      const wallet = generateStealthWallet();
      const watchKey = toWatchOnlyKey(wallet);
      const p1 = deriveStealthPayment({
        metaAddress: wallet.metaAddress,
        outputIndex: 0,
        memo: "live-ws-test",
      });

      const postRes = await fetch(`${relay.url}/announcements`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(p1.announcement),
      });
      expect(postRes.status).toBe(201);

      // WS broadcast delivers live announcement
      const wsEvent = await wsPromise;
      expect(wsEvent.type).toBe("announcement");
      const liveRec = wsEvent.data as StoredAnnouncementRecord;
      const match = scanStealthAnnouncement({ watchKey, announcement: liveRec });
      expect(match?.oneTimeAddress).toBe(p1.oneTimeAddress);
      expect(match?.memo).toBe("live-ws-test");

      // Duplicate returns 409
      const dupRes = await fetch(`${relay.url}/announcements`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(p1.announcement),
      });
      expect(dupRes.status).toBe(409);

      // Ring buffer eviction (maxAnnouncements = 2)
      const p2 = deriveStealthPayment({ metaAddress: wallet.metaAddress, outputIndex: 1 });
      const p3 = deriveStealthPayment({ metaAddress: wallet.metaAddress, outputIndex: 2 });
      expect(
        (
          await fetch(`${relay.url}/announcements`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(p2.announcement),
          })
        ).status
      ).toBe(201);
      expect(
        (
          await fetch(`${relay.url}/announcements`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(p3.announcement),
          })
        ).status
      ).toBe(201);

      const listRes = await fetch(`${relay.url}/announcements?since=0&limit=10`);
      const listBody = (await listRes.json()) as { announcements: StoredAnnouncementRecord[] };
      expect(listBody.announcements.length).toBe(2);
      expect(listBody.announcements.map((a) => a.seq)).toEqual([2, 3]);

      const healthRes = await fetch(`${relay.url}/health`);
      const healthBody = (await healthRes.json()) as { ok: boolean; count: number };
      expect(healthBody.ok).toBe(true);
      expect(healthBody.count).toBe(2);

      watchKey.zeroize();
      wallet.zeroize();
    } finally {
      ws.terminate();
      await relay.close();
    }
  });

  it("enforces non-loopback refusal, Origin/auth/CSRF/size/validation/rate guards", async () => {
    await expect(createAnnouncementRelay({ host: "0.0.0.0", port: 0 })).rejects.toThrow(
      StealthError
    );
    await expect(createAnnouncementRelay({ host: "127.0.0.1", port: 0, authToken: "" })).rejects.toThrow(
      StealthError
    );

    const relay = await createAnnouncementRelay({
      host: "127.0.0.1",
      port: 0,
      authToken: "relay-secret",
      maxBodyBytes: 512,
      maxPostsPerMinPerIp: 2,
    });
    const sockets: WebSocket[] = [];
    try {
      // Forbidden Origin
      const badOriginRes = await fetch(`${relay.url}/health`, {
        headers: { Origin: "https://evil.example.com" },
      });
      expect(badOriginRes.status).toBe(403);

      // Missing token on POST -> 401
      const noAuthRes = await fetch(`${relay.url}/announcements`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      expect(noAuthRes.status).toBe(401);

      // Missing token on GET /announcements -> 401 (requireAuthOnRead defaults true)
      const noAuthGet = await fetch(`${relay.url}/announcements`);
      expect(noAuthGet.status).toBe(401);

      // Duplicate query param -> 400
      const dupQuery = await fetch(`${relay.url}/announcements?since=0&since=1`, {
        headers: { Authorization: "Bearer relay-secret" },
      });
      expect(dupQuery.status).toBe(400);

      // Unsafe integer since -> 400
      const unsafeSince = await fetch(`${relay.url}/announcements?since=999999999999999999999`, {
        headers: { Authorization: "Bearer relay-secret" },
      });
      expect(unsafeSince.status).toBe(400);

      // WS without token rejected (401)
      const badWs = new WebSocket(relay.wsUrl);
      sockets.push(badWs);
      const wsStatus = await new Promise<number>((resolve, reject) => {
        badWs.once("error", reject);
        badWs.once("unexpected-response", (_req, res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
      });
      expect(wsStatus).toBe(401);

      // Wrong Content-Type (including application/jsonfoo) -> 415 (consumes 1st POST token)
      const badCtRes = await fetch(`${relay.url}/announcements`, {
        method: "POST",
        headers: {
          Authorization: "Bearer relay-secret",
          "Content-Type": "application/jsonfoo",
        },
        body: "{}",
      });
      expect(badCtRes.status).toBe(415);

      // Oversized body -> 413 (consumes 2nd POST token)
      const bigRes = await fetch(`${relay.url}/announcements`, {
        method: "POST",
        headers: {
          Authorization: "Bearer relay-secret",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ pad: "a".repeat(600) }),
      });
      expect(bigRes.status).toBe(413);

      // Third POST within rate window -> 429
      const rateRes = await fetch(`${relay.url}/announcements`, {
        method: "POST",
        headers: {
          Authorization: "Bearer relay-secret",
          "Content-Type": "application/json",
        },
        body: "{}",
      });
      expect(rateRes.status).toBe(429);

      // Global maxTotalConnections + allowQueryToken: false check on separate relay
      const lockedRelay = await createAnnouncementRelay({
        host: "127.0.0.1",
        port: 0,
        authToken: "tok",
        allowQueryToken: false,
        maxTotalConnections: 1,
      });
      const lockedSockets: WebSocket[] = [];
      try {
        const qWs = new WebSocket(`${lockedRelay.wsUrl}?token=tok`);
        lockedSockets.push(qWs);
        const qStatus = await new Promise<number>((resolve, reject) => {
          qWs.once("error", reject);
          qWs.once("unexpected-response", (_req, res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          });
        });
        expect(qStatus).toBe(401);

        const okWs = new WebSocket(lockedRelay.wsUrl, {
          headers: { Authorization: "Bearer tok" },
        });
        lockedSockets.push(okWs);
        await waitForOpen(okWs);

        const overWs = new WebSocket(lockedRelay.wsUrl, {
          headers: { Authorization: "Bearer tok" },
        });
        lockedSockets.push(overWs);
        const overStatus = await new Promise<number>((resolve, reject) => {
          overWs.once("error", reject);
          overWs.once("unexpected-response", (_req, res) => {
            res.resume();
            resolve(res.statusCode ?? 0);
          });
        });
        expect(overStatus).toBe(503);
      } finally {
        for (const s of lockedSockets) s.terminate();
        await lockedRelay.close();
      }
    } finally {
      for (const s of sockets) s.terminate();
      await relay.close();
    }
  });

  it("normalizes IPv6 addresses by canonical /64 prefix on non-loopback relays", () => {
    expect(normalizeClientIp("2001:db8::1", true)).toBe("2001:db8:0:0::/64");
    expect(normalizeClientIp("2001:db8::2", true)).toBe("2001:db8:0:0::/64");
    expect(normalizeClientIp("2001:0db8:0000:0000:aaaa:bbbb:cccc:dddd", true)).toBe(
      "2001:db8:0:0::/64"
    );
    expect(normalizeClientIp("2001:db8:1::1%eth0", true)).toBe("2001:db8:1:0::/64");
    expect(normalizeClientIp("2001:db8:1:0:0:0:0:9", true)).toBe("2001:db8:1:0::/64");
    expect(normalizeClientIp("::ffff:127.0.0.1", true)).toBe("127.0.0.1");
    expect(normalizeClientIp("0:0:0:0:0:0:0:1", true)).toBe("127.0.0.1");
    expect(normalizeClientIp("fe80::1%eth0", true)).toBe("fe80:0:0:0::/64");
  });
});
