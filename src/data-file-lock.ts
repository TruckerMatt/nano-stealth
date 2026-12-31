// Exclusive lock on a data file, held as a local IPC endpoint named after the file.
//
// The operating system frees the endpoint when the holder exits for any reason, so a crash leaves no
// stale lock behind and no process ID has to be guessed. Windows uses a named pipe and Linux an abstract
// socket. Other systems need a socket file, which is removed if nothing answers on it.
// The lock covers one machine (on Linux: one network namespace), not a volume shared between several.

import { createHash } from "node:crypto";
import { readFileSync, unlinkSync } from "node:fs";
import { createConnection, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { StealthError } from "./types.js";

function endpointFor(path: string): string {
  const id = createHash("sha256")
    .update(process.platform === "win32" ? path.toLowerCase() : path)
    .digest("hex")
    .slice(0, 32);
  const name = `nano-stealth-${id}`;
  if (process.platform === "win32") return `\\\\.\\pipe\\${name}`;
  if (process.platform === "linux") return `\0${name}`;
  return join(tmpdir(), `${name}.sock`);
}

function listen(endpoint: string): Promise<Server> {
  return new Promise((resolve, reject) => {
    const server = createServer((socket) => socket.destroy());
    server.once("error", reject);
    server.listen({ path: endpoint, exclusive: true }, () => {
      server.off("error", reject);
      server.on("error", () => {}); // A failed accept does not affect the lock.
      server.unref();
      resolve(server);
    });
  });
}

function isAlive(endpoint: string): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = createConnection(endpoint);
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    socket.once("error", (err: NodeJS.ErrnoException) => resolve(err.code !== "ECONNREFUSED"));
  });
}

/** Locks `path` (already resolved) and returns the function that releases it. */
export async function acquireDataFileLock(path: string): Promise<() => Promise<void>> {
  const endpoint = endpointFor(path);
  const usesSocketFile = process.platform !== "win32" && process.platform !== "linux";
  let server: Server;
  try {
    try {
      server = await listen(endpoint);
    } catch (err) {
      if (!usesSocketFile || (await isAlive(endpoint))) throw err;
      unlinkSync(endpoint);
      server = await listen(endpoint);
    }
  } catch (err) {
    const { code } = err as NodeJS.ErrnoException;
    if (code === "EADDRINUSE" || code === "EACCES") {
      throw new StealthError("DATA_FILE_LOCKED", `Another process is using the announcement data file ${path}`);
    }
    throw err;
  }
  // Node versions without abstract socket support would silently bind some other name: no lock at all.
  if (process.platform === "linux" && !readFileSync("/proc/net/unix", "utf8").includes(`@${endpoint.slice(1)}`)) {
    server.close();
    throw new StealthError("DATA_FILE_LOCK_UNSUPPORTED", "Data files need a newer Node.js version on Linux");
  }
  return () => new Promise((resolve) => server.close(() => resolve()));
}
