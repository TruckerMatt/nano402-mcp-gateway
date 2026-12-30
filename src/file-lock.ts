import { randomUUID } from "node:crypto";
import { linkSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { resolve } from "node:path";

interface LockOwner {
  pid: number;
  host: string;
  id: string;
}

const held = new Map<string, string>();
let exitHookInstalled = false;

function readOwner(lockFile: string): LockOwner | null {
  try {
    const parsed = JSON.parse(readFileSync(lockFile, "utf8")) as Partial<LockOwner> | null;
    return typeof parsed?.pid === "number" &&
      typeof parsed.host === "string" &&
      typeof parsed.id === "string"
      ? (parsed as LockOwner)
      : null;
  } catch {
    return null;
  }
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0); // signal 0 only checks that the process exists
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function release(lockFile: string): void {
  const id = held.get(lockFile);
  if (id === undefined) return;
  held.delete(lockFile);
  if (readOwner(lockFile)?.id !== id) return;
  try {
    unlinkSync(lockFile);
  } catch {
    // A leftover lock is recognised as stale by the next process.
  }
}

/** Creates the lock file with its full content in one step; false when it already exists. */
function tryCreate(lockFile: string, owner: LockOwner): boolean {
  const tmp = `${lockFile}.${owner.id}`;
  writeFileSync(tmp, JSON.stringify(owner), { encoding: "utf8", mode: 0o600 });
  try {
    linkSync(tmp, lockFile);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "EEXIST") return false;
    // File systems without hard links: exclusive creation is the next best thing.
    try {
      writeFileSync(lockFile, JSON.stringify(owner), { encoding: "utf8", mode: 0o600, flag: "wx" });
      return true;
    } catch (inner) {
      if ((inner as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw inner;
    }
  } finally {
    unlinkSync(tmp);
  }
}

/**
 * Makes sure that only one process at a time uses a ledger file. Two processes would each keep
 * their own copy in memory and overwrite the other's spends or redeemed payments.
 * Returns the function that gives the file free again (this also happens on process exit).
 */
export function lockLedgerFile(ledgerFile: string): () => void {
  const lockFile = `${resolve(ledgerFile)}.lock`;
  // Same process: the lock is already ours.
  if (held.has(lockFile)) return () => release(lockFile);

  const owner: LockOwner = { pid: process.pid, host: hostname(), id: randomUUID() };
  for (let attempt = 0; !tryCreate(lockFile, owner); attempt++) {
    const current = readOwner(lockFile);
    const stale =
      current !== null &&
      current.host === owner.host &&
      (current.pid === process.pid || !isAlive(current.pid));
    if (!stale || attempt >= 3) {
      throw new Error(
        `Ledger file ${ledgerFile} is in use by ${
          current ? `process ${current.pid} on ${current.host}` : "another process"
        }. Use one ledger file per process. If that process is gone, delete ${lockFile}.`
      );
    }
    // Move it away first, so that a lock which was replaced meanwhile is never deleted.
    const moved = `${lockFile}.stale-${owner.id}`;
    try {
      renameSync(lockFile, moved);
    } catch {
      continue; // someone else was faster
    }
    if (readOwner(moved)?.id !== current.id) {
      try {
        linkSync(moved, lockFile);
      } catch {
        // Keep going: the next round decides who owns the file.
      }
    }
    unlinkSync(moved);
  }

  held.set(lockFile, owner.id);
  if (!exitHookInstalled) {
    exitHookInstalled = true;
    process.on("exit", () => {
      for (const file of [...held.keys()]) release(file);
    });
  }
  return () => release(lockFile);
}
