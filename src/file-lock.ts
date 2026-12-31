import { randomUUID } from "node:crypto";
import {
  closeSync,
  fstatSync,
  linkSync,
  openSync,
  readFileSync,
  readlinkSync,
  renameSync,
  unlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { hostname } from "node:os";
import { resolve } from "node:path";

/** How often the owner shows that it is alive, by changing the time of the lock file. */
const BEAT_MS = 2_000;
/** A lock whose time has not changed for this long has no owner any more. */
const STALE_MS = 15_000;

interface LockOwner {
  pid: number;
  host: string;
  /** Processes with the same value see each other's process ids. */
  pidSpace?: string;
  id: string;
}

export interface LockOptions {
  beatMs?: number;
  staleMs?: number;
}

const held = new Map<string, { id: string; timer: ReturnType<typeof setInterval> }>();
let exitHookInstalled = false;

/** Two containers can have the same host name and still not see each other's processes. */
function currentPidSpace(): string {
  if (process.platform !== "linux") return hostname();
  try {
    const boot = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
    return `${boot}:${readlinkSync("/proc/self/ns/pid")}`;
  } catch {
    return randomUUID();
  }
}

/** The owner of a lock and the time of its last sign of life. */
function inspect(lockFile: string): { owner: LockOwner | null; beat: number } | null {
  let fd: number;
  try {
    // Opening it also makes network file systems ask for the current time.
    fd = openSync(lockFile, "r");
  } catch {
    return null;
  }
  try {
    const beat = fstatSync(fd).mtimeMs;
    const parsed = JSON.parse(readFileSync(fd, "utf8")) as Partial<LockOwner> | null;
    const valid =
      typeof parsed?.pid === "number" &&
      typeof parsed.host === "string" &&
      typeof parsed.id === "string";
    return { owner: valid ? (parsed as LockOwner) : null, beat };
  } catch {
    return { owner: null, beat: 0 };
  } finally {
    closeSync(fd);
  }
}

function readOwner(lockFile: string): LockOwner | null {
  return inspect(lockFile)?.owner ?? null;
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0); // signal 0 only checks that the process exists
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

function beat(lockFile: string, id: string): void {
  if (readOwner(lockFile)?.id !== id) return;
  try {
    const now = new Date();
    utimesSync(lockFile, now, now);
  } catch {
    // Tried again at the next beat.
  }
}

/**
 * Throws unless this process still owns the ledger file. To be called before every write: a
 * process that was suspended for a while may have been taken for dead and replaced, and what it
 * has in memory is out of date then.
 */
export function assertLedgerLock(ledgerFile: string): void {
  const lockFile = `${resolve(ledgerFile)}.lock`;
  const own = held.get(lockFile);
  if (own && readOwner(lockFile)?.id === own.id) return;
  throw new Error(
    `This process does not own ledger file ${ledgerFile} any more, so nothing was written. Restart it.`
  );
}

function release(lockFile: string): void {
  const own = held.get(lockFile);
  if (own === undefined) return;
  held.delete(lockFile);
  clearInterval(own.timer);
  if (readOwner(lockFile)?.id !== own.id) return;
  try {
    unlinkSync(lockFile);
  } catch {
    // A leftover lock is recognised as stale by the next process.
  }
}

/**
 * Watches a lock that somebody left or holds. True when it can be taken away: its process is
 * gone for sure, or it shows no sign of life for `staleMs`. Blocks for that long at most.
 */
function isAbandoned(lockFile: string, pidSpace: string, options: Required<LockOptions>): boolean {
  const first = inspect(lockFile);
  if (!first) return true;
  const { owner } = first;
  if (owner?.pidSpace === pidSpace && (owner.pid === process.pid || !isAlive(owner.pid))) {
    return true;
  }
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  const until = performance.now() + options.staleMs;
  while (performance.now() < until) {
    Atomics.wait(sleeper, 0, 0, Math.min(options.beatMs / 2, options.staleMs / 4));
    for (const [file, own] of held) beat(file, own.id); // our timers do not run meanwhile
    const now = inspect(lockFile);
    if (!now) return true;
    if (now.beat !== first.beat || now.owner?.id !== owner?.id) return false;
  }
  return true;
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
 * A lock left behind by a crashed process or a removed container is taken over, which can take
 * 15 seconds. Returns the function that gives the file free again (this also happens on exit).
 */
export function lockLedgerFile(ledgerFile: string, options: LockOptions = {}): () => void {
  const lockFile = `${resolve(ledgerFile)}.lock`;
  // Same process: the lock is already ours.
  if (held.has(lockFile)) return () => release(lockFile);

  const { beatMs = BEAT_MS, staleMs = STALE_MS } = options;
  const pidSpace = currentPidSpace();
  const owner: LockOwner = { pid: process.pid, host: hostname(), pidSpace, id: randomUUID() };
  for (let attempt = 0; !tryCreate(lockFile, owner); attempt++) {
    const current = readOwner(lockFile);
    if (attempt >= 3 || !isAbandoned(lockFile, pidSpace, { beatMs, staleMs })) {
      throw new Error(
        `Ledger file ${ledgerFile} is in use by ${
          current ? `process ${current.pid} on ${current.host}` : "another process"
        }. Use one ledger file per process.`
      );
    }
    // Move it away first, so that a lock which was replaced meanwhile is never deleted.
    const moved = `${lockFile}.stale-${owner.id}`;
    try {
      renameSync(lockFile, moved);
    } catch {
      continue; // someone else was faster
    }
    if (readOwner(moved)?.id !== current?.id) {
      try {
        linkSync(moved, lockFile);
      } catch {
        // Its owner notices before its next write; see assertLedgerLock().
      }
    }
    unlinkSync(moved);
  }

  const timer = setInterval(() => beat(lockFile, owner.id), beatMs);
  timer.unref();
  held.set(lockFile, { id: owner.id, timer });
  if (!exitHookInstalled) {
    exitHookInstalled = true;
    process.on("exit", () => {
      for (const file of [...held.keys()]) release(file);
    });
  }
  return () => release(lockFile);
}
