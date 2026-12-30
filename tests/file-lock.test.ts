import { mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { assertLedgerLock, lockLedgerFile } from "../src/file-lock";
import { PersistentLedgerClient } from "../src/persistent-ledger";
import { AgentSpendPolicy } from "../src/policy";
import { MERCHANT } from "./fake-nano";

const FAST = { beatMs: 20, staleMs: 120 };
const cleanups: Array<() => unknown> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

function tempFile() {
  const dir = mkdtempSync(join(tmpdir(), "nano402-lock-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, "ledger.json");
  return { file, lock: `${file}.lock` };
}

function lockAndRelease(file: string) {
  const release = lockLedgerFile(file, FAST);
  assertLedgerLock(file);
  release();
}

describe("N5: ledger lock", () => {
  it("takes over the lock of a removed container with another host name", () => {
    const { file, lock } = tempFile();
    writeFileSync(lock, JSON.stringify({ pid: 1, host: "old-container", pidSpace: "x", id: "a" }));
    lockAndRelease(file);
  });

  it("takes over a lock whose process id now belongs to another process", () => {
    const { file, lock } = tempFile();
    lockLedgerFile(file, FAST);
    const own = JSON.parse(readFileSync(lock, "utf8")) as Record<string, unknown>;
    const other = tempFile();
    // Our parent runs, but it does not hold this lock.
    writeFileSync(other.lock, JSON.stringify({ ...own, pid: process.ppid, id: "a" }));
    lockAndRelease(other.file);
    lockLedgerFile(file, FAST)();
  });

  it("takes over an unreadable lock file", () => {
    const { file, lock } = tempFile();
    writeFileSync(lock, "");
    lockAndRelease(file);
  });

  it("shows signs of life while it holds a lock", async () => {
    const { file, lock } = tempFile();
    const release = lockLedgerFile(file, FAST);
    cleanups.push(release);
    utimesSync(lock, new Date(1000), new Date(1000));
    await expect.poll(() => statSync(lock).mtimeMs).toBeGreaterThan(1000);
  });

  it.each([
    [
      "gateway ledger",
      (file: string) => {
        const ledger = new PersistentLedgerClient(file);
        return { close: () => ledger.close(), write: () => ledger.credit("s", "1") };
      },
    ],
    [
      "spend ledger",
      (file: string) => {
        const policy = new AgentSpendPolicy({ ledgerFile: file });
        return {
          close: () => policy.close(),
          write: () => policy.reserveSpend(1n, { to: MERCHANT, tool: "t" }),
        };
      },
    ],
  ])("writes nothing to a %s that another process took over", async (_name, open) => {
    const { file, lock } = tempFile();
    const mine = open(file);
    cleanups.push(() => mine.close());
    await mine.write();
    const before = readFileSync(file, "utf8");
    // This process was suspended, and another one took it for dead.
    writeFileSync(lock, JSON.stringify({ pid: 1, host: "h", pidSpace: "x", id: "new-owner" }));
    await expect(mine.write()).rejects.toThrow(/does not own/);
    expect(readFileSync(file, "utf8")).toBe(before);
    mine.close();
    expect(readFileSync(lock, "utf8")).toContain("new-owner");
  });
});
