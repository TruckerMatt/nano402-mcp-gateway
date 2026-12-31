import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { NanoRpcClient } from "../src/nano402/rpc";
import { decodePaymentRequired, encodeBase64Json } from "../src/nano402/x402";
import type { McpPaywallOptions } from "../src/mcp-types";
import { createMcpPaywallServer } from "../src/paywall-server";
import { PersistentLedgerClient } from "../src/persistent-ledger";
import { AGENT_SEED, FakeNano, MERCHANT } from "./fake-nano";

const DAY = 86_400;
const NOW = 1_800_000_000;
const HASH = "AB".repeat(32);
const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function tempLedger(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano402-sync-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "gateway.json");
}

function openLedger(file: string, now: number) {
  const ledger = new PersistentLedgerClient(file, () => now);
  cleanups.push(() => ledger.close());
  return ledger;
}

describe("gateway ledger", () => {
  it("applies a credit with an operation id once, also after a restart", async () => {
    const file = tempLedger();
    const first = openLedger(file, NOW);
    expect(await first.credit("s", "5", "op")).toEqual({ balanceRaw: "5" });
    first.close();
    const second = openLedger(file, NOW + DAY);
    expect(await second.credit("s", "5", "op")).toEqual({ balanceRaw: "5", duplicate: true });
    await expect(second.credit("s", "6", "op")).rejects.toThrow("operationId");
    await expect(second.credit("t", "5", "op")).rejects.toThrow("operationId");
    expect(await second.credit("s", "5")).toEqual({ balanceRaw: "10" });
    second.close();
    const later = openLedger(file, NOW + 9 * DAY);
    await later.credit("s", "1");
    expect(JSON.parse(readFileSync(file, "utf8")).creditOperations).toEqual([]);
  });

  it("keeps used blocks of an older release longer than that release asked for", async () => {
    const file = tempLedger();
    writeFileSync(
      file,
      JSON.stringify({
        version: 1,
        sessions: [],
        claimedBlocks: [[HASH, { hash: HASH, redeemedAt: NOW, expiresAt: NOW + 3600 }]],
        usedChallenges: [],
      })
    );
    const soon = openLedger(file, NOW + 2 * 3600);
    await soon.credit("s", "1");
    expect(await soon.isBlockClaimed(HASH)).toBe(true);
    soon.close();
    const later = openLedger(file, NOW + 8 * DAY);
    await later.credit("s", "1");
    expect(await later.isBlockClaimed(HASH)).toBe(false);
  });
});

describe("gateway payments", () => {
  async function gateway(nano: FakeNano, options: Partial<McpPaywallOptions> = {}) {
    const server = await createMcpPaywallServer({
      upstream: {
        send: async (m) => ({ jsonrpc: "2.0", id: m.id ?? null, result: { ok: true } }),
        close: async () => {},
      },
      payTo: MERCHANT,
      defaultPriceXno: "0.001",
      rpcClient: nano.merchantRpc,
      sessionSecret: "ledger-sync-suite-0123456789",
      port: 0,
      ...options,
    });
    cleanups.push(() => server.close());
    return server;
  }
  const post = (url: string, body: unknown, headers: Record<string, string> = {}) =>
    fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    });

  it("answers identical top-ups sent at the same time with the same session", async () => {
    const nano = new FakeNano();
    nano.open(AGENT_SEED, 10n ** 30n);
    const slowRpc: NanoRpcClient = {
      process: nano.merchantRpc.process,
      blockInfo: async (hash) => {
        // Slow enough for every request to pass the first replay check.
        await new Promise((resolve) => setTimeout(resolve, 20));
        return nano.merchantRpc.blockInfo(hash);
      },
    };
    const server = await gateway(nano, { rpcClient: slowRpc });
    const base = server.mcpUrl.replace(/\/mcp$/, "");
    const intent = (await (await post(`${base}/sessions/topup/intent`, {})).json()) as {
      intentToken: string;
      amountRaw: string;
    };
    const hash = nano.sendTo(AGENT_SEED, MERCHANT, BigInt(intent.amountRaw));
    const replies = await Promise.all(
      [1, 2, 3].map(() =>
        post(`${base}/sessions/topup`, { intentToken: intent.intentToken, hash })
      )
    );
    expect(replies.map((r) => r.status)).toEqual([200, 200, 200]);
    const bodies = (await Promise.all(replies.map((r) => r.json()))) as Array<{
      sessionId: string;
      balanceRaw: string;
    }>;
    expect(new Set(bodies.map((b) => b.sessionId)).size).toBe(1);
    expect(new Set(bodies.map((b) => b.balanceRaw))).toEqual(new Set([intent.amountRaw]));
  });

  it.each([
    [{ publicUrl: "https://a.example" }, { publicUrl: "https://b.example" }],
    [{ audience: "a" }, { audience: "b" }],
    [{}, { audience: "b" }],
  ])("refuses an invoice of another gateway with the same secret (%j, %j)", async (forA, forB) => {
    const nano = new FakeNano();
    nano.open(AGENT_SEED, 10n ** 30n);
    const a = await gateway(nano, forA);
    const b = await gateway(nano, forB);
    const call = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "work" } };
    const invoice = await post(a.mcpUrl, call);
    const pr = decodePaymentRequired(invoice.headers.get("PAYMENT-REQUIRED")!);
    if (!pr.ok) throw new Error(pr.error);
    const accepted = pr.value.accepts[0];
    const hash = nano.sendTo(AGENT_SEED, MERCHANT, BigInt(accepted.amount));
    const headers = {
      "PAYMENT-SIGNATURE": encodeBase64Json({ x402Version: 2, accepted, payload: { hash } }),
    };
    expect((await post(b.mcpUrl, call, headers)).status).toBe(402);
    expect((await post(a.mcpUrl, call, headers)).status).toBe(200);
  });
});
