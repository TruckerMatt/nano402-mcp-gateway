import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { MockNanoRpcClient } from "../src/nano402/rpc";
import {
  decodePaymentRequired,
  encodeBase64Json,
  xnoToRaw,
  type PaymentPayload,
} from "../src/nano402/x402";
import { createMcpPaywallServer, type McpPaywallInstance } from "../src/paywall-server";
import { HttpMcpUpstream, StdioMcpUpstream, UpstreamTimeoutError } from "../src/upstream";
import type { McpUpstream } from "../src/mcp-types";

const __dirname = dirname(fileURLToPath(import.meta.url));
const MOCK_SERVER = join(__dirname, "mock-mcp-server.mjs");
const MERCHANT =
  "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const PAYER =
  "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";

let server: McpPaywallInstance | null = null;
afterEach(async () => {
  if (server) {
    await server.close();
    server = null;
  }
});

function seedSend(rpc: MockNanoRpcClient, hash: string, amountRaw: string, nowSec: number) {
  rpc.seedBlock(hash, {
    block_account: PAYER,
    amount: amountRaw,
    height: "1",
    local_timestamp: String(nowSec),
    confirmed: true,
    subtype: "send",
    block: {
      type: "state",
      account: PAYER,
      link_as_account: MERCHANT,
      link: "0".repeat(64),
      previous: "0".repeat(64),
      representative: MERCHANT,
      balance: "0",
      signature: "0".repeat(128),
      work: "0".repeat(16),
    },
  });
}

describe("MCP Paywall Proxy (stdio upstream + x402 v2 + prepaid sessions)", () => {
  it("annotates tools/list, bypasses free tools, blocks cross-tool replay, and settles x402 payments", async () => {
    const nowSec = 1_750_000_000;
    const rpc = new MockNanoRpcClient();
    const upstream = new StdioMcpUpstream({
      command: process.execPath,
      args: [MOCK_SERVER],
    });

    server = await createMcpPaywallServer({
      upstream,
      payTo: MERCHANT,
      defaultPriceXno: "0.0001",
      toolPrices: {
        cheap_echo: "0.0001",
        expensive_report: "0.05",
      },
      freeTools: ["free_ping"],
      rpcClient: rpc,
      sessionSecret: "test-mcp-secret-0123456789abcdef",
      nowSeconds: () => nowSec,
      port: 0,
    });

    // 1. Free initialize & tools/list with _meta.nano402 pricing
    const initRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    expect(initRes.status).toBe(200);

    const listRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      result: { tools: Array<{ name: string; _meta: { nano402: { free: boolean; priceXno: string } } }> };
    };
    const byName = new Map(listJson.result.tools.map((t) => [t.name, t._meta.nano402]));
    expect(byName.get("free_ping")?.free).toBe(true);
    expect(byName.get("cheap_echo")?.priceXno).toBe("0.0001");
    expect(byName.get("expensive_report")?.priceXno).toBe("0.05");

    // 2. Free tool works without payment
    const freeRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "free_ping" },
      }),
    });
    expect(freeRes.status).toBe(200);

    // 3. Invalid tools/call returns -32602 BEFORE 402
    const badCall = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: {} }),
    });
    expect(badCall.status).toBe(400);
    expect(((await badCall.json()) as { error: { code: number } }).error.code).toBe(-32602);

    // 4. Paid tool returns 402 + PAYMENT-REQUIRED
    const unpaid = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "cheap_echo", arguments: { msg: "hi nano" } },
      }),
    });
    expect(unpaid.status).toBe(402);
    const decoded = decodePaymentRequired(unpaid.headers.get("PAYMENT-REQUIRED")!);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const accepted = decoded.value.accepts[0];
    const hash = "C".repeat(64);
    seedSend(rpc, hash, accepted.amount, nowSec);

    const payload: PaymentPayload = {
      x402Version: 2,
      accepted,
      payload: { hash, challengeId: accepted.extra?.challengeId as string },
      resource: decoded.value.resource,
    };
    const sig = encodeBase64Json(payload);

    // 5. Cross-tool replay attack: cheap_echo challenge submitted on expensive_report -> 402!
    const attack = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "expensive_report" },
      }),
    });
    expect(attack.status).toBe(402);

    // 6. Valid payment unlocks cheap_echo and strips payment meta from upstream
    const paid = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "cheap_echo", arguments: { msg: "hi nano" } },
      }),
    });
    expect(paid.status).toBe(200);
    expect(paid.headers.get("PAYMENT-RESPONSE")).toBeTruthy();
    const paidJson = (await paid.json()) as {
      result: { content: Array<{ text: string }> };
    };
    const inner = JSON.parse(paidJson.result.content[0].text) as {
      tool: string;
      args: { msg: string };
      sawPaymentMeta: boolean;
    };
    expect(inner.tool).toBe("cheap_echo");
    expect(inner.args.msg).toBe("hi nano");
    expect(inner.sawPaymentMeta).toBe(false);

    // 7. Replay rejected (409)
    const replay = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: { name: "cheap_echo", arguments: { msg: "hi again" } },
      }),
    });
    expect(replay.status).toBe(409);
  });

  it("supports 2-step prepaid session top-up and auto-refunds when upstream throws", async () => {
    const nowSec = 1_750_000_000;
    const rpc = new MockNanoRpcClient();
    const flakyUpstream: McpUpstream = {
      async send() {
        throw new Error("upstream boom");
      },
      async close() {},
    };

    server = await createMcpPaywallServer({
      upstream: flakyUpstream,
      payTo: MERCHANT,
      defaultPriceXno: "0.0005",
      rpcClient: rpc,
      sessionSecret: "test-mcp-secret-0123456789abcdef",
      nowSeconds: () => nowSec,
      port: 0,
    });

    const intentRes = await fetch(`${server.url}/sessions/topup/intent`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ amountXno: "0.001" }),
    });
    expect(intentRes.status).toBe(200);
    const intent = (await intentRes.json()) as { intentToken: string; amountRaw: string };
    seedSend(rpc, "D".repeat(64), intent.amountRaw, nowSec);

    const topupRes = await fetch(`${server.url}/sessions/topup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ hash: "D".repeat(64), intentToken: intent.intentToken }),
    });
    expect(topupRes.status).toBe(200);
    const session = (await topupRes.json()) as { token: string; balanceRaw: string };

    const callRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${session.token}`,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "flaky_tool" },
      }),
    });
    expect(callRes.status).toBe(502);
    expect(callRes.headers.get("X-Nano402-Balance-Raw")).toBe(session.balanceRaw);
    const errJson = (await callRes.json()) as { error: { data: { refunded: boolean } } };
    expect(errJson.error.data.refunded).toBe(true);
    expect(BigInt(callRes.headers.get("X-Nano402-Balance-Raw")!)).toBeGreaterThanOrEqual(
      xnoToRaw("0.001")
    );
  });

  it("sanitizes child env in StdioMcpUpstream, blocks invalid Host headers, and hardens PersistentLedgerClient", async () => {
    process.env.NANO402_SESSION_SECRET = "super-secret-must-not-leak";
    process.env.NANO_AGENT_SEED = "deadbeef".repeat(8);
    try {
      const envProbe = new StdioMcpUpstream({
        command: process.execPath,
        args: [
          "-e",
          "const rl=require('readline').createInterface({input:process.stdin});rl.on('line',l=>{const m=JSON.parse(l);process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:m.id,result:{hasSecret:Boolean(process.env.NANO402_SESSION_SECRET),hasSeed:Boolean(process.env.NANO_AGENT_SEED)}})+'\\n');});",
        ],
      });
      const res = await envProbe.send({ jsonrpc: "2.0", id: 1, method: "probe" });
      await envProbe.close();
      expect(res?.result).toEqual({ hasSecret: false, hasSeed: false });
    } finally {
      delete process.env.NANO402_SESSION_SECRET;
      delete process.env.NANO_AGENT_SEED;
    }

    // Host header DNS-rebinding rejection on paywall server
    const { PersistentLedgerClient } = await import("../src/persistent-ledger");
    const ledger = new PersistentLedgerClient(undefined, () => 1_750_000_000);
    // Negative debit & credit rejected
    const badDebit = await ledger.debit("s1", "-100");
    expect(badDebit.ok).toBe(false);
    await expect(ledger.credit("s1", "-100")).rejects.toThrow(/Invalid amountRaw/i);

    // Stateful challenge validates resource/expiry/amount
    const chal = await ledger.issueChallenge({
      resource: "POST /mcp#tool:a",
      payTo: MERCHANT,
      amountRaw: "1000",
      network: "nano:mainnet",
      ttlSeconds: 60,
      nowSeconds: 1_750_000_000,
    });
    const wrongTool = await ledger.redeem({
      hash: "E".repeat(64),
      challengeId: chal.challengeId,
      resource: "POST /mcp#tool:b",
      payTo: MERCHANT,
      amountRaw: "1000",
      network: "nano:mainnet",
      nowSeconds: 1_750_000_000,
    });
    expect(wrongTool.redeemed).toBe(false);
    expect(wrongTool.code).toBe("CHALLENGE_MISMATCH");

    const httpMod = await import("node:http");
    server = await createMcpPaywallServer({
      upstream: { async send() { return { jsonrpc: "2.0", id: 1, result: {} }; }, async close() {} },
      payTo: MERCHANT,
      defaultPriceXno: "0.0001",
      ledger,
      port: 0,
    });
    const hostStatus = await new Promise<number>((resolve, reject) => {
      const req = httpMod.request(
        { host: "127.0.0.1", port: server!.port, path: "/health", headers: { Host: "evil.example" } },
        (r) => { r.resume(); resolve(r.statusCode ?? 0); }
      );
      req.on("error", reject);
      req.end();
    });
    expect(hostStatus).toBe(403);
  });

  it("advertises publicUrl, blocks notifications/cancelled, refunds one-shot failures, skips timeout refunds, and parses SSE upstreams", async () => {
    const nowSec = 1_750_000_000;
    const rpc = new MockNanoRpcClient();
    let mode: "fail" | "timeout" | "ok" = "fail";
    let sawCancel = false;

    server = await createMcpPaywallServer({
      upstream: {
        async send(msg) {
          if (msg.method === "notifications/cancelled") {
            sawCancel = true;
            return null;
          }
          if (mode === "timeout") throw new UpstreamTimeoutError("timed out");
          if (mode === "fail") throw new Error("upstream crashed");
          return { jsonrpc: "2.0", id: msg.id ?? null, result: { ok: true } };
        },
        async close() {},
      },
      payTo: MERCHANT,
      defaultPriceXno: "0.0005",
      publicUrl: "https://mcp.example.com",
      rpcClient: rpc,
      sessionSecret: "test-mcp-secret-0123456789abcdef",
      nowSeconds: () => nowSec,
      port: 0,
    });

    // 1. publicUrl advertised in 402 resource.url
    const unpaid = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "work" } }),
    });
    expect(unpaid.status).toBe(402);
    const decoded = decodePaymentRequired(unpaid.headers.get("PAYMENT-REQUIRED")!);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(decoded.value.resource.url).toBe("https://mcp.example.com/mcp#tool:work");

    // 2. notifications/cancelled blocked (403)
    const cancelRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } }),
    });
    expect(cancelRes.status).toBe(403);
    expect(sawCancel).toBe(false);

    // 3. One-shot payment failure mints reusable refund session token
    const accepted = decoded.value.accepts[0];
    const hash1 = "F".repeat(64);
    seedSend(rpc, hash1, accepted.amount, nowSec);
    const sig1 = encodeBase64Json({
      x402Version: 2,
      accepted,
      payload: { hash: hash1, challengeId: accepted.extra?.challengeId as string },
      resource: decoded.value.resource,
    });
    const failRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig1 },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "work" } }),
    });
    expect(failRes.status).toBe(502);
    const refundToken = failRes.headers.get("X-Nano402-Session");
    expect(refundToken).toBeTruthy();

    // Reuse refund token when upstream recovers!
    mode = "ok";
    const okRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${refundToken}`,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "work" } }),
    });
    expect(okRes.status).toBe(200);

    // 4. Timeout does NOT refund!
    mode = "timeout";
    const unpaid2 = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "work" } }),
    });
    const dec2 = decodePaymentRequired(unpaid2.headers.get("PAYMENT-REQUIRED")!);
    if (!dec2.ok) return;
    const acc2 = dec2.value.accepts[0];
    const hash2 = "9".repeat(64);
    seedSend(rpc, hash2, acc2.amount, nowSec);
    const sig2 = encodeBase64Json({
      x402Version: 2,
      accepted: acc2,
      payload: { hash: hash2, challengeId: acc2.extra?.challengeId as string },
      resource: dec2.value.resource,
    });
    const timeoutRes = await fetch(server.mcpUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig2 },
      body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "work" } }),
    });
    expect(timeoutRes.status).toBe(504);
    expect(timeoutRes.headers.get("X-Nano402-Session")).toBeNull();
    const timeoutJson = (await timeoutRes.json()) as { error: { data: { refunded: boolean } } };
    expect(timeoutJson.error.data.refunded).toBe(false);

    // 5. HttpMcpUpstream parses text/event-stream SSE response
    const sseUpstream = new HttpMcpUpstream({
      url: "https://upstream.example/mcp",
      fetchImpl: async () =>
        new Response('event: message\ndata: {"jsonrpc":"2.0","id":7,"result":{"sse":true}}\n\n', {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        }),
    });
    const sseRes = await sseUpstream.send({ jsonrpc: "2.0", id: 7, method: "tools/call" });
    expect(sseRes?.result).toEqual({ sse: true });
  });
});
