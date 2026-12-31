import http from "node:http";
import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { McpUpstream } from "../src/mcp-types";
import { xnoToRaw } from "../src/nano402/x402";
import { createMcpPaywallServer } from "../src/paywall-server";
import { AgentSpendPolicy } from "../src/policy";
import { NanoAgentSigner } from "../src/signer";
import { HttpMcpUpstream, UpstreamTimeoutError } from "../src/upstream";
import { AgentWalletMcpServer, type AgentWalletMcpOptions } from "../src/wallet-mcp";
import { account, AGENT_SEED, callTool, FakeNano, MERCHANT } from "./fake-nano";

const AGENT = account(AGENT_SEED).address;
const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function makeWallet(
  nano: FakeNano,
  ledgerFile?: string,
  options: Partial<AgentWalletMcpOptions> = {}
) {
  if (nano.balance(AGENT) === 0n) nano.open(AGENT_SEED, xnoToRaw("1"));
  const policy = new AgentSpendPolicy({ allowLocalhost: true, ledgerFile });
  cleanups.push(() => policy.close());
  const signer = new NanoAgentSigner({
    seed: AGENT_SEED,
    rpcUrl: "http://node.test",
    fetchImpl: nano.fetch,
  });
  const server = new AgentWalletMcpServer({ signer, policy, maxRetryDelayMs: 0, ...options });
  return { policy, server };
}

/** A paid MCP proxy; `run` is what the tool does. */
async function makeGateway(nano: FakeNano, run: () => unknown) {
  const upstream: McpUpstream = {
    send: async (message) => {
      const id = message.id ?? null;
      return { jsonrpc: "2.0", id, result: message.method === "tools/call" ? await run() : {} };
    },
    close: async () => {},
  };
  const gateway = await createMcpPaywallServer({
    upstream,
    payTo: MERCHANT,
    defaultPriceXno: "0.001",
    rpcClient: nano.merchantRpc,
    sessionSecret: "wallet-http-suite-0123456789",
    port: 0,
  });
  cleanups.push(() => gateway.close());
  return gateway;
}

async function listen(handler: http.RequestListener): Promise<string> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  cleanups.push(() => {
    server.closeAllConnections();
    return new Promise((resolve) => server.close(resolve));
  });
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

function tempLedger(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano402-http-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "spend.json");
}

describe("N1: tools that take longer than the wallet waits", () => {
  it("waits longer than the gateway lets a tool run", () => {
    const limit = (o: object) => (o as { timeoutMs: number }).timeoutMs;
    const upstream = new HttpMcpUpstream({ url: "http://127.0.0.1:1/mcp" });
    expect(limit(makeWallet(new FakeNano()).server)).toBeGreaterThanOrEqual(2 * limit(upstream));
  });

  it("does not pay again for a call that ran after the wallet had hung up", async () => {
    const nano = new FakeNano();
    let runs = 0;
    const gateway = await makeGateway(nano, async () => {
      runs++;
      await new Promise((resolve) => setTimeout(resolve, 250));
      return { ok: true };
    });
    const { server } = makeWallet(nano, undefined, { timeoutMs: 120 });
    const args = { mcpUrl: gateway.mcpUrl, toolName: "work" };
    // The wallet hangs up, asks again with the same payment, and hears that it was used.
    const res = await callTool(server, "nano_call_paid_mcp", args);
    expect(res).toMatchObject({
      isError: true,
      code: "RESULT_LOST",
      retryable: false,
      txHash: nano.processed[0],
    });
    expect(res.error).toMatch(/most likely ran/);
    expect(runs).toBe(1);
    expect(nano.processed).toHaveLength(1);
  });

  it("treats a gateway timeout the same way", async () => {
    const nano = new FakeNano();
    const gateway = await makeGateway(nano, () => {
      throw new UpstreamTimeoutError("too slow");
    });
    const { server } = makeWallet(nano);
    const args = { mcpUrl: gateway.mcpUrl, toolName: "work" };
    expect(await callTool(server, "nano_call_paid_mcp", args)).toMatchObject({ status: 504 });
    expect(await callTool(server, "nano_call_paid_mcp", args)).toMatchObject({
      code: "RESULT_LOST",
    });
    expect(nano.processed).toHaveLength(1);
  });
});

describe("N4: servers that end the connection in an unusual way", () => {
  it.each([
    ["a protocol change", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n", /change the protocol \(HTTP 101\)/],
    ["no answer", "", /./],
  ])("fails at once after %s", async (_name, reply, error) => {
    const server = net.createServer((socket) => {
      socket.on("error", () => {});
      socket.once("data", () => (reply ? socket.write(reply) : socket.end()));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    cleanups.push(() => new Promise((resolve) => server.close(resolve)));
    const { port } = server.address() as AddressInfo;
    const res = await callTool(makeWallet(new FakeNano()).server, "nano_fetch_402", {
      url: `http://127.0.0.1:${port}/`,
    });
    expect(res.isError).toBe(true);
    expect(res.error).toMatch(error);
  });
});

describe("G9: paid calls whose result did not arrive", () => {
  it("uses the same payment for the next call, also after a restart", async () => {
    const nano = new FakeNano();
    let runs = 0;
    const gateway = await makeGateway(nano, () => {
      if (++runs === 1) throw new Error("tool process is down");
      return { ok: runs };
    });
    const ledgerFile = tempLedger();
    const first = makeWallet(nano, ledgerFile);
    const args = { mcpUrl: gateway.mcpUrl, toolName: "work" };
    const failed = await callTool(first.server, "nano_call_paid_mcp", args);
    expect(failed).toMatchObject({ status: 502, txHash: nano.processed[0] });
    first.policy.close();

    const second = makeWallet(nano, ledgerFile);
    const done = await callTool(second.server, "nano_call_paid_mcp", args);
    expect(done).toMatchObject({ status: 200, paid: true, txHash: nano.processed[0] });
    expect(done.mcpResponse.result).toEqual({ ok: 2 });
    expect(nano.processed).toHaveLength(1);

    // The payment is used up now, so another call pays again.
    expect(await callTool(second.server, "nano_call_paid_mcp", args)).toMatchObject({ status: 200 });
    expect(nano.processed).toHaveLength(2);
  });

  it("pays an invoice once when the broadcast outcome was unknown before a restart", async () => {
    const nano = new FakeNano();
    const gateway = await makeGateway(nano, () => ({ ok: true }));
    const ledgerFile = tempLedger();
    const first = makeWallet(nano, ledgerFile);
    const args = { mcpUrl: gateway.mcpUrl, toolName: "work" };
    nano.after = (body) => (body.action === "process" ? "drop" : undefined);
    nano.before = (body) =>
      body.action === "block_info" && nano.processed.includes(body.hash!)
        ? { error: "Block not found" }
        : undefined;
    const failed = await callTool(first.server, "nano_call_paid_mcp", args);
    expect(failed).toMatchObject({ code: "PAYMENT_UNKNOWN", txHash: nano.processed[0] });
    expect(failed.hint).toMatch(/does not pay again/);
    first.policy.close();

    nano.after = nano.before = () => undefined;
    const second = makeWallet(nano, ledgerFile);
    expect(await callTool(second.server, "nano_call_paid_mcp", args)).toMatchObject({
      status: 200,
      txHash: failed.txHash,
    });
    expect(nano.processed).toHaveLength(1);
  });

  it("names the payment when the server cannot be reached after it", async () => {
    const nano = new FakeNano();
    const gateway = await makeGateway(nano, () => ({ ok: true }));
    let drop = true;
    const { server } = makeWallet(nano, undefined, {
      fetchImpl: async (input, init) => {
        if (drop && new Headers(init?.headers).has("PAYMENT-SIGNATURE")) throw new Error("reset");
        return fetch(input, init);
      },
    });
    const args = { mcpUrl: gateway.mcpUrl, toolName: "work" };
    const failed = await callTool(server, "nano_call_paid_mcp", args);
    expect(failed).toMatchObject({
      isError: true,
      code: "PAYMENT_PENDING",
      txHash: nano.processed[0],
    });
    drop = false;
    expect((await callTool(server, "nano_call_paid_mcp", args)).status).toBe(200);
    expect(nano.processed).toHaveLength(1);
  });
});

describe("G8: requests go to the address that was checked", () => {
  it("connects to the pinned address without a second DNS lookup, for POST as well", async () => {
    const seen: string[] = [];
    const url = await listen((req, res) => {
      seen.push(`${req.method} ${req.headers.host}`);
      res.end("ok");
    });
    const { port } = new URL(url);
    const { server, policy } = makeWallet(new FakeNano());
    // A name that no resolver knows: only the pinned address can make this work.
    policy.resolveAndValidateHost = async (raw) => ({
      url: new URL(raw),
      pinnedAddress: "127.0.0.1",
      pinnedFamily: 4,
    });
    for (const method of ["GET", "POST"]) {
      const res = await callTool(server, "nano_fetch_402", {
        url: `http://rebind.invalid:${port}/`,
        method,
        ...(method === "POST" ? { body: "x" } : {}),
      });
      expect(res).toMatchObject({ status: 200, body: "ok" });
    }
    expect(seen).toEqual([`GET rebind.invalid:${port}`, `POST rebind.invalid:${port}`]);
  });

  it("does not follow redirects and refuses headers that get around the checks", async () => {
    const url = await listen((_req, res) => {
      res.writeHead(302, { Location: "http://169.254.169.254/" });
      res.end();
    });
    const { server } = makeWallet(new FakeNano());
    expect((await callTool(server, "nano_fetch_402", { url })).status).toBe(302);
    for (const header of ["Host", "payment-signature"]) {
      const res = await callTool(server, "nano_fetch_402", { url, headers: { [header]: "x" } });
      expect(res.error).toMatch(/cannot be set/);
    }
  });
});

describe("G11: slow and large responses", () => {
  it("stops reading a body that never ends", async () => {
    const url = await listen((_req, res) => {
      res.write("start");
      const timer = setInterval(() => res.write("."), 20);
      res.on("close", () => clearInterval(timer));
    });
    for (const options of [{}, { fetchImpl: fetch }]) {
      const { server } = makeWallet(new FakeNano(), undefined, { timeoutMs: 150, ...options });
      const res = await callTool(server, "nano_fetch_402", { url });
      expect(res.error).toMatch(/timed out/);
    }
  });

  it("cuts off a large body instead of failing after the payment", async () => {
    const url = await listen((_req, res) => res.end("x".repeat(3_000_000)));
    const { server } = makeWallet(new FakeNano());
    expect(await callTool(server, "nano_fetch_402", { url })).toMatchObject({
      status: 200,
      truncated: true,
    });
  });
});
