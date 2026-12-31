import { spawn, spawnSync } from "node:child_process";
import http from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { buildSync } from "esbuild";
import { afterEach, describe, expect, it } from "vitest";
import type { JsonRpcRequest, JsonRpcResponse, McpPaywallOptions } from "../src/mcp-types";
import { MockNanoRpcClient } from "../src/nano402/rpc";
import { signSessionToken } from "../src/nano402/session";
import { decodePaymentRequired, encodeBase64Json } from "../src/nano402/x402";
import { createMcpPaywallServer } from "../src/paywall-server";
import { PersistentLedgerClient } from "../src/persistent-ledger";
import { AgentSpendPolicy } from "../src/policy";
import * as upstreams from "../src/upstream";

const { HttpMcpUpstream, StdioMcpUpstream, UpstreamNotExecutedError, UpstreamOutcomeUnknownError } =
  upstreams;
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MERCHANT = "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";
const PAYER = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3";
const SECRET = "proxy-safety-secret-0123456789abcdef";
const NOW = 1_750_000_000;

const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano402-proxy-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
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

type Tool = () => Partial<JsonRpcResponse>;
type Json = Record<string, any>;
const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });

async function setup(options: Partial<McpPaywallOptions> = {}, tool: Tool = () => ({ result: {} })) {
  const state = { tool, now: NOW, runs: 0 };
  const seen: JsonRpcRequest[] = [];
  const rpc = new MockNanoRpcClient();
  const server = await createMcpPaywallServer({
    upstream: {
      send: async (message) => {
        seen.push(message);
        const id = message.id ?? null;
        if (message.method === "tools/call") {
          state.runs++;
          return { jsonrpc: "2.0", id, ...state.tool() };
        }
        return { jsonrpc: "2.0", id, result: { tools: [{ name: "work" }] } };
      },
      close: async () => {},
    },
    payTo: MERCHANT,
    defaultPriceXno: "0.001",
    rpcClient: rpc,
    sessionSecret: SECRET,
    nowSeconds: () => state.now,
    port: 0,
    onWarning: () => {},
    ...options,
  });
  cleanups.push(() => server.close());
  const post = (body: unknown, headers: Record<string, string> = {}, path = "/mcp") =>
    fetch(new URL(path, server.mcpUrl), {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    });
  const call = (headers?: Record<string, string>, params: object = { name: "work" }) =>
    post({ jsonrpc: "2.0", id: 1, method: "tools/call", params }, headers);
  const pay = (amountRaw: string) =>
    ((options.rpcClient as MockNanoRpcClient | undefined) ?? rpc).registerSend(
      { account: PAYER, representative: MERCHANT, payTo: MERCHANT, amountRaw },
      { local_timestamp: String(state.now) }
    ).hash;
  /** Gets an invoice, pays it and returns the header with the proof. */
  const buy = async () => {
    const invoice = decodePaymentRequired((await call()).headers.get("PAYMENT-REQUIRED")!);
    if (!invoice.ok) throw new Error(invoice.error);
    const [accepted] = invoice.value.accepts;
    return {
      "PAYMENT-SIGNATURE": encodeBase64Json({
        x402Version: 2,
        accepted,
        resource: invoice.value.resource,
        payload: { hash: pay(accepted.amount), challengeId: accepted.extra?.challengeId },
      }),
    };
  };
  const topup = async () => {
    const intentRes = await post({ amountXno: "0.01" }, {}, "/sessions/topup/intent");
    const intent = (await intentRes.json()) as Json;
    const body = { intentToken: intent.intentToken, hash: pay(intent.amountRaw) };
    const submit = async () => (await (await post(body, {}, "/sessions/topup")).json()) as Json;
    return { submit, session: await submit() };
  };
  const balance = async (sessionId: string) =>
    BigInt((await server.ledger.balance(sessionId)).balanceRaw);
  return { server, state, seen, rpc, post, call, buy, topup, balance };
}

describe("G3: --public-url", () => {
  /** fetch() does not let us choose the Host header. */
  function request(mcpUrl: string, host: string): Promise<{ status: number; invoice?: string }> {
    return new Promise((resolve, reject) => {
      const req = http.request(
        mcpUrl,
        { method: "POST", headers: { "Content-Type": "application/json", Host: host } },
        (res) => {
          res.resume();
          const header = res.headers["payment-required"] as string | undefined;
          const decoded = header ? decodePaymentRequired(header) : undefined;
          resolve({
            status: res.statusCode!,
            invoice: decoded?.ok ? decoded.value.resource.url : undefined,
          });
        }
      );
      req.on("error", reject);
      req.end(
        JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "work" } })
      );
    });
  }

  it("is accepted as Host and advertised in invoices; other hosts are refused", async () => {
    for (const publicUrl of ["https://mcp.example.com", "https://mcp.example.com/mcp"]) {
      const { server } = await setup({ publicUrl });
      for (const host of ["mcp.example.com", "mcp.example.com:443"]) {
        const res = await request(server.mcpUrl, host);
        expect(res.status).toBe(402);
        expect(res.invoice).toMatch(/^https:\/\/mcp\.example\.com\/mcp/);
        expect(res.invoice).not.toContain("/mcp/mcp");
      }
      expect((await request(server.mcpUrl, "evil.example.com")).status).toBe(403);
      expect((await request(server.mcpUrl, "mcp.example.com:8443")).status).toBe(403);
    }
  });

  it("advertises the address the client used when no public URL is set", async () => {
    const { server } = await setup();
    const { port } = new URL(server.mcpUrl);
    expect((await request(server.mcpUrl, `localhost:${port}`)).invoice).toContain(
      `http://localhost:${port}/`
    );
    expect((await request(server.mcpUrl, "mcp.example.com")).status).toBe(403);
  });
});

describe("G4: strangers cannot disturb the shared connection", () => {
  it("forwards only free, harmless methods", async () => {
    const { post, seen } = await setup();
    const blocked = [
      "notifications/cancelled",
      "notifications/progress",
      "notifications/roots/list_changed",
      "logging/setLevel",
      "resources/subscribe",
    ];
    for (const method of blocked) {
      for (const id of [{ id: 1 }, {}]) {
        expect((await post({ jsonrpc: "2.0", ...id, method })).status).toBe(403);
      }
    }
    expect(seen.some((m) => blocked.includes(m.method))).toBe(false);
    expect((await post({ jsonrpc: "2.0", id: 1, method: "tools/list" })).status).toBe(200);
  });

  it("initializes the server once, whatever clients do", async () => {
    const { post, seen } = await setup();
    for (let i = 0; i < 3; i++) {
      const res = await post({
        jsonrpc: "2.0",
        id: i,
        method: "initialize",
        params: { protocolVersion: "2024-11-05" },
      });
      expect(((await res.json()) as Json).result.protocolVersion).toBe("2024-11-05");
      const done = await post({ jsonrpc: "2.0", method: "notifications/initialized" });
      expect(done.status).toBe(202);
    }
    expect(seen.filter((m) => m.method === "initialize")).toHaveLength(1);
    expect(seen.filter((m) => m.method === "notifications/initialized")).toHaveLength(1);
  });
});

describe("G5 and G6: paid calls that fail", () => {
  const notRun: Tool = () => {
    throw new UpstreamNotExecutedError("process is not running");
  };
  const unknown: Tool = () => {
    throw new UpstreamOutcomeUnknownError("connection lost");
  };

  it("lets the same proof pay once more when the tool did not run", async () => {
    const { call, buy, state } = await setup({}, notRun);
    const proof = await buy();
    const failed = await call(proof);
    expect(failed.status).toBe(502);
    expect(failed.headers.get("PAYMENT-RESPONSE")).toBeTruthy();
    expect(((await failed.json()) as Json).error.data).toMatchObject({
      resumable: true,
      outcome: "not_executed",
    });
    state.tool = () => ({ result: { ok: true } });
    const answers = await Promise.all([call(proof), call(proof), call(proof)]);
    expect(answers.map((r) => r.status).sort()).toEqual([200, 409, 409]);
  });

  it("neither refunds nor repeats a call that may have run", async () => {
    const { call, buy, topup, state, balance } = await setup({}, unknown);
    const proof = await buy();
    const failed = await call(proof);
    expect(failed.status).toBe(504);
    expect(((await failed.json()) as Json).error.data).toMatchObject({
      refunded: false,
      resumable: false,
      outcome: "unknown",
    });
    state.tool = () => ({ result: {} });
    expect((await call(proof)).status).toBe(409);
    expect(state.runs).toBe(1);

    state.tool = unknown;
    const { session } = await topup();
    await call(bearer(session.token));
    expect(await balance(session.sessionId)).toBeLessThan(BigInt(session.balanceRaw));
  });

  it("gives session money back when the tool did not run or refused the arguments", async () => {
    const { call, topup, state, balance } = await setup({}, notRun);
    const { session } = await topup();
    const auth = bearer(session.token);
    expect((await call(auth)).status).toBe(502);
    state.tool = () => ({ error: { code: -32602, message: "Unknown tool" } });
    expect((await call(auth)).status).toBe(200);
    expect(await balance(session.sessionId)).toBe(BigInt(session.balanceRaw));
    state.tool = () => ({ error: { code: -32000, message: "Failed halfway" } });
    await call(auth);
    expect(await balance(session.sessionId)).toBeLessThan(BigInt(session.balanceRaw));
  });
});

describe("prepaid sessions", () => {
  it("repeats a lost top-up reply without crediting twice", async () => {
    const { topup, balance } = await setup();
    const { submit, session } = await topup();
    expect((await submit()).sessionId).toBe(session.sessionId);
    expect(await balance(session.sessionId)).toBe(BigInt(session.balanceRaw));
  });

  it("renews expired tokens, but not forged, revoked or very old ones", async () => {
    const { topup, post, call, state, server } = await setup({ renewalGraceSeconds: 1000 });
    const { session } = await topup();
    const renew = (token: string) => post({}, bearer(token), "/sessions/renew");
    state.now = session.expiresAt + 10;
    expect((await call(bearer(session.token))).status).not.toBe(200);
    const res = await renew(session.token);
    expect(res.status).toBe(200);
    const fresh = (await res.json()) as Json;
    expect(fresh.sessionId).toBe(session.sessionId);
    expect((await call(bearer(fresh.token))).status).toBe(200);

    const forged = await signSessionToken(session.sessionId, `${SECRET}x`, {
      nowSeconds: state.now,
    });
    expect((await renew(forged)).status).toBe(401);
    state.now = session.expiresAt + 1001;
    expect((await renew(session.token)).status).toBe(401);
    await server.ledger.revokeSession!(session.sessionId);
    expect((await renew(fresh.token)).status).toBe(401);
    expect((await call(bearer(fresh.token))).status).not.toBe(200);
  });
});

describe("G7: HTTP upstreams", () => {
  it("speaks Streamable HTTP: Accept, sessions, event streams and unique ids", async () => {
    let sessions = 0;
    const seen: Json[] = [];
    const url = await listen((req, res) => {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        if (req.method === "DELETE") return res.writeHead(204).end();
        const message = JSON.parse(raw) as JsonRpcRequest;
        seen.push({
          method: message.method,
          id: message.id,
          accept: req.headers.accept,
          session: req.headers["mcp-session-id"],
          version: req.headers["mcp-protocol-version"],
        });
        if (message.method === "initialize") {
          res.writeHead(200, {
            "Content-Type": "application/json",
            "Mcp-Session-Id": `s${++sessions}`,
          });
          const result = { protocolVersion: "2025-06-18" };
          return res.end(JSON.stringify({ jsonrpc: "2.0", id: message.id, result }));
        }
        if (req.headers["mcp-session-id"] !== `s${sessions}`) return res.writeHead(404).end();
        if (message.id === undefined) return res.writeHead(202).end();
        res.writeHead(200, { "Content-Type": "text/event-stream" });
        res.write(`: hello\r\ndata: {"jsonrpc":"2.0","method":"notifications/progress"}\r\n\r\n`);
        res.write(`data: {"jsonrpc":"2.0",\r\ndata: "id":${message.id},"result":{"ok":1}}\r\n\r\n`);
        // The stream stays open: the client must not wait for its end.
      });
    });
    const upstream = new HttpMcpUpstream({ url, timeoutMs: 2000 });
    await upstream.send({ jsonrpc: "2.0", id: 0, method: "initialize", params: {} });
    const list = { jsonrpc: "2.0" as const, id: "same", method: "tools/list" };
    const reply = { jsonrpc: "2.0", id: "same", result: { ok: 1 } };
    expect(await Promise.all([upstream.send(list), upstream.send(list)])).toEqual([reply, reply]);
    expect(new Set(seen.map((s) => s.id)).size).toBe(3);
    expect(seen.at(-1)).toMatchObject({
      accept: "application/json, text/event-stream",
      session: "s1",
      version: "2025-06-18",
    });

    sessions++; // the server restarted and forgot the session
    expect(await upstream.send(list)).toEqual(reply);
    expect(seen.at(-1)).toMatchObject({ session: "s3" });
    await upstream.close();
  });

  it("tells calls that did not run from calls that may have run", async () => {
    let status = 200;
    let body = "";
    const url = await listen((req, res) => {
      if (status === 0) return void req.socket.destroy();
      res.writeHead(status, { "Content-Type": "application/json" }).end(body);
    });
    const send = (target = url) =>
      new HttpMcpUpstream({ url: target, timeoutMs: 2000 }).send({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
      });
    for (const s of [302, 400, 401, 404, 429]) {
      status = s;
      await expect(send()).rejects.toBeInstanceOf(UpstreamNotExecutedError);
    }
    for (const s of [0, 408, 500, 503]) {
      status = s;
      await expect(send()).rejects.toBeInstanceOf(UpstreamOutcomeUnknownError);
    }
    status = 200;
    for (const text of ["not json", '{"jsonrpc":"2.0","id":999,"result":{}}']) {
      body = text;
      await expect(send()).rejects.toBeInstanceOf(UpstreamOutcomeUnknownError);
    }
    // A port that was just closed refuses connections.
    const closed = http.createServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const { port } = closed.address() as AddressInfo;
    await new Promise((resolve) => closed.close(resolve));
    await expect(send(`http://127.0.0.1:${port}/`)).rejects.toBeInstanceOf(
      UpstreamNotExecutedError
    );
  });

  it("treats a stdio server that dies during a call as an unknown outcome", async () => {
    const upstream = new StdioMcpUpstream({
      command: process.execPath,
      args: ["-e", "process.stdin.once('data', () => process.exit(1))"],
    });
    cleanups.push(() => upstream.close());
    const message = { jsonrpc: "2.0" as const, id: 1, method: "tools/call" };
    await expect(upstream.send(message)).rejects.toBeInstanceOf(UpstreamOutcomeUnknownError);
    await expect(upstream.send(message)).rejects.toBeInstanceOf(UpstreamNotExecutedError);
  });
});

describe("G10: ledger files", () => {
  const block = "A".repeat(64);
  const files = [
    {
      name: "gateway ledger",
      open: (file: string) => new PersistentLedgerClient(file),
      damaged: {
        version: 1,
        sessions: [],
        usedChallenges: [],
        claimedBlocks: [[block, { hash: block }]],
      },
    },
    {
      name: "spend ledger",
      open: (file: string) => new AgentSpendPolicy({ ledgerFile: file }),
      damaged: {
        version: 1,
        entries: [{ id: "x", timestampMs: Date.now(), amountRaw: "-5", to: MERCHANT }],
      },
    },
  ];

  it.each(files)("refuses a damaged $name instead of skipping entries", ({ open, damaged }) => {
    const file = join(tempDir(), "ledger.json");
    writeFileSync(file, JSON.stringify(damaged));
    expect(() => open(file)).toThrow();
    // The failed attempt must not keep the file locked.
    rmSync(file);
    expect(existsSync(`${file}.lock`)).toBe(false);
  });

  it.each(files)("lets only one process use a $name", async ({ open }) => {
    const file = join(tempDir(), "ledger.json");
    const lock = `${file}.lock`;
    const mine = open(file);
    const owner = JSON.parse(readFileSync(lock, "utf8")) as Record<string, unknown>;
    mine.close();
    expect(existsSync(lock)).toBe(false);

    // Another process that really runs and holds the file.
    const lockModule = join(dirname(file), "lock.cjs");
    buildSync({
      entryPoints: [join(ROOT, "src/file-lock.ts")],
      bundle: true,
      platform: "node",
      format: "cjs",
      outfile: lockModule,
    });
    const other = spawn(process.execPath, [
      "-e",
      `require(${JSON.stringify(lockModule)}).lockLedgerFile(${JSON.stringify(file)}, { beatMs: 50 });
       console.log("locked"); setInterval(() => {}, 1000);`,
    ]);
    const exited = new Promise((resolve) => other.once("exit", resolve));
    cleanups.push(() => (other.kill(), exited));
    await new Promise((resolve) => other.stdout.once("data", resolve));
    expect(() => open(file)).toThrow(/in use/);
    other.kill();
    await exited;

    // It left the lock behind, or a dead process with our name did.
    open(file).close();
    const dead = spawnSync(process.execPath, ["-e", ""]).pid;
    writeFileSync(lock, JSON.stringify({ ...owner, pid: dead, id: "other" }));
    open(file).close();
  });

  it("does not take a payment that it cannot write down", async () => {
    const broken = new PersistentLedgerClient(join(tempDir(), "ledger.json"));
    cleanups.push(() => broken.close());
    (broken as unknown as { save: () => void }).save = () => {
      throw new Error("disk full");
    };
    await expect(
      broken.redeem({
        hash: block,
        challengeId: "c1",
        statelessChallenge: true,
        payer: PAYER,
        amountRaw: "5",
        resource: "r",
        payTo: MERCHANT,
        network: "nano:mainnet",
      })
    ).rejects.toThrow(/disk full/);
    expect(await broken.isBlockClaimed(block)).toBe(false);
    await expect(broken.credit("s1", "5")).rejects.toThrow(/disk full/);
    expect((await broken.balance("s1")).balanceRaw).toBe("0");
  });

  it("keeps failed payments and revoked sessions across a restart", async () => {
    const ledgerFile = join(tempDir(), "ledger.json");
    const first = await setup({ ledgerFile }, () => {
      throw new UpstreamNotExecutedError("down");
    });
    const proof = await first.buy();
    expect((await first.call(proof)).status).toBe(502);
    const { session } = await first.topup();
    await first.server.ledger.revokeSession!(session.sessionId);
    await first.server.close();

    const second = await setup({ ledgerFile, rpcClient: first.rpc });
    expect((await second.call(proof)).status).toBe(200);
    expect((await second.call(proof)).status).toBe(409);
    expect((await second.post({}, bearer(session.token), "/sessions/renew")).status).toBe(401);
  });
});

describe("G11 and G12: limits and configuration", () => {
  it("limits unpaid requests per client address, but not paid ones", async () => {
    const { post, call, topup } = await setup({ rateLimitPerMinute: 6, trustProxy: true });
    const { session } = await topup();
    const list = async (forwardedFor: string) =>
      (
        await post(
          { jsonrpc: "2.0", id: 1, method: "tools/list" },
          { "X-Forwarded-For": forwardedFor }
        )
      ).status;
    const statuses: number[] = [];
    // The client writes the first entries itself; only the last one is from the proxy.
    for (let i = 0; i < 8; i++) statuses.push(await list(`10.0.0.${i}, 1.2.3.4`));
    expect(statuses).toEqual([200, 200, 200, 200, 200, 200, 429, 429]);
    expect(await list("5.6.7.8")).toBe(200);
    expect((await call({ "X-Forwarded-For": "1.2.3.4" })).status).toBe(429);
    const paid = await call({ "X-Forwarded-For": "1.2.3.4", ...bearer(session.token) });
    expect(paid.status).toBe(200);
  });

  it("prices exactly the tool that is called and passes on nothing else", async () => {
    const { call, topup, seen, state } = await setup({ freeTools: ["free"] });
    expect((await call({}, { name: " free " })).status).toBe(400);
    expect(state.runs).toBe(0);
    const { session } = await topup();
    await call(bearer(session.token), {
      name: "work",
      arguments: { a: 1 },
      extra: "x",
      _meta: { "nano402/payment": "p", keep: 1 },
    });
    expect(seen.at(-1)?.params).toEqual({ name: "work", arguments: { a: 1 }, _meta: { keep: 1 } });
  });

  it("warns about prices for tools that do not exist", async () => {
    const warnings: string[] = [];
    await setup({
      toolPrices: { work: "0.001", wrok: "0.5" },
      onWarning: (text) => warnings.push(text),
    });
    await expect.poll(() => warnings.length).toBe(1);
    expect(warnings[0]).toContain('"wrok"');
  });

  it("refuses the wallet invoice mode and example secrets", async () => {
    await expect(setup({ invoiceMode: "wallet" as "raw" })).rejects.toThrow(/wallet/i);
    await expect(
      setup({ sessionSecret: "change-me-to-a-long-random-secret" })
    ).rejects.toThrow(/example value/);
  });

  it("explains the removed option and guards the forced release on the command line", () => {
    const ledgerFile = join(tempDir(), "spend.json");
    const txHash = "B".repeat(64);
    const entry = {
      id: "res_1",
      timestampMs: Date.now(),
      amountRaw: "5",
      to: MERCHANT,
      status: "refused",
      txHash,
      block: {},
    };
    writeFileSync(ledgerFile, JSON.stringify({ version: 1, entries: [entry] }));
    const cliFile = join(tempDir(), "cli.cjs");
    buildSync({
      entryPoints: [join(ROOT, "src/cli.ts")],
      bundle: true,
      platform: "node",
      format: "cjs",
      outfile: cliFile,
    });
    const cli = (...args: string[]) =>
      spawnSync(process.execPath, [cliFile, ...args], { encoding: "utf8" });
    expect(cli("proxy", "--invoice-mode", "wallet").stderr).toMatch(/was removed/);
    expect(cli("proxy", "--tool-timeout", "0").stderr).toMatch(/--tool-timeout must be/);
    expect(cli("wallet", "--request-timeout", "0").stderr).toMatch(/--request-timeout must be/);

    const release = ["release-payment", "--ledger-file", ledgerFile, "--hash", txHash];
    const refused = cli(...release);
    expect(refused.status).toBe(1);
    expect(refused.stderr).toMatch(/WARNING.*MORE than its caps/s);
    expect(readFileSync(ledgerFile, "utf8")).toContain(txHash);
    expect(cli(...release, "--force").status).toBe(0);
    expect(readFileSync(ledgerFile, "utf8")).not.toContain(txHash);
  }, 20_000);
});
