import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { block as nanoBlock, wallet as nanoWallet } from "../src/nano-web";
import { computeStateBlockHash } from "../src/nano402/blake2b";
import type { NanoRpcClient, NanoSignedStateBlock } from "../src/nano402/rpc";
import { xnoToRaw } from "../src/nano402/x402";
import { createMcpPaywallServer, type McpPaywallInstance } from "../src/paywall-server";
import { AgentSpendPolicy } from "../src/policy";
import { NanoAgentSigner } from "../src/signer";
import { StdioMcpUpstream } from "../src/upstream";
import { AgentWalletMcpServer } from "../src/wallet-mcp";

const __dirname = dirname(fileURLToPath(import.meta.url));
const MOCK_SERVER = join(__dirname, "mock-mcp-server.mjs");

const AGENT_SEED = "0000000000000000000000000000000000000000000000000000000000000042";
const MERCHANT =
  "nano_1b5ggqf3bue5urkm3k6xh9a5iwz6jsqi5d8kd3br5h1gomrmbjofn4a7e11d";

let server: McpPaywallInstance | null = null;
afterEach(async () => {
  if (server) {
    await server.close();
    server = null;
  }
});

describe("AgentWalletMcpServer end-to-end with Nano402 MCP Paywall", () => {
  it("never leaks secrets, pays within policy caps, and blocks overpriced tools", async () => {
    const nowSec = 1_750_000_000;
    const agentAcct = nanoWallet.legacyAccounts(AGENT_SEED, 0, 0)[0];
    const openBlock = nanoBlock.receive(
      {
        walletBalanceRaw: "0",
        toAddress: agentAcct.address,
        representativeAddress: agentAcct.address,
        frontier: "0".repeat(64),
        transactionHash: "A".repeat(64),
        amountRaw: xnoToRaw("1").toString(),
        work: "0000000000000001",
      },
      agentAcct.privateKey
    ) as NanoSignedStateBlock;
    const openHash = computeStateBlockHash(openBlock)!;
    const blockStore = new Map<string, NanoSignedStateBlock>([[openHash, openBlock]]);
    const processed = new Map<string, { block: NanoSignedStateBlock; amount: string }>();
    let agentBalance = xnoToRaw("1");
    let agentFrontier = openHash;

    // Build signer first using a mock fetchImpl speaking Nano HTTP JSON-RPC.
    let agentAddress = "";
    const mockRpcFetch: typeof fetch = async (_input, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as {
        action?: string;
        hash?: string;
        block?: NanoSignedStateBlock;
      };
      if (body.action === "account_balance") {
        return Response.json({ balance: agentBalance.toString(), receivable: "0" });
      }
      if (body.action === "account_info") {
        return Response.json({
          frontier: agentFrontier,
          balance: agentBalance.toString(),
          representative: agentAddress,
        });
      }
      if (body.action === "block_info" && body.hash) {
        const blk = blockStore.get(body.hash.toUpperCase());
        if (!blk) return Response.json({ error: "Block not found" });
        return Response.json({ block_account: blk.account, contents: blk });
      }
      if (body.action === "work_generate") {
        return Response.json({ work: "0123456789abcdef" });
      }
      if (body.action === "process" && body.block) {
        const hash = computeStateBlockHash(body.block)!;
        const nextBal = BigInt(body.block.balance);
        const amount = (agentBalance - nextBal).toString();
        agentBalance = nextBal;
        agentFrontier = hash;
        blockStore.set(hash, body.block);
        processed.set(hash, { block: body.block, amount });
        return Response.json({ hash });
      }
      return Response.json({ error: "Unsupported mock RPC action" });
    };

    const verifyRpc: NanoRpcClient = {
      async process(b) {
        const hash = computeStateBlockHash(b)!;
        if (!processed.has(hash)) {
          const nextBal = BigInt(b.balance);
          const amount = (agentBalance - nextBal).toString();
          agentBalance = nextBal;
          agentFrontier = hash;
          processed.set(hash, { block: b, amount });
        }
        return { hash };
      },
      async blockInfo(hash) {
        const rec = processed.get(hash.toUpperCase());
        if (!rec) {
          const earlier = blockStore.get(hash.toUpperCase());
          return earlier
            ? { block_account: earlier.account, confirmed: "true", contents: earlier }
            : { error: "Block not found" };
        }
        return {
          block_account: rec.block.account,
          amount: rec.amount,
          balance: rec.block.balance,
          height: "2",
          local_timestamp: String(nowSec),
          confirmed: "true",
          subtype: "send",
          contents: {
            ...rec.block,
            link_as_account: MERCHANT,
          },
        };
      },
    };

    const signer = new NanoAgentSigner({
      seed: AGENT_SEED,
      rpcUrl: "https://mock-rpc.local",
      fetchImpl: mockRpcFetch,
    });
    agentAddress = signer.address;

    const policy = new AgentSpendPolicy({
      maxPerCallXno: "0.005",
      maxPerDayXno: "0.01",
      allowLocalhost: true,
    });

    const walletMcp = new AgentWalletMcpServer({
      signer,
      policy,
      network: "nano:mainnet",
      nowSeconds: () => nowSec,
    });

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
      rpcClient: verifyRpc,
      sessionSecret: "test-mcp-secret-0123456789abcdef",
      nowSeconds: () => nowSec,
      port: 0,
    });

    // 1. nano_wallet_info never leaks seed or privateKey
    const infoRes = await walletMcp.handleJsonRpc({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "nano_wallet_info", arguments: {} },
    });
    const infoText = (infoRes?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(infoText).toContain(agentAddress);
    expect(infoText).not.toContain(AGENT_SEED);
    expect(infoText.toLowerCase()).not.toContain("privatekey");

    // 2. Paid MCP call within policy succeeds automatically!
    const cheapCall = await walletMcp.handleJsonRpc({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "nano_call_paid_mcp",
        arguments: {
          mcpUrl: server.mcpUrl,
          toolName: "cheap_echo",
          arguments: { msg: "autonomous agent!" },
        },
      },
    });
    const cheapPayload = JSON.parse(
      (cheapCall?.result as { content: Array<{ text: string }> }).content[0].text
    ) as {
      status: number;
      paid: boolean;
      txHash: string;
      mcpResponse: { result: { content: Array<{ text: string }> } };
    };
    expect(cheapPayload.status).toBe(200);
    expect(cheapPayload.paid).toBe(true);
    expect(cheapPayload.txHash).toMatch(/^[0-9A-F]{64}$/);
    const inner = JSON.parse(cheapPayload.mcpResponse.result.content[0].text) as {
      args: { msg: string };
    };
    expect(inner.args.msg).toBe("autonomous agent!");

    // 3. Overpriced MCP call (0.05 > 0.005 cap) is REFUSED with zero broadcast!
    const countBefore = processed.size;
    const expensiveCall = await walletMcp.handleJsonRpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "nano_call_paid_mcp",
        arguments: {
          mcpUrl: server.mcpUrl,
          toolName: "expensive_report",
        },
      },
    });
    expect((expensiveCall?.result as { isError?: boolean }).isError).toBe(true);
    const errText = (expensiveCall?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(errText).toMatch(/per-call cap/i);
    expect(processed.size).toBe(countBefore);
  });

  it("blocks dishonest RPC balance lies and keeps daily cap reserved on lost broadcast reply", async () => {
    const agentAcct = nanoWallet.legacyAccounts(AGENT_SEED, 0, 0)[0];
    const openBlock = nanoBlock.receive(
      {
        walletBalanceRaw: "0",
        toAddress: agentAcct.address,
        representativeAddress: agentAcct.address,
        frontier: "0".repeat(64),
        transactionHash: "B".repeat(64),
        amountRaw: xnoToRaw("1").toString(),
        work: "0000000000000001",
      },
      agentAcct.privateKey
    ) as NanoSignedStateBlock;
    const openHash = computeStateBlockHash(openBlock)!;

    // 1. Tampered frontier block signature MUST fail closed
    const lyingSigner = new NanoAgentSigner({
      seed: AGENT_SEED,
      rpcUrl: "https://mock-rpc.local",
      fetchImpl: async (_i, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as { action?: string };
        if (body.action === "account_info") {
          return Response.json({ frontier: openHash, balance: "1", representative: agentAcct.address });
        }
        if (body.action === "block_info") {
          return Response.json({
            block_account: agentAcct.address,
            contents: { ...openBlock, signature: "0".repeat(128) },
          });
        }
        return Response.json({ error: "Unhandled" });
      },
    });
    await expect(lyingSigner.send(MERCHANT, xnoToRaw("0.005"))).rejects.toThrow(/verification/i);

    // 2. Lost broadcast reply holds daily cap reservation so cap cannot be bypassed!
    const flakySigner = new NanoAgentSigner({
      seed: AGENT_SEED,
      rpcUrl: "https://mock-rpc.local",
      fetchImpl: async (_i, init) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as { action?: string };
        if (body.action === "account_info") {
          return Response.json({
            frontier: openHash,
            balance: xnoToRaw("1").toString(),
            representative: agentAcct.address,
          });
        }
        if (body.action === "block_info") {
          return Response.json({
            block_account: agentAcct.address,
            contents: openBlock,
          });
        }
        if (body.action === "work_generate") {
          return Response.json({ work: "0123456789abcdef" });
        }
        if (body.action === "process") {
          throw new Error("Connection reset");
        }
        return Response.json({ error: "Unhandled" });
      },
    });
    const policy = new AgentSpendPolicy({
      maxPerCallXno: "0.005",
      maxPerDayXno: "0.005",
    });
    const mcp = new AgentWalletMcpServer({ signer: flakySigner, policy });

    const first = await mcp.handleJsonRpc({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "nano_send", arguments: { to: MERCHANT, amountXno: "0.005" } },
    });
    expect((first?.result as { isError?: boolean }).isError).toBe(true);
    // Cap MUST still be reserved (remaining 0)!
    expect(policy.getStatus().remainingTodayXno).toBe("0");

    // The same call again offers the same block again; it is not a second payment.
    const repeated = await mcp.handleJsonRpc({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "nano_send", arguments: { to: MERCHANT, amountXno: "0.005" } },
    });
    const textOf = (res: typeof first) =>
      (JSON.parse((res?.result as { content: Array<{ text: string }> }).content[0].text)) as {
        txHash?: string;
      };
    expect(textOf(repeated).txHash).toMatch(/^[0-9A-F]{64}$/);
    expect(textOf(repeated).txHash).toBe(textOf(first).txHash);

    const second = await mcp.handleJsonRpc({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "nano_send", arguments: { to: MERCHANT, amountXno: "0.004" } },
    });
    expect((second?.result as { isError?: boolean }).isError).toBe(true);
    const secondText = (second?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(secondText).toMatch(/24h cap/i);
  });
});
