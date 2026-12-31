import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { block as nanoBlock, tools } from "../src/nano-web";
import type { NanoSignedStateBlock } from "../src/nano402/rpc";
import { xnoToRaw, type PaymentRequirements } from "../src/nano402/x402";
import { AgentSpendPolicy, type AgentPolicyConfig } from "../src/policy";
import { NanoAgentSigner, type NanoAgentSignerOptions } from "../src/signer";
import { AgentWalletMcpServer } from "../src/wallet-mcp";
import { account, AGENT_SEED, callTool, FakeNano, MERCHANT, SENDER_SEED, type RpcBody } from "./fake-nano";

const AGENT = account(AGENT_SEED).address;
const START = xnoToRaw("100");
const DAY_MS = 86_400_000;
const ONE_NODE = "http://a.test";
const TWO_NODES = "http://a.test,http://b.test";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

function tempLedger(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano402-signer-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "spend.json");
}

function setup(rpcUrl = ONE_NODE, config: AgentPolicyConfig = {}, nano = new FakeNano(), options: Partial<NanoAgentSignerOptions> = {}) {
  if (nano.balance(AGENT) === 0n) nano.open(AGENT_SEED, START);
  const signer = new NanoAgentSigner({ seed: AGENT_SEED, rpcUrl, fetchImpl: nano.fetch, ...options });
  const policy = new AgentSpendPolicy({ maxPerCallXno: "0.01", maxPerDayXno: "0.03", ...config });
  cleanups.push(() => policy.close());
  const server = new AgentWalletMcpServer({ signer, policy });
  return {
    nano,
    signer,
    policy,
    server,
    send: (amountXno = "0.01") => callTool(server, "nano_send", { to: MERCHANT, amountXno }),
    spent: () => START - nano.balance(AGENT),
    /** Sum of all payments that were ever signed and given to a node, published or not. */
    signedTotal: () => {
      let total = 0n;
      for (const b of nano.offered.values()) {
        const previous = nano.offered.get(b.previous) ?? nano.blocks.get(b.previous)!;
        total += BigInt(previous.balance) - BigInt(b.balance);
      }
      return total;
    },
    /** Publishes every signed block the nodes ever saw, as an attacker would. */
    publishEverything: () => {
      for (let round = 0; round < nano.offered.size; round++) {
        for (const b of nano.offered.values()) nano.publish(b);
      }
    },
  };
}

/** Node a hides our newer blocks: it reports the frontier `old` and does not know the rest. */
function hides(nano: FakeNano, body: RpcBody, old: string) {
  if (body.action === "account_info") return { frontier: old };
  if (body.action === "block_info" && nano.processed.includes(body.hash!)) {
    return { error: "Block not found" };
  }
  return undefined;
}

const CAP = xnoToRaw("0.03");
/** A second node that is honest but too slow to be of help. */
const isSlow = (url: string) => url.includes("b.test");

describe.each([
  ["one node", ONE_NODE],
  ["an honest but slow second node", TWO_NODES],
])("caps with a lying node and %s", (_name, rpcUrl) => {
  it("(a) counts a payment that is published, called refused and then hidden", async () => {
    const t = setup(rpcUrl);
    let old = t.nano.frontier(AGENT);
    let hidden = false;
    t.nano.before = (body, url) => {
      if (isSlow(url)) return "drop";
      return hidden ? hides(t.nano, body, old) : undefined;
    };
    t.nano.after = (body) => {
      if (body.action !== "process") return undefined;
      hidden = true;
      return { error: "Bad signature" };
    };
    for (let i = 1; i <= 25; i++) {
      // A new request each time; the block is hidden only until the next call.
      await t.send(`0.009${String(i).padStart(2, "0")}`);
      hidden = false;
      old = t.nano.frontier(AGENT);
    }
    t.publishEverything();
    expect(t.nano.processed.length).toBeGreaterThan(0);
    expect(t.spent()).toBeLessThanOrEqual(CAP);
    expect(t.signedTotal()).toBeLessThanOrEqual(CAP);
  });

  it("(b) keeps counting a payment whose place was taken by a smaller one", async () => {
    const t = setup(rpcUrl);
    let phase: "timeout" | "swap" = "timeout";
    t.nano.before = (body, url) => {
      if (isSlow(url)) return "drop";
      if (body.action !== "process") return undefined;
      if (phase === "timeout") return "drop";
      const amount = START - BigInt(body.block!.balance);
      if (amount > xnoToRaw("0.001")) return { error: "Fork" };
      // The node claims to have confirmed the tiny block, but does not publish it.
      return { hash: [...t.nano.offered.keys()].at(-1)! };
    };
    const big = await t.send("0.01");
    expect(big.code).toBe("PAYMENT_UNKNOWN");
    phase = "swap";
    await t.send("0.000001");
    expect(Number(t.policy.getStatus().remainingTodayXno)).toBeLessThanOrEqual(0.02);
    for (let i = 1; i < 20; i++) await t.send(`0.0099${String(i).padStart(2, "0")}`);

    // Now the node publishes the first payment after all.
    t.nano.before = () => undefined;
    t.nano.publish(t.nano.offered.get(big.txHash)!);
    t.publishEverything();
    expect(t.nano.processed).toContain(big.txHash);
    for (let i = 1; i < 10; i++) await t.send(`0.0098${i}`);
    expect(t.signedTotal()).toBeLessThanOrEqual(CAP);
    expect(t.spent()).toBeLessThanOrEqual(CAP);
  });

  it("lets another payment only compete with an unknown one, and counts both", async () => {
    const t = setup(rpcUrl);
    t.nano.before = (body, url) =>
      isSlow(url) || body.action === "process" ? "drop" : undefined;
    const first = await t.send("0.01");
    expect(first).toMatchObject({ isError: true, code: "PAYMENT_UNKNOWN" });
    const second = await t.send("0.005");
    expect(second).toMatchObject({ isError: true, code: "PAYMENT_UNKNOWN" });
    expect([...t.nano.offered.keys()]).toEqual([first.txHash, second.txHash]);
    const [a, b] = t.nano.offered.values();
    expect(a.previous).toBe(b.previous); // so at most one of them can be confirmed
    expect(t.policy.getStatus()).toMatchObject({ reservedXno: "0.015", spentLast24hXno: "0" });
  });

  it("signs nothing while no node says what became of an earlier block", async () => {
    const t = setup(rpcUrl);
    let down = false;
    t.nano.before = (body, url) =>
      down || isSlow(url) || body.action === "process" ? "drop" : undefined;
    const first = await t.send("0.01");
    down = true;
    expect(await t.send("0.005")).toMatchObject({
      isError: true,
      code: "WALLET_BUSY",
      earlierTxHash: first.txHash,
    });
    expect([...t.nano.offered.keys()]).toEqual([first.txHash]);
    expect(t.policy.getStatus()).toMatchObject({ reservedXno: "0.01", spentLast24hXno: "0" });
  });
});

describe("G1: a payment with an unclear outcome", () => {
  it("never exceeds the cap when the node takes blocks but its replies are lost", async () => {
    const t = setup();
    t.nano.after = (body) =>
      body.action === "process" ? new Response("gateway timeout", { status: 504 }) : undefined;
    for (let i = 0; i < 10; i++) await t.send();
    expect(t.spent()).toBe(CAP);
    expect(t.policy.getStatus().spentLast24hXno).toBe("0.03");
  });

  it("a repeated call offers the identical block and reports its success once", async () => {
    const t = setup();
    t.nano.before = (body) =>
      body.action === "process" ? { error: "Insufficient work" } : undefined;
    const first = await t.send();
    expect(first.error).toMatch(/rejected by the nodes.*keeps counting/);
    expect((await t.send()).txHash).toBe(first.txHash);
    expect(t.policy.getStatus()).toMatchObject({ reservedXno: "0.01", remainingTodayXno: "0.02" });
    expect(t.nano.offered.size).toBe(1);

    t.nano.before = () => undefined;
    expect(await t.send()).toMatchObject({ sent: true, hash: first.txHash });
    expect(t.policy.getStatus()).toMatchObject({ reservedXno: "0", spentLast24hXno: "0.01" });
    // Its success has been reported, so the next call is a new payment.
    expect((await t.send()).hash).not.toBe(first.txHash);
    expect(t.spent()).toBe(xnoToRaw("0.02"));
  });

  it("reports a payment that went through as made even when the cap is used up", async () => {
    const t = setup(ONE_NODE, { maxPerDayXno: "0.01" });
    let hide = true;
    const old = t.nano.frontier(AGENT);
    t.nano.before = (body) => (hide ? hides(t.nano, body, old) : undefined);
    t.nano.after = (body) => (body.action === "process" ? "drop" : undefined);
    const first = await t.send();
    expect(first.code).toBe("PAYMENT_UNKNOWN");
    hide = false;
    expect(await t.send()).toMatchObject({ isError: false, sent: true, hash: first.txHash });
    expect(t.spent()).toBe(xnoToRaw("0.01"));
  });

  it("leaves the window 24 hours after the last offer and is then never offered again", async () => {
    let now = 1_750_000_000_000;
    const t = setup(ONE_NODE, { nowMs: () => now });
    t.nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    const first = await t.send();
    now += DAY_MS - 1000;
    await t.send(); // offered again: counts for another day
    now += DAY_MS - 1000;
    expect(t.policy.getStatus().reservedXno).toBe("0.01");
    now += 2000;
    expect(t.policy.getStatus().reservedXno).toBe("0");
    t.nano.before = () => undefined;
    t.nano.offered.clear();
    expect(await t.send("0.005")).toMatchObject({ sent: true });
    expect(t.nano.offered.has(first.txHash)).toBe(false);
  });

  it("is only released by an explicit, forced action", async () => {
    const t = setup();
    t.nano.before = (body) => (body.action === "process" ? { error: "Fork" } : undefined);
    const { txHash } = await t.send();
    expect(() => t.policy.forceReleasePayment(txHash, {} as { force: true })).toThrow(/force/);
    expect(t.policy.getStatus().reservedXno).toBe("0.01");
    t.policy.forceReleasePayment(txHash, { force: true });
    expect(t.policy.getStatus().reservedXno).toBe("0");

    t.nano.before = () => undefined;
    const paid = await t.send("0.002");
    expect(() => t.policy.forceReleasePayment(paid.hash, { force: true })).toThrow(/was made/);
  });

  it("answers the same invoice with the same payment", async () => {
    const t = setup();
    const requirements: PaymentRequirements = {
      scheme: "exact",
      network: "nano:mainnet",
      asset: "XNO",
      amount: xnoToRaw("0.001").toString(),
      payTo: MERCHANT,
      maxTimeoutSeconds: 60,
      extra: {},
    };
    const pay = () => t.signer.pay(requirements, { url: "http://x.test" });
    t.nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    await expect(pay()).rejects.toMatchObject({ code: "PAYMENT_UNKNOWN" });
    t.nano.before = () => undefined;
    const proof = await pay();
    expect((await pay()).hash).toBe(proof.hash);
    expect(t.nano.processed).toEqual([proof.hash]);
  });
});

describe("restart of the wallet", () => {
  it("offers the identical block and reports the payment as made, not as failed", async () => {
    const ledgerFile = tempLedger();
    const before = setup(ONE_NODE, { ledgerFile });
    before.nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    const first = await before.send();
    expect(first.code).toBe("PAYMENT_UNKNOWN");
    before.policy.close();

    before.nano.before = () => undefined;
    const after = setup(ONE_NODE, { ledgerFile }, before.nano);
    expect(after.policy.getStatus().reservedXno).toBe("0.01");
    expect(await after.send()).toMatchObject({ sent: true, hash: first.txHash });
    expect(after.nano.processed).toEqual([first.txHash]);
  });

  it("still recognises an older, validly signed block of our own account", async () => {
    const ledgerFile = tempLedger();
    const before = setup(ONE_NODE, { ledgerFile });
    // Older than anything in the spend ledger.
    const oldest = before.nano.frontier(AGENT);
    before.nano.sendTo(AGENT_SEED, MERCHANT, 5n);
    before.nano.sendTo(AGENT_SEED, MERCHANT, 5n);
    await before.send("0.001");
    const older = before.nano.frontier(AGENT);
    await before.send("0.002");
    await before.send("0.003");
    before.policy.close();

    for (const old of [oldest, older]) {
      const t = setup(ONE_NODE, { ledgerFile }, before.nano);
      t.nano.after = (body, _url, answer) =>
        body.action === "account_info" ? { ...answer, frontier: old } : undefined;
      const newest = t.nano.frontier(AGENT);
      const sent = await t.send(old === oldest ? "0.004" : "0.005");
      expect(sent).toMatchObject({ sent: true });
      expect(t.nano.blocks.get(sent.hash)!.previous).toBe(newest);
      t.policy.close();
    }
    expect(before.spent()).toBe(xnoToRaw("0.015") + 10n);
  });
});

describe("G2: a lying node cannot make the wallet send more than asked", () => {
  it("ignores the balance claimed in account_info and account_balance", async () => {
    const t = setup();
    t.nano.after = (body, _url, answer) =>
      body.action.startsWith("account_")
        ? { ...answer, balance: xnoToRaw("1").toString() }
        : undefined;
    expect(await t.send("0.001")).toMatchObject({ sent: true });
    expect(t.spent()).toBe(xnoToRaw("0.001"));
    expect((await callTool(t.server, "nano_wallet_info")).balanceXno).toBe("99.999");
  });

  it("refuses to sign when the frontier block does not match its hash", async () => {
    const t = setup();
    t.nano.after = (body, _url, answer) =>
      body.action === "block_info" && answer.contents
        ? { ...answer, contents: { ...answer.contents, balance: xnoToRaw("1").toString() } }
        : undefined;
    expect((await t.send("0.001")).error).toMatch(/verification/);
    expect(t.nano.offered.size).toBe(0);
    expect(t.policy.getStatus().reservedXno).toBe("0");
  });

  /** Makes a block on our account's frontier, signed with any key, our new frontier. */
  function plant(
    nano: FakeNano,
    signingKey: string,
    change: { link: string; amountRaw?: string; representative?: string }
  ) {
    const signed = nanoBlock.send(
      {
        walletBalanceRaw: nano.balance(AGENT).toString(),
        fromAddress: AGENT,
        toAddress: tools.publicKeyToAddress(change.link),
        representativeAddress: change.representative ?? AGENT,
        frontier: nano.frontier(AGENT),
        amountRaw: change.amountRaw ?? "0",
        work: "0123456789abcdef",
      },
      signingKey
    ) as NanoSignedStateBlock;
    expect(nano.publish(signed)).toHaveProperty("hash");
    nano.processed.length = 0;
    return nano.frontier(AGENT);
  }
  const EPOCH = account("0".repeat(62) + "44");
  const EPOCH_LINK = Buffer.from("epoch v2 block").toString("hex").padEnd(64, "0").toUpperCase();
  const epochSigners = { v1: MERCHANT, v2: EPOCH.address };

  it("does not build on an invented block that we never signed", async () => {
    // An ordinary block with a foreign signature, and an epoch block by the wrong signer.
    for (const [key, link] of [
      [EPOCH.privateKey, "A".repeat(64)],
      [account(SENDER_SEED).privateKey, EPOCH_LINK],
    ]) {
      const t = setup(ONE_NODE, {}, new FakeNano(), { epochSigners });
      plant(t.nano, key, { link });
      expect((await t.send("0.001")).error).toMatch(/verification/);
      expect(t.nano.offered.size).toBe(0);
      expect(t.policy.getStatus().reservedXno).toBe("0");
    }
  });

  it("builds on a genuine epoch block, but only for the right network", async () => {
    const t = setup(ONE_NODE, {}, new FakeNano(), { epochSigners });
    const epoch = plant(t.nano, EPOCH.privateKey, { link: EPOCH_LINK });
    const sent = await t.send("0.001");
    expect(sent).toMatchObject({ sent: true });
    expect(t.nano.blocks.get(sent.hash)!.previous).toBe(epoch);
    expect(t.spent()).toBe(xnoToRaw("0.001"));

    const main = setup();
    plant(main.nano, EPOCH.privateKey, { link: EPOCH_LINK });
    expect((await main.send("0.001")).error).toMatch(/verification/);
  });

  it("refuses an epoch block that changes the balance or representative", async () => {
    for (const change of [{ amountRaw: "5" }, { representative: MERCHANT }]) {
      const t = setup(ONE_NODE, {}, new FakeNano(), { epochSigners });
      plant(t.nano, EPOCH.privateKey, { link: EPOCH_LINK, ...change });
      expect((await t.send("0.001")).error).toMatch(/changes the balance or representative/);
      expect(t.nano.offered.size).toBe(0);
    }
  });

  it.each(["a.test", "b.test"])("prefers the newest frontier when %s serves an old block", async (liar) => {
    const t = setup(TWO_NODES);
    const old = t.nano.frontier(AGENT);
    t.nano.sendTo(AGENT_SEED, MERCHANT, xnoToRaw("1"));
    t.nano.sendTo(AGENT_SEED, MERCHANT, xnoToRaw("1"));
    const newest = t.nano.frontier(AGENT);
    t.nano.after = (body, url, answer) =>
      body.action === "account_info" && url.includes(liar)
        ? { ...answer, frontier: old }
        : undefined;
    const sent = await t.send("0.001");
    expect(t.nano.blocks.get(sent.hash)!.previous).toBe(newest);
  });

  it("sends only the asked amount when the only node serves an old block", async () => {
    const t = setup();
    const old = t.nano.frontier(AGENT);
    t.nano.sendTo(AGENT_SEED, MERCHANT, xnoToRaw("1"));
    t.nano.after = (body, _url, answer) =>
      body.action === "account_info" ? { ...answer, frontier: old } : undefined;
    expect((await t.send("0.001")).error).toMatch(/Fork/);
    const [signed] = t.nano.offered.values();
    expect(BigInt(t.nano.blocks.get(old)!.balance) - BigInt(signed.balance)).toBe(xnoToRaw("0.001"));
    expect(t.policy.getStatus().reservedXno).toBe("0.001");
  });

  it("pockets the proven amount and skips blocks it cannot verify", async () => {
    const t = setup();
    t.nano.open(SENDER_SEED, xnoToRaw("50"));
    const legacy = t.nano.sendTo(SENDER_SEED, MERCHANT, xnoToRaw("1"));
    const unprovable = t.nano.sendTo(SENDER_SEED, AGENT, xnoToRaw("2"));
    t.nano.sendTo(SENDER_SEED, AGENT, xnoToRaw("3"));
    t.nano.after = (body) =>
      body.action === "block_info" && body.hash === legacy
        ? { contents: { type: "send", balance: "00" } }
        : undefined;
    const res = await callTool(t.server, "nano_receive_pending");
    expect(res.received).toHaveLength(1);
    expect(res.skipped).toEqual([{ hash: unprovable, reason: expect.stringMatching(/legacy/) }]);
    // The node claims 1 raw for each block; the proven 3 XNO are pocketed.
    expect(t.nano.balance(AGENT)).toBe(START + xnoToRaw("3"));
  });

  it("does not take a receivable block that pays someone else", async () => {
    const t = setup();
    t.nano.open(SENDER_SEED, xnoToRaw("50"));
    const foreign = t.nano.sendTo(SENDER_SEED, MERCHANT, xnoToRaw("1"));
    t.nano.before = (body) =>
      body.action === "receivable" ? { blocks: { [foreign]: "1" } } : undefined;
    const res = await callTool(t.server, "nano_receive_pending");
    expect(res.received).toEqual([]);
    expect(res.skipped[0].reason).toMatch(/does not target/);
  });

  it("finishes a receive with an unknown outcome when asked to receive again", async () => {
    const t = setup();
    t.nano.open(SENDER_SEED, xnoToRaw("50"));
    t.nano.sendTo(SENDER_SEED, AGENT, xnoToRaw("3"));
    t.nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    const res = await callTool(t.server, "nano_receive_pending");
    expect(res.unresolved).toMatch(/^[0-9A-F]{64}$/);
    t.nano.before = () => undefined;
    const again = await callTool(t.server, "nano_receive_pending");
    expect(again.received).toEqual([res.unresolved]);
    expect(await t.send()).toMatchObject({ sent: true });
    expect(t.nano.balance(AGENT)).toBe(START + xnoToRaw("2.99"));
  });

  it("does not lose money when a payment takes the place of an unknown receive", async () => {
    const t = setup();
    t.nano.open(SENDER_SEED, xnoToRaw("50"));
    t.nano.sendTo(SENDER_SEED, AGENT, xnoToRaw("3"));
    t.nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    await callTool(t.server, "nano_receive_pending");
    t.nano.before = () => undefined;
    const sent = await t.send();
    expect(t.nano.processed).toEqual([sent.hash]);
    expect((await callTool(t.server, "nano_receive_pending")).received).toHaveLength(1);
    expect(t.nano.balance(AGENT)).toBe(START + xnoToRaw("2.99"));
  });
});
