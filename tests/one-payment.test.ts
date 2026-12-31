import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { computeStateBlockHash } from "../src/nano402/blake2b";
import type { NanoSignedStateBlock } from "../src/nano402/rpc";
import { encodePaymentRequired, rawToXno, xnoToRaw, type PaymentRequirements } from "../src/nano402/x402";
import { AgentSpendPolicy, type SpendRecord } from "../src/policy";
import { NanoAgentSigner } from "../src/signer";
import { AgentWalletMcpServer } from "../src/wallet-mcp";
import { account, AGENT_SEED, callTool, FakeNano, MERCHANT, SENDER_SEED, type RpcBody } from "./fake-nano";

// One tool call never causes more than one payment, and a payment is published only for the call
// that asked for it, or for a repeat of that call.

const AGENT = account(AGENT_SEED).address;
const OTHER = account(SENDER_SEED).address;
const START = xnoToRaw("100");
const HOUR = 3600;
const ONE = "http://a.test";
const TWO = "http://a.test,http://b.test";
/** For the random tests: they take seconds, and much longer on a slow machine. No limit for longer runs. */
const LONG = process.env.FUZZ_SEEDS ? 0 : 60_000;

const cleanups: Array<() => unknown> = [];
afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
});

function tempLedger(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano402-one-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "spend.json");
}

function opened(): FakeNano {
  const nano = new FakeNano();
  nano.open(AGENT_SEED, START);
  return nano;
}

/** The same accounts and blocks, but from here on a ledger of its own. */
function copyOf(nano: FakeNano): FakeNano {
  const copy = new FakeNano();
  for (const [k, v] of nano.blocks) copy.blocks.set(k, v);
  for (const [k, v] of nano.frontiers) copy.frontiers.set(k, v);
  return copy;
}

function forward(nano: FakeNano, body: RpcBody): Record<string, unknown> {
  return (nano as unknown as { answer(b: object): Record<string, unknown> }).answer(body);
}

/** Time in seconds, shared by everything in a test. */
const clock = { now: 1_800_000_000 };

function start(ledgerFile: string | undefined, nodes: Record<string, FakeNano>, rpcUrl = ONE, capXno = "10") {
  const signer = new NanoAgentSigner({
    seed: AGENT_SEED,
    rpcUrl,
    fetchImpl: (input, init) => nodes[new URL(String(input)).host[0]].fetch(input, init),
    nowSeconds: () => clock.now,
    timeoutMs: 50,
  });
  const policy = new AgentSpendPolicy({
    maxPerCallXno: "1",
    maxPerDayXno: capXno,
    allowLocalhost: true,
    ledgerFile,
    nowMs: () => clock.now * 1000,
  });
  cleanups.push(() => policy.close());
  const server = new AgentWalletMcpServer({
    signer,
    policy,
    fetchImpl: shop,
    maxRetryDelayMs: 0,
    nowSeconds: () => clock.now,
  });
  return {
    signer,
    policy,
    server,
    send: (amountXno: string, to = MERCHANT) => callTool(server, "nano_send", { to, amountXno }),
    counted: () => xnoToRaw(capXno) - xnoToRaw(policy.getStatus().remainingTodayXno),
  };
}

let challenges = 0;
const sold = new Set<string>();
/** A shop that wants exactly 0.5 XNO, takes any payment proof once, and gives out invoices for a minute. */
const shop: typeof fetch = async (input, init) => {
  const proof = new Headers(init?.headers).get("PAYMENT-SIGNATURE");
  if (proof) {
    const { hash } = JSON.parse(Buffer.from(proof, "base64").toString()).payload;
    if (sold.has(hash)) return new Response("used", { status: 409 });
    sold.add(hash);
    return Response.json({ ok: true });
  }
  const resource = { url: String(input) };
  const accepts: PaymentRequirements[] = [
    {
      scheme: "exact",
      network: "nano:mainnet",
      asset: "XNO",
      amount: xnoToRaw("0.5").toString(),
      payTo: MERCHANT,
      maxTimeoutSeconds: 60,
      extra: { challengeId: `challenge-${++challenges}`, expiresAt: clock.now + 60 },
    },
  ];
  const header = encodePaymentRequired({ x402Version: 2, resource, accepts });
  return new Response("", { status: 402, headers: { "PAYMENT-REQUIRED": header } });
};
const tool = { mcpUrl: "http://127.0.0.1:1/mcp", toolName: "work" };

const losesBlocks = (body: RpcBody) => (body.action === "process" ? ("drop" as const) : undefined);
const works = () => undefined;
const spent = (nano: FakeNano) => START - nano.balance(AGENT);

describe("a payment that was given up", () => {
  it.each([false, true])("is never published by another call (restart: %s)", async (restart) => {
    const nano = opened();
    const ledgerFile = tempLedger();
    let t = start(ledgerFile, { a: nano });
    nano.before = losesBlocks;
    const lost = await callTool(t.server, "nano_call_paid_mcp", tool);
    expect(lost).toMatchObject({ isError: true, code: "PAYMENT_UNKNOWN" });
    clock.now += 2 * HOUR;
    const givenUp = await callTool(t.server, "nano_call_paid_mcp", tool);
    expect(givenUp.hint).toMatch(/invoice is too old/);
    if (restart) {
      t.policy.close();
      t = start(ledgerFile, { a: nano });
    }
    expect(t.policy.getStatus().unresolvedPayments[0]).toMatchObject({ givenUp: true });
    nano.before = works;
    nano.offered.clear();
    const sent = await t.send("0.1");
    expect(sent).toMatchObject({ sent: true });
    expect([...nano.offered.keys()]).toEqual([sent.hash]);
    expect(spent(nano)).toBe(xnoToRaw("0.1"));
    expect(t.counted()).toBe(xnoToRaw("0.6")); // the lost one could have been published
    // The tool can be paid for again, with a new invoice.
    expect(await callTool(t.server, "nano_call_paid_mcp", tool)).toMatchObject({ paid: true });
    expect(spent(nano)).toBe(xnoToRaw("0.6"));
  });

  it.each([false, true])("is not continued by its own request either (restart: %s)", async (restart) => {
    const nano = opened();
    const ledgerFile = tempLedger();
    let t = start(ledgerFile, { a: nano });
    nano.before = losesBlocks;
    const { txHash } = await t.send("0.5");
    const { paymentKey } = t.policy.signedPayments()[0];
    t.policy.markReported(txHash);
    if (restart) {
      t.policy.close();
      t = start(ledgerFile, { a: nano });
    }
    nano.before = works;
    nano.offered.clear();
    expect(await t.signer.recallPayment(paymentKey!)).toBeNull();
    expect(nano.offered.size).toBe(0);
  });

  it("is not published once its invoice has expired", async () => {
    const nano = opened();
    const ledgerFile = tempLedger();
    const requirements = (id: string): PaymentRequirements => ({
      scheme: "exact",
      network: "nano:mainnet",
      asset: "XNO",
      amount: xnoToRaw("0.5").toString(),
      payTo: MERCHANT,
      maxTimeoutSeconds: 60,
      extra: { challengeId: id, expiresAt: clock.now + 60 },
    });
    const resource = { url: "http://x.test/" };
    const invoice = requirements("one");
    const first = start(ledgerFile, { a: nano });
    first.signer.observer = undefined; // the signer keeps to this by itself
    nano.before = losesBlocks;
    await expect(first.signer.pay(invoice, resource)).rejects.toMatchObject({ code: "PAYMENT_UNKNOWN" });
    nano.before = works;
    nano.offered.clear();
    clock.now += 60;
    await expect(first.signer.pay(invoice, resource)).rejects.toMatchObject({
      code: "PAYMENT_UNKNOWN",
      message: expect.stringMatching(/invoice has expired/),
    });
    expect(await first.signer.lookup(invoice, resource)).toBeNull();
    expect(nano.offered.size).toBe(0);
  });

  it("keeps the end of its invoice over a restart", async () => {
    const nano = opened();
    const ledgerFile = tempLedger();
    const before = start(ledgerFile, { a: nano });
    nano.before = losesBlocks;
    await callTool(before.server, "nano_call_paid_mcp", tool);
    before.policy.close();
    const [record] = JSON.parse(readFileSync(ledgerFile, "utf8")).entries as SpendRecord[];
    const { accepted } = record.invoice!;
    clock.now = accepted.extra!.expiresAt!;
    nano.before = works;
    nano.offered.clear();
    const after = start(ledgerFile, { a: nano });
    await expect(after.signer.recallPayment(record.paymentKey!)).rejects.toThrow(/invoice has expired/);
    expect(nano.offered.size).toBe(0);
  });
});

describe("a lost payment and a new one", () => {
  it.each([0, 0.5, 23, 25, 240])("(C) one call makes one payment, %s h after an identical one", async (hours) => {
    for (const restart of [false, true]) {
      const nano = opened();
        const ledgerFile = tempLedger();
      let t = start(ledgerFile, { a: nano });
      nano.before = losesBlocks;
      const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);
      expect(txHash).toMatch(/^[0-9A-F]{64}$/);
      clock.now += hours * HOUR;
      if (restart) {
        t.policy.close();
        t = start(ledgerFile, { a: nano });
      }
      nano.before = works;
      // The very block of the earlier payment, which now belongs to this one.
      const sent = await t.send("0.5");
      expect(sent).toMatchObject({ sent: true, hash: txHash });
      expect(sent.repeated).toBeUndefined();
      if (hours < 24) expect(sent.replacedNote).toMatch(/nano_call_paid_mcp:work.*never made/);
      expect(nano.processed).toEqual([txHash]);
      expect(t.counted()).toBe(xnoToRaw("0.5"));
      // Nothing is blocked afterwards, and the paid call gets a payment of its own.
      expect(await t.send("0.5")).toMatchObject({ sent: true });
      let paid = await callTool(t.server, "nano_call_paid_mcp", tool);
      if (paid.isError) paid = await callTool(t.server, "nano_call_paid_mcp", tool);
      expect(paid).toMatchObject({ paid: true });
      expect(nano.processed).toHaveLength(3);
      expect(new Set(nano.processed).size).toBe(3);
    }
  });

  it.each([0, 0.5, 23, 25, 240])("(D) a call for someone else does not publish it, %s h later", async (hours) => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    await t.send("0.5");
    clock.now += hours * HOUR;
    nano.before = works;
    nano.offered.clear();
    const sent = await t.send("0.25", OTHER);
    expect(sent).toMatchObject({ sent: true });
    expect([...nano.offered.keys()]).toEqual([sent.hash]);
    expect(spent(nano)).toBe(xnoToRaw("0.25"));
  });

  it.each([0.5, 23, 25, 240])("(B3) an identical nano_send works %s h later", async (hours) => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    const lost = await t.send("0.5");
    clock.now += hours * HOUR;
    nano.before = works;
    const again = await t.send("0.5");
    expect(again).toMatchObject({ sent: true, hash: lost.txHash });
    // Within 24 hours it is a repeat of the first call, after that a new payment.
    expect(again.repeated).toBe(hours < 24 ? true : undefined);
    expect(nano.processed).toEqual([lost.txHash]);
    expect(t.counted()).toBe(xnoToRaw("0.5"));
    expect(await t.send("0.5")).toMatchObject({ sent: true });
    expect(nano.processed).toHaveLength(2);
  });

  it("offers a payment for 24 hours after it was signed, however often it was repeated", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    const lost = await t.send("0.5");
    for (let i = 0; i < 2; i++) {
      clock.now += 11.5 * HOUR;
      expect(await t.send("0.5")).toMatchObject({ txHash: lost.txHash });
    }
    clock.now += 1.5 * HOUR;
    expect(t.policy.noteOffer(lost.txHash)).toBe(false);
    nano.before = works;
    expect((await t.send("0.5")).repeated).toBeUndefined();
    expect(nano.processed).toHaveLength(1);
  });

  it("reports an old payment that was made after all instead of paying again", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    const lost = await t.send("0.5");
    clock.now += 12 * HOUR;
    await t.send("0.5"); // offered again, so it is remembered for longer
    clock.now += 13 * HOUR;
    nano.before = works;
    nano.publish(nano.offered.get(lost.txHash)!);
    expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash: lost.txHash });
    expect(nano.processed).toEqual([lost.txHash]);
  });

  it("a finished request cannot close the payment that took over its block", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);
    const { paymentKey } = t.policy.signedPayments()[0];
    expect(await t.send("0.5")).toMatchObject({ code: "PAYMENT_UNKNOWN", txHash });
    t.policy.markReported(txHash, paymentKey);
    nano.before = works;
    expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash: txHash });
    expect(nano.processed).toEqual([txHash]);
  });

  it("settles an earlier identical payment that landed, and makes the new one", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);
    nano.before = works;
    nano.publish(nano.offered.get(txHash)!);
    const sent = await t.send("0.5");
    expect(sent).toMatchObject({ sent: true });
    expect(nano.processed).toEqual([txHash, sent.hash]);
    expect(await callTool(t.server, "nano_call_paid_mcp", tool)).toMatchObject({ paid: true, txHash });
    expect(nano.processed).toHaveLength(2);
    expect(t.counted()).toBe(xnoToRaw("1"));
  });
});

describe("an unknown nano_send that is repeated after more than 24 hours", () => {
  const LATER = [24.1, 72, 720];
  const CASES = LATER.flatMap((h) => [false, true].map((restart) => [h, restart] as const));

  /** Sends 0.5 without getting an answer, tries once more after 23 hours, and lets time pass. */
  async function lost(hours: number, restart: boolean, landed: boolean, change = (_r: any) => {}, rpcUrl = ONE) {
    const nano = opened();
    const ledgerFile = tempLedger();
    const nodes = { a: nano, b: nano };
    let t = start(ledgerFile, nodes, rpcUrl);
    nano.before = losesBlocks;
    const { txHash } = await t.send("0.5");
    if (landed) nano.publish(nano.offered.get(txHash)!);
    nano.before = () => "drop";
    const reopen = () => {
      t.policy.close();
      const { entries } = JSON.parse(readFileSync(ledgerFile, "utf8"));
      entries.forEach(change);
      writeFileSync(ledgerFile, JSON.stringify({ version: 1, entries }));
      t = start(ledgerFile, nodes, rpcUrl);
    };
    if (restart) reopen();
    clock.now += 23 * HOUR;
    expect(await t.send("0.5")).toMatchObject({ code: "PAYMENT_UNKNOWN", txHash });
    clock.now += (hours - 23) * HOUR;
    if (restart) reopen();
    nano.offered.clear();
    return { nano, t, txHash: txHash as string, ledgerFile };
  }

  it.each(CASES)("is reported if it was made (%s h, restart: %s)", async (hours, restart) => {
    const { nano, t, txHash } = await lost(hours, restart, true);
    expect(await t.send("0.5")).toMatchObject({ isError: true, code: "WALLET_BUSY", earlierTxHash: txHash });
    nano.before = works;
    expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash: txHash });
    expect(nano.offered.size).toBe(0);
    expect(spent(nano)).toBe(xnoToRaw("0.5"));
    // Now it has been reported, so the next call is a new payment.
    const next = await t.send("0.5");
    expect(next).toMatchObject({ sent: true });
    expect(next.repeated).toBeUndefined();
    expect(spent(nano)).toBe(xnoToRaw("1"));
  });

  it.each(CASES)("is paid once if it was not made (%s h, restart: %s)", async (hours, restart) => {
    const { nano, t, txHash } = await lost(hours, restart, false);
    expect(await t.send("0.5")).toMatchObject({ isError: true, code: "WALLET_BUSY", earlierTxHash: txHash });
    expect(nano.offered.size).toBe(0);
    nano.before = works;
    const sent = await t.send("0.5");
    expect(sent).toMatchObject({ sent: true });
    expect(sent.repeated).toBeUndefined();
    expect(spent(nano)).toBe(xnoToRaw("0.5"));
    expect(t.counted()).toBe(xnoToRaw("0.5"));
    expect(t.policy.getStatus().unresolvedPayments).toEqual([]);
  });

  it.each([
    ["95d150c", (_r: any) => {}],
    ["f861265", (r: any) => void delete r.signedAtMs],
  ])("is found in a ledger file of %s", async (_version, change) => {
    for (const landed of [true, false]) {
      const { nano, t, txHash } = await lost(72, true, landed, change);
      nano.before = works;
      const sent = await t.send("0.5");
      expect(sent).toMatchObject({ sent: true });
      expect(sent.repeated).toBe(landed || undefined);
      if (landed) expect(sent.hash).toBe(txHash);
      expect(spent(nano)).toBe(xnoToRaw("0.5"));
    }
  });

  it("is listed, does not count and is never offered, while other calls go on", async () => {
    for (const landed of [true, false]) {
      const { nano, t, txHash } = await lost(72, true, landed);
      expect(t.counted()).toBe(0n);
      expect(t.policy.noteOffer(txHash)).toBe(false);
      expect(t.policy.signedPayments()).toEqual([]); // so a restart does not build on it
      expect(t.policy.getStatus().unresolvedPayments).toMatchObject([
        { txHash, status: "unknown", countsTowardsCap: false },
      ]);
      nano.before = works;
      const other = await t.send("0.25", OTHER);
      expect(other).toMatchObject({ sent: true });
      expect([...nano.offered.keys()]).toEqual([other.hash]);
      expect(t.counted()).toBe(xnoToRaw("0.25"));
      expect(t.policy.getStatus().unresolvedPayments).toHaveLength(1);
      const again = await t.send("0.5");
      expect(again.repeated).toBe(landed || undefined);
      expect(spent(nano)).toBe(xnoToRaw("0.75"));
    }
  });

  it("is remembered when another call found out that it was made", async () => {
    const { nano, t, txHash } = await lost(72, false, true);
    nano.before = works;
    await t.send("0.25", OTHER);
    expect(t.policy.getStatus().unresolvedPayments).toMatchObject([
      { txHash, status: "made, but its call was never answered" },
    ]);
    expect(t.counted()).toBe(xnoToRaw("0.25"));
    clock.now += 48 * HOUR;
    expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash: txHash });
    expect(spent(nano)).toBe(xnoToRaw("0.75"));
  });

  it("gives its block to a paid call after a restart", async () => {
    const { nano, t, txHash } = await lost(72, true, false);
    nano.before = works;
    const paid = await callTool(t.server, "nano_call_paid_mcp", tool);
    expect(paid).toMatchObject({ paid: true, txHash });
    expect(paid.replacedNote).toMatch(/nano_send/);
    const sent = await t.send("0.5");
    expect(sent.repeated).toBeUndefined();
    expect(nano.processed).toEqual([txHash, sent.hash]);
  });

  it("waits while two nodes contradict each other, or only one of them says no", async () => {
    const { nano, t, txHash } = await lost(72, true, true, undefined, TWO);
    for (const answer of [{ error: "Block not found" }, "drop"] as const) {
      for (const other of [undefined, "drop"] as const) {
        if (answer === "drop" && other === undefined) continue; // one yes and one silent: made
        nano.before = (body, url) =>
          body.hash !== txHash ? undefined : url.includes("a.test") ? answer : other;
        expect(await t.send("0.5")).toMatchObject({ code: "WALLET_BUSY", earlierTxHash: txHash });
      }
    }
    nano.before = works;
    expect(await t.send("0.5")).toMatchObject({ repeated: true, confirmed: true, hash: txHash });
    expect(spent(nano)).toBe(xnoToRaw("0.5"));
  });

  it("is still looked for after a repeated call that failed", async () => {
    for (const hours of [24.1, 72]) {
      const { nano, t, txHash } = await lost(hours, false, false);
      // No node has it, but the new payment cannot be made either.
      nano.before = (body) => (body.action === "work_generate" ? "drop" : undefined);
      expect((await t.send("0.5")).isError).toBe(true);
      nano.before = works;
      // Whoever has the block publishes it.
      nano.publish((t.signer as any).offered.get(txHash).block);
      expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash: txHash });
      expect(spent(nano)).toBe(xnoToRaw("0.5"));
    }
  });

  it("is not kept for an invoice, because a repeated call gets a new one", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    await callTool(t.server, "nano_call_paid_mcp", tool);
    expect(t.policy.getStatus().unresolvedPayments).toHaveLength(1);
    clock.now += 24 * HOUR + 1;
    expect(t.policy.getStatus().unresolvedPayments).toEqual([]);
  });

  it("is never dropped to save space: at the limit new payments are refused", async () => {
    const { nano, t, ledgerFile, txHash } = await lost(72, true, true);
    t.policy.close();
    const { entries } = JSON.parse(readFileSync(ledgerFile, "utf8"));
    const fill = Array.from({ length: 999 }, (_, i) => ({ ...entries[0], id: `x${i}`, paymentKey: `x${i}` }));
    writeFileSync(ledgerFile, JSON.stringify({ version: 1, entries: [...entries, ...fill] }));
    const full = start(ledgerFile, { a: nano });
    nano.before = works;
    nano.offered.clear();
    expect((await full.send("0.25")).error).toMatch(/1000 earlier payments have an unknown outcome/);
    expect(nano.offered.size).toBe(0);
    expect(full.counted()).toBe(0n);
    expect(await full.send("0.5")).toMatchObject({ repeated: true, hash: txHash });
    expect(await full.send("0.25")).toMatchObject({ sent: true });
  });
});

describe("details of a payment", () => {
  it("settles an earlier identical payment that a node only shows when it is asked for", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    const frontier = nano.frontier(AGENT);
    nano.before = (body) => (body.block ? { error: "Bad signature" } : undefined);
    const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);
    nano.publish(nano.offered.get(txHash)!);
    nano.before = (body) => (body.action === "account_info" ? { frontier } : undefined);
    const sent = await t.send("0.5");
    expect(sent).toMatchObject({ sent: true });
    expect(nano.processed).toEqual([txHash, sent.hash]);
  });

  it("does not take over a block while no node says whether it was made", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = (body) => (body.block ? { error: "Bad signature" } : undefined);
    const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);
    nano.before = (body) => (body.hash === txHash ? "drop" : undefined);
    nano.offered.clear();
    expect(await t.send("0.5")).toMatchObject({ code: "WALLET_BUSY", earlierTxHash: txHash });
    expect(nano.offered.size).toBe(0);
  });

  it("is not offered after the end of its invoice, also without a restart", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    await callTool(t.server, "nano_call_paid_mcp", tool);
    const { paymentKey, invoice } = t.policy.signedPayments()[0];
    clock.now = invoice!.accepted.extra!.expiresAt!;
    nano.before = works;
    nano.offered.clear();
    await expect(t.signer.recallPayment(paymentKey!)).rejects.toThrow(/invoice has expired/);
    expect(nano.offered.size).toBe(0);
  });

  it("warns against repeating a call to confirm its payment", async () => {
    const t = start(undefined, { a: opened() });
    const sent = await t.send("0.5");
    expect(sent).toMatchObject({ sent: true, confirmed: false });
    expect(sent.confirmationNote).toMatch(/Do not repeat the call.*nano_policy_status/);
  });

  it("has a code for a balance that is too low", async () => {
    const nano = new FakeNano();
    nano.open(AGENT_SEED, xnoToRaw("0.4"));
    const t = start(undefined, { a: nano });
    expect(await t.send("0.5")).toMatchObject({ isError: true, code: "INSUFFICIENT_BALANCE" });
    expect(t.counted()).toBe(0n);
  });
});

describe("a crash during the handover of a block", () => {
  it("never leaves a block with two payments or with none", async () => {
    const nano = opened();
    const ledgerFile = tempLedger();
    const t = start(ledgerFile, { a: nano });
    nano.before = losesBlocks;
    const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);

    // What a new process finds, for a crash at every request to the node and after every answer.
    const crashes: Array<{ at: string; ledger: string; chain: FakeNano }> = [];
    const crash = (at: string) =>
      void crashes.push({ at, ledger: readFileSync(ledgerFile, "utf8"), chain: copyOf(nano) });
    nano.before = (body) => crash(`before ${body.action}`) as undefined;
    nano.after = (body) => crash(`after ${body.action}`) as undefined;
    expect(await t.send("0.5")).toMatchObject({ sent: true, hash: txHash });
    crash("at the end");
    t.policy.close();
    nano.before = nano.after = works;

    const owners = new Set<string>();
    for (const { at, ledger, chain } of crashes) {
      const records = (JSON.parse(ledger).entries as SpendRecord[]).filter((r) => r.txHash === txHash);
      expect(records, at).toHaveLength(1);
      owners.add(records[0].tool!);
      const file = tempLedger();
      writeFileSync(file, ledger);
      const next = start(file, { a: chain });
      const landed = spent(chain) > 0n;
      const again = await next.send("0.5");
      expect(again, at).toMatchObject({ sent: true });
      // After the last step the first call had its answer, so this is a new payment.
      const payments = at === "at the end" ? 2 : 1;
      expect(spent(chain), at).toBe(BigInt(payments) * xnoToRaw("0.5"));
      if (landed && payments === 1) expect(again.repeated, at).toBe(true);
      expect(next.counted() >= spent(chain), at).toBe(true);
      next.policy.close();
    }
    expect(owners).toEqual(new Set(["nano_call_paid_mcp:work", "nano_send"]));
    expect(crashes.map((c) => c.at)).toEqual(expect.arrayContaining(["before process", "after process"]));
  });

  it("keeps the earlier payment when the ledger cannot be written", async () => {
    const nano = opened();
    const t = start(undefined, { a: nano });
    nano.before = losesBlocks;
    const { txHash } = await callTool(t.server, "nano_call_paid_mcp", tool);
    nano.before = works;
    const write = { fail: false };
    const inner = t.policy as unknown as { writeEntriesToDisk(entries: SpendRecord[]): void };
    inner.writeEntriesToDisk = (entries) => {
      write.fail = entries.filter((r) => r.txHash === txHash && r.tool === "nano_send").length > 0;
      if (write.fail) throw new Error("disk full");
    };
    expect((await t.send("0.5")).error).toMatch(/disk full/);
    expect(nano.processed).toEqual([]);
    expect(t.policy.signedPayments()).toMatchObject([{ txHash, tool: "nano_call_paid_mcp:work" }]);
    inner.writeEntriesToDisk = () => {};
    expect(await callTool(t.server, "nano_call_paid_mcp", tool)).toMatchObject({ paid: true, txHash });
  });
});

describe("ledger files of earlier versions", () => {
  /** The ledger after a payment that got lost, changed to what an earlier version would write. */
  async function oldLedger(change: (record: Record<string, unknown>) => void) {
    const nano = opened();
    const ledgerFile = tempLedger();
    const t = start(ledgerFile, { a: nano });
    nano.before = losesBlocks;
    const lost = await t.send("0.5");
    t.policy.close();
    const { entries } = JSON.parse(readFileSync(ledgerFile, "utf8"));
    change(entries[0]);
    writeFileSync(ledgerFile, JSON.stringify({ version: 1, entries }));
    nano.before = works;
    nano.offered.clear();
    return { nano, t: start(ledgerFile, { a: nano }), hash: lost.txHash as string, ledgerFile };
  }
  const drop = (...keys: string[]) => (r: Record<string, unknown>) => keys.forEach((k) => delete r[k]);

  it.each([
    ["95d150c", drop("unreported", "invoice")],
    ["f861265", drop("unreported", "invoice", "signedAtMs")],
    ["origin/main", drop("unreported", "invoice", "signedAtMs", "block", "paymentKey", "txHash")],
  ])("%s: does not publish a payment that had been given up", async (_version, change) => {
    const { nano, t } = await oldLedger(change);
    const sent = await t.send("0.25", OTHER);
    expect(sent).toMatchObject({ sent: true });
    expect([...nano.offered.keys()]).toEqual([sent.hash]);
    expect(t.counted()).toBe(xnoToRaw("0.75"));
  });

  it.each([
    ["95d150c", drop()],
    ["f861265", drop("signedAtMs")],
  ])("%s: continues with an open payment when its call is repeated", async (_version, change) => {
    const { nano, t, hash } = await oldLedger(change);
    expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash });
    expect(nano.processed).toEqual([hash]);
  });

  it("f861265: the 24 hours do not start again with every offer", async () => {
    const { nano, t, hash, ledgerFile } = await oldLedger(drop("signedAtMs"));
    nano.before = losesBlocks;
    clock.now += 20 * HOUR;
    await t.send("0.5");
    t.policy.close();
    clock.now += 5 * HOUR;
    expect(start(ledgerFile, { a: nano }).policy.noteOffer(hash)).toBe(false);
  });

  it("origin/main: a pending entry without a block counts, and an identical payment is made", async () => {
    const { nano, t } = await oldLedger(
      drop("unreported", "signedAtMs", "block", "paymentKey", "txHash")
    );
    expect(await t.send("0.5")).toMatchObject({ sent: true });
    expect(nano.processed).toHaveLength(1);
    expect(t.counted()).toBe(xnoToRaw("1"));
  });
});

describe("payments reported as sent by the word of one node", () => {
  /** Sends the amounts through a node that keeps the blocks to itself, then shows the real chain. */
  async function unconfirmed(amounts: string[], capXno = "10") {
    const honest = opened();
    const node = copyOf(honest);
    const t = start(undefined, { a: node }, ONE, capXno);
    const hashes: string[] = [];
    for (const amount of amounts) {
      const sent = await t.send(amount, OTHER);
      expect(sent).toMatchObject({ sent: true, confirmed: false });
      hashes.push(sent.hash);
    }
    node.offered.clear();
    node.before = (body) => forward(honest, body);
    return { honest, node, t, hashes };
  }

  it("are published only as the chain of the next block, and named in its answer", async () => {
    const { honest, t, hashes } = await unconfirmed(["0.5", "0.25"]);
    const sent = await t.send("0.125");
    expect(honest.processed).toEqual([...hashes, sent.hash]);
    expect(sent.alsoOffered).toEqual([
      { txHash: hashes[0], to: OTHER, amountXno: "0.5" },
      { txHash: hashes[1], to: OTHER, amountXno: "0.25" },
    ]);
    expect(sent.notSent).toBeUndefined();
  });

  it("are not published by a call that sends nothing", async () => {
    const { honest, node, t } = await unconfirmed(["0.5"]);
    expect((await t.send("0.9")).isError).toBe(false);
    const poor = await unconfirmed(["0.5"]);
    poor.node.before = (body) =>
      body.action === "work_generate" ? { error: "no work" } : forward(poor.honest, body);
    expect((await poor.t.send("0.9")).isError).toBe(true);
    await callTool(poor.t.server, "nano_wallet_info");
    await callTool(poor.t.server, "nano_receive_pending");
    expect(poor.node.offered.size).toBe(0);
    expect(poor.honest.processed).toEqual([]);
    expect(node.offered.size).toBe(2);
    expect(honest.processed).toHaveLength(2);
  });

  it("(S1) are not published more than 24 hours after they were signed", async () => {
    const { honest, node, t, hashes } = await unconfirmed(["0.9"], "1");
    clock.now += 24 * HOUR + 1;
    const sent = await t.send("1");
    expect(sent).toMatchObject({ sent: true });
    expect([...node.offered.keys()]).toEqual([sent.hash]);
    expect(honest.processed).toEqual([sent.hash]);
    expect(hashes).not.toContain(sent.hash);
    expect(spent(honest)).toBeLessThanOrEqual(t.counted());
  });

  it("are named when the network turns out not to have them", async () => {
    const { honest, t, hashes } = await unconfirmed(["0.5"]);
    honest.sendTo(AGENT_SEED, MERCHANT, 1n); // the same seed is used elsewhere
    const sent = await t.send("0.25");
    expect(sent).toMatchObject({ sent: true });
    expect(sent.notSent).toEqual([{ txHash: hashes[0], to: OTHER, amountXno: "0.5" }]);
    expect(sent.alsoOffered).toBeUndefined();
    expect(spent(honest)).toBe(xnoToRaw("0.25") + 1n);
  });

  it("do not block a payment that was built on them once they are forgotten", async () => {
    const honest = opened();
    const node = copyOf(honest);
    const ledgerFile = tempLedger();
    const before = start(ledgerFile, { a: node });
    await before.send("0.5", OTHER);
    clock.now += 2 * HOUR;
    node.before = losesBlocks;
    const lost = await before.send("0.25");
    expect(lost).toMatchObject({ code: "PAYMENT_UNKNOWN" });
    before.policy.close();
    clock.now += 23 * HOUR; // only the second payment is still in the ledger file
    const after = start(ledgerFile, { a: honest });
    const sent = await after.send("0.25");
    expect(sent).toMatchObject({ sent: true });
    expect(sent.hash).not.toBe(lost.txHash);
    expect(honest.processed).toEqual([sent.hash]);
  });

  it("never have their hash reported for a second payment while they can be made", async () => {
    const { honest, node, t, hashes } = await unconfirmed(["0.5"]);
    // The node refuses the payment for now, so another one is tried on the real chain.
    node.before = (body) => (body.block ? { error: "Bad signature" } : forward(honest, body));
    const other = await t.send("0.25");
    expect(other).toMatchObject({ isError: true, notSent: [{ txHash: hashes[0] }] });
    node.before = (body) => forward(honest, body);
    const sent = await t.send("0.5", OTHER);
    expect(sent).toMatchObject({ sent: true, alsoOffered: [{ txHash: hashes[0] }] });
    expect(honest.processed).toEqual([hashes[0], sent.hash]);
  });
});

describe("rules that decide between two chains", () => {
  it("calls a payment unknown while the nodes disagree about it", async () => {
    const honest = opened();
    const own = copyOf(honest);
    honest.before = (body) => (body.block ? { error: "Bad signature" } : undefined);
    const t = start(undefined, { a: own, b: honest }, TWO);
    const res = await t.send("0.5");
    expect(res).toMatchObject({ isError: true, code: "PAYMENT_UNKNOWN" });
    expect(res.error).toMatch(/the nodes disagree/);
    expect(t.policy.getStatus().unresolvedPayments[0].status).toBe("unknown");
  });

  it("does not follow a node to a block that competes with a confirmed one", async () => {
    const nano = opened();
    const fork = copyOf(nano);
    const t = start(undefined, { a: nano, b: nano }, TWO);
    await t.send("0.5");
    const second = await t.send("0.25");
    expect(second).toMatchObject({ confirmed: true });
    // Another wallet with the same seed had signed a block at the position of the first one.
    const rival = fork.sendTo(AGENT_SEED, OTHER, 1n);
    nano.before = (body, url) => {
      if (body.action === "account_info") return url.includes("a.test") ? { frontier: rival } : "drop";
      if (!url.includes("a.test")) return undefined;
      return body.action === "block_info" && body.hash === rival
        ? { contents: fork.blocks.get(rival) }
        : undefined;
    };
    const third = await t.send("0.125");
    expect(nano.offered.get(third.hash)?.previous).toBe(second.hash);
    expect(spent(nano)).toBe(xnoToRaw("0.875"));
  });

  it("does not leave an unconfirmed chain only because one of two nodes refuses it", async () => {
    const nano = opened();
    const behind = copyOf(nano);
    const t = start(undefined, { a: nano, b: behind }, TWO);
    behind.before = () => "drop";
    const first = await t.send("0.5");
    expect(first).toMatchObject({ sent: true, confirmed: false });
    behind.before = (body) => (body.block ? { error: "Bad signature" } : undefined);
    const next = await t.send("0.25");
    expect(next).toMatchObject({ isError: true, code: "WALLET_BUSY", earlierTxHash: first.hash });
    expect(next.error).toMatch(/24 hours after that block was signed/);
    expect(nano.processed).toEqual([first.hash]);
    expect(t.policy.getStatus().recentSpends[0].txHash).toBe(first.hash);
    // The way out: the nodes agree again.
    behind.before = works;
    expect(await t.send("0.25")).toMatchObject({ sent: true, confirmed: true });
    expect(spent(behind)).toBe(xnoToRaw("0.75"));
  });
});

describe("random calls, faults, restarts and given up payments", () => {
  function random(seed: number) {
    let a = seed;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
    };
  }
  const { FUZZ_SEEDS } = process.env;
  // Set FUZZ_SEEDS for a longer run. The listed seeds once found a mistake.
  const SEEDS = FUZZ_SEEDS
    ? Array.from({ length: Number(FUZZ_SEEDS) }, (_, i) => i + 1)
    : [1, 2, 3, 5, 8, 43, 368, 416, 734, 837, 842, 1092, 1564];

  it.each([
    [ONE, "hours"],
    [TWO, "hours"],
    [ONE, "weeks"],
    [TWO, "weeks"],
  ])("one call, one payment, with %s, over %s", { timeout: LONG }, async (rpcUrl, span) => {
    const problems: string[] = [];
    const [jump, jumps] = span === "weeks" ? [0.35, [25, 72, 720]] : [0.15, [1, 12, 25]];
    for (const seed of SEEDS) {
      const rand = random(seed);
      const pick = <T>(list: T[]): T => list[Math.floor(rand() * list.length)];
      const honest = opened();
      const names = rpcUrl.split(",").map((url) => new URL(url).host[0]);
      const amounts = new Map<string, bigint>();
      let faulty = true;
      const nodes = Object.fromEntries(
        names.map((name) => {
          const own = copyOf(honest);
          const node = new FakeNano();
          node.before = (body) => {
            const lies = faulty && (names.length === 1 || name !== names.at(-1));
            const dice = faulty ? rand() : 1;
            if (dice < 0.12) return "drop";
            if (body.block && dice < 0.4) return pick(["drop" as const, { error: "Bad signature" }]);
            if (lies && dice < 0.5) return forward(own, body);
            const answer = forward(honest, body);
            return lies && dice < 0.58 ? "drop" : answer;
          };
          return [name, node];
        })
      );
      const amountOf = (block: NanoSignedStateBlock) => {
        const before =
          honest.blocks.get(block.previous) ??
          names.map((n) => nodes[n].offered.get(block.previous)).find(Boolean);
        return BigInt(before!.balance) - BigInt(block.balance);
      };
      const ledgerFile = tempLedger();
      let t = start(ledgerFile, nodes, rpcUrl, "50");
      const receipts = new Map<string, number>();
      /** Payments whose calls ended with PAYMENT_UNKNOWN, by recipient and amount. */
      const unknown = new Map<string, string>();
      let seen = 0;
      for (let i = 0; i < 16; i++) {
        if (i === 12) faulty = false;
        const dice = rand();
        if (dice < jump) clock.now += pick(jumps) * HOUR;
        else if (dice < jump + 0.15) {
          t.policy.close();
          t = start(ledgerFile, nodes, rpcUrl, "50");
        }
        const [to, amount] = [pick([MERCHANT, OTHER]), pick(["0.5", "0.25"])];
        const where = `seed ${seed}, call ${i}`;
        const wanted = unknown.get(to + amount);
        const wasMade = wanted !== undefined && honest.blocks.has(wanted);
        const res = await t.send(amount, to);
        // A single node that lies can hide a payment, so there this needs an honest one.
        if (wasMade && (!faulty || names.length > 1) && res.sent && res.hash !== wanted) {
          problems.push(`${where}: paid again for a call whose payment ${wanted} was made`);
        }
        if (res.sent) unknown.delete(to + amount);
        else if (res.code === "PAYMENT_UNKNOWN") unknown.set(to + amount, res.txHash);
        const named = new Set(((res.alsoOffered ?? []) as Array<{ txHash: string }>).map((p) => p.txHash));
        const landed = honest.processed.slice(seen);
        seen = honest.processed.length;
        for (const hash of landed) amounts.set(hash, amountOf(honest.blocks.get(hash)!));
        const extra = landed.filter((hash) => !named.has(hash));
        if (extra.length > 1) problems.push(`${where}: ${extra.length} payments in one call`);
        for (const hash of extra) {
          const link = account(to === OTHER ? SENDER_SEED : AGENT_SEED).publicKey.toUpperCase();
          const isTo = (honest.blocks.get(hash)!.link.toUpperCase() === link) === (to === OTHER);
          if (!isTo || rawToXno(amounts.get(hash)!) !== amount) {
            problems.push(`${where}: published a payment that nobody asked for`);
          }
        }
        if (res.sent) {
          // After a day the wallet no longer knows what a lying node had made it report.
          if (receipts.get(res.hash)! > clock.now - 24 * HOUR) problems.push(`${where}: a hash reported twice`);
          receipts.set(res.hash, clock.now);
        } else if (i > 12) problems.push(`${where}: blocked with honest nodes: ${res.error}`);
        if (i > 12 && res.sent && !honest.blocks.has(res.hash)) {
          problems.push(`${where}: reported a payment that is not in the ledger`);
        }
        // Some callers give up for good.
        if (!res.sent && res.txHash && rand() < 0.4) {
          t.policy.markReported(res.txHash);
          unknown.delete(to + amount);
        }
      }
      t.policy.close();
    }
    expect(problems).toEqual([]);
  });

  it("computes the hash of a block as the wallet does", () => {
    const [hash, block] = opened().blocks.entries().next().value!;
    expect(computeStateBlockHash(block)).toBe(hash);
  });
});
