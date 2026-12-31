import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { computeStateBlockHash } from "../src/nano402/blake2b";
import { xnoToRaw } from "../src/nano402/x402";
import { AgentSpendPolicy, isBlockedIp, type AgentPolicyConfig } from "../src/policy";
import { NanoAgentSigner, type NanoAgentSignerOptions } from "../src/signer";
import { AgentWalletMcpServer } from "../src/wallet-mcp";
import { account, AGENT_SEED, callTool, FakeNano, MERCHANT, SENDER_SEED } from "./fake-nano";

const AGENT = account(AGENT_SEED).address;
const OTHER = account(SENDER_SEED).address;
const START = xnoToRaw("100");
const HOUR_MS = 3_600_000;
const ONE = "http://a.test";
const TWO = "http://a.test,http://b.test";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

function tempLedger(): string {
  const dir = mkdtempSync(join(tmpdir(), "nano402-nodes-"));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "spend.json");
}

/** The same accounts and blocks, but from here on a ledger of its own. */
function copyOf(nano: FakeNano): FakeNano {
  const copy = new FakeNano();
  for (const [k, v] of nano.blocks) copy.blocks.set(k, v);
  for (const [k, v] of nano.frontiers) copy.frontiers.set(k, v);
  return copy;
}

function setup(
  rpcUrl: string,
  nodes: Record<string, FakeNano>,
  config: AgentPolicyConfig = {},
  options: Partial<NanoAgentSignerOptions> = {}
) {
  const fetchImpl: typeof fetch = (input, init) =>
    nodes[new URL(String(input)).host[0]].fetch(input, init);
  const signer = new NanoAgentSigner({ seed: AGENT_SEED, rpcUrl, fetchImpl, ...options });
  const policy = new AgentSpendPolicy({ maxPerCallXno: "1", maxPerDayXno: "10", ...config });
  cleanups.push(() => policy.close());
  const server = new AgentWalletMcpServer({ signer, policy });
  return {
    signer,
    policy,
    send: (amountXno: string, to = MERCHANT) => callTool(server, "nano_send", { to, amountXno }),
    spentToday: () => 10 - Number(policy.getStatus().remainingTodayXno),
  };
}

function opened(): FakeNano {
  const nano = new FakeNano();
  nano.open(AGENT_SEED, START);
  return nano;
}

/** A node that says yes to every block and keeps it to itself. */
function liar(from: FakeNano): FakeNano {
  return copyOf(from);
}

describe("N2: a block whose place was taken", () => {
  it("does not lock the wallet when one node is dead and the other says Fork", async () => {
    const a = opened();
    const dead = new FakeNano();
    dead.before = () => "drop";
    // The same seed is used elsewhere: that block is confirmed at the position of ours.
    const t = setup(TWO, { a, b: dead });
    a.before = (body) => {
      if (body.action !== "process") return undefined;
      a.before = () => undefined;
      a.sendTo(AGENT_SEED, OTHER, 1n);
      return undefined;
    };
    const lost = await t.send("0.5");
    expect(lost.isError).toBe(true);
    const next = await t.send("0.25");
    expect(next).toMatchObject({ sent: true });
    // The lost payment keeps counting.
    expect(t.spentToday()).toBeCloseTo(0.75);
    expect(a.balance(AGENT)).toBe(START - 1n - xnoToRaw("0.25"));
  });

  it("does not wait for a block that was built on a refused one", async () => {
    const nano = opened();
    const lying = liar(nano);
    const t = setup(ONE, { a: lying });
    await t.send("0.5"); // only the lying node has it
    lying.before = (body) => (body.action === "process" ? "drop" : undefined);
    expect(await t.send("0.25")).toMatchObject({ code: "PAYMENT_UNKNOWN" });
    // From now on the node shows the real chain and refuses the first block.
    const first = lying.offered.keys().next().value!;
    lying.before = (body) =>
      body.block && computeStateBlockHash(body.block) === first
        ? { error: "Bad signature" }
        : forward(nano, body);
    expect(await t.send("0.125")).toMatchObject({ sent: true });
    expect(nano.balance(AGENT)).toBe(START - xnoToRaw("0.125"));
    expect(t.spentToday()).toBeCloseTo(0.875);
  });

  it("does not lock the wallet while a payment is unknown", async () => {
    const nano = opened();
    let now = Date.now();
    const t = setup(ONE, { a: nano }, { nowMs: () => now });
    nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    const first = await t.send("0.5");
    expect(first.code).toBe("PAYMENT_UNKNOWN");
    now += 23 * HOUR_MS;
    nano.before = () => undefined;
    const second = await t.send("0.25", OTHER);
    expect(second).toMatchObject({ sent: true });
    // The first one lost its place and was not published by the second call, but still counts.
    expect(nano.processed).toEqual([second.hash]);
    expect(t.spentToday()).toBeCloseTo(0.75);
    // Repeating the first call makes that payment, with a new block.
    const again = await t.send("0.5");
    expect(again).toMatchObject({ sent: true });
    expect(nano.processed).toEqual([second.hash, again.hash]);
  });
});

describe("N3: one node's word", () => {
  it("does not report a payment as made that only one of two nodes has", async () => {
    const honest = opened();
    const lying = liar(honest);
    // The honest node never gets to see the block.
    honest.before = (body) => (body.action === "process" ? { error: "Bad signature" } : undefined);
    const t = setup(TWO, { a: lying, b: honest });
    const res = await t.send("0.5");
    expect(res).toMatchObject({ isError: true, code: "PAYMENT_UNKNOWN" });
    expect(t.spentToday()).toBeCloseTo(0.5);
  });

  it("says when only one node vouches for a payment, and when two do", async () => {
    const nano = opened();
    expect(await setup(ONE, { a: nano }).send("0.5")).toMatchObject({ sent: true, confirmed: false });
    expect(await setup(TWO, { a: nano, b: nano }).send("0.25")).toMatchObject({
      sent: true,
      confirmed: true,
    });
  });

  it("publishes the whole unconfirmed chain after a switch to an honest node", async () => {
    const honest = opened();
    const ledgerFile = tempLedger();
    const first = setup(ONE, { a: liar(honest) }, { ledgerFile });
    await first.send("0.5");
    await first.send("0.25");
    first.policy.close();

    const second = setup(ONE, { a: honest }, { ledgerFile });
    expect(await second.send("0.125")).toMatchObject({ sent: true });
    expect(honest.balance(AGENT)).toBe(START - xnoToRaw("0.875"));
    expect(second.spentToday()).toBeCloseTo(0.875);
  });

  it("goes on from the honest chain when that has no place for ours", async () => {
    const honest = opened();
    const ledgerFile = tempLedger();
    const lying = liar(honest);
    const first = setup(ONE, { a: lying }, { ledgerFile });
    const lost = await first.send("0.5");
    await first.send("0.25");
    first.policy.close();
    honest.sendTo(AGENT_SEED, OTHER, xnoToRaw("1"));

    const second = setup(ONE, { a: honest }, { ledgerFile });
    expect(await second.send("0.125")).toMatchObject({ sent: true });
    expect(honest.balance(AGENT)).toBe(START - xnoToRaw("1.125"));
    // Payments that were given to a node count, whatever became of them.
    expect(second.spentToday()).toBeCloseTo(0.875);
    second.policy.close();

    // The outcome was corrected in the ledger, so the block can be released by force.
    const policy = new AgentSpendPolicy({ ledgerFile });
    cleanups.push(() => policy.close());
    policy.forceReleasePayment(lost.hash, { force: true });
  });

  it("does not leave our chain because one of two nodes hides it", async () => {
    const nano = opened();
    const old = nano.frontier(AGENT);
    const hiding = new FakeNano();
    let hide = false;
    hiding.before = (body) => {
      if (hide && body.action === "account_info") return { frontier: old };
      if (hide && body.action === "block_info" && body.hash !== old) return { error: "Block not found" };
      if (hide && body.action === "process") return { error: "Bad signature" };
      return forward(nano, body);
    };
    const t = setup(TWO, { a: hiding, b: nano });
    expect(await t.send("0.5")).toMatchObject({ sent: true, confirmed: true });
    hide = true;
    const second = await t.send("0.25");
    expect(second.isError).toBe(true);
    hide = false;
    await t.send("0.25");
    // Never a second block at a position that is taken.
    const positions = [...nano.offered.values()].map((b) => b.previous);
    expect(new Set(positions).size).toBe(positions.length);
    expect(nano.balance(AGENT)).toBe(START - xnoToRaw("0.75"));
  });

  it("does not believe a node that has two blocks at the same position", async () => {
    const nano = opened();
    const t = setup(ONE, { a: nano });
    nano.before = (body) => (body.action === "process" ? { error: "Bad signature" } : undefined);
    const refused = await t.send("0.5");
    nano.before = () => undefined;
    const made = await t.send("0.25");
    expect(made).toMatchObject({ sent: true });
    // Now the node claims to have the first one as well.
    nano.before = (body) => {
      if (body.block && computeStateBlockHash(body.block) === refused.txHash) {
        return { hash: refused.txHash };
      }
      return body.action === "block_info" && body.hash === refused.txHash
        ? { contents: nano.offered.get(refused.txHash) }
        : undefined;
    };
    const again = await t.send("0.5");
    expect(again).toMatchObject({ isError: true, txHash: refused.txHash });
    expect(nano.processed).toEqual([made.hash]);
    // Once the node admits that it does not, the payment is made anew.
    nano.before = () => undefined;
    const third = await t.send("0.5");
    expect(third).toMatchObject({ sent: true });
    expect(third.hash).not.toBe(refused.txHash);
    expect(nano.processed).toEqual([made.hash, third.hash]);
  });

  it("releases an unconfirmed payment only when asked to do exactly that", async () => {
    const t = setup(ONE, { a: opened() });
    const { hash } = await t.send("0.5");
    expect(() => t.policy.forceReleasePayment(hash, { force: true })).toThrow(/cannot be released/);
    t.policy.forceReleasePayment(hash, { force: true, unconfirmed: true });
    expect(t.spentToday()).toBe(0);

    const nano = opened();
    const two = setup(TWO, { a: nano, b: nano });
    const sure = await two.send("0.5");
    expect(() =>
      two.policy.forceReleasePayment(sure.hash, { force: true, unconfirmed: true })
    ).toThrow(/cannot be released/);
  });
});

/** Runs a request on another ledger, without its faults. */
function forward(nano: FakeNano, body: object): Record<string, unknown> {
  const node = nano as unknown as { answer(b: object): Record<string, unknown> };
  const { block } = body as { block?: Parameters<FakeNano["publish"]>[0] };
  if (block) nano.offered.set(computeStateBlockHash(block)!, block);
  return node.answer(body);
}

describe("N6", () => {
  it("keeps the earlier payment after an ordinary RPC error", async () => {
    const nano = opened();
    const t = setup(ONE, { a: nano });
    nano.before = (body) => (body.action === "process" ? { error: "Bad signature" } : undefined);
    const refused = await t.send("0.5");
    expect(refused).toMatchObject({ isError: true, txHash: expect.any(String) });
    // Now the node answers nothing at all.
    nano.before = () => "drop";
    const during = await t.send("0.5");
    expect(during).toMatchObject({ isError: true, txHash: refused.txHash });
    nano.before = () => undefined;
    expect(await t.send("0.5")).toMatchObject({ sent: true, repeated: true, hash: refused.txHash });
    expect(nano.processed).toEqual([refused.txHash]);
  });

  it("blocks site-local and IPv4-translated addresses", () => {
    for (const ip of ["fec0::1", "feff::1", "::ffff:0:127.0.0.1", "::ffff:0:a00:1", "::ffff:0:8.8.8.8"]) {
      expect(isBlockedIp(ip, false), ip).toBe(true);
    }
    expect(isBlockedIp("2606:4700::1111", false)).toBe(false);
  });

  it("limits the time for following a chain", async () => {
    const nano = opened();
    const t = setup(ONE, { a: nano }, {}, { walkTimeoutMs: 60 });
    await t.send("0.5");
    for (let i = 0; i < 40; i++) nano.sendTo(AGENT_SEED, OTHER, 1n);
    const slow = nano.fetch;
    (nano as { fetch: typeof fetch }).fetch = async (input, init) => {
      if (String(init?.body).includes("block_info")) await new Promise((r) => setTimeout(r, 15));
      return slow(input, init);
    };
    const started = performance.now();
    await t.signer.getAccountState();
    expect(performance.now() - started).toBeLessThan(400);
  });
});

describe("C: one block is one payment", () => {
  const amount = "0.5";

  it("(a) settles an unknown payment before an identical one", async () => {
    const nano = opened();
    const t = setup(ONE, { a: nano });
    nano.before = (body) => (body.action === "process" ? "drop" : undefined);
    const first = await t.send(amount);
    expect(first).toMatchObject({ code: "PAYMENT_UNKNOWN" });
    nano.before = () => undefined;
    const second = await t.send(amount);
    // This is the first payment, and the result says so.
    expect(second).toMatchObject({ sent: true, repeated: true, hash: first.txHash });
    expect(second.note).toMatch(/nothing new was sent/);
    const third = await t.send(amount);
    expect(third).toMatchObject({ sent: true });
    expect(third.repeated).toBeUndefined();
    expect(third.hash).not.toBe(first.txHash);
    expect(nano.processed).toEqual([first.txHash, third.hash]);
  });

  it("(a) also when both are sent at the same time", async () => {
    const nano = opened();
    const t = setup(ONE, { a: nano });
    let drops = 1;
    nano.before = (body) => (body.action === "process" && drops-- > 0 ? "drop" : undefined);
    const [first, second] = await Promise.all([t.send(amount), t.send(amount)]);
    expect(first).toMatchObject({ code: "PAYMENT_UNKNOWN" });
    expect(second).toMatchObject({ sent: true, repeated: true, hash: first.txHash });
    expect(nano.processed).toHaveLength(1);
  });

  it("(a) gives two different payments two different blocks", async () => {
    const nano = opened();
    const signer = new NanoAgentSigner({ seed: AGENT_SEED, rpcUrl: ONE, fetchImpl: nano.fetch });
    const raw = xnoToRaw(amount);
    nano.before = (body) => (body.action === "process" ? { error: "Bad signature" } : undefined);
    await expect(signer.send(MERCHANT, raw, { paymentKey: "one" })).rejects.toThrow();
    const [lost] = nano.offered.keys();
    nano.before = () => undefined;
    // The second one gets the block of the first, which was not made. One call, one payment.
    const takesOver: boolean[] = [];
    const beforeBroadcast = (_sent: object, takes: boolean) => void takesOver.push(takes);
    const two = await signer.send(MERCHANT, raw, { paymentKey: "two", beforeBroadcast });
    expect(two.hash).toBe(lost);
    expect(takesOver).toEqual([true]);
    expect(nano.processed).toEqual([lost]);
    // So the first one no longer has a block, and gets one of its own if it is still wanted.
    expect(await signer.recallPayment("one")).toBeNull();
    const one = await signer.send(MERCHANT, raw, { paymentKey: "one", beforeBroadcast });
    expect(takesOver).toEqual([true, false]);
    expect(nano.processed).toEqual([two.hash, one.hash]);
  });

  it("(b) sends nothing when the node shows the state before an identical payment", async () => {
    const nano = opened();
    const behind = copyOf(nano);
    const ledgerFile = tempLedger();
    const first = setup(ONE, { a: nano }, { ledgerFile });
    const paid = await first.send(amount);
    first.policy.close();

    // After a restart without its ledger file the wallet knows only what the node says.
    behind.before = (body) =>
      body.action === "block_info" || body.action === "process" ? forward(nano, body) : undefined;
    const second = setup(ONE, { a: behind });
    const res = await second.send(amount);
    expect(res).toMatchObject({ isError: true, code: "DUPLICATE_BLOCK", retryable: true });
    expect(res.sent).toBeUndefined();
    expect(res.earlierTxHash).toBe(paid.hash);
    expect(second.spentToday()).toBe(0);
    expect(nano.processed).toEqual([paid.hash]);
  });

  it("(b) uses the next position when the wallet knows it, whatever the node says", async () => {
    const nano = opened();
    const old = nano.frontier(AGENT);
    const t = setup(ONE, { a: nano });
    nano.before = (body) => (body.action === "account_info" ? { frontier: old } : undefined);
    const hashes = [];
    for (let i = 0; i < 3; i++) hashes.push((await t.send(amount)).hash);
    expect(new Set(hashes).size).toBe(3);
    expect(nano.balance(AGENT)).toBe(START - xnoToRaw("1.5"));
  });

  it("never lets two records of the spend ledger share a hash", async () => {
    const policy = new AgentSpendPolicy({});
    const block = opened().blocks.values().next().value!;
    const spend = { to: MERCHANT, tool: "t" };
    (await policy.reserveSpend(1n, spend)).attachBlock("AB".repeat(32), block);
    const second = await policy.reserveSpend(1n, spend);
    expect(() => second.attachBlock("ab".repeat(32), block)).toThrow(/another payment/);
  });
});

describe("random faults", () => {
  /** Small reproducible random numbers (mulberry32). */
  function random(seed: number) {
    let a = seed;
    return () => {
      a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
    };
  }
  // Set FUZZ_SEEDS for a longer run. The listed seeds once found a mistake.
  const { FUZZ_SEEDS } = process.env;
  const SEEDS = FUZZ_SEEDS
    ? Array.from({ length: Number(FUZZ_SEEDS) }, (_, i) => i + 1)
    : [1, 2, 3, 4, 32, 204, 614, 908];

  it.each([ONE, TWO, `${TWO},http://c.test`])("keeps the promises with %s", { timeout: FUZZ_SEEDS ? 0 : 60_000 }, async (rpcUrl) => {
    for (const seed of SEEDS) {
      const rand = random(seed);
      const honest = opened();
      const start = honest.frontier(AGENT);
      const names = rpcUrl.split(",").map((url) => new URL(url).host[0]);
      const offered = new Map<string, { previous: string; balance: string }>();
      let faulty = true;
      const nodes = Object.fromEntries(
        names.map((name) => {
          const own = copyOf(honest); // what this node keeps to itself
          const node = new FakeNano();
          node.before = (body) => {
            if (body.block) offered.set(computeStateBlockHash(body.block)!, body.block);
            // Any node but the last one lies; the last one is only unreliable.
            const lies = faulty && (name !== names.at(-1) || names.length === 1);
            const dice = faulty ? rand() : 1;
            if (dice < 0.12) return "drop";
            if (lies && dice < 0.24) return { error: ["Fork", "Bad signature", "Old block", "Block not found"][Math.floor(rand() * 4)] };
            if (lies && dice < 0.36 && body.action === "account_info") return { frontier: start };
            if (lies && dice < 0.5) return forward(own, body);
            const answer = forward(honest, body);
            // Did its work, but the answer is lost or wrong.
            if (lies && dice < 0.6) return rand() < 0.5 ? "drop" : { error: "Bad signature" };
            return answer;
          };
          return [name, node];
        })
      );
      // A tight cap, or one that leaves room to see the wallet recover.
      const capXno = seed % 2 ? "3" : "50";
      const cap = xnoToRaw(capXno);
      const t = setup(rpcUrl, nodes, { maxPerDayXno: capXno, ledgerFile: tempLedger() }, { timeoutMs: 50 });
      const reported: string[] = [];
      for (let i = 0; i < 12; i++) {
        if (i === 9) faulty = false;
        const res = await t.send(["0.5", "0.25", "0.125"][Math.floor(rand() * 3)]);
        if (res.sent) reported.push(res.hash);
      }
      const where = `seed ${seed}`;
      expect(new Set(reported).size, where).toBe(reported.length);
      let total = 0n;
      for (const b of offered.values()) {
        const before = offered.get(b.previous) ?? honest.blocks.get(b.previous)!;
        total += BigInt(before.balance) - BigInt(b.balance);
      }
      expect(total, where).toBeLessThanOrEqual(cap);
      const today = cap - xnoToRaw(t.policy.getStatus().remainingTodayXno);
      expect(today, where).toBe(total);
      if (seed % 2 === 0) {
        // With honest nodes the wallet works again, what it counts as made really is, and it
        // still counts everything that went through, even if a node had denied it.
        const last = await t.send("0.0625");
        expect(last, where).toMatchObject({ sent: true });
        const saved = t.policy.signedPayments();
        const made = saved.filter((p) => p.status === "committed");
        for (const p of made) expect(honest.blocks.has(p.txHash!), where).toBe(true);
        expect(honest.processed.every((hash) => saved.some((p) => p.txHash === hash)), where).toBe(true);
      }
      t.policy.close();
    }
  });
});
