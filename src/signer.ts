import { randomBytes, randomUUID } from "node:crypto";
import { blake2b, bytesToHex, computeStateBlockHash, hexToBytes } from "./nano402/blake2b";
import { Nano402Error, type NanoPaymentSigner } from "./nano402/client";
import { sanitizeCanonicalStateBlock, type NanoSignedStateBlock } from "./nano402/rpc";
import {
  isValidBlockHash,
  isValidNanoAddress,
  normalizeNanoAddress,
  type NanoPaymentProof,
  type PaymentRequirements,
  type ResourceInfo,
} from "./nano402/x402";
import { block, tools, wallet } from "./nano-web";

const ZERO_HASH = "0".repeat(64);
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const HEX_128_RE = /^[0-9a-fA-F]{128}$/;
const HEX_16_RE = /^[0-9a-fA-F]{16}$/;
const UINT_RE = /^(?:0|[1-9]\d{0,38})$/;
const UINT128_MAX = (1n << 128n) - 1n;
const DEV_POW_THRESHOLD = 0xfff0000000000000n;
/**
 * Replies in which a node says that it did not take the block. They are only a claim: the signed
 * block stays valid, and a lying node may publish it later. So a refusal never makes a payment
 * undone; it only allows another block to be signed, with both amounts counted by the caller.
 */
const REFUSED_RE =
  /\bfork\b|bad signature|negative spend|balance and amount|insufficient work|work is (?:too )?(?:low|insufficient|less)|unreceivable|cannot be representative|invalid block|block is invalid/i;
/**
 * Epoch blocks (network upgrades) are the only blocks in an account that its owner did not sign.
 * These are the accounts that sign them on the main network.
 */
const MAINNET_EPOCH_SIGNERS: EpochSigners = {
  v1: "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3",
  v2: "nano_3qb6o6i1tkzr6jwr5s7eehfxwg9x6eemitdinbpi7u8bjjwsgqfj4wzser3x",
};
const epochLink = (version: 1 | 2) =>
  Buffer.from(`epoch v${version} block`, "ascii").toString("hex").padEnd(64, "0").toUpperCase();
const MAX_REMEMBERED = 1000;
/** How far back our own chain is followed to see whether a reported frontier is an old one. */
const MAX_ANCESTORS = 100;
/** Once one node has answered, how long the others are waited for. */
const SECOND_ANSWER_MS = 3000;
const COMPETES = "a node claims to have it, but another block of this wallet has its place";

/** The block was sent out, but it is not known whether the network has it. Do not pay again. */
export class AmbiguousBroadcastError extends Error {
  public readonly blockHash?: string;
  constructor(message: string, blockHash?: string) {
    super(message);
    this.name = "AmbiguousBroadcastError";
    this.blockHash = blockHash;
  }
}

/**
 * Every node says that it refused the block. Keep counting the amount: the signed block is out
 * of our hands and could still be published. A retry offers the same block again.
 */
export class BroadcastRejectedError extends Error {
  constructor(message: string, public readonly blockHash: string) {
    super(message);
    this.name = "BroadcastRejectedError";
  }
}

/** The nodes do not say enough to build on, so the new payment was not even given to them. */
export class UnresolvedPaymentError extends Error {
  constructor(message: string, public readonly blockHash: string) {
    super(message);
    this.name = "UnresolvedPaymentError";
  }
}

/**
 * The block for a new payment is the very block of an earlier one, which happens when both have
 * the same recipient and amount and the nodes show an old state of the account. One block is one
 * payment, so nothing was sent for the new one. Trying again later is safe.
 */
export class DuplicateBlockError extends Error {
  constructor(message: string, public readonly blockHash: string) {
    super(message);
    this.name = "DuplicateBlockError";
  }
}

export class InsufficientBalanceError extends Error {
  /** `blockHash`: an earlier payment that is not confirmed yet and needs part of the balance. */
  constructor(message: string, public readonly blockHash?: string) {
    super(message);
    this.name = "InsufficientBalanceError";
  }
}

export interface SentBlock {
  hash: string;
  block: NanoSignedStateBlock;
  /** False when only one node says that it has the block. */
  confirmed?: boolean;
}

export type BlockOutcome = "accepted" | "refused" | "unknown";

/** A payment signed by an earlier process. */
export interface SavedPayment {
  block: NanoSignedStateBlock;
  outcome: BlockOutcome;
  /** Accepted, but only by the word of one node. */
  unconfirmed?: boolean;
  /** Was accepted by one node, but the others turned out not to have it. */
  retracted?: boolean;
  paymentKey?: string;
  payBefore?: number;
}

export interface SendOptions {
  /**
   * Called with the signed block before it is broadcast. Throw to stop. With `takesOver`, this is
   * also the block of an earlier payment that was not made. From now on it belongs to this one,
   * and the earlier one has to be forgotten in the same step.
   */
  beforeBroadcast?: (sent: SentBlock, takesOver: boolean) => void;
  /** Identifies the invoice being paid; see recallPayment(). */
  paymentKey?: string;
  /** Unix time after which this payment is of no use, so its block is not offered any more. */
  payBefore?: number;
}

/** Lets a spend ledger follow what happens to the wallet's blocks. */
export interface SignerObserver {
  /**
   * A signed payment is about to be given to the nodes once more. Return false to give it up for
   * good, for example because its amount is no longer counted.
   */
  onOffer?(hash: string): boolean;
  /**
   * An earlier payment, already reported as sent, is given to the nodes again because the block
   * of the current call is built on it and some node does not have it.
   */
  onDependency?(hash: string): void;
  /** Something was learned about a payment that was given to a node. Must not throw. */
  onOutcome?(hash: string, outcome: BlockOutcome, confirmed: boolean): void;
}

const savedKeys = new WeakMap<PaymentRequirements, string>();

/** Identifies one invoice. Without a challenge id it is the requirements object itself. */
export function paymentKeyFor(requirements: PaymentRequirements): string {
  const saved = savedKeys.get(requirements);
  if (saved !== undefined) return saved;
  let id = requirements.extra?.challengeId;
  if (typeof id !== "string" || id.trim().length === 0) id = randomUUID();
  const key = JSON.stringify([id, normalizeNanoAddress(requirements.payTo), requirements.amount]);
  savedKeys.set(requirements, key);
  return key;
}

/** Gives requirements that were loaded from disk the key they had before. */
export function restorePaymentKey(requirements: PaymentRequirements, key: string): void {
  savedKeys.set(requirements, key);
}

export interface EpochSigners {
  v1: string;
  v2: string;
}

interface AccountState {
  opened: boolean;
  frontier: string;
  previous: string;
  balanceRaw: string;
  representative: string;
}

/** A block that was given to a node. */
interface OfferedBlock extends SentBlock {
  outcome: "refused" | "unknown";
  reason: string;
  isSend: boolean;
  payBefore?: number;
  /** Was accepted by one node, and most likely reported as sent, before it turned out missing. */
  retracted?: boolean;
}

/** What the nodes say about one block. */
interface Vouchers {
  yes: number;
  /** Nodes that answered and do not have it. Nodes that failed to answer are not counted. */
  no: number;
}

/**
 * Where a block stands in a chain. "taken": another block has its place, so it can never be
 * confirmed. "open": the chain ends right before it. "orphaned": the chain ends before a refused
 * block that it was built on. "undecided": the nodes do not show enough. "silent": no node says
 * whether it has the block.
 */
type Place = "included" | "taken" | "open" | "orphaned" | "undecided" | "silent";

interface VerifiedBlock {
  account: string;
  previous: string;
  representative: string;
  balanceRaw: bigint;
  linkHex: string;
  /** Signed by the network's epoch signer instead of the account's owner. */
  isEpoch: boolean;
}

function bytesToLeUint64(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 7; i >= 0; i--) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

function generateLocalDevWork(rootHex: string, threshold = DEV_POW_THRESHOLD): string {
  const input = new Uint8Array(40);
  input.set(randomBytes(8), 0);
  input.set(hexToBytes(rootHex), 8);
  for (let iter = 0; iter < 250_000; iter++) {
    const digest = blake2b(input, 8);
    if (bytesToLeUint64(digest) >= threshold) {
      const workBytes = new Uint8Array(8);
      for (let i = 0; i < 8; i++) workBytes[i] = input[7 - i];
      return bytesToHex(workBytes, false);
    }
    for (let i = 0; i < 8; i++) {
      input[i] = (input[i] + 1) & 0xff;
      if (input[i] !== 0) break;
    }
  }
  throw new Error("Local dev PoW generation exceeded iteration limit");
}

export interface NanoAgentSignerOptions {
  /** 64-hex legacy seed or 128-hex BIP39 seed (never logged or returned). */
  seed: string;
  accountIndex?: number;
  rpcUrl: string;
  workUrl?: string;
  /** Generate lightweight local PoW (0xfff0000000000000) when RPC work_generate is unavailable. */
  devPow?: boolean;
  /** Accounts that sign epoch blocks. Defaults to the main network's; set it for a test network. */
  epochSigners?: EpochSigners;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  /** Time limit for following the account's chain backwards. Defaults to 20 s. */
  walkTimeoutMs?: number;
  nowSeconds?: () => number;
}

export class NanoAgentSigner implements NanoPaymentSigner {
  public readonly address: string;
  public readonly publicKey: string;
  readonly #privateKey: string;
  private readonly rpcUrls: string[];
  private readonly workUrls: string[];
  private readonly devPow: boolean;
  /** Public key of the signer, by the link that marks an epoch block. */
  private readonly epochSigners: Map<string, string>;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly walkTimeoutMs: number;
  private readonly nowSeconds: () => number;
  /** How many nodes must have a block before it counts as confirmed by others than one node. */
  private readonly neededNodes: number;
  private txMutex: Promise<unknown> = Promise.resolve();
  public observer?: SignerObserver;
  /** State after our last accepted block, computed here and never taken from a node. */
  private head: AccountState | null = null;
  /** Known ancestors of `head`; a node that still reports one of them is behind. */
  private readonly passedFrontiers = new Set<string>();
  /**
   * Signed blocks that were given to a node and are not known to be in the ledger. They are only
   * given to a node again when the request that they belong to is repeated. A new payment looks
   * them up first, and then either competes for their place or takes over the identical block.
   */
  private readonly offered = new Map<string, OfferedBlock>();
  /** Accepted by the word of one node only, oldest first. `head` is built on them. */
  private unconfirmed: Array<SentBlock & { isSend: boolean }> = [];
  /** Hashes of all payments signed here. */
  private readonly sentHashes = new Set<string>();
  private readonly payments = new Map<string, SentBlock>();

  constructor(options: NanoAgentSignerOptions) {
    const idx = Math.max(0, Math.floor(options.accountIndex ?? 0));
    if (options.seed && HEX_128_RE.test(options.seed)) {
      const derived = wallet.accounts(options.seed, idx, idx)[0];
      this.address = normalizeNanoAddress(derived.address);
      this.publicKey = derived.publicKey.toUpperCase();
      this.#privateKey = derived.privateKey.toUpperCase();
    } else if (options.seed && HEX_64_RE.test(options.seed)) {
      const derived = wallet.legacyAccounts(options.seed, idx, idx)[0];
      this.address = normalizeNanoAddress(derived.address);
      this.publicKey = derived.publicKey.toUpperCase();
      this.#privateKey = derived.privateKey.toUpperCase();
    } else {
      throw new Error("NanoAgentSigner requires seed (64-hex legacy or 128-hex BIP39)");
    }

    this.rpcUrls = options.rpcUrl
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (this.rpcUrls.length === 0) {
      throw new Error("At least one RPC URL is required");
    }
    this.workUrls = (options.workUrl ?? options.rpcUrl)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    this.devPow = options.devPow === true;
    const epochs = options.epochSigners ?? MAINNET_EPOCH_SIGNERS;
    this.epochSigners = new Map(
      ([[1, epochs.v1], [2, epochs.v2]] as const).map(([version, address]) => {
        if (!isValidNanoAddress(address)) throw new Error("Invalid epoch signer address");
        return [epochLink(version), tools.addressToPublicKey(normalizeNanoAddress(address))];
      })
    );
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? 8000;
    this.walkTimeoutMs = options.walkTimeoutMs ?? 20_000;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.neededNodes = Math.min(2, this.rpcUrls.length);
  }

  public toJSON() {
    return { address: this.address, publicKey: this.publicKey };
  }

  private withTxMutex<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.txMutex.then(fn, fn);
    this.txMutex = next.catch(() => {});
    return next;
  }

  private async postRpc(
    urls: string[],
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    let lastError = "RPC request failed";
    for (let i = 0; i < urls.length; i++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const res = await this.fetchImpl(urls[i], {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
          signal: controller.signal,
        });
        if (!res.ok) {
          lastError = `RPC HTTP ${res.status}`;
          continue;
        }
        const parsed: unknown = await res.json();
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          lastError = "RPC returned non-object JSON";
          continue;
        }
        const data = parsed as Record<string, unknown>;
        if (
          typeof data.error === "string" &&
          i < urls.length - 1 &&
          /rate.?limit|disabled|not allowed|unavailable|timeout/i.test(data.error)
        ) {
          lastError = data.error;
          continue;
        }
        return data;
      } catch (err) {
        lastError = err instanceof Error ? err.message : "RPC network error";
      } finally {
        clearTimeout(timer);
      }
    }
    throw new Error(lastError);
  }

  private async getWork(rootHex: string): Promise<string> {
    try {
      const data = await this.postRpc(this.workUrls, {
        action: "work_generate",
        hash: rootHex,
      });
      if (
        typeof data.work === "string" &&
        HEX_16_RE.test(data.work) &&
        data.work !== "0000000000000000"
      ) {
        return data.work.toLowerCase();
      }
    } catch (err) {
      if (!this.devPow) throw err;
    }
    if (this.devPow) {
      return generateLocalDevWork(rootHex);
    }
    throw new Error("work_generate failed on configured RPC/work endpoints");
  }

  /** One request to one node. Never throws; `error` covers network, HTTP and RPC errors. */
  private async askNode(
    url: string,
    body: Record<string, unknown>
  ): Promise<{ data: Record<string, unknown>; error?: string }> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      if (!res.ok) return { data: {}, error: `RPC HTTP ${res.status}` };
      const parsed: unknown = await res.json();
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { data: {}, error: "RPC returned non-object JSON" };
      }
      const data = parsed as Record<string, unknown>;
      return typeof data.error === "string" ? { data, error: data.error } : { data };
    } catch (err) {
      return { data: {}, error: err instanceof Error ? err.message : "RPC network error" };
    } finally {
      clearTimeout(timer);
    }
  }

  private askAll(body: Record<string, unknown>) {
    return Promise.all(this.rpcUrls.map((url) => this.askNode(url, body)));
  }

  /**
   * The balance comes from our hash-verified frontier. The receivable amount is only what the
   * node claims; receivePending() verifies every block before it is pocketed.
   */
  public async getBalance(): Promise<{ balanceRaw: string; receivableRaw: string }> {
    const { balanceRaw } = await this.getAccountState();
    const data = await this.postRpc(this.rpcUrls, {
      action: "account_balance",
      account: this.address,
    });
    const claimed = data.receivable ?? data.pending;
    return {
      balanceRaw,
      receivableRaw: typeof claimed === "string" && UINT_RE.test(claimed) ? claimed : "0",
    };
  }

  private parseAndVerifyStateBlock(
    rawContents: unknown,
    expectedHash: string,
    expectedAccount?: string
  ): VerifiedBlock | null {
    let parsed: unknown = rawContents;
    if (typeof rawContents === "string") {
      try {
        parsed = JSON.parse(rawContents);
      } catch {
        return null;
      }
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    const b = parsed as Record<string, unknown>;
    if (
      b.type !== "state" ||
      typeof b.account !== "string" ||
      !isValidNanoAddress(b.account) ||
      typeof b.previous !== "string" ||
      !HEX_64_RE.test(b.previous) ||
      typeof b.representative !== "string" ||
      !isValidNanoAddress(b.representative) ||
      typeof b.balance !== "string" ||
      !UINT_RE.test(b.balance) ||
      typeof b.link !== "string" ||
      typeof b.signature !== "string" ||
      !HEX_128_RE.test(b.signature)
    ) {
      return null;
    }
    const bal = BigInt(b.balance);
    if (bal < 0n || bal > UINT128_MAX) return null;
    const account = normalizeNanoAddress(b.account);
    if (expectedAccount && account !== normalizeNanoAddress(expectedAccount)) return null;
    const rep = normalizeNanoAddress(b.representative);
    let linkHex: string;
    if (HEX_64_RE.test(b.link)) {
      linkHex = b.link.toUpperCase();
    } else if (isValidNanoAddress(b.link)) {
      linkHex = tools.addressToPublicKey(normalizeNanoAddress(b.link)).toUpperCase();
    } else {
      return null;
    }
    const canonical: NanoSignedStateBlock = {
      type: "state",
      account,
      previous: b.previous.toUpperCase(),
      representative: rep,
      balance: b.balance,
      link: linkHex,
      signature: b.signature.toUpperCase(),
      work: typeof b.work === "string" ? b.work.toUpperCase() : "",
    };
    const computedHash = computeStateBlockHash(canonical);
    if (!computedHash || computedHash !== expectedHash.toUpperCase()) return null;
    // The hash alone proves nothing about who made the block: a node can invent one that hashes
    // correctly, and whatever we sign on top of it can never be confirmed.
    const isOwn = tools.verifyBlock(tools.addressToPublicKey(account), canonical);
    const epochSigner = this.epochSigners.get(linkHex);
    if (!isOwn && !(epochSigner && tools.verifyBlock(epochSigner, canonical))) return null;
    return {
      account,
      previous: canonical.previous,
      representative: rep,
      balanceRaw: bal,
      linkHex,
      isEpoch: !isOwn,
    };
  }

  /** Asks every node for a block and returns the first reply that proves itself by its hash. */
  private async findBlock(
    hash: string,
    expectedAccount?: string
  ): Promise<{ block: VerifiedBlock } | { block: null; reason: string }> {
    const replies = await this.askAll({
      action: "block_info",
      json_block: "true",
      hash: hash.toUpperCase(),
    });
    let reason: string | undefined;
    for (const { data, error } of replies) {
      if (error !== undefined) {
        reason ??= error;
        continue;
      }
      const block = this.parseAndVerifyStateBlock(data.contents, hash, expectedAccount);
      if (block) return block.isEpoch ? this.checkEpochBlock(block) : { block };
      const type = (data.contents as { type?: unknown } | undefined)?.type;
      reason =
        typeof type === "string" && type !== "state"
          ? `is a legacy "${type}" block, which cannot be verified`
          : "failed local hash/signature verification";
    }
    return { block: null, reason: reason ?? "no reply" };
  }

  /** An epoch block must leave balance and representative as they were. */
  private async checkEpochBlock(
    epoch: VerifiedBlock
  ): Promise<{ block: VerifiedBlock } | { block: null; reason: string }> {
    if (epoch.previous === ZERO_HASH) {
      return epoch.balanceRaw === 0n
        ? { block: epoch }
        : { block: null, reason: "is an opening epoch block with a balance" };
    }
    const before = await this.findBlock(epoch.previous, epoch.account);
    if (!before.block) {
      return {
        block: null,
        reason: `is an epoch block whose previous block could not be verified: ${before.reason}`,
      };
    }
    return before.block.balanceRaw === epoch.balanceRaw &&
      before.block.representative === epoch.representative
      ? { block: epoch }
      : { block: null, reason: "is an epoch block that changes the balance or representative" };
  }

  private async verifyReceivableSource(
    pendingHash: string
  ): Promise<{ hash: string; amountRaw: bigint }> {
    const hash = pendingHash.toUpperCase();
    const src = await this.findBlock(hash);
    if (!src.block) throw new Error(`Source block could not be verified: ${src.reason}`);
    if (src.block.linkHex !== this.publicKey) {
      throw new Error(`Source block does not target ${this.address}`);
    }
    if (src.block.previous === ZERO_HASH) {
      throw new Error("Source block opens an account and is not a send");
    }
    const prev = await this.findBlock(src.block.previous, src.block.account);
    if (!prev.block) {
      throw new Error(`The sender's previous block could not be verified: ${prev.reason}`);
    }
    const amountRaw = prev.block.balanceRaw - src.block.balanceRaw;
    if (amountRaw <= 0n) throw new Error("Source block does not send anything");
    return { hash, amountRaw };
  }

  /** The verified frontiers that the nodes report, each with the number of nodes behind it. */
  private async reportedStates(): Promise<{
    states: Array<{ state: AccountState; nodes: number }>;
    notFound: boolean;
    lastError: string;
  }> {
    const replies = await this.askAll({
      action: "account_info",
      account: this.address,
      representative: "true",
    });
    const frontiers = new Map<string, number>();
    let notFound = false;
    let lastError = "RPC request failed";
    for (const { data, error } of replies) {
      if (error !== undefined) {
        lastError = error;
        if (/account not found/i.test(error)) notFound = true;
        continue;
      }
      const frontier = typeof data.frontier === "string" ? data.frontier.toUpperCase() : "";
      if (HEX_64_RE.test(frontier) && frontier !== ZERO_HASH) {
        frontiers.set(frontier, (frontiers.get(frontier) ?? 0) + 1);
      } else {
        lastError = "Account has invalid or missing frontier";
      }
    }
    const states: Array<{ state: AccountState; nodes: number }> = [];
    for (const [frontier, nodes] of frontiers) {
      if (frontier === this.head?.frontier) {
        states.push({ state: this.head, nodes });
        continue;
      }
      if (this.passedFrontiers.has(frontier)) continue;
      const found = await this.findBlock(frontier, this.address);
      if (!found.block) {
        lastError = `RPC frontier block ${frontier}: ${found.reason}`;
        continue;
      }
      states.push({
        nodes,
        state: {
          opened: true,
          frontier,
          balanceRaw: found.block.balanceRaw.toString(),
          // An account that was opened by an epoch block has no representative yet.
          representative:
            found.block.isEpoch && found.block.previous === ZERO_HASH
              ? this.address
              : found.block.representative,
          previous: found.block.previous,
        },
      });
    }
    return { states, notFound: notFound && frontiers.size === 0, lastError };
  }

  public async getAccountState(): Promise<AccountState> {
    const { states, notFound, lastError } = await this.reportedStates();
    let newest = this.head;
    for (const { state, nodes } of states) {
      if (state.frontier === newest?.frontier) continue;
      if (newest) {
        // A valid block of ours can still be an old one, with a higher balance.
        const place = await this.placeOf({ hash: state.frontier, previous: state.previous }, newest);
        if (place === "included") {
          if (newest === this.head) this.passedFrontiers.add(state.frontier);
          continue;
        }
        // A block that competes with one of our accepted ones leads nowhere.
        if (newest === this.head && place !== "open") {
          if (place === "taken") continue;
          const ours = await this.placeOfHead(state);
          if (ours === "taken" || (ours !== "included" && this.offered.has(state.frontier))) continue;
        }
      }
      newest = state;
      if (this.offered.has(state.frontier)) {
        this.setOutcome(state.frontier, "accepted", "", nodes >= 2);
        if (this.head?.frontier === state.frontier) newest = this.head;
      }
    }
    if (newest) return newest;
    // A false "account not found" is harmless: a second opening block is refused as a fork.
    if (notFound) {
      return {
        opened: false,
        frontier: ZERO_HASH,
        previous: ZERO_HASH,
        balanceRaw: "0",
        representative: this.address,
      };
    }
    throw new Error(lastError);
  }

  /**
   * Follows the chain that ends in `state` backwards to find out where a block stands. When the
   * nodes do not show enough of the chain, or take too long, the answer is "undecided". Taking
   * an old state for the newest is safe: a block signed on it is a fork that the network
   * refuses, and it still sends only the amount that was asked for.
   */
  private async placeOf(
    wanted: { hash: string; previous: string },
    state: { frontier: string; previous: string }
  ): Promise<Place> {
    const hash = wanted.hash.toUpperCase();
    const previous = wanted.previous.toUpperCase();
    if (state.frontier === previous) return "open";
    const deadline = Date.now() + this.walkTimeoutMs;
    let cursor = { hash: state.frontier, previous: state.previous.toUpperCase() };
    for (let i = 0; i <= MAX_ANCESTORS; i++) {
      if (cursor.hash === hash) return "included";
      if (cursor.hash !== ZERO_HASH && cursor.previous === previous) return "taken";
      if (cursor.previous === hash) return "included";
      const left = deadline - Date.now();
      if (cursor.previous === ZERO_HASH || cursor.hash === ZERO_HASH || left <= 0) break;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const found = await Promise.race([
        this.findBlock(cursor.previous, this.address),
        new Promise<null>((resolve) => {
          timer = setTimeout(() => resolve(null), left);
        }),
      ]).finally(() => clearTimeout(timer));
      if (!found?.block) break;
      cursor = { hash: cursor.previous, previous: found.block.previous };
    }
    return "undecided";
  }

  /** Whether one node has a block of ours. Undefined when it did not give a clear answer. */
  private async nodeHas(url: string, hash: string): Promise<boolean | undefined> {
    const { data, error } = await this.askNode(url, {
      action: "block_info",
      json_block: "true",
      hash,
    });
    if (error !== undefined) return /not found/i.test(error) ? false : undefined;
    return this.parseAndVerifyStateBlock(data.contents, hash, this.address) !== null;
  }

  /**
   * Asks every node at once and counts the answers. Stops when enough nodes agree, or a moment
   * after the first yes, so that one slow node does not hold everything up. With `quick`, a
   * moment after any clear answer.
   */
  private poll(
    ask: (url: string) => Promise<boolean | undefined>,
    quick = false
  ): Promise<Vouchers> {
    return new Promise((resolve) => {
      let [yes, no, left] = [0, 0, this.rpcUrls.length];
      let timer: ReturnType<typeof setTimeout> | undefined;
      const done = () => {
        clearTimeout(timer);
        resolve({ yes, no });
      };
      for (const url of this.rpcUrls) {
        void ask(url)
          .catch(() => undefined)
          .then((has) => {
            if (has === true) yes++;
            if (has === false) no++;
            if (--left === 0 || yes >= this.neededNodes) done();
            else if (has === true || (quick && has === false)) timer ??= setTimeout(done, SECOND_ANSWER_MS);
          });
      }
    });
  }

  /** Records what is known about a block that was given to the nodes. */
  private setOutcome(
    hash: string,
    outcome: BlockOutcome,
    reason: string,
    confirmed = false
  ): void {
    const entry = this.offered.get(hash);
    if (!entry) return;
    if (outcome === "accepted") {
      this.offered.delete(hash);
      confirmed = this.accept(entry, entry.isSend, confirmed);
    } else {
      entry.outcome = outcome;
      entry.reason = reason;
    }
    if (entry.isSend) this.observer?.onOutcome?.(hash, outcome, confirmed);
  }

  /** Returns whether the block is confirmed by itself or by the blocks after it. */
  private accept(sent: SentBlock, isSend: boolean, confirmed: boolean): boolean {
    const { hash, block: accepted } = sent;
    const previous = accepted.previous.toUpperCase();
    // An earlier payment that turns out to be made must not set our position back.
    if (hash === this.head?.frontier) {
      if (confirmed) this.confirmAll();
      return confirmed;
    }
    if (
      this.head &&
      previous !== this.head.frontier &&
      (this.passedFrontiers.has(hash) || this.passedFrontiers.has(previous))
    ) {
      if (confirmed || this.unconfirmed.length === 0) return true;
      const next = this.unconfirmed.findIndex((u) => u.block.previous.toUpperCase() === hash);
      this.unconfirmed.splice(Math.max(next, 0), 0, { hash, block: accepted, isSend });
      return false;
    }
    if (previous !== ZERO_HASH) this.passedFrontiers.add(previous);
    if (this.passedFrontiers.size > MAX_REMEMBERED) {
      this.passedFrontiers.delete(this.passedFrontiers.values().next().value!);
    }
    this.head = {
      opened: true,
      frontier: hash,
      balanceRaw: accepted.balance,
      representative: normalizeNanoAddress(accepted.representative),
      previous,
    };
    if (confirmed) this.confirmAll();
    else this.unconfirmed = [...this.unconfirmed, { hash, block: accepted, isSend }].slice(-MAX_REMEMBERED);
    return confirmed;
  }

  /** Two nodes have the block, and with it everything before it. */
  private confirmAll(last = this.unconfirmed.at(-1)?.hash): void {
    const count = this.unconfirmed.findIndex((entry) => entry.hash === last) + 1;
    for (const { hash, isSend } of this.unconfirmed.splice(0, count)) {
      if (isSend) this.observer?.onOutcome?.(hash, "accepted", true);
    }
  }

  /**
   * Blocks that only one node vouched for may be unknown to the network, and then everything
   * signed on top of them is lost as well. So they are looked up before anything is built on
   * them. If another block has the place of one, the wallet goes on from the chain that the nodes
   * have. The amounts of the left out payments keep counting: their blocks could still be
   * published. Returns whether some node does not have the block. Offers nothing.
   */
  private async isMissing(find = () => this.unconfirmed.at(-1)): Promise<boolean> {
    for (;;) {
      const last = find();
      if (!last) return false;
      const { yes, no } = await this.poll((url) => this.nodeHas(url, last.hash));
      if (yes >= 2) this.confirmAll(last.hash);
      if (yes >= 2 || (yes > 0 && no === 0)) return false;
      if (yes === 0 && no === 0) throw this.silent(last.hash);
      if (!(await this.continueFromNodes(true))) return true;
    }
  }

  /**
   * Gives the nodes the unconfirmed blocks up to `last` again, because the block of the current
   * request is `last` itself (`isOwn`) or is built on it. Returns false when the nodes do not
   * take them and the wallet now goes on from another chain, so that a new block is needed.
   */
  private async republish(last: SentBlock, isOwn: boolean): Promise<boolean> {
    const end = this.unconfirmed.findIndex((entry) => entry.hash === last.hash);
    let first = end;
    while (first > 0) {
      const { yes, no } = await this.poll((url) => this.nodeHas(url, this.unconfirmed[first - 1].hash));
      if (yes > 0 && no === 0) break;
      first--;
    }
    let tooOld = false;
    let votes: Vouchers = { yes: 0, no: 0 };
    for (const entry of this.unconfirmed.slice(first, end + 1)) {
      tooOld = entry.isSend && this.observer?.onOffer?.(entry.hash) === false;
      if (tooOld) {
        votes = await this.poll((url) => this.nodeHas(url, last.hash));
        break;
      }
      if (entry.isSend && !(isOwn && entry.hash === last.hash)) this.observer?.onDependency?.(entry.hash);
      votes = await this.poll((url) => this.giveAgain(url, entry));
      if (votes.yes === 0) break;
    }
    if (votes.yes >= 2) this.confirmAll(last.hash);
    if (votes.yes >= 2 || (votes.yes > 0 && votes.no === 0)) return true;
    if (votes.yes === 0 && votes.no === 0) throw this.silent(last.hash);
    if (await this.continueFromNodes(votes.yes > 0 && !tooOld)) return false;
    throw new UnresolvedPaymentError(
      `The nodes do not agree about block ${last.hash}, on which the next one has to be built. Nothing new was sent. This ends when they agree, or 24 hours after that block was signed. Check the RPC nodes.`,
      last.hash
    );
  }

  private silent(hash: string): UnresolvedPaymentError {
    return new UnresolvedPaymentError(
      `No node says whether it has the earlier block ${hash}. Nothing new was sent. Repeat the call when an RPC node answers again.`,
      hash
    );
  }

  /** Offers an accepted block to one node once more; true when the node has it now. */
  private async giveAgain(
    url: string,
    entry: { hash: string; block: NanoSignedStateBlock }
  ): Promise<boolean | undefined> {
    const offer = async () => {
      const { data, error } = await this.askNode(url, {
        action: "process",
        json_block: "true",
        block: sanitizeCanonicalStateBlock(entry.block),
      });
      if (error === undefined) return String(data.hash).toUpperCase() === entry.hash ? "" : "no hash";
      // A node behind others may know the block without showing it yet.
      return /old block|already/i.test(error) ? "" : error;
    };
    let refusal = await offer();
    if (/\bwork\b/i.test(refusal)) {
      const work = await this.getWork(entry.block.previous).catch(() => entry.block.work);
      entry.block = { ...entry.block, work };
      refusal = await offer();
    }
    return refusal === "" ? true : this.nodeHas(url, entry.hash);
  }

  /**
   * Whether no node has a block that is no longer remembered here, over 24 hours after it was
   * signed. Then nothing that was built on it can be published before it, and the next block at
   * the end of the nodes' chain takes the place of all of them.
   */
  private async isLost(hash: string): Promise<boolean> {
    if (hash === ZERO_HASH) return false;
    const { yes, no } = await this.poll((url) => this.nodeHas(url, hash.toUpperCase()));
    return yes === 0 && no > 0;
  }

  /**
   * Gives up our own idea of the chain for the one that the nodes have. With `onlyIfTaken`, only
   * if a node proves that another block has the place of one of ours. Returns whether it did.
   */
  private async continueFromNodes(onlyIfTaken: boolean): Promise<boolean> {
    const chain = this.unconfirmed;
    const before = { head: this.head, passed: [...this.passedFrontiers] };
    this.head = null;
    this.passedFrontiers.clear();
    const { states, notFound } = await this.reportedStates();
    const isLost = await this.isLost(chain[0].block.previous);
    let best: { state: AccountState; nodes: number; places: Place[] } | null = null;
    for (const { state, nodes } of states) {
      const places: Place[] = [];
      for (const { hash, block: b } of chain) {
        const place = await this.placeOf({ hash, previous: b.previous }, state);
        places.push(place === "undecided" && isLost ? "taken" : place);
      }
      if (places.at(-1) === "included") continue;
      if (onlyIfTaken && !places.includes("taken")) continue;
      const have = (list: Place[]) => list.filter((p) => p === "included").length;
      if (!best || have(places) > have(best.places)) best = { state, nodes, places };
    }
    if (!best && !(notFound && !onlyIfTaken)) {
      this.head = before.head;
      for (const hash of before.passed) this.passedFrontiers.add(hash);
      return false;
    }
    this.unconfirmed = chain.filter((_entry, i) => best?.places[i] === "included");
    for (const entry of chain) {
      if (this.unconfirmed.includes(entry)) continue;
      const reason = "one node had accepted it, but the others do not have it";
      this.offered.set(entry.hash, { ...entry, outcome: "refused", reason, retracted: true });
      if (entry.isSend) this.observer?.onOutcome?.(entry.hash, "refused", false);
    }
    // `head` stays empty: the other chain is only what a node claims, so it is asked for anew each
    // time. Unless it ends in one of our own blocks that had been given up.
    if (best) this.setOutcome(best.state.frontier, "accepted", "", best.nodes >= 2);
    return true;
  }

  /** Broadcasts one block to every node and works out what happened. Never signs anything. */
  private async broadcast(
    block: NanoSignedStateBlock,
    hash: string,
    subtype?: "send" | "receive" | "open"
  ): Promise<{ outcome: BlockOutcome; reason: string; confirmed: boolean }> {
    const body = {
      action: "process",
      json_block: "true",
      ...(subtype ? { subtype } : {}),
      block: sanitizeCanonicalStateBlock(block),
    };
    const reasons = new Set<string>();
    let open = false;
    const { yes, no } = await this.poll(async (url) => {
      const { data, error } = await this.askNode(url, body);
      if (error === undefined && String(data.hash).toUpperCase() === hash) return true;
      const has = await this.nodeHas(url, hash);
      if (has) return true;
      const reason = error ?? "RPC did not confirm the block hash";
      reasons.add(reason);
      if (!REFUSED_RE.test(reason) || /old block|already/i.test(reason)) open = true;
      return has;
    });
    const reason = [...reasons].join("; ");
    if (yes >= this.neededNodes || (yes > 0 && no === 0)) {
      return { outcome: "accepted", reason: "", confirmed: yes >= 2 };
    }
    if (yes > 0) {
      return { outcome: "unknown", reason: `the nodes disagree: ${reason}`, confirmed: false };
    }
    return { outcome: open ? "unknown" : "refused", reason, confirmed: false };
  }

  /** First broadcast of a freshly signed block. */
  private async offerNew(
    sent: SentBlock,
    subtype: "send" | "receive" | "open",
    payBefore?: number
  ) {
    this.offered.set(sent.hash, {
      ...sent,
      outcome: "unknown",
      reason: "not answered yet",
      isSend: subtype === "send",
      payBefore,
    });
    const result = await this.broadcast(sent.block, sent.hash, subtype);
    this.setOutcome(sent.hash, result.outcome, result.reason, result.confirmed);
    return result;
  }

  /** Gives the identical block to the nodes again, for a repeat of the request it belongs to. */
  private async offerAgain(
    hash: string
  ): Promise<{ outcome: BlockOutcome; reason: string; confirmed: boolean }> {
    const entry = this.offered.get(hash)!;
    if (/\bwork\b/i.test(entry.reason)) {
      // The work is not part of the hash or the signature, so this is still the same block.
      const work = await this.getWork(entry.block.previous).catch(() => entry.block.work);
      entry.block = { ...entry.block, work };
    }
    let result = await this.broadcast(entry.block, hash);
    if (result.outcome === "accepted" && (await this.competes(entry))) {
      result = { outcome: "refused", reason: COMPETES, confirmed: false };
    }
    this.setOutcome(hash, result.outcome, result.reason, result.confirmed);
    return result;
  }

  /**
   * Whether a block is neither part of our chain nor built on it. Only one of the two chains can
   * be real, so a node that claims to have both is not believed.
   */
  private async competes({ hash, block: b }: SentBlock): Promise<boolean> {
    const { head } = this;
    const previous = b.previous.toUpperCase();
    if (!head || hash === head.frontier || previous === head.frontier) return false;
    if ((await this.placeOf({ hash, previous }, head)) === "included") {
      this.passedFrontiers.add(hash);
      return false;
    }
    return (await this.placeOfHead({ frontier: hash, previous })) !== "included";
  }

  private placeOfHead(state: { frontier: string; previous: string }): Promise<Place> {
    const { frontier, previous } = this.head!;
    return this.placeOf({ hash: frontier, previous }, state);
  }

  private isTooLate(entry: OfferedBlock): boolean {
    return entry.payBefore !== undefined && this.nowSeconds() >= entry.payBefore;
  }

  /**
   * Looks for an offered block in the chain that the nodes have, and records it if it turns out
   * to be made or to have lost its place. Offers nothing.
   */
  private async findOffered(entry: OfferedBlock): Promise<Place> {
    const place = await this.placeOfOffered(entry);
    if (place === "taken") this.setOutcome(entry.hash, "refused", "another block has its place");
    if (place === "orphaned") {
      this.setOutcome(entry.hash, "refused", "the block before it was not accepted");
    }
    return place;
  }

  private async placeOfOffered(entry: OfferedBlock): Promise<Place> {
    const { yes, no } = await this.poll((url) => this.nodeHas(url, entry.hash));
    if (yes > 0) {
      if (await this.competes(entry)) {
        this.setOutcome(entry.hash, "refused", COMPETES);
        return "undecided";
      }
      this.setOutcome(entry.hash, "accepted", "", yes >= 2);
      return "included";
    }
    if (no === 0) return "silent";
    const state = await this.getAccountState().catch(() => null);
    if (!this.offered.has(entry.hash)) return "included";
    if (!state) return "undecided";
    // A block that was built on refused ones can be published only after them.
    let first: SentBlock = entry;
    for (let before; (before = this.offered.get(first.block.previous.toUpperCase())); ) first = before;
    const parent = first.block.previous.toUpperCase();
    const place = await this.placeOf({ hash: first.hash, previous: parent }, state);
    const isKnown = this.unconfirmed.some((u) => u.hash === parent);
    if (place === "undecided" && !isKnown && (await this.isLost(parent))) return "orphaned";
    if (first !== entry) {
      if (place === "included") {
        this.setOutcome(first.hash, "accepted", "");
        if (!this.offered.has(first.hash)) return this.placeOfOffered(entry);
      }
      return place === "open" ? "orphaned" : place === "taken" ? place : "undecided";
    }
    if (place === "included") {
      if (this.head && state.frontier !== entry.hash) this.passedFrontiers.add(entry.hash);
      this.setOutcome(entry.hash, "accepted", "");
    }
    return place;
  }

  /**
   * Takes over payments signed by an earlier process, oldest first. Without this, a restart
   * would forget which block belongs to which request and how far our own chain has got.
   * Payments of other accounts, made with another seed, are left out.
   */
  public restorePayments(payments: SavedPayment[]): void {
    for (const saved of payments) {
      const { block: signed, outcome, unconfirmed, retracted, paymentKey, payBefore } = saved;
      const hash = computeStateBlockHash(signed);
      const parsed = hash ? this.parseAndVerifyStateBlock(signed, hash) : null;
      if (!hash || !parsed || parsed.isEpoch) throw new Error("A saved payment block is damaged");
      if (parsed.account !== this.address) continue;
      const sent: SentBlock = { hash, block: signed };
      this.sentHashes.add(hash);
      if (outcome === "accepted") this.accept(sent, true, unconfirmed !== true);
      else this.offered.set(hash, { ...sent, outcome, reason: "", isSend: true, payBefore, retracted });
      if (paymentKey !== undefined) this.payments.set(paymentKey, sent);
    }
  }

  /**
   * Returns the payment already made for this request. If its outcome is open, the identical
   * block is offered again; that throws an AmbiguousBroadcastError or a BroadcastRejectedError
   * when it is still not accepted, or when that could not be found out. Null when a new payment
   * may be signed: there was none, it was given up for good, or its place in our chain was taken
   * by another block, so that it can never be paid as well.
   */
  public recallPayment(paymentKey: string): Promise<SentBlock | null> {
    return this.withTxMutex(async () => {
      const sent = this.payments.get(paymentKey);
      if (!sent) return null;
      const { hash } = sent;
      const find = (wanted: string) => () => this.unconfirmed.find((entry) => entry.hash === wanted);
      try {
        // Otherwise our own chain could be a false one, and the payment have its place after all.
        await this.isMissing();
        if (!this.offered.has(hash)) {
          const own = find(hash);
          if (await this.isMissing(own)) await this.republish(own()!, true);
        }
        const entry = this.offered.get(hash);
        if (!entry) return this.withConfirmation(sent);

        const place = await this.findOffered(entry);
        if (place === "included") return this.withConfirmation(sent);
        if (place === "silent") throw this.silent(hash);
        if (place === "taken" || place === "orphaned") return null;
        if (this.isTooLate(entry)) {
          throw new BroadcastRejectedError(
            `Payment ${hash} is not in the ledger, and its invoice has expired, so its block is not offered any more. It could still be published, so the amount keeps counting towards the spend caps.`,
            hash
          );
        }
        if (entry.isSend && this.observer?.onOffer?.(hash) === false) return null;
        // The nodes can take it only after the blocks that it is built on.
        const before = find(entry.block.previous.toUpperCase());
        if ((await this.isMissing(before)) && !(await this.republish(before()!, false))) {
          return null;
        }
        const { outcome, reason } = await this.offerAgain(hash);
        if (outcome !== "accepted") {
          const now = await this.findOffered(entry);
          if (now === "taken" || now === "orphaned") return null;
          if (now !== "included") {
            throw outcome === "unknown" ? this.ambiguous(hash, reason) : this.refused(hash, reason);
          }
        }
        return this.withConfirmation(sent);
      } catch (err) {
        // It was accepted before, and trouble with the nodes does not change that.
        if (!this.offered.has(hash)) return this.withConfirmation(sent);
        if (err instanceof AmbiguousBroadcastError || err instanceof BroadcastRejectedError) throw err;
        throw this.ambiguous(hash, err instanceof Error ? err.message : String(err));
      }
    });
  }

  /** Like recallPayment(), but never gives a block to a node. Null when nothing was found. */
  public lookupPayment(paymentKey: string): Promise<SentBlock | null> {
    return this.withTxMutex(async () => {
      const sent = this.payments.get(paymentKey);
      if (!sent) return null;
      await this.isMissing().catch(() => {});
      const entry = this.offered.get(sent.hash);
      if (entry && (await this.findOffered(entry)) !== "included") return null;
      return this.withConfirmation(sent);
    });
  }

  /**
   * For a repeated request whose block is too old to be offered: returns the payment if it was
   * made, or null if the nodes do not have it, so that a new one may be signed. Paying twice is
   * worse than waiting, so a "no" needs as many nodes as a confirmation. Offers nothing.
   */
  public findOldPayment(sent: SentBlock): Promise<SentBlock | null> {
    return this.withTxMutex(async () => {
      const { hash } = sent;
      const { yes, no } = await this.poll((url) => this.nodeHas(url, hash));
      if (yes >= this.neededNodes || (yes > 0 && no === 0)) return { ...sent, confirmed: yes >= 2 };
      if (yes === 0 && no >= this.neededNodes) return null;
      throw new UnresolvedPaymentError(
        yes > 0
          ? `The nodes contradict each other about whether the earlier identical payment ${hash} was made. Nothing was sent. Repeat the call when they agree.`
          : `Too few nodes say whether the earlier identical payment ${hash} was made. Nothing was sent. Repeat the call when the RPC nodes answer again.`,
        hash
      );
    });
  }

  private withConfirmation(sent: SentBlock): SentBlock {
    return { ...sent, confirmed: !this.unconfirmed.some((entry) => entry.hash === sent.hash) };
  }

  private ambiguous(hash: string, reason: string): AmbiguousBroadcastError {
    return new AmbiguousBroadcastError(
      `Payment ${hash} was broadcast but its outcome is unknown (${reason}). Do not pay again; repeat the same request to continue with this payment.`,
      hash
    );
  }

  private refused(hash: string, reason: string): BroadcastRejectedError {
    return new BroadcastRejectedError(
      `Payment ${hash} was rejected by the nodes (${reason}). Its signed block could still be published, so the amount keeps counting towards the spend caps. Repeating the same request continues with this payment.`,
      hash
    );
  }

  /**
   * Finds the position for a new block. Earlier blocks with an unknown outcome are only looked up:
   * one that was made is settled, and any other competes with the new block for the same place, so
   * that at most one of the two can be confirmed.
   */
  private async prepareState(): Promise<{ state: AccountState; missing: boolean }> {
    const missing = await this.isMissing();
    for (const entry of [...this.offered.values()]) {
      // What had been reported as sent may be made after all, and then the caller should know.
      if ((entry.outcome === "unknown" || entry.retracted) && this.offered.has(entry.hash)) {
        if ((await this.findOffered(entry)) === "silent") throw this.silent(entry.hash);
      }
    }
    return { state: await this.getAccountState(), missing };
  }

  /**
   * Signs a block at the next position, and makes sure that the nodes have the blocks before it.
   * `sign` returns null when it has learned something new about the position.
   */
  private async signNext<T extends SentBlock>(
    sign: (state: AccountState) => Promise<T | null>
  ): Promise<T> {
    for (let attempt = 0; attempt < 5; attempt++) {
      const { state, missing } = await this.prepareState();
      const signed = await sign(state);
      if (!signed) continue;
      const last = this.unconfirmed.at(-1);
      const isOnOurs = last !== undefined && last.hash === state.frontier;
      if (!missing || !isOnOurs || (await this.republish(last, false))) return signed;
    }
    throw new Error("The nodes keep changing their account of this wallet. Nothing was sent; try again later.");
  }

  public receivePending(): Promise<{
    received: string[];
    /** Blocks that were left alone, with the reason. */
    skipped: Array<{ hash: string; reason: string }>;
    /** Hash of a receive block that was broadcast with an unknown outcome. */
    unresolved?: string;
  }> {
    return this.withTxMutex(async () => {
      const rec = await this.postRpc(this.rpcUrls, {
        action: "receivable",
        account: this.address,
        count: 20,
        source: "true",
      });
      if (typeof rec.error === "string") throw new Error(rec.error);
      const received: string[] = [];
      const skipped: Array<{ hash: string; reason: string }> = [];
      const blocksObj = rec.blocks;
      if (!blocksObj || typeof blocksObj !== "object" || Array.isArray(blocksObj)) {
        return { received, skipped };
      }

      for (const hash of Object.keys(blocksObj)) {
        if (!isValidBlockHash(hash)) continue;
        let source: { hash: string; amountRaw: bigint };
        try {
          source = await this.verifyReceivableSource(hash);
        } catch (err) {
          // One bad block must not stop the others.
          skipped.push({ hash, reason: err instanceof Error ? err.message : String(err) });
          continue;
        }

        let subtype: "receive" | "open" = "receive";
        const sent = await this.signNext(async (state) => {
          subtype = state.opened ? "receive" : "open";
          const work = await this.getWork(state.opened ? state.frontier : this.publicKey);
          const signed = block.receive(
            {
              walletBalanceRaw: state.balanceRaw,
              toAddress: this.address,
              representativeAddress: state.representative,
              frontier: state.frontier,
              transactionHash: source.hash,
              amountRaw: source.amountRaw.toString(),
              work,
            },
            this.#privateKey
          ) as NanoSignedStateBlock;
          return this.withHash(signed);
        });
        const { outcome, reason } = await this.offerNew(sent, subtype);
        if (outcome === "unknown") {
          return { received, skipped, unresolved: sent.hash };
        }
        if (outcome === "refused") {
          skipped.push({ hash, reason: `Receive block rejected: ${reason}` });
          continue;
        }
        received.push(sent.hash);
      }
      return { received, skipped };
    });
  }

  /**
   * Sends one payment. An AmbiguousBroadcastError or a BroadcastRejectedError means that the
   * signed block was given to a node and may still go through: keep counting its amount, and use
   * recallPayment() for a retry. After any other error nothing left this process.
   */
  public send(
    toAddress: string,
    amountRaw: bigint,
    options: SendOptions = {}
  ): Promise<SentBlock> {
    return this.withTxMutex(async () => {
      if (amountRaw <= 0n) {
        throw new Error("Send amount must be greater than zero");
      }
      const { takesOver, ...sent } = await this.signSend(toAddress, amountRaw);
      options.beforeBroadcast?.(sent, takesOver);
      if (takesOver) {
        this.offered.delete(sent.hash);
        for (const [key, { hash }] of this.payments) if (hash === sent.hash) this.payments.delete(key);
      }
      this.sentHashes.add(sent.hash);
      if (this.sentHashes.size > MAX_REMEMBERED) {
        this.sentHashes.delete(this.sentHashes.values().next().value!);
      }

      if (options.paymentKey !== undefined) {
        this.payments.set(options.paymentKey, sent);
        if (this.payments.size > MAX_REMEMBERED) {
          this.payments.delete(this.payments.keys().next().value!);
        }
      }
      const { outcome, reason, confirmed } = await this.offerNew(sent, "send", options.payBefore);
      if (outcome === "refused") throw this.refused(sent.hash, reason);
      if (outcome === "unknown") throw this.ambiguous(sent.hash, reason);
      return { ...sent, confirmed };
    });
  }

  /**
   * Signs a send block at the next position. The same recipient and amount at the same position
   * give the same block, which can pay only once. If an earlier payment has it and was not made,
   * the block goes over to the new one (`takesOver`). But if the earlier one had been reported as
   * sent, its hash must not be reported for two payments, so that one has to be made first.
   */
  private signSend(
    toAddress: string,
    amountRaw: bigint
  ): Promise<SentBlock & { takesOver: boolean }> {
    return this.signNext(async (state) => {
      if (!state.opened) {
        throw new Error("Agent wallet account is unopened (fund it and run nano_receive_pending)");
      }
      if (BigInt(state.balanceRaw) < amountRaw) {
        throw new InsufficientBalanceError("Insufficient balance in agent wallet");
      }
      const work = await this.getWork(state.frontier);
      const signed = this.withHash(
        block.send(
          {
            walletBalanceRaw: state.balanceRaw,
            fromAddress: this.address,
            toAddress: normalizeNanoAddress(toAddress),
            representativeAddress: state.representative,
            frontier: state.frontier,
            amountRaw: amountRaw.toString(),
            work,
          },
          this.#privateKey
        ) as NanoSignedStateBlock
      );
      const { hash } = signed;
      const earlier = this.offered.get(hash);
      const { yes, no } = await this.poll((url) => this.nodeHas(url, hash), !earlier);
      if (earlier && yes > 0) {
        await this.findOffered(earlier);
        if (!this.offered.has(hash)) return null; // it was made: this payment gets the next block
      }
      if (earlier && yes === 0 && no === 0) throw this.silent(hash);
      if (yes > 0 || (!earlier && this.sentHashes.has(hash))) {
        throw new DuplicateBlockError(
          `The nodes show an old state of the wallet, in which this payment would be block ${hash} of an earlier payment. Nothing was sent. Try again in a moment.`,
          hash
        );
      }
      if (earlier?.retracted) {
        // The money for the earlier one is spoken for.
        const enough = BigInt(state.balanceRaw) >= 2n * amountRaw;
        if (enough && this.observer?.onOffer?.(hash) !== false) {
          this.observer?.onDependency?.(hash);
          const { outcome, reason } = await this.offerAgain(hash);
          if (outcome === "accepted") return null;
          throw new UnresolvedPaymentError(
            `An earlier payment with the same recipient and amount (${hash}) had been reported as sent, but the nodes do not have it and do not take it now (${reason}). Nothing new was sent. Repeat the call later, or use another amount. 24 hours after the earlier one was signed, its block is used for the new payment.`,
            hash
          );
        }
        if (!enough) {
          throw new InsufficientBalanceError(
            "Insufficient balance in agent wallet, after an earlier payment that is not confirmed yet",
            hash
          );
        }
      }
      return { ...signed, takesOver: earlier !== undefined };
    });
  }

  private withHash(signed: NanoSignedStateBlock): SentBlock {
    const hash = computeStateBlockHash(signed);
    if (!hash) throw new Error("Failed to compute signed state block hash");
    return { hash, block: signed };
  }

  // NanoPaymentSigner interface (compatible with Nano402Client)
  public async pay(
    requirements: PaymentRequirements,
    _resource: ResourceInfo
  ): Promise<NanoPaymentProof> {
    // The same invoice always gets the same payment, also after an unknown outcome.
    const paymentKey = paymentKeyFor(requirements);
    const payBefore = requirements.extra?.expiresAt;
    let sent: SentBlock | null;
    try {
      sent = await this.recallPayment(paymentKey);
      if (!sent) {
        if (payBefore !== undefined && this.nowSeconds() >= payBefore) {
          throw new Error("The invoice has expired. Nothing was sent.");
        }
        sent = await this.send(requirements.payTo, BigInt(requirements.amount), {
          paymentKey,
          payBefore,
        });
      }
    } catch (err) {
      if (err instanceof AmbiguousBroadcastError || err instanceof BroadcastRejectedError) {
        throw new Nano402Error("PAYMENT_UNKNOWN", err.message, { hash: err.blockHash });
      }
      throw err;
    }
    return this.proof(sent, requirements);
  }

  /** Tells whether an invoice was paid. Sends nothing. */
  public async lookup(
    requirements: PaymentRequirements,
    _resource: ResourceInfo
  ): Promise<NanoPaymentProof | null> {
    const sent = await this.lookupPayment(paymentKeyFor(requirements));
    return sent && this.proof(sent, requirements);
  }

  private proof(sent: SentBlock, requirements: PaymentRequirements): NanoPaymentProof {
    const { challengeId } = requirements.extra ?? {};
    return {
      hash: sent.hash,
      block: sent.block,
      challengeId: typeof challengeId === "string" ? challengeId : undefined,
    };
  }
}
