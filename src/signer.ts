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

/** An earlier block is still unresolved, so the new payment was not even signed. */
export class UnresolvedPaymentError extends Error {
  constructor(message: string, public readonly blockHash: string) {
    super(message);
    this.name = "UnresolvedPaymentError";
  }
}

export interface SentBlock {
  hash: string;
  block: NanoSignedStateBlock;
}

export type BlockOutcome = "accepted" | "refused" | "unknown";

/** A payment signed by an earlier process. */
export interface SavedPayment {
  block: NanoSignedStateBlock;
  outcome: BlockOutcome;
  paymentKey?: string;
}

export interface SendOptions {
  /** Called with the signed block before it is broadcast. Throw to stop. */
  beforeBroadcast?: (sent: SentBlock) => void;
  /** Identifies the invoice being paid; see recallPayment(). */
  paymentKey?: string;
}

/** Lets a spend ledger follow what happens to the wallet's blocks. */
export interface SignerObserver {
  /**
   * A signed payment is about to be given to the nodes once more. Return false to give it up for
   * good, for example because its amount is no longer counted.
   */
  onOffer?(hash: string): boolean;
  /** Something was learned about a payment that was given to a node. Must not throw. */
  onOutcome?(hash: string, outcome: BlockOutcome): void;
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
  private txMutex: Promise<unknown> = Promise.resolve();
  public observer?: SignerObserver;
  /** State after our last accepted block, computed here and never taken from a node. */
  private head: AccountState | null = null;
  /** Known ancestors of `head`; a node that still reports one of them is behind. */
  private readonly passedFrontiers = new Set<string>();
  /**
   * Signed blocks that were given to a node and are not known to be in the ledger. While one is
   * "unknown", nothing else is signed. "refused" ones allow that, but are never forgotten.
   */
  private readonly offered = new Map<
    string,
    SentBlock & { outcome: "refused" | "unknown"; reason: string; isSend: boolean }
  >();
  private lastAccepted: SentBlock | null = null;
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

  public async getAccountState(): Promise<AccountState> {
    const replies = await this.askAll({
      action: "account_info",
      account: this.address,
      representative: "true",
    });
    const frontiers = new Set<string>();
    let notFound = false;
    let lastError = "RPC request failed";
    for (const { data, error } of replies) {
      if (error !== undefined) {
        lastError = error;
        if (/account not found/i.test(error)) notFound = true;
        continue;
      }
      const frontier = typeof data.frontier === "string" ? data.frontier.toUpperCase() : "";
      if (HEX_64_RE.test(frontier) && frontier !== ZERO_HASH) frontiers.add(frontier);
      else lastError = "Account has invalid or missing frontier";
    }

    let newest = this.head;
    for (const frontier of frontiers) {
      if (frontier === newest?.frontier || this.passedFrontiers.has(frontier)) continue;
      const found = await this.findBlock(frontier, this.address);
      if (!found.block) {
        lastError = `RPC frontier block ${frontier}: ${found.reason}`;
        continue;
      }
      const state = {
        opened: true,
        frontier,
        balanceRaw: found.block.balanceRaw.toString(),
        // An account that was opened by an epoch block has no representative yet.
        representative:
          found.block.isEpoch && found.block.previous === ZERO_HASH
            ? this.address
            : found.block.representative,
        previous: found.block.previous,
      };
      // A valid block of ours can still be an old one, with a higher balance.
      if (!newest || !(await this.isAncestor(state, newest))) newest = state;
    }
    if (newest) {
      if (this.offered.has(newest.frontier)) this.setOutcome(newest.frontier, "accepted", "");
      return newest;
    }
    // A false "account not found" is harmless: a second opening block is refused as a fork.
    if (notFound && frontiers.size === 0) {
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
   * Whether `candidate` is older than `newest` in our own chain. If the nodes do not show enough
   * of the chain to tell, the answer is no. That is safe: a block signed on an old one is a fork
   * that the network refuses, and it still sends only the amount that was asked for.
   */
  private async isAncestor(
    candidate: { frontier: string; previous: string },
    newest: { frontier: string; previous: string }
  ): Promise<boolean> {
    if (candidate.previous === newest.frontier) return false;
    let cursor = newest.previous;
    for (let i = 0; i < MAX_ANCESTORS && cursor !== ZERO_HASH; i++) {
      if (cursor === candidate.frontier) {
        if (newest.frontier === this.head?.frontier) this.passedFrontiers.add(cursor);
        return true;
      }
      const found = await this.findBlock(cursor, this.address);
      if (!found.block) return false;
      cursor = found.block.previous;
    }
    return false;
  }

  /** Records what is known about a block that was given to the nodes. */
  private setOutcome(hash: string, outcome: BlockOutcome, reason: string): void {
    const entry = this.offered.get(hash);
    if (!entry) return;
    if (outcome === "accepted") {
      this.offered.delete(hash);
      this.accept(entry);
    } else {
      entry.outcome = outcome;
      entry.reason = reason;
    }
    if (entry.isSend) this.observer?.onOutcome?.(hash, outcome);
  }

  private accept({ hash, block: accepted }: SentBlock): void {
    const previous = accepted.previous.toUpperCase();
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
    this.lastAccepted = { hash, block: accepted };
  }

  /** Broadcasts one block to every node and works out what happened. Never signs anything. */
  private async broadcast(
    block: NanoSignedStateBlock,
    hash: string,
    subtype?: "send" | "receive" | "open"
  ): Promise<{ outcome: BlockOutcome; reason: string }> {
    const body = {
      action: "process",
      json_block: "true",
      ...(subtype ? { subtype } : {}),
      block: sanitizeCanonicalStateBlock(block),
    };
    const reasons: string[] = [];
    let open = false;
    const accepted = await new Promise<boolean>((resolve) => {
      let left = this.rpcUrls.length;
      for (const url of this.rpcUrls) {
        void this.askNode(url, body).then(({ data, error }) => {
          if (error === undefined && String(data.hash).toUpperCase() === hash) resolve(true);
          const reason = error ?? "RPC did not confirm the block hash";
          reasons.push(reason);
          if (!REFUSED_RE.test(reason) || /old block|already/i.test(reason)) open = true;
          if (--left === 0) resolve(false);
        });
      }
    });
    if (accepted || (await this.findBlock(hash, this.address)).block) {
      return { outcome: "accepted", reason: "" };
    }
    const reason = [...new Set(reasons)].join("; ");
    return { outcome: open ? "unknown" : "refused", reason };
  }

  /** First broadcast of a freshly signed block. */
  private async offerNew(sent: SentBlock, subtype: "send" | "receive" | "open") {
    this.offered.set(sent.hash, {
      ...sent,
      outcome: "unknown",
      reason: "not answered yet",
      isSend: subtype === "send",
    });
    const result = await this.broadcast(sent.block, sent.hash, subtype);
    this.setOutcome(sent.hash, result.outcome, result.reason);
    return result;
  }

  /** Gives the identical block to the nodes again. Null when it has been given up instead. */
  private async offerAgain(
    hash: string
  ): Promise<{ outcome: BlockOutcome; reason: string } | null> {
    const entry = this.offered.get(hash)!;
    if (entry.isSend && this.observer?.onOffer?.(hash) === false) {
      this.offered.delete(hash);
      this.forgetKeys(hash);
      return null;
    }
    // A node may have confirmed the block before this one without passing it on.
    const before = this.lastAccepted;
    if (before && before.hash === entry.block.previous.toUpperCase()) {
      await this.askAll({
        action: "process",
        json_block: "true",
        block: sanitizeCanonicalStateBlock(before.block),
      });
    }
    if (/\bwork\b/i.test(entry.reason)) {
      // The work is not part of the hash or the signature, so this is still the same block.
      const work = await this.getWork(entry.block.previous).catch(() => entry.block.work);
      entry.block = { ...entry.block, work };
    }
    const result = await this.broadcast(entry.block, hash);
    this.setOutcome(hash, result.outcome, result.reason);
    return result;
  }

  /** Offers every block with an unknown outcome again. Throws while one is still unclear. */
  private async resolveUnknown(): Promise<void> {
    for (const { hash, outcome } of [...this.offered.values()]) {
      if (outcome !== "unknown") continue;
      const result = await this.offerAgain(hash);
      if (result?.outcome === "unknown") {
        throw new UnresolvedPaymentError(
          `The outcome of block ${hash} is still unknown (${result.reason}). Nothing new is sent until it is clear.`,
          hash
        );
      }
    }
  }

  /**
   * Takes over payments signed by an earlier process, oldest first. Without this, a restart
   * would forget which block belongs to which request and how far our own chain has got.
   * Payments of other accounts, made with another seed, are left out.
   */
  public restorePayments(payments: SavedPayment[]): void {
    for (const { block: signed, outcome, paymentKey } of payments) {
      const hash = computeStateBlockHash(signed);
      const parsed = hash ? this.parseAndVerifyStateBlock(signed, hash) : null;
      if (!hash || !parsed || parsed.isEpoch) throw new Error("A saved payment block is damaged");
      if (parsed.account !== this.address) continue;
      const sent: SentBlock = { hash, block: signed };
      if (outcome === "accepted") this.accept(sent);
      else this.offered.set(hash, { ...sent, outcome, reason: "", isSend: true });
      if (paymentKey !== undefined) this.payments.set(paymentKey, sent);
    }
  }

  private forgetKeys(hash: string): void {
    for (const [key, sent] of this.payments) {
      if (sent.hash === hash) this.payments.delete(key);
    }
  }

  /**
   * Returns the payment already made for this request. If its outcome is open, the identical
   * block is offered again; that throws an AmbiguousBroadcastError or a BroadcastRejectedError
   * when it is still not accepted. Null when a new payment may be signed: there was none, or its
   * place in our chain was taken by another block, so that it can never be paid as well.
   */
  public recallPayment(paymentKey: string): Promise<SentBlock | null> {
    return this.withTxMutex(async () => {
      const sent = this.payments.get(paymentKey);
      if (!sent || !this.offered.has(sent.hash)) return sent ?? null;
      const result = await this.offerAgain(sent.hash);
      if (!result) return null;
      if (result.outcome === "accepted") return sent;
      if (result.outcome === "unknown") throw this.ambiguous(sent.hash, result.reason);
      const state = await this.getAccountState();
      const previous = sent.block.previous.toUpperCase();
      if (
        state.frontier === sent.hash ||
        (await this.isAncestor({ frontier: sent.hash, previous }, state))
      ) {
        this.setOutcome(sent.hash, "accepted", "");
        return sent;
      }
      if (state.frontier !== previous) {
        this.payments.delete(paymentKey);
        return null;
      }
      throw this.refused(sent.hash, result.reason);
    });
  }

  private ambiguous(hash: string, reason: string): AmbiguousBroadcastError {
    return new AmbiguousBroadcastError(
      `Payment ${hash} was broadcast but its outcome is unknown (${reason}). Do not pay again; it is checked before the next payment.`,
      hash
    );
  }

  private refused(hash: string, reason: string): BroadcastRejectedError {
    return new BroadcastRejectedError(
      `Payment ${hash} was rejected by the nodes (${reason}). Its signed block could still be published, so the amount keeps counting towards the spend caps. Repeating the same request offers the same block again.`,
      hash
    );
  }

  /** Signs nothing while a block's fate is unknown, nor on an unverified frontier. */
  private async prepareState(): Promise<AccountState> {
    await this.resolveUnknown();
    return this.getAccountState();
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

      let state = await this.prepareState();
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
        const expectedHash = computeStateBlockHash(signed);
        if (!expectedHash) {
          throw new Error("Failed to compute signed receive state block hash");
        }
        const { outcome, reason } = await this.offerNew(
          { hash: expectedHash, block: signed },
          state.opened ? "receive" : "open"
        );
        if (outcome === "unknown") {
          return { received, skipped, unresolved: expectedHash };
        }
        if (outcome === "refused") {
          skipped.push({ hash, reason: `Receive block rejected: ${reason}` });
          continue;
        }
        received.push(expectedHash);
        state = this.head!;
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
      const state = await this.prepareState();
      if (!state.opened) {
        throw new Error("Agent wallet account is unopened (fund it and run nano_receive_pending)");
      }
      if (BigInt(state.balanceRaw) < amountRaw) {
        throw new Error("Insufficient balance in agent wallet");
      }
      const work = await this.getWork(state.frontier);
      const signed = block.send(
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
      ) as NanoSignedStateBlock;

      const hash = computeStateBlockHash(signed);
      if (!hash) {
        throw new Error("Failed to compute signed state block hash");
      }
      const sent: SentBlock = { hash, block: signed };
      options.beforeBroadcast?.(sent);

      if (options.paymentKey !== undefined) {
        this.payments.set(options.paymentKey, sent);
        if (this.payments.size > MAX_REMEMBERED) {
          this.payments.delete(this.payments.keys().next().value!);
        }
      }
      const { outcome, reason } = await this.offerNew(sent, "send");
      if (outcome === "refused") throw this.refused(hash, reason);
      if (outcome === "unknown") throw this.ambiguous(hash, reason);
      return sent;
    });
  }

  // NanoPaymentSigner interface (compatible with Nano402Client)
  public async pay(
    requirements: PaymentRequirements,
    _resource: ResourceInfo
  ): Promise<NanoPaymentProof> {
    // The same invoice always gets the same payment, also after an unknown outcome.
    const paymentKey = paymentKeyFor(requirements);
    let sent: SentBlock;
    try {
      sent =
        (await this.recallPayment(paymentKey)) ??
        (await this.send(requirements.payTo, BigInt(requirements.amount), { paymentKey }));
    } catch (err) {
      if (err instanceof AmbiguousBroadcastError || err instanceof BroadcastRejectedError) {
        throw new Nano402Error("PAYMENT_UNKNOWN", err.message, { hash: err.blockHash });
      }
      throw err;
    }
    return {
      hash: sent.hash,
      block: sent.block,
      challengeId:
        typeof requirements.extra?.challengeId === "string"
          ? requirements.extra.challengeId
          : undefined,
    };
  }
}
