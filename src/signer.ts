import { randomBytes } from "node:crypto";
import { blake2b, bytesToHex, computeStateBlockHash, hexToBytes } from "./nano402/blake2b";
import type { NanoPaymentSigner } from "./nano402/client";
import type { NanoSignedStateBlock } from "./nano402/rpc";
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
const DEFINITIVE_REJECT_RE =
  /bad signature|bad work|insufficient|unreceivable|negative|invalid block|not found/i;

export class AmbiguousBroadcastError extends Error {
  public readonly blockHash?: string;
  constructor(message: string, blockHash?: string) {
    super(message);
    this.name = "AmbiguousBroadcastError";
    this.blockHash = blockHash;
  }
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
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private txMutex: Promise<unknown> = Promise.resolve();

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

  public async getBalance(): Promise<{ balanceRaw: string; receivableRaw: string }> {
    const data = await this.postRpc(this.rpcUrls, {
      action: "account_balance",
      account: this.address,
    });
    if (typeof data.error === "string") {
      throw new Error(data.error);
    }
    const balanceRaw = typeof data.balance === "string" ? data.balance : "0";
    const receivableRaw =
      typeof data.receivable === "string"
        ? data.receivable
        : typeof data.pending === "string"
          ? data.pending
          : "0";
    return { balanceRaw, receivableRaw };
  }

  private parseAndVerifyStateBlock(
    rawContents: unknown,
    expectedHash: string,
    expectedAccount?: string
  ): {
    account: string;
    previous: string;
    representative: string;
    balanceRaw: bigint;
    linkHex: string;
    block: NanoSignedStateBlock;
  } | null {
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
    const pubKey = tools.addressToPublicKey(account);
    if (!tools.verifyBlock(pubKey, canonical)) return null;
    return {
      account,
      previous: canonical.previous,
      representative: rep,
      balanceRaw: bal,
      linkHex,
      block: canonical,
    };
  }

  private async verifyFrontierBlock(
    frontier: string
  ): Promise<{ balanceRaw: bigint; representative: string; frontier: string }> {
    if (!HEX_64_RE.test(frontier) || frontier.toUpperCase() === ZERO_HASH) {
      throw new Error("Account has invalid or missing frontier");
    }
    const data = await this.postRpc(this.rpcUrls, {
      action: "block_info",
      json_block: "true",
      hash: frontier.toUpperCase(),
    });
    if (typeof data.error === "string") {
      throw new Error(`Failed to verify frontier block: ${data.error}`);
    }
    const verified = this.parseAndVerifyStateBlock(data.contents, frontier, this.address);
    if (!verified) {
      throw new Error(
        `RPC frontier block ${frontier.toUpperCase()} failed local hash/signature verification`
      );
    }
    return {
      frontier: frontier.toUpperCase(),
      balanceRaw: verified.balanceRaw,
      representative: verified.representative,
    };
  }

  private async verifyReceivableSource(pendingHash: string): Promise<{ hash: string; amountRaw: bigint }> {
    const srcData = await this.postRpc(this.rpcUrls, {
      action: "block_info",
      json_block: "true",
      hash: pendingHash.toUpperCase(),
    });
    if (typeof srcData.error === "string") {
      throw new Error(`Failed to verify receivable source block: ${srcData.error}`);
    }
    const src = this.parseAndVerifyStateBlock(srcData.contents, pendingHash);
    if (!src) {
      throw new Error(`Receivable block ${pendingHash.toUpperCase()} failed hash/signature verification`);
    }
    if (src.linkHex !== this.publicKey) {
      throw new Error(`Receivable block ${pendingHash.toUpperCase()} does not target ${this.address}`);
    }
    if (src.previous === ZERO_HASH) {
      throw new Error(`Receivable block ${pendingHash.toUpperCase()} is an open block, not a send`);
    }
    const prevData = await this.postRpc(this.rpcUrls, {
      action: "block_info",
      json_block: "true",
      hash: src.previous,
    });
    if (typeof prevData.error === "string") {
      throw new Error(`Failed to verify sender previous block: ${prevData.error}`);
    }
    const prev = this.parseAndVerifyStateBlock(prevData.contents, src.previous, src.account);
    if (!prev) {
      throw new Error(`Sender previous block ${src.previous} failed hash/signature verification`);
    }
    const delta = prev.balanceRaw - src.balanceRaw;
    if (delta <= 0n) {
      throw new Error(`Receivable block ${pendingHash.toUpperCase()} has non-positive send delta`);
    }
    return { hash: pendingHash.toUpperCase(), amountRaw: delta };
  }

  private async verifyOwnBlockOnChain(expectedHash: string): Promise<boolean> {
    try {
      const data = await this.postRpc(this.rpcUrls, {
        action: "block_info",
        json_block: "true",
        hash: expectedHash.toUpperCase(),
      });
      if (typeof data.error === "string") return false;
      return this.parseAndVerifyStateBlock(data.contents, expectedHash, this.address) !== null;
    } catch {
      return false;
    }
  }

  public async getAccountState(): Promise<{
    opened: boolean;
    frontier: string;
    balanceRaw: string;
    representative: string;
  }> {
    const data = await this.postRpc(this.rpcUrls, {
      action: "account_info",
      account: this.address,
      representative: "true",
    });
    if (typeof data.error === "string") {
      if (/account not found/i.test(data.error)) {
        return {
          opened: false,
          frontier: ZERO_HASH,
          balanceRaw: "0",
          representative: this.address,
        };
      }
      throw new Error(data.error);
    }
    const frontier = typeof data.frontier === "string" ? data.frontier.toUpperCase() : "";
    const verified = await this.verifyFrontierBlock(frontier);
    return {
      opened: true,
      frontier: verified.frontier,
      balanceRaw: verified.balanceRaw.toString(),
      representative: verified.representative,
    };
  }

  public receivePending(): Promise<{ received: string[] }> {
    return this.withTxMutex(async () => {
      const rec = await this.postRpc(this.rpcUrls, {
        action: "receivable",
        account: this.address,
        count: 20,
        source: "true",
      });
      const blocksObj = rec.blocks;
      if (!blocksObj || typeof blocksObj !== "object" || Array.isArray(blocksObj)) {
        return { received: [] };
      }

      const received: string[] = [];
      let state = await this.getAccountState();

      for (const [hash] of Object.entries(blocksObj as Record<string, unknown>)) {
        if (!isValidBlockHash(hash)) continue;
        // Verify source send block + sender previous block and derive exact amount locally!
        const verifiedSrc = await this.verifyReceivableSource(hash);
        const amountRaw = verifiedSrc.amountRaw.toString();

        const workRoot = state.opened ? state.frontier : this.publicKey;
        const work = await this.getWork(workRoot);
        const signed = block.receive(
          {
            walletBalanceRaw: state.balanceRaw,
            toAddress: this.address,
            representativeAddress: state.representative,
            frontier: state.frontier,
            transactionHash: verifiedSrc.hash,
            amountRaw,
            work,
          },
          this.#privateKey
        );
        const expectedHash = computeStateBlockHash(signed);
        if (!expectedHash) {
          throw new Error("Failed to compute signed receive state block hash");
        }
        const subtype = state.opened ? "receive" : "open";
        let proc: Record<string, unknown>;
        try {
          proc = await this.postRpc(this.rpcUrls, {
            action: "process",
            json_block: "true",
            subtype,
            block: signed,
          });
        } catch (err) {
          if (await this.verifyOwnBlockOnChain(expectedHash)) {
            received.push(expectedHash);
            state = {
              opened: true,
              frontier: expectedHash,
              balanceRaw: (BigInt(state.balanceRaw) + verifiedSrc.amountRaw).toString(),
              representative: state.representative,
            };
            continue;
          }
          throw new AmbiguousBroadcastError(
            `Receive broadcast ambiguous: ${err instanceof Error ? err.message : "network error"}`,
            expectedHash
          );
        }
        if (typeof proc.hash === "string" && isValidBlockHash(proc.hash)) {
          const recHash = proc.hash.toUpperCase();
          if (recHash !== expectedHash) {
            throw new AmbiguousBroadcastError("RPC returned mismatched receive hash", expectedHash);
          }
          received.push(recHash);
          state = {
            opened: true,
            frontier: recHash,
            balanceRaw: (BigInt(state.balanceRaw) + verifiedSrc.amountRaw).toString(),
            representative: state.representative,
          };
        } else if (await this.verifyOwnBlockOnChain(expectedHash)) {
          received.push(expectedHash);
          state = {
            opened: true,
            frontier: expectedHash,
            balanceRaw: (BigInt(state.balanceRaw) + verifiedSrc.amountRaw).toString(),
            representative: state.representative,
          };
        }
      }
      return { received };
    });
  }

  public send(
    toAddress: string,
    amountRaw: bigint
  ): Promise<{ hash: string; block: NanoSignedStateBlock }> {
    return this.withTxMutex(async () => {
      if (amountRaw <= 0n) {
        throw new Error("Send amount must be greater than zero");
      }
      const state = await this.getAccountState();
      if (!state.opened) {
        throw new Error("Agent wallet account is unopened (fund it and run nano_receive_pending)");
      }
      const bal = BigInt(state.balanceRaw);
      if (bal < amountRaw) {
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

      const expectedHash = computeStateBlockHash(signed);
      if (!expectedHash) {
        throw new Error("Failed to compute signed state block hash");
      }

      let proc: Record<string, unknown>;
      try {
        proc = await this.postRpc(this.rpcUrls, {
          action: "process",
          json_block: "true",
          subtype: "send",
          block: signed,
        });
      } catch (err) {
        if (await this.verifyOwnBlockOnChain(expectedHash)) {
          return { hash: expectedHash, block: signed };
        }
        throw new AmbiguousBroadcastError(
          `Broadcast outcome ambiguous: ${err instanceof Error ? err.message : "network error"}`,
          expectedHash
        );
      }
      if (typeof proc.hash === "string" && isValidBlockHash(proc.hash)) {
        const returnedHash = proc.hash.toUpperCase();
        if (returnedHash !== expectedHash) {
          throw new AmbiguousBroadcastError(
            "RPC returned hash that does not match signed block",
            expectedHash
          );
        }
        return { hash: expectedHash, block: signed };
      }
      const errMsg = typeof proc.error === "string" ? proc.error : "Unknown RPC process error";
      if (await this.verifyOwnBlockOnChain(expectedHash)) {
        return { hash: expectedHash, block: signed };
      }
      if (DEFINITIVE_REJECT_RE.test(errMsg) && !/old block|already exists|already known/i.test(errMsg)) {
        throw new Error(`Broadcast rejected: ${errMsg}`);
      }
      throw new AmbiguousBroadcastError(`Broadcast outcome ambiguous: ${errMsg}`, expectedHash);
    });
  }

  // NanoPaymentSigner interface (compatible with Nano402Client)
  public async pay(
    requirements: PaymentRequirements,
    _resource: ResourceInfo
  ): Promise<NanoPaymentProof> {
    const sent = await this.send(requirements.payTo, BigInt(requirements.amount));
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
