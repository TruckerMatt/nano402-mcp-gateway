import { randomBytes } from "node:crypto";
import { blake2b, bytesToHex, hexToBytes } from "./nano402/blake2b";
import type { NanoPaymentSigner } from "./nano402/client";
import type { NanoSignedStateBlock } from "./nano402/rpc";
import {
  isValidBlockHash,
  normalizeNanoAddress,
  type NanoPaymentProof,
  type PaymentRequirements,
  type ResourceInfo,
} from "./nano402/x402";
import { block, wallet } from "./nano-web";

const ZERO_HASH = "0".repeat(64);
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const HEX_128_RE = /^[0-9a-fA-F]{128}$/;
const HEX_16_RE = /^[0-9a-fA-F]{16}$/;
const DEV_POW_THRESHOLD = 0xfff0000000000000n;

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
    return {
      opened: true,
      frontier: String(data.frontier),
      balanceRaw: String(data.balance),
      representative:
        typeof data.representative === "string" ? data.representative : this.address,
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

      for (const [hash, entry] of Object.entries(blocksObj as Record<string, unknown>)) {
        if (!isValidBlockHash(hash) || !entry || typeof entry !== "object") continue;
        const amountRaw = (entry as { amount?: unknown }).amount;
        if (typeof amountRaw !== "string" || !/^\d+$/.test(amountRaw)) continue;

        const workRoot = state.opened ? state.frontier : this.publicKey;
        const work = await this.getWork(workRoot);
        const signed = block.receive(
          {
            walletBalanceRaw: state.balanceRaw,
            toAddress: this.address,
            representativeAddress: state.representative,
            frontier: state.frontier,
            transactionHash: hash.toUpperCase(),
            amountRaw,
            work,
          },
          this.#privateKey
        );
        const proc = await this.postRpc(this.rpcUrls, {
          action: "process",
          json_block: "true",
          subtype: "receive",
          block: signed,
        });
        if (typeof proc.hash === "string" && isValidBlockHash(proc.hash)) {
          const recHash = proc.hash.toUpperCase();
          received.push(recHash);
          state = {
            opened: true,
            frontier: recHash,
            balanceRaw: (BigInt(state.balanceRaw) + BigInt(amountRaw)).toString(),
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

      const proc = await this.postRpc(this.rpcUrls, {
        action: "process",
        json_block: "true",
        subtype: "send",
        block: signed,
      });
      if (typeof proc.error === "string") {
        throw new Error(`Broadcast rejected: ${proc.error}`);
      }
      if (typeof proc.hash !== "string" || !isValidBlockHash(proc.hash)) {
        throw new Error("RPC process did not return a valid block hash");
      }
      return { hash: proc.hash.toUpperCase(), block: signed };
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
