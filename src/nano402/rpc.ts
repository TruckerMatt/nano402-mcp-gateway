import { computeStateBlockHash, nanoAddressToPublicKey, bytesToHex } from "./blake2b";

export interface NanoSignedStateBlock {
  type: "state";
  account: string;
  previous: string;
  representative: string;
  balance: string;
  link: string;
  signature: string;
  work: string;
  link_as_account?: string;
}

export interface ProcessResult {
  hash?: string;
  error?: string;
  /**
   * True only when every node that was asked definitively refused the block (fork, bad
   * signature, ...). Any other error means the outcome is UNKNOWN: look the hash up, do not
   * assume that the payment failed.
   */
  rejected?: boolean;
}

export interface BlockInfoResult {
  block_account?: string;
  amount?: string;
  balance?: string;
  height?: string;
  local_timestamp?: string;
  confirmed?: string | boolean;
  subtype?: string;
  contents?: Partial<NanoSignedStateBlock>;
  error?: string;
}

export interface NanoRpcClient {
  process(block: NanoSignedStateBlock, subtype?: "send"): Promise<ProcessResult>;
  blockInfo(hash: string): Promise<BlockInfoResult>;
}

export interface HttpNanoRpcClientOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  headers?: Record<string, string>;
  /**
   * How many nodes must return the same hash-verified block (and call it confirmed) before
   * blockInfo reports it. Defaults to 2 when more than one RPC URL is configured, else 1.
   */
  minAgreement?: number;
}

/** Serialize only the 8 canonical Nano state block fields (never forward untrusted extra keys). */
export function sanitizeCanonicalStateBlock(
  block: NanoSignedStateBlock
): Omit<NanoSignedStateBlock, "link_as_account"> {
  return {
    type: "state",
    account: block.account,
    previous: block.previous,
    representative: block.representative,
    balance: block.balance,
    link: block.link,
    signature: block.signature,
    work: block.work,
  };
}

const RETRIABLE_RPC_ERROR_RE =
  /rate.?limit|too many|disabled|not allowed|not supported|unavailable|timeout|timed out|overloaded|connection error|fetcherror/i;

const ALREADY_EXISTS_RE = /old block|already exists|already known/i;
const DEFINITIVE_REJECTION_RE =
  /\bfork\b|bad signature|negative spend|balance and amount|insufficient work|work is (?:too )?(?:low|insufficient|less)|unreceivable|cannot be representative|invalid block|block is invalid/i;

function hasMatchingHash(hash: string, info: BlockInfoResult): boolean {
  const c = info.contents as Record<string, unknown> | undefined;
  if (
    !c ||
    typeof c !== "object" ||
    typeof c.account !== "string" ||
    typeof c.previous !== "string" ||
    typeof c.representative !== "string" ||
    typeof c.balance !== "string" ||
    c.balance.length > 39 ||
    typeof c.link !== "string"
  ) {
    return false;
  }
  return (
    computeStateBlockHash({
      account: c.account,
      previous: c.previous,
      representative: c.representative,
      balance: c.balance,
      link: c.link,
    }) === hash
  );
}

function isLegacyBlock(info: BlockInfoResult): boolean {
  const type = (info.contents as { type?: unknown } | undefined)?.type;
  return typeof type === "string" && type !== "state";
}

function parseTimestamp(value: unknown): number {
  return typeof value === "string" && /^\d{1,12}$/.test(value) ? Number(value) : 0;
}

function isRetriableRpcPayloadError(
  action: unknown,
  errMessage: string
): boolean {
  if (RETRIABLE_RPC_ERROR_RE.test(errMessage)) return true;
  if (action === "block_info" && /block not found/i.test(errMessage)) {
    return true;
  }
  return false;
}

export class HttpNanoRpcClient implements NanoRpcClient {
  private rpcUrls: string[];
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;
  private readonly minAgreement: number;

  constructor(
    rpcUrl: string,
    options: HttpNanoRpcClientOptions = {}
  ) {
    this.rpcUrls = rpcUrl
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    if (this.rpcUrls.length === 0) {
      this.rpcUrls = [rpcUrl];
    }
    this.fetchImpl =
      options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? 8000;
    this.headers = options.headers ?? {};
    // The same URL listed twice is one witness, not two.
    this.rpcUrls = [...new Set(this.rpcUrls)];
    this.minAgreement =
      options.minAgreement ?? (this.rpcUrls.length > 1 ? 2 : 1);
    if (
      !Number.isInteger(this.minAgreement) ||
      this.minAgreement < 1 ||
      this.minAgreement > this.rpcUrls.length
    ) {
      throw new Error(
        `minAgreement must be between 1 and the number of RPC URLs (${this.rpcUrls.length})`
      );
    }
  }

  private async postJson<T extends { error?: string }>(
    body: Record<string, unknown>,
    urls: string[] = this.rpcUrls
  ): Promise<T> {
    let lastError = "RPC request failed";

    for (let i = 0; i < urls.length; i++) {
      const targetUrl = urls[i];
      const hasFallback = i < urls.length - 1;
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const res = await this.fetchImpl(targetUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...this.headers,
          },
          body: JSON.stringify(body),
          signal: controller.signal,
        });

        let data: unknown;
        try {
          data = await res.json();
        } catch {
          lastError = `RPC returned invalid JSON (HTTP ${res.status})`;
          if (hasFallback) continue;
          return { error: lastError } as T;
        }

        if (!res.ok) {
          const rpcErr =
            typeof data === "object" &&
            data !== null &&
            "error" in data &&
            typeof (data as { error?: unknown }).error === "string"
              ? (data as { error: string }).error
              : `RPC request failed with HTTP ${res.status}`;
          lastError = rpcErr;
          if (
            hasFallback &&
            (res.status === 401 ||
              res.status === 403 ||
              res.status === 408 ||
              res.status === 429 ||
              res.status >= 500)
          ) {
            continue;
          }
          return { error: rpcErr } as T;
        }

        if (typeof data !== "object" || data === null || Array.isArray(data)) {
          lastError = "RPC returned non-object response";
          if (hasFallback) continue;
          return { error: lastError } as T;
        }

        const errField = (data as { error?: unknown }).error;
        if (
          hasFallback &&
          typeof errField === "string" &&
          isRetriableRpcPayloadError(body.action, errField)
        ) {
          lastError = errField;
          continue;
        }

        return data as T;
      } catch (err) {
        if (err instanceof Error && err.name === "AbortError") {
          lastError = `RPC request timed out after ${this.timeoutMs}ms`;
        } else {
          lastError = err instanceof Error ? err.message : "RPC network error";
        }
        if (hasFallback) continue;
        return { error: lastError } as T;
      } finally {
        clearTimeout(timer);
      }
    }

    return { error: lastError } as T;
  }

  async process(
    block: NanoSignedStateBlock,
    subtype: "send" = "send"
  ): Promise<ProcessResult> {
    const localHash = computeStateBlockHash(block);
    const body = {
      action: "process",
      json_block: "true",
      subtype,
      block: sanitizeCanonicalStateBlock(block),
    };
    let rejection: string | undefined;
    let unknown: string | undefined;

    // Rebroadcasting the identical block to the next node is always safe.
    for (const url of this.rpcUrls) {
      const res = await this.postJson<ProcessResult>(body, [url]);
      if (typeof res.hash === "string" && !res.error) {
        if (localHash !== null && res.hash.toUpperCase() === localHash) {
          return { hash: localHash };
        }
        unknown = "Node returned an unexpected block hash";
        continue;
      }
      const error =
        typeof res.error === "string" ? res.error : "Node did not return a block hash";
      if (ALREADY_EXISTS_RE.test(error)) return { error };
      if (DEFINITIVE_REJECTION_RE.test(error)) rejection = error;
      else unknown = error;
    }

    if (unknown !== undefined) return { error: unknown };
    return { error: rejection ?? "Block broadcast failed", rejected: true };
  }

  async blockInfo(hash: string): Promise<BlockInfoResult> {
    const normalized = hash.toUpperCase();
    const body = { action: "block_info", json_block: "true", hash: normalized };
    if (this.minAgreement === 1) {
      return this.postJson<BlockInfoResult>(body);
    }

    const answers = await Promise.all(
      this.rpcUrls.map((url) => this.postJson<BlockInfoResult>(body, [url]))
    );
    const verified = answers.filter((a) => !a.error && hasMatchingHash(normalized, a));

    if (verified.length < this.minAgreement) {
      // Legacy blocks cannot be hash-verified here; pass one on so callers can refuse it clearly.
      const legacy = answers.filter((a) => !a.error && isLegacyBlock(a));
      if (verified.length === 0 && legacy.length >= this.minAgreement) return legacy[0];
      const notFound = answers.filter(
        (a) => typeof a.error === "string" && /block not found/i.test(a.error)
      );
      if (notFound.length === answers.length) return { error: "Block not found" };
      return {
        error: `Only ${verified.length} of ${this.rpcUrls.length} RPC nodes returned this block (need ${this.minAgreement})${
          notFound.length > 0 ? "; block not found on the others" : ""
        }`,
      };
    }

    const confirming = verified.filter(
      (a) => a.confirmed === true || a.confirmed === "true"
    );
    const isConfirmed = confirming.length >= this.minAgreement;
    // The oldest sighting wins, so one node cannot make an old payment look new.
    const timestamps = verified
      .map((a) => parseTimestamp(a.local_timestamp))
      .filter((ts) => ts > 0);
    const contents = verified[0].contents!;
    const notSend = verified.find(
      (a) => a.subtype !== undefined && a.subtype !== "send"
    );
    return {
      block_account: contents.account,
      balance: contents.balance,
      amount: verified[0].amount,
      height: verified[0].height,
      subtype: notSend ? notSend.subtype : verified[0].subtype,
      confirmed: isConfirmed ? "true" : "false",
      local_timestamp:
        timestamps.length > 0 ? String(Math.min(...timestamps)) : undefined,
      contents,
    };
  }
}

export interface MockBlockRecord {
  block: NanoSignedStateBlock;
  amount: string;
  subtype?: string;
  confirmed?: boolean;
  /** If set, blockInfo will report confirmed=true starting on this 1-based lookup count. */
  confirmAfterCalls?: number;
  local_timestamp?: string;
  /** Simulate the node already having the block when process() is called. */
  alreadyExistsOnProcess?: boolean;
  /** Error string returned by process() when alreadyExistsOnProcess is true. */
  alreadyExistsError?: string;
  block_account?: string;
  height?: string;
  infoError?: string;
}

interface InternalMockBlockRecord extends MockBlockRecord {
  infoCalls: number;
}

function randomHex(bytes: number): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(bytes)), true);
}

export interface MockSendInput {
  account: string;
  representative: string;
  payTo: string;
  amountRaw: bigint | string;
  /** Balance left after the send. Defaults to 10^27 raw. */
  balanceAfterRaw?: bigint | string;
}

/**
 * Builds a hash-consistent send block plus the block before it, so that the amount can be
 * proven exactly as on the real network. The signature and work are random filler.
 */
export function createMockSendBlock(input: MockSendInput): {
  block: NanoSignedStateBlock;
  hash: string;
  previousBlock: NanoSignedStateBlock;
} {
  const payToKey = nanoAddressToPublicKey(input.payTo);
  if (!payToKey) throw new Error("Invalid payTo address");
  const balanceAfter = BigInt(input.balanceAfterRaw ?? 10n ** 27n);
  const previousBlock: NanoSignedStateBlock = {
    type: "state",
    account: input.account,
    previous: randomHex(32),
    representative: input.representative,
    balance: (balanceAfter + BigInt(input.amountRaw)).toString(),
    link: randomHex(32),
    signature: randomHex(64),
    work: randomHex(8),
  };
  const previousHash = computeStateBlockHash(previousBlock);
  if (!previousHash) throw new Error("Invalid mock account or representative");
  const block: NanoSignedStateBlock = {
    type: "state",
    account: input.account,
    previous: previousHash,
    representative: input.representative,
    balance: balanceAfter.toString(),
    link: bytesToHex(payToKey, true),
    link_as_account: input.payTo,
    signature: randomHex(64),
    work: randomHex(8),
  };
  return { block, hash: computeStateBlockHash(block)!, previousBlock };
}

export class MockNanoRpcClient implements NanoRpcClient {
  private readonly blocks = new Map<string, InternalMockBlockRecord>();
  private readonly signatureToHash = new Map<string, string>();
  private failProcessMessage: string | null = null;

  seedBlock(hash: string, record: MockBlockRecord): void {
    const normalizedHash = hash.toUpperCase();
    this.blocks.set(normalizedHash, {
      ...record,
      infoCalls: 0,
    });
    if (record.block?.signature) {
      this.signatureToHash.set(record.block.signature, normalizedHash);
    }
  }

  registerValidBlock(hash: string, record: MockBlockRecord): void {
    this.seedBlock(hash, {
      subtype: "send",
      confirmed: true,
      local_timestamp: Math.floor(Date.now() / 1000).toString(),
      ...record,
    });
  }

  /** Registers a confirmed, hash-consistent send and the block before it. */
  registerSend(
    input: MockSendInput,
    record: Partial<MockBlockRecord> = {}
  ): { block: NanoSignedStateBlock; hash: string } {
    const { block, hash, previousBlock } = createMockSendBlock(input);
    this.seedBlock(block.previous, {
      block: previousBlock,
      amount: "0",
      subtype: "receive",
      confirmed: true,
      local_timestamp: "1",
    });
    this.registerValidBlock(hash, {
      block,
      amount: BigInt(input.amountRaw).toString(),
      ...record,
    });
    return { block, hash };
  }

  setFailProcess(message: string | null): void {
    this.failProcessMessage = message;
  }

  clear(): void {
    this.blocks.clear();
    this.signatureToHash.clear();
    this.failProcessMessage = null;
  }

  async process(
    block: NanoSignedStateBlock,
    _subtype: "send" = "send"
  ): Promise<ProcessResult> {
    if (this.failProcessMessage) {
      return { error: this.failProcessMessage };
    }

    const mappedHash = block.signature
      ? this.signatureToHash.get(block.signature)
      : undefined;

    if (!mappedHash) {
      return { error: "Fork or unknown block in mock RPC", rejected: true };
    }

    const record = this.blocks.get(mappedHash);
    if (!record) {
      return { error: "Block not found in mock RPC" };
    }

    if (record.alreadyExistsOnProcess) {
      return { error: record.alreadyExistsError ?? "Old block" };
    }

    return { hash: mappedHash };
  }

  async blockInfo(hash: string): Promise<BlockInfoResult> {
    const normalizedHash = hash.toUpperCase();
    const record = this.blocks.get(normalizedHash);
    if (!record) {
      return { error: "Block not found" };
    }

    if (record.infoError) {
      return { error: record.infoError };
    }

    record.infoCalls += 1;

    const isConfirmed =
      record.confirmAfterCalls !== undefined
        ? record.infoCalls >= record.confirmAfterCalls
        : (record.confirmed ?? true);

    return {
      block_account: record.block_account ?? record.block.account,
      amount: record.amount,
      balance: record.block.balance,
      height: record.height ?? "1",
      local_timestamp: record.local_timestamp,
      confirmed: isConfirmed ? "true" : "false",
      subtype: record.subtype ?? "send",
      contents: { ...record.block },
    };
  }
}

let sharedDefaultMockRpc: MockNanoRpcClient | null = null;

export function getDefaultMockRpc(): MockNanoRpcClient {
  if (!sharedDefaultMockRpc) {
    sharedDefaultMockRpc = new MockNanoRpcClient();
  }
  return sharedDefaultMockRpc;
}
