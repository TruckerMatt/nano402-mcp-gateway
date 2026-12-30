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
  private readonly rpcUrls: string[];
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly headers: Record<string, string>;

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
  }

  private async postJson<T extends { error?: string }>(
    body: Record<string, unknown>
  ): Promise<T> {
    let lastError = "RPC request failed";

    for (let i = 0; i < this.rpcUrls.length; i++) {
      const targetUrl = this.rpcUrls[i];
      const hasFallback = i < this.rpcUrls.length - 1;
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
    return this.postJson<ProcessResult>({
      action: "process",
      json_block: "true",
      subtype,
      block: sanitizeCanonicalStateBlock(block),
    });
  }

  async blockInfo(hash: string): Promise<BlockInfoResult> {
    return this.postJson<BlockInfoResult>({
      action: "block_info",
      json_block: "true",
      hash: hash.toUpperCase(),
    });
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
      return { error: "Fork or unknown block in mock RPC" };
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
