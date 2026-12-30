import type { MockNanoRpcClient, NanoSignedStateBlock } from "./rpc";
import { decodeSessionTokenUnsafe } from "./session";
import {
  decodePaymentRequired,
  decodePaymentResponse,
  encodeBase64Json,
  isValidBlockHash,
  isValidNanoAddress,
  normalizeNanoAddress,
  xnoToRaw,
  type NanoNetwork,
  type NanoPaymentProof,
  type PaymentPayload,
  type PaymentRequirements,
  type ResourceInfo,
  type SettleResponse,
} from "./x402";

export type Nano402ErrorCode =
  | "SPEND_LIMIT_EXCEEDED"
  | "NO_COMPATIBLE_REQUIREMENT"
  | "INVALID_402_CHALLENGE"
  | "SIGNER_REQUIRED"
  | "TOPUP_FAILED"
  | "NON_REPLAYABLE_BODY"
  | "HTTP_ERROR";

export class Nano402Error extends Error {
  constructor(
    public readonly code: Nano402ErrorCode,
    message: string,
    public readonly details?: unknown
  ) {
    super(message);
    this.name = "Nano402Error";
  }
}

export interface NanoPaymentSigner {
  pay(
    requirements: PaymentRequirements,
    resource: ResourceInfo
  ): Promise<NanoPaymentProof>;
}

export interface RpcWalletSignerOptions {
  rpcUrl: string;
  wallet: string;
  sourceAccount: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  headers?: Record<string, string>;
}

const UNSIGNED_INT_RE = /^\d+$/;

function generateIdempotencyId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `n402_${Date.now()}_${Math.random().toString(16).slice(2)}`;
}

async function parseJsonSafe<T>(
  res: Response,
  errorCode: Nano402ErrorCode,
  context: string
): Promise<T> {
  try {
    const parsed: unknown = await res.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Nano402Error(
        errorCode,
        `${context}: expected JSON object response (HTTP ${res.status})`
      );
    }
    return parsed as T;
  } catch (err) {
    if (err instanceof Nano402Error) throw err;
    throw new Nano402Error(
      errorCode,
      `${context}: invalid JSON response (HTTP ${res.status})`,
      err
    );
  }
}

export function createRpcWalletSigner(
  opts: RpcWalletSignerOptions
): NanoPaymentSigner {
  const fetchImpl =
    opts.fetchImpl ??
    ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));
  const timeoutMs = opts.timeoutMs ?? 15_000;

  return {
    async pay(requirements) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const id =
        typeof requirements.extra?.challengeId === "string" &&
        requirements.extra.challengeId.trim().length > 0
          ? requirements.extra.challengeId.trim()
          : generateIdempotencyId();

      try {
        const res = await fetchImpl(opts.rpcUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(opts.headers ?? {}),
          },
          body: JSON.stringify({
            action: "send",
            wallet: opts.wallet,
            source: normalizeNanoAddress(opts.sourceAccount),
            destination: normalizeNanoAddress(requirements.payTo),
            amount: requirements.amount,
            id,
          }),
          signal: controller.signal,
        });

        const data = await parseJsonSafe<{ block?: unknown; error?: string }>(
          res,
          "HTTP_ERROR",
          "Wallet RPC send"
        );

        if (!res.ok || typeof data.block !== "string" || !isValidBlockHash(data.block)) {
          throw new Nano402Error(
            "HTTP_ERROR",
            data.error ?? `Wallet RPC send failed (HTTP ${res.status})`,
            data
          );
        }

        return {
          hash: data.block.toUpperCase(),
          challengeId:
            typeof requirements.extra?.challengeId === "string" &&
            requirements.extra.challengeId.trim().length > 0
              ? requirements.extra.challengeId.trim()
              : undefined,
        };
      } finally {
        clearTimeout(timer);
      }
    },
  };
}

export interface MockNanoSignerOptions {
  payerAccount: string;
  representative: string;
  nowSeconds?: () => number;
  balanceAfterSend?: string;
}

export function createMockNanoSigner(
  rpc: MockNanoRpcClient,
  opts: MockNanoSignerOptions
): NanoPaymentSigner {
  let seq = 0;

  return {
    async pay(requirements) {
      seq += 1;
      const hash = seq.toString(16).toUpperCase().padStart(64, "A");
      const signature = seq.toString(16).toUpperCase().padStart(128, "C");
      const previous = (seq - 1).toString(16).toUpperCase().padStart(64, "0");
      const link = seq.toString(16).toUpperCase().padStart(64, "B");
      const work = seq.toString(16).toUpperCase().padStart(16, "D");

      const block: NanoSignedStateBlock = {
        type: "state",
        account: normalizeNanoAddress(opts.payerAccount),
        previous,
        representative: normalizeNanoAddress(opts.representative),
        balance: opts.balanceAfterSend ?? "1000000000000000000000000000",
        link,
        link_as_account: normalizeNanoAddress(requirements.payTo),
        signature,
        work,
      };

      const ts = opts.nowSeconds
        ? opts.nowSeconds()
        : Math.floor(Date.now() / 1000);

      rpc.registerValidBlock(hash, {
        block,
        amount: requirements.amount,
        local_timestamp: ts.toString(),
      });

      return {
        block,
        hash,
        challengeId: requirements.extra?.challengeId,
      };
    },
  };
}

export interface SessionTopupConfig {
  url: string;
  topupAmountXno: string;
  /** Optional explicit intent endpoint URL (defaults to `${url}/intent`). */
  intentUrl?: string;
  payTo?: string;
  network?: NanoNetwork;
}

export interface TopupSessionResult {
  sessionId: string;
  token: string;
  expiresAt: number;
  creditedRaw: string;
  creditedXno: string;
  balanceRaw: string;
  balanceXno: string;
  transaction: string;
  payer?: string;
}

export interface SessionBalanceResult {
  sessionId: string;
  balanceRaw: string;
  balanceXno: string;
  expiresAt?: number;
}

export interface Nano402ClientOptions {
  signer?: NanoPaymentSigner;
  fetchImpl?: typeof fetch;
  maxAmountXno?: string;
  maxAmountRaw?: bigint | string;
  allowedNetworks?: NanoNetwork[];
  /**
   * Origins allowed to receive the session Bearer token and trigger automatic sessionTopup.
   * When sessionTopup is configured and allowedOrigins is omitted, defaults to [new URL(sessionTopup.url).origin].
   */
  allowedOrigins?: string[];
  sessionToken?: string;
  sessionTopup?: SessionTopupConfig;
  nowSeconds?: () => number;
  onPaymentSettled?: (
    receipt: SettleResponse,
    requirements: PaymentRequirements
  ) => void;
}

function resolveMaxRaw(options: Nano402ClientOptions): bigint | undefined {
  if (options.maxAmountRaw !== undefined) {
    const val =
      typeof options.maxAmountRaw === "bigint"
        ? options.maxAmountRaw
        : BigInt(options.maxAmountRaw);
    if (val <= 0n) {
      throw new Error("maxAmountRaw must be greater than zero");
    }
    return val;
  }
  if (options.maxAmountXno !== undefined) {
    const val = xnoToRaw(options.maxAmountXno);
    if (val <= 0n) {
      throw new Error("maxAmountXno must be greater than zero");
    }
    return val;
  }
  return undefined;
}

function getOrigin(input: RequestInfo | URL): string | null {
  try {
    const raw =
      input instanceof URL
        ? input.href
        : input instanceof Request
          ? input.url
          : String(input);
    return new URL(raw).origin;
  } catch {
    return null;
  }
}

function buildMergedHeaders(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  extra: Record<string, string>
): Headers {
  const headers = new Headers(
    input instanceof Request ? input.headers : undefined
  );
  if (init?.headers) {
    new Headers(init.headers).forEach((value, key) => {
      headers.set(key, value);
    });
  }
  for (const [k, v] of Object.entries(extra)) {
    headers.set(k, v);
  }
  return headers;
}

function isReadableStreamBody(body: BodyInit | null | undefined): boolean {
  return (
    typeof ReadableStream !== "undefined" && body instanceof ReadableStream
  );
}

export class Nano402Client {
  private readonly signer?: NanoPaymentSigner;
  private readonly fetchImpl: typeof fetch;
  private readonly maxAmountRaw?: bigint;
  private readonly allowedNetworks: NanoNetwork[];
  private readonly allowedOrigins: Set<string> | null;
  private readonly sessionTopup?: SessionTopupConfig;
  private readonly getNow: () => number;
  private readonly onPaymentSettled?: Nano402ClientOptions["onPaymentSettled"];
  private currentSessionToken?: string;
  private readonly pendingTopups = new Map<string, Promise<TopupSessionResult>>();

  constructor(options: Nano402ClientOptions = {}) {
    this.signer = options.signer;
    this.fetchImpl =
      options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.maxAmountRaw = resolveMaxRaw(options);
    this.allowedNetworks = options.allowedNetworks ?? ["nano:mainnet"];
    this.currentSessionToken = options.sessionToken;
    this.sessionTopup = options.sessionTopup;
    this.getNow = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
    this.onPaymentSettled = options.onPaymentSettled;

    if (options.allowedOrigins) {
      this.allowedOrigins = new Set(options.allowedOrigins);
    } else if (options.sessionTopup) {
      const origin = getOrigin(options.sessionTopup.url);
      this.allowedOrigins = origin ? new Set([origin]) : null;
    } else {
      this.allowedOrigins = null;
    }
  }

  get sessionToken(): string | undefined {
    return this.currentSessionToken;
  }

  setSessionToken(token: string | undefined): void {
    this.currentSessionToken = token;
  }

  private isOriginAllowed(input: RequestInfo | URL): boolean {
    if (!this.allowedOrigins) return false;
    const origin = getOrigin(input);
    return origin !== null && this.allowedOrigins.has(origin);
  }

  private clearTokenIfLocallyExpired(): void {
    if (!this.currentSessionToken) return;
    const decoded = decodeSessionTokenUnsafe(this.currentSessionToken);
    if (!decoded) {
      this.currentSessionToken = undefined;
      return;
    }
    if (
      typeof decoded.exp === "number" &&
      Number.isFinite(decoded.exp) &&
      this.getNow() >= decoded.exp - 5
    ) {
      this.currentSessionToken = undefined;
    }
  }

  private assertWithinSpendLimit(amountRaw: bigint, label: string): void {
    if (amountRaw <= 0n) {
      throw new Nano402Error(
        "INVALID_402_CHALLENGE",
        `${label} must be greater than zero`
      );
    }
    if (this.maxAmountRaw !== undefined && amountRaw > this.maxAmountRaw) {
      throw new Nano402Error(
        "SPEND_LIMIT_EXCEEDED",
        `${label} (${amountRaw.toString()} raw) exceeds configured spend limit (${this.maxAmountRaw.toString()} raw)`,
        {
          amountRaw: amountRaw.toString(),
          maxAmountRaw: this.maxAmountRaw.toString(),
        }
      );
    }
  }

  private async executeTopup(
    topupUrl: string,
    amountXno: string,
    opts?: { intentUrl?: string; payTo?: string; network?: NanoNetwork }
  ): Promise<TopupSessionResult> {
    if (!this.signer) {
      throw new Nano402Error(
        "SIGNER_REQUIRED",
        "A NanoPaymentSigner is required to top up a session"
      );
    }

    const baseAmountRaw = xnoToRaw(amountXno);
    this.assertWithinSpendLimit(baseAmountRaw, "Session top-up amount");
    this.clearTokenIfLocallyExpired();

    const intentEndpoint =
      opts?.intentUrl ?? `${topupUrl.replace(/\/+$/, "")}/intent`;

    // Step 1: Request a signed intent token BEFORE calling signer.pay()
    // so an expired token is cleared with zero funds burned!
    const requestIntent = async (token?: string) => {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
      return this.fetchImpl(intentEndpoint, {
        method: "POST",
        headers,
        body: JSON.stringify({ amountXno }),
      });
    };

    let activeToken = this.currentSessionToken;
    let intentRes = await requestIntent(activeToken);
    if (intentRes.status === 401 && activeToken) {
      // Server rejected stale/expired token BEFORE any funds moved; retry anonymously once.
      activeToken = undefined;
      this.currentSessionToken = undefined;
      intentRes = await requestIntent(undefined);
    }

    const intentData = await parseJsonSafe<{
      intentToken?: string;
      payTo?: string;
      network?: NanoNetwork;
      amountRaw?: string;
      exactAmount?: boolean;
      expiresAt?: number;
      error?: string;
    }>(intentRes, "TOPUP_FAILED", "Top-up intent");

    if (
      !intentRes.ok ||
      typeof intentData.intentToken !== "string" ||
      typeof intentData.payTo !== "string" ||
      !isValidNanoAddress(intentData.payTo) ||
      typeof intentData.amountRaw !== "string" ||
      !UNSIGNED_INT_RE.test(intentData.amountRaw)
    ) {
      throw new Nano402Error(
        "TOPUP_FAILED",
        intentData.error ?? `Failed to create top-up intent (HTTP ${intentRes.status})`,
        intentData
      );
    }

    const payTo = opts?.payTo ?? intentData.payTo;
    if (!isValidNanoAddress(payTo)) {
      throw new Nano402Error(
        "TOPUP_FAILED",
        "Invalid merchant payTo address from top-up intent"
      );
    }
    if (
      opts?.payTo &&
      normalizeNanoAddress(opts.payTo) !== normalizeNanoAddress(intentData.payTo)
    ) {
      throw new Nano402Error(
        "TOPUP_FAILED",
        "Top-up intent payTo does not match configured payTo"
      );
    }

    const exactIntentAmountRaw = BigInt(intentData.amountRaw);
    this.assertWithinSpendLimit(exactIntentAmountRaw, "Top-up intent amount");

    const network: NanoNetwork =
      opts?.network ?? intentData.network ?? "nano:mainnet";
    const requirements: PaymentRequirements = {
      scheme: "exact",
      network,
      asset: "XNO",
      amount: exactIntentAmountRaw.toString(),
      payTo: normalizeNanoAddress(payTo),
      maxTimeoutSeconds: 120,
      extra: {
        challengeId: intentData.intentToken,
        exactAmount: intentData.exactAmount,
        expiresAt: intentData.expiresAt,
      },
    };

    // Step 2: Sign & broadcast exact unique invoice amount.
    const proof = await this.signer.pay(requirements, { url: topupUrl });

    // Step 3: Submit proof + intentToken to credit session.
    const submitTopup = async (token?: string) => {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (token) {
        headers.Authorization = `Bearer ${token}`;
      }
      return this.fetchImpl(topupUrl, {
        method: "POST",
        headers,
        body: JSON.stringify({
          intentToken: intentData.intentToken,
          block: proof.block,
          hash: proof.hash,
        }),
      });
    };

    // Use the exact token bound in Step 1 (not mutable this.currentSessionToken) to avoid INTENT_SESSION_MISMATCH after broadcast.
    const topupRes = await submitTopup(activeToken);
    const data = await parseJsonSafe<TopupSessionResult & { error?: string }>(
      topupRes,
      "TOPUP_FAILED",
      "Session top-up"
    );

    if (!topupRes.ok || typeof data.token !== "string") {
      throw new Nano402Error(
        "TOPUP_FAILED",
        data.error ?? `Session top-up failed (HTTP ${topupRes.status})`,
        data
      );
    }

    this.currentSessionToken = data.token;
    return data;
  }

  async topupSession(
    topupUrl: string,
    amountXno: string,
    opts?: { intentUrl?: string; payTo?: string; network?: NanoNetwork }
  ): Promise<TopupSessionResult> {
    const key = JSON.stringify([
      topupUrl,
      amountXno,
      opts?.intentUrl ?? "",
      opts?.payTo ?? "",
      opts?.network ?? "",
    ]);
    const existing = this.pendingTopups.get(key);
    if (existing) {
      return existing;
    }
    const promise = this.executeTopup(topupUrl, amountXno, opts).finally(() => {
      this.pendingTopups.delete(key);
    });
    this.pendingTopups.set(key, promise);
    return promise;
  }

  async getSessionBalance(balanceUrl: string): Promise<SessionBalanceResult> {
    this.clearTokenIfLocallyExpired();
    if (!this.currentSessionToken) {
      throw new Nano402Error(
        "HTTP_ERROR",
        "No valid session token available to check balance"
      );
    }
    const res = await this.fetchImpl(balanceUrl, {
      method: "GET",
      headers: { Authorization: `Bearer ${this.currentSessionToken}` },
    });
    const data = await parseJsonSafe<SessionBalanceResult & { error?: string }>(
      res,
      "HTTP_ERROR",
      "Session balance"
    );
    if (!res.ok) {
      throw new Nano402Error(
        "HTTP_ERROR",
        data.error ?? `Balance check failed (HTTP ${res.status})`,
        data
      );
    }
    return data;
  }

  async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    if (isReadableStreamBody(init?.body)) {
      throw new Nano402Error(
        "NON_REPLAYABLE_BODY",
        "Cannot automatically retry a 402 request with a ReadableStream body"
      );
    }
    if (input instanceof Request && input.bodyUsed) {
      throw new Nano402Error(
        "NON_REPLAYABLE_BODY",
        "Cannot automatically retry a Request whose body has already been consumed"
      );
    }

    const originAllowed = this.isOriginAllowed(input);
    this.clearTokenIfLocallyExpired();

    const extraInitialHeaders: Record<string, string> = {};
    const existingAuth = buildMergedHeaders(input, init, {}).has("Authorization");
    if (originAllowed && this.currentSessionToken && !existingAuth) {
      extraInitialHeaders.Authorization = `Bearer ${this.currentSessionToken}`;
    }

    const initialHeaders = buildMergedHeaders(input, init, extraInitialHeaders);
    const firstInput = (
      input instanceof Request ? input.clone() : input
    ) as RequestInfo | URL;
    const retryInput = (
      input instanceof Request ? input.clone() : input
    ) as RequestInfo | URL;

    const res = await this.fetchImpl(firstInput, {
      ...init,
      headers: initialHeaders,
    });

    if (res.status !== 402) {
      return res;
    }

    const prHeader = res.headers.get("PAYMENT-REQUIRED");
    if (!prHeader) {
      throw new Nano402Error(
        "INVALID_402_CHALLENGE",
        "402 response missing PAYMENT-REQUIRED header"
      );
    }

    const decoded = decodePaymentRequired(prHeader);
    if (!decoded.ok) {
      throw new Nano402Error(
        "INVALID_402_CHALLENGE",
        `Invalid PAYMENT-REQUIRED header: ${decoded.error}`
      );
    }

    const paymentRequired = decoded.value;
    const accepted = paymentRequired.accepts.find(
      (entry) =>
        entry.scheme === "exact" &&
        entry.asset === "XNO" &&
        this.allowedNetworks.includes(entry.network)
    );

    if (!accepted) {
      throw new Nano402Error(
        "NO_COMPATIBLE_REQUIREMENT",
        `No compatible XNO payment requirement found for networks: ${this.allowedNetworks.join(", ")}`,
        paymentRequired.accepts
      );
    }

    const acceptedAmountRaw = BigInt(accepted.amount);
    this.assertWithinSpendLimit(acceptedAmountRaw, "Payment amount");

    if (!this.signer) {
      throw new Nano402Error(
        "SIGNER_REQUIRED",
        "A NanoPaymentSigner is required to pay a 402 challenge"
      );
    }

    // Automatic prepaid session top-up mode (only for allowed origins — never leaks token or trusts foreign payTo).
    if (this.sessionTopup && originAllowed) {
      const topupBaseRaw = xnoToRaw(this.sessionTopup.topupAmountXno);
      if (topupBaseRaw < acceptedAmountRaw) {
        throw new Nano402Error(
          "TOPUP_FAILED",
          `Configured topupAmountXno (${this.sessionTopup.topupAmountXno}) is less than required payment (${accepted.amount} raw)`
        );
      }

      const topupResult = await this.topupSession(
        this.sessionTopup.url,
        this.sessionTopup.topupAmountXno,
        {
          intentUrl: this.sessionTopup.intentUrl,
          payTo: this.sessionTopup.payTo,
          network: this.sessionTopup.network,
        }
      );

      const retryHeaders = buildMergedHeaders(retryInput, init, {
        Authorization: `Bearer ${topupResult.token}`,
      });
      return this.fetchImpl(retryInput, {
        ...init,
        headers: retryHeaders,
      });
    }

    // Per-request x402 v2 settlement mode
    const proof = await this.signer.pay(accepted, paymentRequired.resource);
    const payload: PaymentPayload = {
      x402Version: 2,
      accepted,
      payload: {
        ...proof,
        challengeId: proof.challengeId ?? accepted.extra?.challengeId,
      },
      resource: paymentRequired.resource,
    };

    const retryHeaders = buildMergedHeaders(retryInput, init, {
      "PAYMENT-SIGNATURE": encodeBase64Json(payload),
    });

    const retryRes = await this.fetchImpl(retryInput, {
      ...init,
      headers: retryHeaders,
    });

    const settleHeader = retryRes.headers.get("PAYMENT-RESPONSE");
    if (settleHeader && this.onPaymentSettled) {
      const settleDecoded = decodePaymentResponse(settleHeader);
      if (settleDecoded.ok) {
        this.onPaymentSettled(settleDecoded.value, accepted);
      }
    }

    return retryRes;
  }
}

export function createNano402Fetch(
  options: Nano402ClientOptions = {}
): {
  client: Nano402Client;
  fetch: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
} {
  const client = new Nano402Client(options);
  return {
    client,
    fetch: (input, init) => client.fetch(input, init),
  };
}
