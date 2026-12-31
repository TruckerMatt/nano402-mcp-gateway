import { MAX_INVOICE_OFFSET_RAW } from "./challenge";
import type { MockNanoRpcClient } from "./rpc";
import { decodeSessionTokenUnsafe } from "./session";
import {
  decodePaymentRequired,
  decodePaymentResponse,
  encodeBase64Json,
  fetchWithPaymentProof,
  isValidBlockHash,
  isValidNanoAddress,
  normalizeNanoAddress,
  paymentSubmitUrl,
  ProofRedirectError,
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
  /** The wallet may or may not have paid. Calling fetch again checks the same payment. */
  | "PAYMENT_UNKNOWN"
  /** Nothing was sent: the wallet refused the connection. */
  | "WALLET_UNREACHABLE"
  /** Nothing was sent: the invoice had expired, or was about to, before it could be paid. */
  | "INVOICE_EXPIRED"
  /** Paid, but the server could not be reached. The proof is kept and used by the next call. */
  | "PAYMENT_PENDING"
  /** Paid, but the server refused the proof for good. The proof is in error.details. */
  | "PAYMENT_REJECTED"
  | "SESSION_RENEWAL_FAILED"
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
  /**
   * Pays the requirements. When it is unclear whether money moved (timeout, lost reply), throw
   * a Nano402Error with code "PAYMENT_UNKNOWN": pay() is then called again with the same
   * requirements object and must return the same payment instead of sending a second one.
   */
  pay(
    requirements: PaymentRequirements,
    resource: ResourceInfo
  ): Promise<NanoPaymentProof>;
  /**
   * Finds out whether an earlier pay() for these requirements went through, WITHOUT sending
   * anything. Used once the invoice has expired, when pay() may no longer be called. Return null
   * when no payment is found. Without this method such a payment stays PAYMENT_UNKNOWN until the
   * caller drops it with client.dropPendingPayment().
   */
  lookup?(
    requirements: PaymentRequirements,
    resource: ResourceInfo
  ): Promise<NanoPaymentProof | null>;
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

/** Used when neither maxAmountXno nor maxAmountRaw is set. */
export const DEFAULT_MAX_AMOUNT_XNO = "0.1";
const DEFAULT_MAX_PROOF_RETRIES = 3;
const DEFAULT_MAX_RETRY_DELAY_MS = 10_000;
/** Stop paying an invoice this long before it expires (less for very short-lived invoices). */
const PAY_MARGIN_SECONDS = 15;
/** A token this close to its end may already be expired by the server's clock. */
const TOKEN_CLOCK_SKEW_SECONDS = 300;
/** Failures to connect. The request never left, so the wallet cannot have acted on it. */
const NOT_CONNECTED_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "UND_ERR_CONNECT_TIMEOUT",
]);

function neverConnected(err: unknown): boolean {
  const cause = (err as { cause?: unknown } | null)?.cause ?? err;
  // Node tries several addresses of a host and then reports all failures together.
  const errors = (cause as { errors?: unknown } | null)?.errors;
  if (Array.isArray(errors) && errors.length > 0) return errors.every(neverConnected);
  return NOT_CONNECTED_CODES.has(String((cause as { code?: unknown } | null)?.code));
}

/**
 * Last moment (by the local clock) to start paying. The lifetime counted from the arrival of
 * the invoice holds also when the local clock is slow; the invoice's own date can only shorten it.
 */
function lastPaymentTime(
  maxTimeoutSeconds: number,
  expiresAt: unknown,
  receivedAt: number
): number {
  let lifetime = maxTimeoutSeconds;
  if (typeof expiresAt === "number" && Number.isFinite(expiresAt)) {
    lifetime = Math.min(lifetime, expiresAt - receivedAt);
  }
  return receivedAt + lifetime - Math.min(PAY_MARGIN_SECONDS, maxTimeoutSeconds / 4);
}

const RETRYABLE_402_CODES = new Set([
  "NOT_CONFIRMED",
  "RPC_ERROR",
  "TIMESTAMP_MISSING",
  // The server's node refused the block, but once signed and handed out it can still go through.
  "BROADCAST_FAILED",
]);

async function readErrorBody(res: Response): Promise<{ error?: string; code?: string }> {
  try {
    const body = (await res.clone().json()) as {
      error?: string | { message?: string; data?: { code?: string } };
      code?: string;
    } | null;
    // MCP gateways answer with a JSON-RPC error object that carries the code in error.data.
    if (body && typeof body.error === "object" && body.error !== null) {
      return { error: body.error.message, code: body.error.data?.code };
    }
    return body && typeof body === "object" ? (body as { error?: string; code?: string }) : {};
  } catch {
    return {};
  }
}

/** True when the same proof can still succeed later. */
async function isRetryableProofResponse(res: Response): Promise<boolean> {
  if (res.status >= 500 || [408, 425, 429].includes(res.status)) return true;
  if (res.status !== 402) return false;
  return RETRYABLE_402_CODES.has((await readErrorBody(res)).code ?? "");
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
  // The wallet node ignores a repeated "send" with an id it has already seen, so a retry for
  // the same requirements must always use the same id.
  const ids = new WeakMap<PaymentRequirements, string>();

  return {
    async pay(requirements) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), timeoutMs);
      const id =
        typeof requirements.extra?.challengeId === "string" &&
        requirements.extra.challengeId.trim().length > 0
          ? requirements.extra.challengeId.trim()
          : (ids.get(requirements) ?? generateIdempotencyId());
      ids.set(requirements, id);
      const unknown = (reason: string, details?: unknown) =>
        new Nano402Error(
          "PAYMENT_UNKNOWN",
          `Wallet RPC send: ${reason}. The payment may have been sent (id ${id}); do not pay again.`,
          { id, cause: details }
        );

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

        let data: { block?: unknown; error?: string };
        try {
          data = await parseJsonSafe(res, "HTTP_ERROR", "Wallet RPC send");
        } catch (err) {
          throw unknown(`unreadable reply (HTTP ${res.status})`, err);
        }

        if (typeof data.block !== "string" || !isValidBlockHash(data.block)) {
          // Only an explicit error from the wallet proves that nothing was sent.
          if (typeof data.error !== "string" || res.status >= 500) {
            throw unknown(data.error ?? `no block hash (HTTP ${res.status})`, data);
          }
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
      } catch (err) {
        if (err instanceof Nano402Error) throw err;
        if (!controller.signal.aborted && neverConnected(err)) {
          throw new Nano402Error(
            "WALLET_UNREACHABLE",
            "Wallet RPC send: could not connect to the wallet, so nothing was sent",
            { id, cause: err }
          );
        }
        throw unknown(controller.signal.aborted ? "timed out" : "connection failed", err);
      } finally {
        clearTimeout(timer);
      }
    },

    async lookup(requirements) {
      // Only a unique amount identifies the payment of this invoice in the account history.
      if (requirements.extra?.exactAmount !== true) return null;
      const res = await fetchImpl(opts.rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...(opts.headers ?? {}) },
        body: JSON.stringify({
          action: "account_history",
          account: normalizeNanoAddress(opts.sourceAccount),
          count: "200",
        }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      const data = (await res.json()) as { history?: unknown };
      const history = Array.isArray(data?.history)
        ? (data.history as Array<Record<string, unknown> | null>)
        : [];
      const payTo = normalizeNanoAddress(requirements.payTo);
      const sent = history.find(
        (entry) =>
          entry?.type === "send" &&
          typeof entry.account === "string" &&
          normalizeNanoAddress(entry.account) === payTo &&
          entry.amount === requirements.amount &&
          typeof entry.hash === "string" &&
          isValidBlockHash(entry.hash)
      );
      return sent
        ? {
            hash: String(sent.hash).toUpperCase(),
            challengeId: requirements.extra?.challengeId,
          }
        : null;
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
  return {
    async pay(requirements) {
      const ts = opts.nowSeconds
        ? opts.nowSeconds()
        : Math.floor(Date.now() / 1000);
      const { block, hash } = rpc.registerSend(
        {
          account: normalizeNanoAddress(opts.payerAccount),
          representative: normalizeNanoAddress(opts.representative),
          payTo: normalizeNanoAddress(requirements.payTo),
          amountRaw: requirements.amount,
          balanceAfterRaw: opts.balanceAfterSend,
        },
        { local_timestamp: ts.toString() }
      );
      return { block, hash, challengeId: requirements.extra?.challengeId };
    },
  };
}

export interface SessionTopupConfig {
  url: string;
  topupAmountXno: string;
  /** Optional explicit intent endpoint URL (defaults to `${url}/intent`). */
  intentUrl?: string;
  /** Optional renewal endpoint. Defaults to the top-up URL with "/topup" replaced by "/renew". */
  renewUrl?: string;
  payTo?: string;
  network?: NanoNetwork;
}

/** A payment that was made (or may have been made) but not yet accepted by the server. */
export interface PendingPayment {
  method: string;
  url: string;
  accepted: PaymentRequirements;
  resource: ResourceInfo;
  /** Missing when it is unknown whether the wallet paid. */
  proof?: NanoPaymentProof;
  /** Unix time after which the wallet is no longer asked to pay, only to look the payment up. */
  payBefore?: number;
  /** Where the invoice came from when the request was redirected within the same origin. */
  submitUrl?: string;
}

interface PendingTopup {
  requirements: PaymentRequirements;
  payBefore: number;
  intentToken: string;
  /** Session token that the intent was bound to. */
  boundToken?: string;
  proof?: NanoPaymentProof;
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
  /** Largest single payment made automatically. Defaults to DEFAULT_MAX_AMOUNT_XNO (0.1 XNO). */
  maxAmountXno?: string;
  maxAmountRaw?: bigint | string;
  /** UNSAFE: pay whatever any server asks for. Only applies when no maximum is set. */
  unsafeNoSpendLimit?: boolean;
  /** How often one call resubmits the same proof after a temporary failure. Defaults to 3. */
  maxProofRetries?: number;
  /** Longest wait between resubmissions, also when Retry-After asks for more. Defaults to 10 s. */
  maxRetryDelayMs?: number;
  /** Payments saved from client.pendingPayments of an earlier process. */
  pendingPayments?: PendingPayment[];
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

interface TopupOptions {
  intentUrl?: string;
  renewUrl?: string;
  payTo?: string;
  network?: NanoNetwork;
}

/** ".../topup" or ".../balance" -> ".../renew"; undefined for URLs with another shape. */
function deriveRenewUrl(url: string): string | undefined {
  const match = /^([^?#]*)\/(?:topup|balance)\/?$/.exec(url);
  return match ? `${match[1]}/renew` : undefined;
}

function requestKey(input: RequestInfo | URL, init?: RequestInit): { method: string; url: string } {
  const request = input instanceof Request ? input : undefined;
  return {
    method: (init?.method ?? request?.method ?? "GET").toUpperCase(),
    url: request?.url ?? String(input),
  };
}

export class Nano402Client {
  private readonly signer?: NanoPaymentSigner;
  private readonly fetchImpl: typeof fetch;
  private readonly maxAmountRaw?: bigint;
  private readonly unsafeNoSpendLimit: boolean;
  private readonly maxProofRetries: number;
  private readonly maxRetryDelayMs: number;
  private readonly allowedNetworks: NanoNetwork[];
  private readonly allowedOrigins: Set<string> | null;
  private readonly sessionTopup?: SessionTopupConfig;
  private readonly getNow: () => number;
  private readonly onPaymentSettled?: Nano402ClientOptions["onPaymentSettled"];
  private currentSessionToken?: string;
  private readonly pendingTopups = new Map<string, Promise<TopupSessionResult>>();
  private readonly unsettledTopups = new Map<string, PendingTopup>();
  private readonly unsettledPayments: PendingPayment[];
  private pendingRenewal: { token: string; promise: Promise<void> } | null = null;

  constructor(options: Nano402ClientOptions = {}) {
    this.signer = options.signer;
    this.fetchImpl =
      options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.maxAmountRaw = resolveMaxRaw(options);
    this.unsafeNoSpendLimit = options.unsafeNoSpendLimit === true;
    this.maxProofRetries = Math.max(
      0,
      options.maxProofRetries ?? DEFAULT_MAX_PROOF_RETRIES
    );
    this.maxRetryDelayMs = Math.max(
      0,
      options.maxRetryDelayMs ?? DEFAULT_MAX_RETRY_DELAY_MS
    );
    this.unsettledPayments = [...(options.pendingPayments ?? [])];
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

  /** Payments made but not yet accepted. The next fetch of the same URL uses them first. */
  get pendingPayments(): readonly PendingPayment[] {
    return [...this.unsettledPayments];
  }

  /**
   * Forgets every open payment and top-up for this URL, so that the next call pays anew. Only
   * for payments the wallet certainly did not make, or that are given up: a forgotten payment is
   * never looked for again. Returns what was forgotten, including any proof.
   */
  dropPendingPayment(url: string, method = "GET"): PendingPayment[] {
    const dropped: PendingPayment[] = [];
    for (let i = this.unsettledPayments.length - 1; i >= 0; i--) {
      const open = this.unsettledPayments[i];
      if (open.url === url && open.method === method.toUpperCase()) {
        dropped.unshift(...this.unsettledPayments.splice(i, 1));
      }
    }
    for (const [key, topup] of this.unsettledTopups) {
      if ((JSON.parse(key) as string[])[0] !== url) continue;
      this.unsettledTopups.delete(key);
      dropped.push({
        method: "POST",
        url,
        accepted: topup.requirements,
        resource: { url },
        proof: topup.proof,
        payBefore: topup.payBefore,
      });
    }
    return dropped;
  }

  /**
   * Asks the wallet to pay, or, once the invoice is too old, only whether it has paid. `retry`
   * means that an earlier attempt for the same invoice ended without a clear answer.
   */
  private async payInvoice(
    requirements: PaymentRequirements,
    resource: ResourceInfo,
    payBefore: number,
    retry: boolean
  ): Promise<NanoPaymentProof> {
    const signer = this.signer!;
    if (this.getNow() < payBefore) {
      try {
        return await signer.pay(requirements, resource);
      } catch (err) {
        // An error now, such as "locked" or "too many requests", says nothing about the
        // earlier attempt.
        if (!retry) throw err;
        throw new Nano402Error(
          "PAYMENT_UNKNOWN",
          `The wallet did not say what became of an earlier payment, which may have been sent (${
            err instanceof Error ? err.message : String(err)
          }). Try again, or check the wallet and call dropPendingPayment() to pay anew.`,
          { accepted: requirements, cause: err }
        );
      }
    }
    if (!retry) {
      throw new Nano402Error(
        "INVOICE_EXPIRED",
        "The invoice has expired or is about to, so it was not paid. If this keeps happening, check this computer's clock.",
        { accepted: requirements }
      );
    }
    let cause: unknown;
    try {
      const found = await signer.lookup?.(requirements, resource);
      if (found) return found;
    } catch (err) {
      cause = err;
    }
    throw new Nano402Error(
      "PAYMENT_UNKNOWN",
      "An earlier payment for this request may have been sent, but the wallet does not show it, and its invoice has expired. Nothing more is paid. Check the wallet, then call dropPendingPayment() to pay anew.",
      { accepted: requirements, cause }
    );
  }

  private isLocallyExpired(token: string, aheadSeconds = 5): boolean {
    const decoded = decodeSessionTokenUnsafe(token);
    return (
      typeof decoded?.exp === "number" &&
      Number.isFinite(decoded.exp) &&
      this.getNow() >= decoded.exp - aheadSeconds
    );
  }

  /**
   * Exchanges an expired session token for a fresh one. The token is dropped only when the
   * server says it is no longer good; on a temporary failure it is kept, because the prepaid
   * balance behind it would be lost otherwise.
   */
  private async renewTokenIfExpired(renewUrl: string | undefined): Promise<void> {
    const token = this.currentSessionToken;
    if (!token) return;
    if (!decodeSessionTokenUnsafe(token)) {
      this.currentSessionToken = undefined;
      return;
    }
    if (!this.isLocallyExpired(token)) return;
    // Without a renewal URL just keep it: an expired token is not sent, but still worth money.
    if (!renewUrl) return;
    await this.renewCurrentToken(token, renewUrl);
  }

  /** Replaces the current token by a fresh one, or drops it when the server refuses it for good. */
  private async renewCurrentToken(token: string, renewUrl: string): Promise<void> {
    if (this.pendingRenewal?.token !== token) {
      const promise = this.renewToken(token, renewUrl).finally(() => {
        if (this.pendingRenewal?.token === token) this.pendingRenewal = null;
      });
      this.pendingRenewal = { token, promise };
    }
    await this.pendingRenewal!.promise;
  }

  private async renewToken(token: string, renewUrl: string): Promise<void> {
    let res: Response;
    try {
      res = await this.fetchImpl(renewUrl, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
    } catch (err) {
      throw new Nano402Error(
        "SESSION_RENEWAL_FAILED",
        "Could not reach the server to renew the prepaid session; its token was kept",
        err
      );
    }
    const replace = (next: string | undefined) => {
      if (this.currentSessionToken === token) this.currentSessionToken = next;
    };
    // 404 and 501: the server does not offer renewal at all.
    if ([401, 403, 404, 501].includes(res.status)) {
      replace(undefined);
      return;
    }
    const data = (await res.json().catch(() => null)) as { token?: unknown } | null;
    if (!res.ok || typeof data?.token !== "string") {
      throw new Nano402Error(
        "SESSION_RENEWAL_FAILED",
        `Could not renew the prepaid session (HTTP ${res.status}); its token was kept`,
        data
      );
    }
    replace(data.token);
  }

  /** `explicit` marks an amount the caller chose, which only a configured maximum can block. */
  private assertWithinSpendLimit(
    amountRaw: bigint,
    label: string,
    explicit = false
  ): void {
    if (amountRaw <= 0n) {
      throw new Nano402Error(
        "INVALID_402_CHALLENGE",
        `${label} must be greater than zero`
      );
    }
    const limit =
      this.maxAmountRaw ??
      (explicit || this.unsafeNoSpendLimit ? undefined : xnoToRaw(DEFAULT_MAX_AMOUNT_XNO));
    if (limit !== undefined && amountRaw > limit) {
      throw new Nano402Error(
        "SPEND_LIMIT_EXCEEDED",
        `${label} (${amountRaw.toString()} raw) exceeds the spend limit (${limit.toString()} raw). Set maxAmountXno to change it.`,
        {
          amountRaw: amountRaw.toString(),
          maxAmountRaw: limit.toString(),
        }
      );
    }
  }

  /**
   * Sends the same proof until it is accepted, refused for good, or the retries run out.
   * Resubmitting is safe: the server redeems a block only once.
   */
  private async submitProof(
    send: () => Promise<Response>
  ): Promise<{ res?: Response; retryable: boolean; networkError?: unknown }> {
    for (let attempt = 0; ; attempt++) {
      let res: Response | undefined;
      let networkError: unknown;
      try {
        res = await send();
      } catch (err) {
        networkError = err;
        if (err instanceof ProofRedirectError) return { retryable: true, networkError };
      }
      if (res && !(await isRetryableProofResponse(res))) return { res, retryable: false };
      // PAYMENT-RESPONSE on a failure means that the payment went through and the paid handler
      // failed. Running it again is the caller's decision; the proof is kept for that.
      if (attempt >= this.maxProofRetries || res?.headers.has("PAYMENT-RESPONSE")) {
        return { res, retryable: true, networkError };
      }
      const header = res?.headers.get("Retry-After") ?? "";
      const wanted = /^\d{1,6}$/.test(header) ? Number(header) * 1000 : 1000 * 2 ** attempt;
      const delay = Math.min(wanted, this.maxRetryDelayMs);
      if (delay > 0) await new Promise((resolve) => setTimeout(resolve, delay));
    }
  }

  private async executeTopup(
    key: string,
    topupUrl: string,
    amountXno: string,
    opts?: TopupOptions
  ): Promise<TopupSessionResult> {
    if (!this.signer) {
      throw new Nano402Error(
        "SIGNER_REQUIRED",
        "A NanoPaymentSigner is required to top up a session"
      );
    }

    // An earlier top-up was paid but not credited yet: finish that one, never pay twice.
    const unsettled = this.unsettledTopups.get(key);
    if (unsettled) return this.settleTopup(key, topupUrl, unsettled, opts);

    const baseAmountRaw = xnoToRaw(amountXno);
    this.assertWithinSpendLimit(baseAmountRaw, "Session top-up amount", true);
    await this.renewTokenIfExpired(opts?.renewUrl ?? deriveRenewUrl(topupUrl));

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
      // Expired by the server's clock, or no longer valid. A renewal keeps the prepaid balance;
      // only a token that cannot be renewed is given up. No funds have moved yet.
      const renewUrl = opts?.renewUrl ?? deriveRenewUrl(topupUrl);
      if (this.currentSessionToken === activeToken) {
        if (renewUrl) await this.renewCurrentToken(activeToken, renewUrl);
        else this.currentSessionToken = undefined;
      }
      activeToken = this.currentSessionToken;
      intentRes = await requestIntent(activeToken);
      if (intentRes.status === 401 && activeToken) {
        throw new Nano402Error(
          "SESSION_RENEWAL_FAILED",
          "The server refuses the prepaid session right after renewing it; its token was kept and nothing was paid"
        );
      }
    }
    const intentReceivedAt = this.getNow();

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
    if (
      exactIntentAmountRaw < baseAmountRaw ||
      exactIntentAmountRaw > baseAmountRaw + MAX_INVOICE_OFFSET_RAW
    ) {
      throw new Nano402Error(
        "TOPUP_FAILED",
        `Top-up intent asks for ${exactIntentAmountRaw.toString()} raw, which does not match the requested ${amountXno} XNO`
      );
    }
    this.assertWithinSpendLimit(exactIntentAmountRaw, "Top-up intent amount", true);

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

    // Step 2: Sign & broadcast exact unique invoice amount. Step 3: submit the proof.
    return this.settleTopup(
      key,
      topupUrl,
      {
        requirements,
        intentToken: intentData.intentToken,
        boundToken: activeToken,
        payBefore: lastPaymentTime(
          requirements.maxTimeoutSeconds,
          intentData.expiresAt,
          intentReceivedAt
        ),
      },
      opts
    );
  }

  private async settleTopup(
    key: string,
    topupUrl: string,
    topup: PendingTopup,
    opts?: TopupOptions
  ): Promise<TopupSessionResult> {
    if (!topup.proof) {
      try {
        topup.proof = await this.payInvoice(
          topup.requirements,
          { url: topupUrl },
          topup.payBefore,
          this.unsettledTopups.has(key)
        );
      } catch (err) {
        if (err instanceof Nano402Error && err.code === "PAYMENT_UNKNOWN") {
          this.unsettledTopups.set(key, topup);
        } else {
          this.unsettledTopups.delete(key);
        }
        throw err;
      }
    }
    const proof = topup.proof;
    this.unsettledTopups.set(key, topup);

    // The intent is bound to one session, so use that session's token, renewed if necessary.
    let token = topup.boundToken;
    const renewUrl = opts?.renewUrl ?? deriveRenewUrl(topupUrl);
    const useRenewedToken = async (old: string): Promise<boolean> => {
      if (this.currentSessionToken === old && renewUrl) {
        await this.renewCurrentToken(old, renewUrl);
      }
      const sid = decodeSessionTokenUnsafe(old)?.sid;
      const current = this.currentSessionToken;
      if (!current || current === old || decodeSessionTokenUnsafe(current)?.sid !== sid) {
        return false;
      }
      token = topup.boundToken = current;
      return true;
    };
    if (token && this.isLocallyExpired(token)) await useRenewedToken(token);

    const submit = () => this.submitProof(() =>
      fetchWithPaymentProof(this.fetchImpl, topupUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          intentToken: topup.intentToken,
          block: proof.block,
          hash: proof.hash,
        }),
      })
    );
    let { res, retryable, networkError } = await submit();
    // Expired by the server's clock only: renew and hand the same payment in again.
    if (res?.status === 401 && token && (await useRenewedToken(token))) {
      ({ res, retryable, networkError } = await submit());
    }

    if (!res || retryable) {
      throw new Nano402Error(
        "PAYMENT_PENDING",
        `Top-up was paid but not credited yet (${
          res
            ? `HTTP ${res.status}`
            : networkError instanceof ProofRedirectError
              ? networkError.message
              : "network error"
        }). Call topupSession again to finish it without paying twice.`,
        { proof, intentToken: topup.intentToken, cause: networkError }
      );
    }

    let data: TopupSessionResult & { error?: string };
    try {
      data = await parseJsonSafe(res, "TOPUP_FAILED", "Session top-up");
    } catch (err) {
      // The reply was cut off. Keep the proof: the server hands out the same credit again.
      throw new Nano402Error(
        "PAYMENT_PENDING",
        "Top-up was paid but the reply was unreadable. Call topupSession again to finish it.",
        { proof, intentToken: topup.intentToken, cause: err }
      );
    }
    this.unsettledTopups.delete(key);
    if (!res.ok || typeof data.token !== "string") {
      throw new Nano402Error(
        "TOPUP_FAILED",
        data.error ?? `Session top-up failed (HTTP ${res.status})`,
        { ...data, proof, intentToken: topup.intentToken }
      );
    }

    this.currentSessionToken = data.token;
    return data;
  }

  async topupSession(
    topupUrl: string,
    amountXno: string,
    opts?: TopupOptions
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
    const promise = this.executeTopup(key, topupUrl, amountXno, opts).finally(() => {
      this.pendingTopups.delete(key);
    });
    this.pendingTopups.set(key, promise);
    return promise;
  }

  async getSessionBalance(balanceUrl: string): Promise<SessionBalanceResult> {
    await this.renewTokenIfExpired(
      this.sessionTopup?.renewUrl ?? deriveRenewUrl(balanceUrl)
    );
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

    // A payment for this request is still open: use it instead of paying again.
    const { method, url } = requestKey(input, init);
    const openIndex = this.unsettledPayments.findIndex(
      (p) => p.method === method && p.url === url
    );
    if (openIndex >= 0) {
      const [open] = this.unsettledPayments.splice(openIndex, 1);
      return this.settlePayment(open, input, init);
    }

    const originAllowed = this.isOriginAllowed(input);
    if (originAllowed && this.currentSessionToken) {
      try {
        await this.renewTokenIfExpired(
          this.sessionTopup?.renewUrl ??
            (this.sessionTopup ? deriveRenewUrl(this.sessionTopup.url) : undefined)
        );
      } catch {
        // Try without a session. If payment is needed, the top-up reports the renewal problem
        // before any money moves.
      }
    }

    const extraInitialHeaders: Record<string, string> = {};
    const existingAuth = buildMergedHeaders(input, init, {}).has("Authorization");
    if (
      originAllowed &&
      this.currentSessionToken &&
      !existingAuth &&
      !this.isLocallyExpired(this.currentSessionToken)
    ) {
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
    const receivedAt = this.getNow();

    // The prepaid token may have expired by the server's clock although it looks valid here.
    const sentToken = extraInitialHeaders.Authorization ? this.currentSessionToken : undefined;
    const renewUrl =
      this.sessionTopup?.renewUrl ??
      (this.sessionTopup ? deriveRenewUrl(this.sessionTopup.url) : undefined);
    if (sentToken && renewUrl && this.isLocallyExpired(sentToken, TOKEN_CLOCK_SKEW_SECONDS)) {
      await this.renewCurrentToken(sentToken, renewUrl);
      if (this.currentSessionToken && this.currentSessionToken !== sentToken) {
        const again = await this.fetchImpl(
          (retryInput instanceof Request ? retryInput.clone() : retryInput) as RequestInfo | URL,
          {
            ...init,
            headers: buildMergedHeaders(input, init, {
              Authorization: `Bearer ${this.currentSessionToken}`,
            }),
          }
        );
        if (again.status !== 402) return again;
      }
    }

    let submitUrl: string | undefined;
    try {
      submitUrl = paymentSubmitUrl(input, method, res);
    } catch (err) {
      throw new Nano402Error("INVALID_402_CHALLENGE", (err as Error).message);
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
          renewUrl: this.sessionTopup.renewUrl,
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
    return this.settlePayment(
      {
        method,
        url,
        accepted,
        resource: paymentRequired.resource,
        payBefore: lastPaymentTime(
          accepted.maxTimeoutSeconds,
          accepted.extra?.expiresAt,
          receivedAt
        ),
        ...(submitUrl ? { submitUrl } : {}),
      },
      retryInput,
      init,
      false
    );
  }

  private async settlePayment(
    payment: PendingPayment,
    input: RequestInfo | URL,
    init?: RequestInit,
    /** True for a payment kept from an earlier call. */
    reopened = true
  ): Promise<Response> {
    const { accepted, resource } = payment;
    let proof = payment.proof;
    if (!proof) {
      if (!this.signer) {
        this.unsettledPayments.push(payment);
        throw new Nano402Error("SIGNER_REQUIRED", "A NanoPaymentSigner is required");
      }
      try {
        proof = await this.payInvoice(
          accepted,
          resource,
          // Saved by an older release: go by the invoice's own date, or do not pay at all.
          payment.payBefore ?? (accepted.extra?.expiresAt ?? 0) - PAY_MARGIN_SECONDS,
          reopened
        );
      } catch (err) {
        if (err instanceof Nano402Error && err.code === "PAYMENT_UNKNOWN") {
          this.unsettledPayments.push(payment);
        }
        throw err;
      }
    }

    const payload: PaymentPayload = {
      x402Version: 2,
      accepted,
      payload: {
        ...proof,
        challengeId: proof.challengeId ?? accepted.extra?.challengeId,
      },
      resource,
    };
    const headers = buildMergedHeaders(input, init, {
      "PAYMENT-SIGNATURE": encodeBase64Json(payload),
    });

    const { res, retryable, networkError } = await this.submitProof(() =>
      fetchWithPaymentProof(
        this.fetchImpl,
        payment.submitUrl === undefined
          ? input
          : input instanceof Request
            ? new Request(payment.submitUrl, input.clone() as unknown as RequestInit)
            : payment.submitUrl,
        { ...init, headers }
      )
    );

    if (!res || retryable) {
      this.unsettledPayments.push({ ...payment, proof });
    }
    if (!res) {
      throw new Nano402Error(
        "PAYMENT_PENDING",
        networkError instanceof ProofRedirectError
          ? `Payment was sent, but not delivered: ${networkError.message}. The proof is kept.`
          : "Payment was sent but the server could not be reached. Repeat the request to use the same payment.",
        { proof, accepted, cause: networkError }
      );
    }

    const settleHeader = res.headers.get("PAYMENT-RESPONSE");
    if (settleHeader && this.onPaymentSettled) {
      const settleDecoded = decodePaymentResponse(settleHeader);
      if (settleDecoded.ok) {
        this.onPaymentSettled(settleDecoded.value, accepted);
      }
    }

    // Refused for good (402), or already used by an attempt whose reply got lost (409). Without
    // the PAYMENT-RESPONSE header the answer comes from the paywall, not from the paid handler.
    if (!retryable && !settleHeader && (res.status === 402 || res.status === 409)) {
      const body = await readErrorBody(res);
      if (res.status === 402 || body.code === "BLOCK_REPLAY" || body.code === "CHALLENGE_REDEEMED") {
        throw new Nano402Error(
          "PAYMENT_REJECTED",
          `Payment was sent but refused: ${body.error ?? `HTTP ${res.status}`}`,
          { proof, accepted, status: res.status, code: body.code }
        );
      }
    }
    return res;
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
