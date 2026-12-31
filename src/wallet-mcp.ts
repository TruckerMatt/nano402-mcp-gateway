import { AsyncLocalStorage } from "node:async_hooks";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import type { JsonRpcRequest, JsonRpcResponse, McpToolDefinition } from "./mcp-types";
import {
  Nano402Client,
  Nano402Error,
  type NanoPaymentSigner,
  type PendingPayment,
} from "./nano402/client";
import { DEFAULT_LATE_PROOF_GRACE_SECONDS } from "./nano402/settlement";
import {
  rawToXno,
  xnoToRaw,
  type NanoNetwork,
} from "./nano402/x402";
import type { AgentSpendPolicy, PaymentPurpose, SpendRecord, SpendReservation } from "./policy";
import {
  AmbiguousBroadcastError,
  BroadcastRejectedError,
  DuplicateBlockError,
  InsufficientBalanceError,
  UnresolvedPaymentError,
  paymentKeyFor,
  restorePaymentKey,
  type NanoAgentSigner,
  type SentBlock,
} from "./signer";
import { SseReplyReader } from "./upstream";

const MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MB
const MAX_STDIN_LINE_BYTES = 256 * 1024; // 256 KB

/**
 * Much longer than a gateway lets a tool run (30 s), plus the time it takes to check a payment:
 * once the wallet hangs up, the result of a call that was paid for is lost.
 */
const DEFAULT_TIMEOUT_MS = 90_000;

/** Set on responses that were cut off at MAX_RESPONSE_BYTES. */
const TRUNCATED_HEADER = "x-nano402-truncated";
/** Headers that would get around the host policy or the payment handling. */
const FORBIDDEN_HEADERS = new Set([
  "host",
  "payment-signature",
  "content-length",
  "transfer-encoding",
  "connection",
  "upgrade",
  "expect",
]);

/** Ends the payment attempt of a dry run. */
class DryRunStop extends Error {
  constructor(public readonly amountRaw: bigint, public readonly payTo: string) {
    super("Dry run");
  }
}

/** What a tool call did besides its own payment. */
interface CallNotes {
  /** Earlier payments that were given to the nodes again. */
  alsoOffered: Map<string, { to: string; amountXno: string }>;
  /** Earlier payments that one node had confirmed, but that turned out not to be made. */
  lost: Map<string, { to: string; amountXno: string }>;
  /** Set when an earlier payment gave its block to this one. */
  replaced?: { record?: SpendRecord };
}

/** The server used up the payment, but its answer did not arrive. */
class ResultLostError extends Error {
  constructor(public readonly txHash: string) {
    super(
      "The paid call most likely ran, but its result was lost: the answer did not arrive in time, and the server says that the payment has been used. Do not repeat the call just to get the result."
    );
  }
}

interface PaidInfo {
  txHash?: string;
  amountRaw?: string;
  payTo?: string;
  /** Problem that did not stop the payment but that the operator should know about. */
  warning?: string;
}

interface PaidFetchResult extends PaidInfo {
  status: number;
  text: string;
  truncated: boolean;
  paid: boolean;
}

export interface AgentWalletMcpOptions {
  signer: NanoAgentSigner;
  policy: AgentSpendPolicy;
  network?: NanoNetwork;
  fetchImpl?: typeof fetch;
  /** Time limit for one HTTP request, including the response body. Defaults to 90 s. */
  timeoutMs?: number;
  /** Longest wait between two attempts to hand in the same payment. Defaults to 10 s. */
  maxRetryDelayMs?: number;
  nowSeconds?: () => number;
}

const TOOL_DEFINITIONS: McpToolDefinition[] = [
  {
    name: "nano_wallet_info",
    description:
      "Get the agent wallet's public Nano address, confirmed balance, receivable balance, and active spend caps (never exposes seed or private key).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "nano_receive_pending",
    description: "Pocket any pending receivable Nano (XNO) sends into the agent wallet.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "nano_send",
    description:
      "Send Nano (XNO) to a valid recipient address subject to strict per-call, daily, and recipient allowlist policies. After PAYMENT_UNKNOWN, repeat the identical call: it continues with that payment. After sent: true, an identical call pays again.",
    inputSchema: {
      type: "object",
      properties: {
        to: { type: "string", description: "Destination nano_ address" },
        amountXno: { type: "string", description: "Decimal XNO amount (e.g. '0.0001')" },
      },
      required: ["to", "amountXno"],
      additionalProperties: false,
    },
  },
  {
    name: "nano_fetch_402",
    description:
      "Fetch an HTTP/HTTPS URL and automatically pay an HTTP 402 (Nano402 / x402 v2) challenge if within policy limits and SSRF rules.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target HTTP/HTTPS URL" },
        method: { type: "string", description: "HTTP method (default GET)" },
        headers: { type: "object", description: "Optional request headers" },
        body: { type: "string", description: "Optional request body string" },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "nano_call_paid_mcp",
    description:
      "Invoke a tool on a remote Nano402-protected MCP server, automatically handling HTTP 402 payment challenges within policy limits.",
    inputSchema: {
      type: "object",
      properties: {
        mcpUrl: { type: "string", description: "Remote MCP HTTP endpoint URL (e.g. https://.../mcp)" },
        toolName: { type: "string", description: "Tool name to call" },
        arguments: { type: "object", description: "Tool arguments object" },
      },
      required: ["mcpUrl", "toolName"],
      additionalProperties: false,
    },
  },
  {
    name: "nano_policy_status",
    description: "Inspect active spend caps, rolling 24h usage, allowlists, and recent payments.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function toolText(payload: unknown, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
}

function confirmation(sent: SentBlock) {
  return sent.confirmed === false
    ? {
        confirmed: false,
        confirmationNote:
          "Only one RPC node says that it has this payment. If it is wrong, the payment was not made; the wallet checks that before its next payment. Do not repeat the call to confirm it, because that pays again: use nano_policy_status, or look up the hash.",
      }
    : { confirmed: true };
}

function describe(record?: SpendRecord): string {
  if (!record) return "";
  const signedAt = new Date(record.signedAtMs ?? record.timestampMs).toISOString();
  return ` (${record.tool ?? "unknown tool"}, ${signedAt})`;
}

function paidSummary(result: PaidFetchResult) {
  return {
    status: result.status,
    paid: result.paid,
    txHash: result.txHash ?? null,
    amountXno: result.amountRaw !== undefined ? rawToXno(result.amountRaw) : null,
    ...(result.warning ? { warning: result.warning } : {}),
  };
}

/** Tells the agent which payment an error is about and what repeating the call would do. */
function paymentErrorDetails(err: unknown): Record<string, unknown> {
  if (err instanceof AmbiguousBroadcastError || err instanceof BroadcastRejectedError) {
    return {
      code: "PAYMENT_UNKNOWN",
      txHash: err.blockHash ?? null,
      hint: "Repeat the same call to continue with this payment; it does not pay twice.",
    };
  }
  if (err instanceof ResultLostError) {
    return {
      code: "RESULT_LOST",
      txHash: err.txHash,
      retryable: false,
      hint: "Repeating the call makes a NEW payment and may run the tool a second time. Ask the user first.",
    };
  }
  if (err instanceof DuplicateBlockError || err instanceof UnresolvedPaymentError) {
    return {
      code: err instanceof DuplicateBlockError ? "DUPLICATE_BLOCK" : "WALLET_BUSY",
      earlierTxHash: err.blockHash,
      retryable: true,
      hint: "Nothing was sent for this call, and it did not count. The hash belongs to an earlier payment.",
    };
  }
  if (err instanceof InsufficientBalanceError) {
    return {
      code: "INSUFFICIENT_BALANCE",
      ...(err.blockHash ? { earlierTxHash: err.blockHash } : {}),
      hint: "Nothing was sent for this call, and it did not count.",
    };
  }
  if (!(err instanceof Nano402Error)) return {};
  const details = err.details as
    | { hash?: string; proof?: { hash?: string }; givenUp?: boolean }
    | undefined;
  const txHash = details?.proof?.hash ?? details?.hash;
  if (txHash === undefined && !details?.givenUp) return { code: err.code };
  return {
    code: err.code,
    txHash,
    hint:
      err.code === "PAYMENT_REJECTED"
        ? "This payment was made but will not be accepted. Repeating the call makes a new payment."
        : err.code === "PAYMENT_UNKNOWN" && details?.givenUp
          ? "The invoice is too old for this payment to be used, and the wallet does not offer it any more. Repeating the call makes a new payment."
          : "Repeat the same call to continue with this payment; it does not pay again.",
  };
}

export class AgentWalletMcpServer {
  private readonly signer: NanoAgentSigner;
  private readonly policy: AgentSpendPolicy;
  private readonly network: NanoNetwork;
  private readonly customFetch?: typeof fetch;
  private readonly timeoutMs: number;
  private readonly maxRetryDelayMs?: number;
  /** Paid but not yet used, by tool. The next call of the same tool and URL uses them first. */
  private readonly pendingPayments = new Map<string, PendingPayment[]>();
  private readonly nowSeconds: () => number;
  private sendQueue: Promise<unknown> = Promise.resolve();
  private readonly calls = new AsyncLocalStorage<CallNotes>();

  constructor(options: AgentWalletMcpOptions) {
    this.signer = options.signer;
    this.policy = options.policy;
    this.network = options.network ?? "nano:mainnet";
    this.customFetch = options.fetchImpl;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxRetryDelayMs = options.maxRetryDelayMs;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));

    // Continue where an earlier process stopped: its payments still count, a repeated request
    // gets the same block, and proofs that were paid for but not used are used first.
    const saved = this.policy
      .signedPayments()
      .sort((a, b) => (a.signedAtMs ?? a.timestampMs) - (b.signedAtMs ?? b.timestampMs));
    this.signer.restorePayments(
      saved.map(({ block, status, paymentKey, unconfirmed, retracted, invoice }) => ({
        block: block!,
        outcome:
          status === "committed" ? "accepted" : status === "refused" ? "refused" : "unknown",
        paymentKey,
        unconfirmed,
        retracted,
        payBefore: invoice?.accepted.extra?.expiresAt,
      }))
    );
    for (const { unreported, invoice, tool, status, txHash, block, paymentKey } of saved) {
      if (!unreported || !invoice || !tool) continue;
      const { proof: _proof, ...rest } = invoice;
      if (paymentKey !== undefined) restorePaymentKey(rest.accepted, paymentKey);
      const { challengeId } = rest.accepted.extra ?? {};
      const payment: PendingPayment =
        status === "committed" ? { ...rest, proof: { hash: txHash, block, challengeId } } : rest;
      this.keepPayments(tool, [...(this.pendingPayments.get(tool) ?? []), payment]);
    }
    /** Mentions an earlier payment in the answer of the current tool call. */
    const note = (list: "alsoOffered" | "lost", hash: string) => {
      const record = this.policy.signedPayments().find((r) => r.txHash === hash);
      if (!record) return;
      const { to, amountRaw } = record;
      this.calls.getStore()?.[list].set(hash, { to, amountXno: rawToXno(amountRaw) });
    };
    this.signer.observer = {
      onOffer: (hash) => this.policy.noteOffer(hash),
      onDependency: (hash) => note("alsoOffered", hash),
      onOutcome: (hash, outcome, confirmed) => {
        if (outcome === "accepted") this.calls.getStore()?.lost.delete(hash);
        const record = this.policy.signedPayments().find((r) => r.txHash === hash);
        if (record?.status === "committed" && outcome !== "accepted") note("lost", hash);
        try {
          this.policy.settlePayment(hash, outcome, confirmed);
        } catch {
          // Not written down, so it is still recorded as unknown, which counts just the same.
        }
      },
    };
  }

  /** Reserves, signs, broadcasts and records one payment. */
  private async pay(
    reservation: SpendReservation,
    to: string,
    amountRaw: bigint,
    purpose: PaymentPurpose
  ): Promise<SentBlock & { warning?: string }> {
    let sent: SentBlock;
    try {
      sent = await this.signer.send(to, amountRaw, {
        paymentKey: purpose.paymentKey,
        payBefore: purpose.invoice?.accepted.extra?.expiresAt,
        beforeBroadcast: ({ hash, block }, takesOver) => {
          const record = reservation.attachBlock(hash, block, purpose, takesOver);
          const notes = this.calls.getStore();
          if (notes && (takesOver || record)) notes.replaced = { record };
        },
      });
    } catch (err) {
      // Has no effect once a signed block is recorded: from then on the amount keeps counting.
      reservation.rollback();
      throw err;
    }
    try {
      reservation.commit(sent.hash, sent.confirmed !== false);
      return sent;
    } catch (err) {
      // The money is gone, so report success. The reservation stays open and keeps counting.
      return {
        ...sent,
        warning: `The payment was made, but the spend ledger could not be written: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  /**
   * Executes an HTTP/HTTPS request pinned to a pre-validated IP address when using
   * the default Node transport (blocks DNS rebinding between validation and connect).
   */
  private pinnedRequest(
    url: URL,
    init: RequestInit,
    pinnedAddress: string,
    pinnedFamily: 4 | 6,
    isComplete?: (chunk: Uint8Array) => boolean
  ): Promise<Response> {
    return new Promise<Response>((resolve, reject) => {
      const transport = url.protocol === "https:" ? https : http;
      const reqHeaders: Record<string, string> = {};
      new Headers(init.headers).forEach((v, k) => {
        reqHeaders[k] = v;
      });
      const method = (init.method ?? "GET").toUpperCase();
      const bodyStr = typeof init.body === "string" ? init.body : undefined;
      if (bodyStr !== undefined && !reqHeaders["content-length"]) {
        reqHeaders["content-length"] = String(Buffer.byteLength(bodyStr, "utf8"));
      }
      // The body is passed on as received, so it must not be compressed.
      reqHeaders["accept-encoding"] = "identity";
      reqHeaders["user-agent"] ??= "nano402-mcp-gateway";
      const hostname = url.hostname.replace(/^\[|\]$/g, "");
      const req = transport.request(
        {
          protocol: url.protocol,
          hostname,
          // A fresh connection every time, to the address that was just checked.
          agent: false,
          port: url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80,
          path: `${url.pathname}${url.search}`,
          method,
          headers: reqHeaders,
          servername: isIP(hostname) ? "" : hostname,
          lookup: (_host, opts, cb) => {
            if (typeof opts === "object" && opts.all) {
              cb(null, [{ address: pinnedAddress, family: pinnedFamily }]);
            } else {
              cb(null, pinnedAddress, pinnedFamily);
            }
          },
        },
        (res) => {
          const headers = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            try {
              if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(", ") : v);
            } catch {
              // Skip a header that is not valid.
            }
          }
          const chunks: Buffer[] = [];
          let total = 0;
          let finished = false;
          const finish = (truncated: boolean) => {
            if (finished) return;
            finished = true;
            if (truncated) headers.set(TRUNCATED_HEADER, "1");
            const status = res.statusCode ?? 500;
            const empty = status === 204 || status === 205 || status === 304;
            try {
              const body = empty ? null : Buffer.concat(chunks).subarray(0, MAX_RESPONSE_BYTES);
              resolve(new Response(body, { status, headers }));
            } catch (err) {
              reject(err); // for example a status code that does not exist
            }
          };
          res.on("data", (c: Buffer) => {
            if (finished) return;
            total += c.length;
            chunks.push(c);
            const complete = isComplete?.(c) === true;
            if (complete || total > MAX_RESPONSE_BYTES) {
              finish(!complete);
              req.destroy();
            }
          });
          res.on("end", () => finish(false));
          res.on("error", reject);
        }
      );
      const timer = setTimeout(() => {
        req.destroy(new Error(`HTTP request timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);
      req.on("close", () => {
        clearTimeout(timer);
        // Has no effect when there was an answer or another error.
        setImmediate(() => reject(new Error("The server closed the connection without an answer")));
      });
      req.on("error", reject);
      req.on("upgrade", (res, socket) => {
        socket.destroy();
        reject(new Error(`The server tried to change the protocol (HTTP ${res.statusCode})`));
      });
      if (bodyStr !== undefined) req.write(bodyStr);
      req.end();
    });
  }

  /**
   * One request with a time limit that covers the body as well. Returns a response whose body is
   * already in memory. Redirects are never followed: they could lead to a blocked address.
   */
  private async request(
    url: URL,
    init: RequestInit,
    pinned: { pinnedAddress: string; pinnedFamily: 4 | 6 },
    isComplete?: (chunk: Uint8Array) => boolean
  ): Promise<Response> {
    if (!this.customFetch) {
      return this.pinnedRequest(url, init, pinned.pinnedAddress, pinned.pinnedFamily, isComplete);
    }
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(new Error(`HTTP request timed out after ${this.timeoutMs}ms`));
        controller.abort();
      }, this.timeoutMs);
    });
    const load = async (): Promise<Response> => {
      const res = await this.customFetch!(url.toString(), {
        ...init,
        redirect: "manual",
        signal: controller.signal,
      });
      const headers = new Headers(res.headers);
      const chunks: Uint8Array[] = [];
      let total = 0;
      const reader = res.body?.getReader();
      while (reader) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        chunks.push(value);
        const complete = isComplete?.(value) === true;
        if (complete || total > MAX_RESPONSE_BYTES) {
          if (!complete) headers.set(TRUNCATED_HEADER, "1");
          void reader.cancel().catch(() => {});
          break;
        }
      }
      return new Response(
        chunks.length > 0 ? Buffer.concat(chunks).subarray(0, MAX_RESPONSE_BYTES) : null,
        { status: res.status, headers }
      );
    };
    try {
      return await Promise.race([load(), timeout]);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Sends a request and pays a 402 answer within the policy. A payment whose result did not
   * arrive is kept, and the next call of the same tool and URL uses it instead of paying again.
   */
  private async executePaidFetch(
    rawUrl: string,
    init: RequestInit,
    toolLabel: string,
    /** Called for each attempt; lets the caller stop reading once its answer has arrived. */
    newCompletionCheck?: () => (chunk: Uint8Array) => boolean
  ): Promise<PaidFetchResult> {
    const { url, ...pinned } = await this.policy.resolveAndValidateHost(rawUrl);
    const href = url.toString();
    const method = init.method ?? "GET";
    const info: PaidInfo = {};
    const invoiceOf = (open: PendingPayment | undefined) =>
      open && this.policy.findUnreported(paymentKeyFor(open.accepted));
    let usedKey: string | undefined;
    /** A payment was handed in and no clear answer came back, so the tool may have run. */
    let handedIn = false;

    const signer: NanoPaymentSigner = {
      pay: async (requirements, resource) => {
        const paymentKey = (usedKey = paymentKeyFor(requirements));
        const amountRaw = BigInt(requirements.amount);
        Object.assign(info, { amountRaw: requirements.amount, payTo: requirements.payTo });
        const proof = (sent: SentBlock) => ({
          hash: sent.hash,
          block: sent.block,
          challengeId: requirements.extra?.challengeId,
        });
        try {
          const earlier = await this.signer.recallPayment(paymentKey);
          if (earlier) {
            info.txHash = earlier.hash;
            return proof(earlier);
          }
          this.closeEarlier(paymentKey);

          let resourceOrigin: string;
          try {
            resourceOrigin = new URL(resource.url).origin;
          } catch {
            throw new Error("Invalid resource.url in 402 PAYMENT-REQUIRED payload");
          }
          if (resourceOrigin !== url.origin) {
            throw new Error(
              `402 resource origin "${resourceOrigin}" does not match target "${url.origin}"`
            );
          }
          const { expiresAt } = requirements.extra ?? {};
          if (typeof expiresAt === "number" && expiresAt <= this.nowSeconds()) {
            throw new Error("Server returned an already-expired 402 challenge");
          }
          const reservation = await this.policy.reserveSpend(amountRaw, {
            to: requirements.payTo,
            host: url.hostname,
            tool: toolLabel,
          });
          if (this.policy.dryRun) {
            reservation.rollback();
            throw new DryRunStop(amountRaw, requirements.payTo);
          }
          const sent = await this.pay(reservation, requirements.payTo, amountRaw, {
            paymentKey,
            invoice: { method, url: href, accepted: requirements, resource },
          });
          info.warning = sent.warning;
          info.txHash = sent.hash;
          return proof(sent);
        } catch (err) {
          if (
            !(err instanceof AmbiguousBroadcastError || err instanceof BroadcastRejectedError)
          ) {
            throw err;
          }
          // Makes the client keep the invoice, so that a repeated call offers the same block.
          throw new Nano402Error("PAYMENT_UNKNOWN", err.message, { hash: err.blockHash });
        }
      },
      // The invoice has expired: find the payment, but do not offer its block again.
      lookup: async (requirements, resource) => {
        const proof = await this.signer.lookup(requirements, resource);
        if (proof) {
          Object.assign(info, {
            amountRaw: requirements.amount,
            payTo: requirements.payTo,
            txHash: proof.hash,
          });
        }
        return proof;
      },
    };

    // Taken out while in use, so that two calls at once cannot use the same payment.
    const saved = this.pendingPayments.get(toolLabel) ?? [];
    const reused = saved.filter((p) => p.url === href && p.method === method).slice(0, 1);
    this.keepPayments(toolLabel, saved.filter((p) => !reused.includes(p)));
    // The earlier call paid, so it may have handed the payment in as well.
    handedIn = reused[0]?.proof !== undefined;

    const client = new Nano402Client({
      signer,
      allowedNetworks: [this.network],
      unsafeNoSpendLimit: true, // the spend policy above is the limit
      maxRetryDelayMs: this.maxRetryDelayMs,
      nowSeconds: this.nowSeconds,
      pendingPayments: reused,
      fetchImpl: async (_input, requestInit) => {
        const paid = new Headers(requestInit?.headers).has("PAYMENT-SIGNATURE");
        try {
          const res = await this.request(url, requestInit ?? {}, pinned, newCompletionCheck?.());
          if (paid && res.status >= 500) handedIn = true;
          return res;
        } catch (err) {
          if (paid) handedIn = true;
          throw err;
        }
      },
    });
    if (reused.length > 0) {
      info.amountRaw = reused[0].accepted.amount;
      info.payTo = reused[0].accepted.payTo;
      info.txHash = reused[0].proof?.hash;
      usedKey = paymentKeyFor(reused[0].accepted);
    }
    try {
      const response = await client.fetch(href, init);
      return {
        ...info,
        paid: info.amountRaw !== undefined,
        status: response.status,
        truncated: response.headers.has(TRUNCATED_HEADER),
        text: await response.text(),
      };
    } catch (err) {
      if (!(err instanceof Nano402Error)) throw err;
      const { status, proof } = (err.details ?? {}) as {
        status?: number;
        proof?: { hash?: string };
      };
      if (err.code === "PAYMENT_REJECTED" && status === 409 && handedIn && proof?.hash) {
        throw new ResultLostError(proof.hash);
      }
      if (err.code !== "PAYMENT_UNKNOWN") throw err;
      const open = client.pendingPayments[0];
      if (!open) throw err;
      // Without a record, the payment is too old, or its block went over to another payment.
      const record = invoiceOf(open);
      const signedAt = Math.floor((record?.signedAtMs ?? record?.timestampMs ?? 0) / 1000);
      const expiry = open.accepted.extra?.expiresAt ?? signedAt + open.accepted.maxTimeoutSeconds;
      const givenUp = !record || expiry + DEFAULT_LATE_PROOF_GRACE_SECONDS <= this.nowSeconds();
      if (givenUp) {
        // No server takes this payment any more, so let the next call get a new invoice.
        client.dropPendingPayment(href, method);
        if (record?.txHash) this.markReported(record.txHash, record.paymentKey);
      }
      throw new Nano402Error("PAYMENT_UNKNOWN", err.message, { hash: record?.txHash, givenUp });
    } finally {
      const kept = client.pendingPayments;
      this.keepPayments(toolLabel, [...(this.pendingPayments.get(toolLabel) ?? []), ...kept]);
      // Used up, or refused for good by the server.
      if (info.txHash && kept.length === 0) this.markReported(info.txHash, usedKey);
    }
  }

  private markReported(txHash: string, paymentKey: string | undefined): void {
    try {
      this.policy.markReported(txHash, paymentKey);
    } catch {
      // Only bookkeeping: at worst a later identical request gets this payment reported again.
    }
  }

  /** An earlier block for this request that can no longer be paid does not belong to it any more. */
  private closeEarlier(paymentKey: string): void {
    const earlier = this.policy.findUnreported(paymentKey);
    if (earlier?.txHash) this.markReported(earlier.txHash, paymentKey);
  }

  private keepPayments(toolLabel: string, payments: PendingPayment[]): void {
    if (payments.length > 0) this.pendingPayments.set(toolLabel, payments);
    else this.pendingPayments.delete(toolLabel);
  }

  private async handleSend(args: Record<string, unknown>): Promise<ReturnType<typeof toolText>> {
    const to = typeof args.to === "string" ? args.to.trim() : "";
    const amountXno = typeof args.amountXno === "string" ? args.amountXno.trim() : "";
    const amountRaw = xnoToRaw(amountXno);
    // An identical earlier call that did not end in success is being repeated: this call goes on
    // with that payment. It is a new payment if the earlier one was reported as sent, or if it
    // was signed over 24 hours ago and the nodes do not have it.
    const paymentKey = `nano_send:${this.policy.assertRecipientAllowed(to)}:${amountRaw}`;
    const earlier = this.policy.dryRun
      ? undefined
      : this.policy.findUnreported(paymentKey);
    if (earlier) {
      const { txHash, block } = earlier;
      const sent = this.policy.isRecent(earlier)
        ? await this.signer.recallPayment(paymentKey)
        : await this.signer.findOldPayment({ hash: txHash!, block: block! });
      if (sent) {
        this.policy.settlePayment(sent.hash, "accepted", sent.confirmed !== false);
        this.markReported(sent.hash, paymentKey);
        return toolText({
          sent: true,
          repeated: true,
          hash: sent.hash,
          to,
          amountXno: rawToXno(amountRaw),
          ...confirmation(sent),
          note: "This is an earlier identical payment whose success had not been reported yet: it went through, and nothing new was sent. Call nano_send again to pay a second time.",
        });
      }
    }
    const reservation = await this.policy.reserveSpend(amountRaw, {
      to,
      tool: "nano_send",
    });
    if (this.policy.dryRun) {
      reservation.rollback();
      return toolText({
        dryRun: true,
        wouldSendTo: to,
        amountXno: rawToXno(amountRaw),
      });
    }
    const sent = await this.pay(reservation, to, amountRaw, { paymentKey });
    this.markReported(sent.hash, paymentKey);
    return toolText({
      sent: true,
      hash: sent.hash,
      to,
      amountXno: rawToXno(amountRaw),
      ...confirmation(sent),
      ...(sent.warning ? { warning: sent.warning } : {}),
    });
  }

  /** Runs a tool and adds to its answer what else happened to the wallet's payments. */
  private async handleToolCall(
    name: string,
    args: Record<string, unknown>
  ): Promise<ReturnType<typeof toolText>> {
    const notes: CallNotes = { alsoOffered: new Map(), lost: new Map() };
    const result = await this.calls.run(notes, () => this.runTool(name, args));
    const { alsoOffered, lost, replaced } = notes;
    if (alsoOffered.size === 0 && lost.size === 0 && !replaced) return result;
    const list = (payments: CallNotes["lost"]) =>
      [...payments].map(([txHash, payment]) => ({ txHash, ...payment }));
    return toolText(
      {
        ...(JSON.parse(result.content[0].text) as object),
        ...(alsoOffered.size > 0
          ? {
              alsoOffered: list(alsoOffered),
              alsoOfferedNote:
                "These earlier payments had been reported as sent, but an RPC node did not have them. The next block builds on them, so they were given to the nodes again.",
            }
          : {}),
        ...(lost.size > 0
          ? {
              notSent: list(lost),
              notSentNote:
                "These earlier payments had been reported as sent (confirmed: false), but the network does not have them. They were not made. Their amounts keep counting towards the caps for 24 hours.",
            }
          : {}),
        ...(replaced
          ? {
              replacedNote: `An earlier payment with the same recipient and amount${describe(replaced.record)} was never made${replaced.record?.retracted ? ", although it had been reported as sent" : ""}. Its block now belongs to this payment, so only one of the two is paid.`,
            }
          : {}),
      },
      "isError" in result
    );
  }

  private async runTool(
    name: string,
    args: Record<string, unknown>
  ): Promise<ReturnType<typeof toolText>> {
    try {
      switch (name) {
        case "nano_wallet_info": {
          const bal = await this.balanceInfo();
          return toolText({
            address: this.signer.address,
            ...bal,
            policy: this.policy.getStatus(),
          });
        }

        case "nano_receive_pending": {
          if (this.policy.dryRun) {
            return toolText({ dryRun: true, received: [] });
          }
          const res = await this.signer.receivePending();
          return toolText({ ...res, ...(await this.balanceInfo()) });
        }

        case "nano_send":
          // One after the other, so that a repeated call always sees how the first one ended.
          return await (this.sendQueue = this.sendQueue
            .catch(() => {})
            .then(() => this.handleSend(args))) as ReturnType<typeof toolText>;

        case "nano_fetch_402": {
          const url = typeof args.url === "string" ? args.url.trim() : "";
          const method =
            typeof args.method === "string" ? args.method.toUpperCase() : "GET";
          if (!["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"].includes(method)) {
            throw new Error(`Unsupported HTTP method: ${method}`);
          }
          const headers = new Headers();
          if (args.headers && typeof args.headers === "object" && !Array.isArray(args.headers)) {
            for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) {
              if (FORBIDDEN_HEADERS.has(k.trim().toLowerCase())) {
                throw new Error(`Request header "${k}" cannot be set`);
              }
              if (typeof v === "string") headers.set(k, v);
            }
          }
          const body = typeof args.body === "string" ? args.body : undefined;
          const result = await this.executePaidFetch(
            url,
            { method, headers, ...(body !== undefined ? { body } : {}) },
            "nano_fetch_402"
          );
          return toolText({
            ...paidSummary(result),
            body: result.text.slice(0, 16_384),
            ...(result.truncated || result.text.length > 16_384 ? { truncated: true } : {}),
          });
        }

        case "nano_call_paid_mcp": {
          const mcpUrl = typeof args.mcpUrl === "string" ? args.mcpUrl.trim() : "";
          const toolName = typeof args.toolName === "string" ? args.toolName.trim() : "";
          if (!toolName) throw new Error("toolName is required");
          const toolArgs =
            args.arguments && typeof args.arguments === "object" && !Array.isArray(args.arguments)
              ? (args.arguments as Record<string, unknown>)
              : {};
          const rpcPayload = JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "tools/call",
            params: { name: toolName, arguments: toolArgs },
          });
          const result = await this.executePaidFetch(
            mcpUrl,
            {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Accept: "application/json, text/event-stream",
              },
              body: rpcPayload,
            },
            // Separate from other tools at the same URL: a payment is only good for its own tool.
            `nano_call_paid_mcp:${toolName}`,
            () => {
              const reader = new SseReplyReader(1);
              return (chunk) => reader.push(chunk) !== null;
            }
          );
          let parsed: unknown = result.text;
          try {
            parsed = JSON.parse(result.text);
          } catch {
            // An event stream, or plain text that is passed on as it is.
            const reader = new SseReplyReader(1);
            const bytes = Buffer.from(result.text);
            parsed = reader.push(bytes) ?? reader.push(null) ?? result.text;
          }
          return toolText({
            ...paidSummary(result),
            mcpResponse: parsed,
            ...(result.truncated ? { truncated: true } : {}),
          });
        }

        case "nano_policy_status":
          return toolText(this.policy.getStatus());

        default:
          return toolText({ error: `Unknown tool: ${name}` }, true);
      }
    } catch (err) {
      if (err instanceof DryRunStop) {
        return toolText({
          dryRun: true,
          status: 402,
          ...(name === "nano_call_paid_mcp" ? { toolName: args.toolName } : {}),
          wouldPayXno: rawToXno(err.amountRaw),
          payTo: err.payTo,
        });
      }
      return toolText(
        {
          error: err instanceof Error ? err.message : "Tool execution failed",
          ...paymentErrorDetails(err),
        },
        true
      );
    }
  }

  /** The address stays visible when no trustworthy balance can be had. */
  private async balanceInfo(): Promise<Record<string, unknown>> {
    try {
      const bal = await this.signer.getBalance();
      return {
        balanceRaw: bal.balanceRaw,
        balanceXno: rawToXno(bal.balanceRaw),
        receivableRaw: bal.receivableRaw,
        receivableXno: rawToXno(bal.receivableRaw),
      };
    } catch (err) {
      return { balanceError: err instanceof Error ? err.message : String(err) };
    }
  }

  public async handleJsonRpc(raw: unknown): Promise<JsonRpcResponse | null> {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid JSON-RPC request" },
      };
    }
    const req = raw as Partial<JsonRpcRequest>;
    const id =
      typeof req.id === "string" || typeof req.id === "number" || req.id === null
        ? req.id
        : null;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    if (req.method.startsWith("notifications/")) {
      return null;
    }

    switch (req.method) {
      case "initialize":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2025-03-26",
            capabilities: { tools: {} },
            serverInfo: {
              name: "nano402-agent-wallet",
              version: "0.1.0",
            },
          },
        };
      case "ping":
        return { jsonrpc: "2.0", id, result: {} };
      case "tools/list":
        return { jsonrpc: "2.0", id, result: { tools: TOOL_DEFINITIONS } };
      case "tools/call": {
        const params =
          req.params && typeof req.params === "object"
            ? (req.params as { name?: unknown; arguments?: unknown })
            : {};
        if (typeof params.name !== "string" || !params.name) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "params.name is required" },
          };
        }
        const args =
          params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
            ? (params.arguments as Record<string, unknown>)
            : {};
        const result = await this.handleToolCall(params.name, args);
        return { jsonrpc: "2.0", id, result };
      }
      default:
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${req.method}` },
        };
    }
  }

  public startStdio(): void {
    let buf = Buffer.alloc(0);
    let discarding = false;

    const processLine = (lineBuf: Buffer) => {
      const trimmed = lineBuf.toString("utf8").trim();
      if (!trimmed) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        process.stdout.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          })}\n`
        );
        return;
      }
      void this.handleJsonRpc(parsed)
        .then((res) => {
          if (res !== null) {
            process.stdout.write(`${JSON.stringify(res)}\n`);
          }
        })
        .catch((err) => {
          process.stderr.write(
            `[nano402-mcp] Unexpected error: ${err instanceof Error ? err.message : String(err)}\n`
          );
        });
    };

    const rejectOversized = () => {
      process.stdout.write(
        `${JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: "Request line too large" },
        })}\n`
      );
    };

    process.stdin.on("data", (chunk: Buffer | string) => {
      const data = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      let start = 0;
      while (start < data.length) {
        const nlIdx = data.indexOf(0x0a, start);
        if (nlIdx === -1) {
          if (!discarding) {
            const rest = data.subarray(start);
            if (buf.length + rest.length > MAX_STDIN_LINE_BYTES) {
              buf = Buffer.alloc(0);
              discarding = true;
              rejectOversized();
            } else {
              buf = buf.length === 0 ? Buffer.from(rest) : Buffer.concat([buf, rest]);
            }
          }
          return;
        }
        if (discarding) {
          discarding = false;
          buf = Buffer.alloc(0);
          start = nlIdx + 1;
          continue;
        }
        const slice = data.subarray(start, nlIdx);
        start = nlIdx + 1;
        const lineBuf = buf.length === 0 ? slice : Buffer.concat([buf, slice]);
        buf = Buffer.alloc(0);
        if (lineBuf.length > MAX_STDIN_LINE_BYTES) {
          rejectOversized();
          continue;
        }
        processLine(lineBuf);
      }
    });

    process.stdin.on("end", () => {
      if (!discarding && buf.length > 0) {
        const finalBuf = buf;
        buf = Buffer.alloc(0);
        processLine(finalBuf);
      }
    });
  }
}
