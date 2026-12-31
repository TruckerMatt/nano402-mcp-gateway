import { randomBytes, randomUUID } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type {
  JsonRpcId,
  JsonRpcRequest,
  JsonRpcResponse,
  McpPaywallOptions,
  McpToolDefinition,
} from "./mcp-types";
import {
  assertUniqueInvoiceMode,
  generateUniqueInvoiceAmount,
  signChallengeToken,
  verifyChallengeToken,
} from "./nano402/challenge";
import type { LedgerClient } from "./nano402/ledger-do";
import {
  HttpNanoRpcClient,
  type NanoRpcClient,
  type NanoSignedStateBlock,
} from "./nano402/rpc";
import {
  isPlaceholderSecret,
  parseBearerToken,
  signSessionToken,
  verifySessionToken,
  type VerifySessionTokenResult,
} from "./nano402/session";
import {
  DEFAULT_LATE_PROOF_GRACE_SECONDS,
  redeemedBlockTtlSeconds,
  settlePaymentHeader,
  verifyProofForChallenge,
} from "./nano402/settlement";
import {
  buildPaymentRequired,
  encodePaymentRequired,
  encodePaymentResponse,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  resolveCandidateBlockHash,
  xnoToRaw,
  type NanoNetwork,
} from "./nano402/x402";
import { PersistentLedgerClient } from "./persistent-ledger";
import { UpstreamOutcomeUnknownError, UpstreamTimeoutError } from "./upstream";

const MAX_BODY_BYTES = 256 * 1024;
const TOPUP_RESOURCE = "POST session:topup";
const SESSION_TTL_SECONDS = 86_400;
const DEFAULT_RENEWAL_GRACE_SECONDS = 30 * 86_400;
const MAX_BLOCK_AGE_SECONDS = 600;
const DEFAULT_RATE_LIMIT_PER_MINUTE = 120;
const INITIALIZE_RETRY_MS = 60_000;

/**
 * Methods that anyone may use for free. Everything else is refused: all callers share one
 * connection to the server, so its state must not be theirs to change.
 */
const FREE_METHODS = new Set([
  "ping",
  "tools/list",
  "resources/list",
  "resources/templates/list",
  "resources/read",
  "prompts/list",
  "prompts/get",
  "completion/complete",
]);

const PROTOCOL_VERSIONS = new Set(["2024-11-05", "2025-03-26", "2025-06-18"]);

/** JSON-RPC errors that say the call was refused before it ran (bad request, tool or arguments). */
const NOT_EXECUTED_RPC_CODES = new Set([-32700, -32600, -32601, -32602]);

export const PLACEHOLDER_SECRET_ERROR =
  "The session secret is an example value or too short; set NANO402_SESSION_SECRET to a random secret, for example from: openssl rand -hex 32";

function isLoopbackHost(h: string): boolean {
  const lower = h.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}

/** Counts requests per client address in windows of one minute. */
class RateLimiter {
  private windowStart = Date.now();
  private readonly counts = new Map<string, number>();

  constructor(private readonly limit: number) {}

  take(client: string): boolean {
    if (this.limit <= 0) return true;
    if (Date.now() - this.windowStart >= 60_000) {
      this.windowStart = Date.now();
      this.counts.clear();
    }
    const used = this.counts.get(client) ?? 0;
    if (used >= this.limit) return false;
    this.counts.set(client, used + 1);
    return true;
  }

  giveBack(client: string): void {
    const used = this.counts.get(client);
    if (used) this.counts.set(client, used - 1);
  }

  retryAfterSeconds(): number {
    return Math.max(1, Math.ceil((this.windowStart + 60_000 - Date.now()) / 1000));
  }
}

export interface McpPaywallInstance {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly mcpUrl: string;
  readonly payTo: string;
  readonly network: NanoNetwork;
  readonly ledger: LedgerClient;
  close(): Promise<void>;
}

function readJsonBody(
  req: IncomingMessage,
  maxBytes = MAX_BODY_BYTES
): Promise<{ ok: true; data: unknown; raw: string } | { ok: false; status: number; error: string }> {
  return new Promise((resolve) => {
    const contentLen = Number(req.headers["content-length"] ?? "0");
    if (Number.isFinite(contentLen) && contentLen > maxBytes) {
      resolve({ ok: false, status: 413, error: "Payload too large" });
      return;
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        resolve({ ok: false, status: 413, error: "Payload too large" });
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      const raw = Buffer.concat(chunks).toString("utf8");
      if (raw.trim().length === 0) {
        resolve({ ok: true, data: {}, raw });
        return;
      }
      try {
        resolve({ ok: true, data: JSON.parse(raw), raw });
      } catch {
        resolve({ ok: false, status: 400, error: "Invalid JSON body" });
      }
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      resolve({ ok: false, status: 400, error: "Request stream error" });
    });
  });
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>
): void {
  setSecurityHeaders(res);
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
  }
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function jsonRpcError(
  res: ServerResponse,
  httpStatus: number,
  id: JsonRpcId,
  code: number,
  message: string,
  data?: unknown,
  extraHeaders?: Record<string, string>
): void {
  sendJson(
    res,
    httpStatus,
    {
      jsonrpc: "2.0",
      id,
      error: {
        code,
        message,
        ...(data !== undefined ? { data } : {}),
      },
    },
    extraHeaders
  );
}

/** Problems on our side or of timing: the same proof can still be accepted a little later. */
function isTemporary(code: string | undefined): boolean {
  return code === "RPC_ERROR" || code === "NOT_CONFIRMED" || code === "TIMESTAMP_MISSING";
}

export async function createMcpPaywallServer(
  options: McpPaywallOptions
): Promise<McpPaywallInstance> {
  if (!isValidNanoAddress(options.payTo)) {
    throw new Error(`Invalid payTo Nano address: ${options.payTo}`);
  }
  const payTo = normalizeNanoAddress(options.payTo);
  const defaultPriceRaw = xnoToRaw(options.defaultPriceXno);
  if (defaultPriceRaw <= 0n) {
    throw new Error("defaultPriceXno must be greater than zero");
  }

  const toolPricesRaw = new Map<string, bigint>();
  const toolPricesXno: Record<string, string> = {};
  for (const [tool, priceStr] of Object.entries(options.toolPrices ?? {})) {
    const raw = xnoToRaw(priceStr);
    if (raw < 0n) throw new Error(`Invalid tool price for "${tool}": ${priceStr}`);
    toolPricesRaw.set(tool, raw);
    toolPricesXno[tool] = priceStr;
  }

  const freeTools = new Set(options.freeTools ?? []);
  const network: NanoNetwork = options.network ?? "nano:mainnet";
  const invoiceMode = options.invoiceMode ?? "raw";
  assertUniqueInvoiceMode(invoiceMode);
  const warn = options.onWarning ?? ((text: string) => console.error(`[nano402-mcp] ${text}`));
  const maxTimeoutSeconds = options.maxTimeoutSeconds ?? 120;
  const minTopupXno = options.minTopupXno ?? options.defaultPriceXno;
  const minTopupRaw = xnoToRaw(minTopupXno);
  const sessionSecret =
    options.sessionSecret !== undefined
      ? options.sessionSecret
      : randomBytes(32).toString("hex");
  if (!sessionSecret || sessionSecret.trim().length === 0) {
    throw new Error("sessionSecret must be a non-empty string");
  }
  if (isPlaceholderSecret(sessionSecret)) throw new Error(PLACEHOLDER_SECRET_ERROR);
  const renewalGraceSeconds = Math.max(
    0,
    options.renewalGraceSeconds ?? DEFAULT_RENEWAL_GRACE_SECONDS
  );
  const getNow = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 4020;
  const wsUrl = options.wsUrl;
  let publicBaseUrl: string | undefined;
  if (options.publicUrl !== undefined) {
    const parsedPub = new URL(options.publicUrl);
    if (parsedPub.protocol !== "http:" && parsedPub.protocol !== "https:") {
      throw new Error("publicUrl must use http:// or https://");
    }
    // The address of the MCP endpoint itself is fine too.
    publicBaseUrl = `${parsedPub.origin}${parsedPub.pathname}`.replace(/(?:\/mcp)?\/*$/, "");
  }
  /** Invoices are only good for the gateway that issued them, even if two share a secret. */
  const audience = options.audience || publicBaseUrl?.toLowerCase();
  const publicHost = publicBaseUrl ? new URL(publicBaseUrl) : null;
  const boundToLoopback = isLoopbackHost(host);

  /** Parses a Host header; null when it is malformed. */
  const parseHostHeader = (value: string, protocol = "http:"): URL | null => {
    if (!/^[A-Za-z0-9.\-_:[\]]+$/.test(value)) return null;
    try {
      return new URL(`${protocol}//${value}`);
    } catch {
      return null;
    }
  };

  const isPublicHost = (value: string): boolean =>
    publicHost !== null &&
    // Same protocol on both sides, so that a default port may be present or left out.
    parseHostHeader(value, publicHost.protocol)?.host === publicHost.host;

  const limiter = new RateLimiter(options.rateLimitPerMinute ?? DEFAULT_RATE_LIMIT_PER_MINUTE);
  const clientAddress = (req: IncomingMessage): string => {
    const forwarded = req.headers["x-forwarded-for"];
    if (options.trustProxy && forwarded !== undefined) {
      // Only the last entry was written by our own proxy; the others are up to the client.
      const last = String(forwarded).split(",").pop()!.trim();
      if (last) return last;
    }
    return req.socket.remoteAddress ?? "unknown";
  };

  const ownLedger = options.ledger
    ? null
    : new PersistentLedgerClient(options.ledgerFile, getNow);
  const ledger: LedgerClient = options.ledger ?? ownLedger!;
  const rpc: NanoRpcClient | null =
    options.rpcClient ??
    (options.rpcUrl
      ? new HttpNanoRpcClient(options.rpcUrl, { minAgreement: options.minAgreement })
      : null);

  // All clients share one connection to the server, so it is initialized once, by us. That also
  // lets clients call a tool without any handshake, as nano_call_paid_mcp does.
  let initialized: Promise<JsonRpcResponse> | null = null;
  let lastInitializeFailure = Number.NEGATIVE_INFINITY;
  const initializeUpstream = (): Promise<JsonRpcResponse> => {
    initialized ??= (async () => {
      const reply = await options.upstream.send({
        jsonrpc: "2.0",
        id: 0,
        method: "initialize",
        params: {
          protocolVersion: "2025-06-18",
          capabilities: {},
          clientInfo: { name: "nano402-mcp-gateway", version: "0.1.0" },
        },
      });
      if (!reply?.result) {
        throw new Error(reply?.error?.message ?? "Upstream MCP did not answer initialize");
      }
      await options.upstream.send({ jsonrpc: "2.0", method: "notifications/initialized" });
      return reply;
    })().catch((err) => {
      initialized = null;
      lastInitializeFailure = Date.now();
      throw err;
    });
    return initialized;
  };

  /** Some simple servers have no handshake, so a failure here does not stop the request. */
  const sendUpstream = async (message: JsonRpcRequest): Promise<JsonRpcResponse | null> => {
    if (initialized || Date.now() - lastInitializeFailure >= INITIALIZE_RETRY_MS) {
      await initializeUpstream().catch(() => {});
    }
    return options.upstream.send(message);
  };

  const checkSessionToken = async (
    token: string,
    nowSeconds: number,
    expiredGraceSeconds?: number
  ): Promise<VerifySessionTokenResult> => {
    const verified = await verifySessionToken(token, sessionSecret, {
      nowSeconds,
      expiredGraceSeconds,
    });
    if (verified.valid && (await ledger.isSessionRevoked?.(verified.payload.sid))) {
      return { valid: false, error: "Session revoked" };
    }
    return verified;
  };

  const getPriceRawForTool = (name: string): bigint => {
    if (freeTools.has(name)) return 0n;
    return toolPricesRaw.get(name) ?? defaultPriceRaw;
  };

  const applyCors = (req: IncomingMessage, res: ServerResponse): void => {
    const origin = req.headers.origin;
    res.setHeader("Vary", "Origin");
    if (options.corsOrigin) {
      res.setHeader("Access-Control-Allow-Origin", options.corsOrigin);
    } else if (typeof origin === "string") {
      try {
        const parsed = new URL(origin);
        if (
          (parsed.protocol === "http:" || parsed.protocol === "https:") &&
          (parsed.hostname === "localhost" ||
            parsed.hostname === "127.0.0.1" ||
            parsed.hostname === "[::1]")
        ) {
          res.setHeader("Access-Control-Allow-Origin", origin);
        }
      } catch {
        // Ignore invalid Origin
      }
    }
    res.setHeader(
      "Access-Control-Expose-Headers",
      "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Nano402-Balance-Raw, Retry-After"
    );
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type, Authorization, PAYMENT-SIGNATURE, Mcp-Session-Id, MCP-Protocol-Version"
    );
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  };

  const handleHttp = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    setSecurityHeaders(res);
    // DNS-rebinding guard when bound to loopback without explicit wildcard CORS.
    const hostHeader = req.headers.host;
    const requestHost = typeof hostHeader === "string" ? parseHostHeader(hostHeader) : null;
    if (boundToLoopback && options.corsOrigin !== "*" && typeof hostHeader === "string") {
      if (!requestHost || !(isLoopbackHost(requestHost.hostname) || isPublicHost(hostHeader))) {
        sendJson(res, 403, {
          error:
            "Invalid Host header (DNS rebinding protection). Behind a reverse proxy, set --public-url.",
        });
        return;
      }
    }

    applyCors(req, res);
    const method = (req.method ?? "GET").toUpperCase();
    const urlHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    const url = new URL(req.url ?? "/", `http://${urlHost}:${port}`);
    // Clients only pay when the advertised address is the one they called.
    const advertisedBaseUrl = publicBaseUrl ?? requestHost?.origin ?? ownUrl;
    const client = clientAddress(req);
    /** Applies the limit for requests that nobody has paid for (yet). */
    const withinRateLimit = (id?: JsonRpcId): boolean => {
      if (limiter.take(client)) return true;
      const headers = { "Retry-After": String(limiter.retryAfterSeconds()) };
      if (id === undefined) sendJson(res, 429, { error: "Too many requests" }, headers);
      else jsonRpcError(res, 429, id, -32000, "Too many requests", undefined, headers);
      return false;
    };

    if (method === "OPTIONS") {
      res.setHeader("Cache-Control", "no-store");
      res.writeHead(204);
      res.end();
      return;
    }

    if (method === "GET" && url.pathname === "/health") {
      sendJson(res, 200, {
        ok: true,
        service: "nano402-mcp-gateway",
        network,
        payTo,
        defaultPriceXno: options.defaultPriceXno,
        freeTools: Array.from(freeTools),
        toolPrices: toolPricesXno,
      });
      return;
    }

    // -----------------------------------------------------------------------
    // 2-Step Prepaid Session Endpoints
    // -----------------------------------------------------------------------
    if (method === "GET" && url.pathname === "/sessions/topup") {
      sendJson(res, 200, {
        payTo,
        network,
        asset: "XNO",
        minTopupXno,
        minTopupRaw: minTopupRaw.toString(),
        requireTopupIntent: true,
        intentUrl: "/sessions/topup/intent",
        renewUrl: "/sessions/renew",
        renewalGraceSeconds,
        ...(wsUrl ? { wsUrl } : {}),
      });
      return;
    }

    if (url.pathname.startsWith("/sessions/") && !withinRateLimit()) return;

    if (method === "POST" && url.pathname === "/sessions/topup/intent") {
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as { amountXno?: unknown })
          : {};
      let requestedRaw = minTopupRaw;
      if (body.amountXno !== undefined) {
        if (typeof body.amountXno !== "string") {
          sendJson(res, 400, { error: "amountXno must be a decimal string" });
          return;
        }
        try {
          requestedRaw = xnoToRaw(body.amountXno);
        } catch (err) {
          sendJson(res, 400, {
            error: err instanceof Error ? err.message : "Invalid amountXno",
          });
          return;
        }
        if (requestedRaw < minTopupRaw) {
          sendJson(res, 400, {
            error: `amountXno must be at least ${minTopupXno} XNO`,
          });
          return;
        }
      }
      const now = getNow();
      let boundSessionId: string | undefined;
      const bearer = parseBearerToken(
        typeof req.headers.authorization === "string" ? req.headers.authorization : null
      );
      if (bearer) {
        const verified = await checkSessionToken(bearer, now);
        if (!verified.valid) {
          sendJson(res, 401, { error: verified.error, code: "INVALID_SESSION_TOKEN" });
          return;
        }
        boundSessionId = verified.payload.sid;
      }

      const invoiceAmount = generateUniqueInvoiceAmount(requestedRaw, invoiceMode);
      const expiresAt = now + 300;
      const intentToken = await signChallengeToken(
        {
          cid: randomUUID(),
          r: TOPUP_RESOURCE,
          p: payTo,
          a: invoiceAmount.toString(),
          n: network,
          iat: now,
          exp: expiresAt,
          ex: true,
          ...(audience ? { aud: audience } : {}),
          ...(boundSessionId ? { sid: boundSessionId } : {}),
        },
        sessionSecret
      );
      sendJson(res, 200, {
        intentToken,
        payTo,
        network,
        asset: "XNO",
        amountRaw: invoiceAmount.toString(),
        amountXno: rawToXno(invoiceAmount),
        exactAmount: true,
        expiresAt,
        nanoUri: `nano:${encodeURIComponent(payTo)}?amount=${encodeURIComponent(invoiceAmount.toString())}`,
        ...(boundSessionId ? { sessionId: boundSessionId } : {}),
        ...(wsUrl ? { wsUrl } : {}),
      });
      return;
    }

    if (method === "POST" && url.pathname === "/sessions/topup") {
      if (!rpc) {
        sendJson(res, 500, { error: "Server missing rpcUrl configuration" });
        return;
      }
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        sendJson(res, parsed.status, { error: parsed.error });
        return;
      }
      const body =
        parsed.data && typeof parsed.data === "object" && !Array.isArray(parsed.data)
          ? (parsed.data as { block?: unknown; hash?: unknown; intentToken?: unknown })
          : null;
      if (!body || (body.block === undefined && typeof body.hash !== "string")) {
        sendJson(res, 400, { error: "Request must include a signed block or hash" });
        return;
      }
      if (typeof body.intentToken !== "string" || body.intentToken.trim().length === 0) {
        sendJson(res, 400, { error: "intentToken is required", code: "INTENT_REQUIRED" });
        return;
      }
      const now = getNow();
      const verifiedIntent = await verifyChallengeToken(
        body.intentToken.trim(),
        sessionSecret,
        {
          resource: TOPUP_RESOURCE,
          payTo,
          network,
          audience,
          nowSeconds: now,
          minAmountRaw: minTopupRaw,
          graceSeconds: DEFAULT_LATE_PROOF_GRACE_SECONDS,
        }
      );
      if (!verifiedIntent.valid) {
        sendJson(res, verifiedIntent.status, {
          error: verifiedIntent.error,
          code: verifiedIntent.code,
        });
        return;
      }
      const intent = verifiedIntent.payload;
      let sessionId: string;
      const bearer = parseBearerToken(
        typeof req.headers.authorization === "string" ? req.headers.authorization : null
      );
      if (bearer) {
        const verified = await checkSessionToken(bearer, now);
        if (!verified.valid) {
          sendJson(res, 401, { error: verified.error, code: "INVALID_SESSION_TOKEN" });
          return;
        }
        if (intent.sid && intent.sid !== verified.payload.sid) {
          sendJson(res, 401, { error: "Intent belongs to another session" });
          return;
        }
        sessionId = verified.payload.sid;
      } else if (intent.sid) {
        sendJson(res, 401, { error: "Matching Bearer token required" });
        return;
      } else {
        sessionId = `sess_${randomUUID()}`;
      }

      const proof = {
        block: body.block as NanoSignedStateBlock | undefined,
        hash: typeof body.hash === "string" ? body.hash.trim() : undefined,
      };
      const topupReply = async (credited: {
        sessionId: string;
        balanceRaw: string;
        transaction: string;
      }) => {
        const issuedAt = getNow();
        sendJson(res, 200, {
          sessionId: credited.sessionId,
          token: await signSessionToken(credited.sessionId, sessionSecret, {
            ttlSeconds: SESSION_TTL_SECONDS,
            nowSeconds: issuedAt,
          }),
          expiresAt: issuedAt + SESSION_TTL_SECONDS,
          balanceRaw: credited.balanceRaw,
          balanceXno: rawToXno(credited.balanceRaw),
          transaction: credited.transaction,
        });
      };
      /** The same payment for the same intent, credited before: answers like the first time. */
      const repliedToRepeat = async (hash: string): Promise<boolean> => {
        const earlier = await ledger.findTopup?.({ hash, challengeId: intent.cid });
        if (
          !earlier?.found ||
          !earlier.sessionId ||
          (intent.sid && intent.sid !== earlier.sessionId) ||
          (await ledger.isSessionRevoked?.(earlier.sessionId))
        ) {
          return false;
        }
        await topupReply({
          sessionId: earlier.sessionId,
          balanceRaw: earlier.balanceRaw ?? "0",
          transaction: hash,
        });
        return true;
      };
      const candidate = resolveCandidateBlockHash(proof);
      if (candidate && (await ledger.isBlockClaimed(candidate))) {
        if (await repliedToRepeat(candidate)) return;
        sendJson(res, 409, { error: "Block already redeemed", code: "BLOCK_REPLAY" });
        return;
      }

      const verification = await verifyProofForChallenge(
        rpc,
        proof,
        {
          expectedPayTo: payTo,
          expectedRawAmount: BigInt(intent.a),
          exactAmount: intent.ex,
          requireConfirmed: true,
          maxBlockAgeSeconds: MAX_BLOCK_AGE_SECONDS,
          strictTimestamp: true,
          nowSeconds: getNow,
        },
        {
          issuedAt: intent.iat,
          expiresAt: intent.exp,
          late: now >= intent.exp,
          graceSeconds: DEFAULT_LATE_PROOF_GRACE_SECONDS,
        }
      );
      if (!verification.valid || !verification.hash || !verification.amountRaw) {
        if (isTemporary(verification.code)) {
          sendJson(
            res,
            503,
            { error: verification.error, code: verification.code },
            { "Retry-After": "5" }
          );
          return;
        }
        sendJson(res, 402, { error: verification.error, code: verification.code });
        return;
      }

      const credit = await ledger.creditFromBlock({
        hash: verification.hash,
        sessionId,
        amountRaw: verification.amountRaw,
        payer: verification.payer,
        intentId: intent.cid,
        intentExpiresAt: intent.exp + DEFAULT_LATE_PROOF_GRACE_SECONDS,
        blockTtlSeconds: redeemedBlockTtlSeconds({
          strictTimestamp: true,
          maxBlockAgeSeconds: MAX_BLOCK_AGE_SECONDS,
          lateProofGraceSeconds: DEFAULT_LATE_PROOF_GRACE_SECONDS,
          challengeLifetimeSeconds: intent.exp - intent.iat,
        }),
        nowSeconds: now,
      });
      if (!credit.credited || !credit.balanceRaw) {
        // An identical request that arrived at the same time was faster.
        const repeat = credit.code === "BLOCK_REPLAY" || credit.code === "INTENT_REDEEMED";
        if (repeat && (await repliedToRepeat(verification.hash))) return;
        sendJson(res, credit.status, { error: credit.error, code: credit.code });
        return;
      }

      await topupReply({
        sessionId,
        balanceRaw: credit.balanceRaw,
        transaction: verification.hash,
      });
      return;
    }

    // Exchanges a valid or recently expired token for a fresh one of the same session.
    if (method === "POST" && url.pathname === "/sessions/renew") {
      if (!ledger.isSessionRevoked) {
        sendJson(res, 501, {
          error: "This server's ledger cannot check revoked sessions, so renewal is off",
          code: "RENEWAL_UNSUPPORTED",
        });
        return;
      }
      const bearer = parseBearerToken(req.headers.authorization);
      const now = getNow();
      const verified: VerifySessionTokenResult = bearer
        ? await checkSessionToken(bearer, now, renewalGraceSeconds)
        : { valid: false, error: "Missing Bearer token" };
      if (!verified.valid) {
        sendJson(res, 401, { error: verified.error, code: "INVALID_SESSION_TOKEN" });
        return;
      }
      const { sid } = verified.payload;
      const { balanceRaw } = await ledger.balance(sid);
      sendJson(res, 200, {
        sessionId: sid,
        token: await signSessionToken(sid, sessionSecret, {
          ttlSeconds: SESSION_TTL_SECONDS,
          nowSeconds: now,
        }),
        expiresAt: now + SESSION_TTL_SECONDS,
        balanceRaw,
        balanceXno: rawToXno(balanceRaw),
      });
      return;
    }

    if (method === "GET" && url.pathname === "/sessions/balance") {
      const bearer = parseBearerToken(
        typeof req.headers.authorization === "string" ? req.headers.authorization : null
      );
      if (!bearer) {
        sendJson(res, 401, { error: "Missing Bearer token" });
        return;
      }
      const verified = await checkSessionToken(bearer, getNow());
      if (!verified.valid) {
        sendJson(res, 401, { error: verified.error });
        return;
      }
      const bal = await ledger.balance(verified.payload.sid);
      sendJson(res, 200, {
        sessionId: verified.payload.sid,
        balanceRaw: bal.balanceRaw,
        balanceXno: rawToXno(bal.balanceRaw),
      });
      return;
    }

    // -----------------------------------------------------------------------
    // MCP JSON-RPC 2.0 Paywall Proxy
    // -----------------------------------------------------------------------
    if (method === "POST" && (url.pathname === "/mcp" || url.pathname === "/")) {
      const parsed = await readJsonBody(req);
      if (!parsed.ok) {
        if (parsed.status === 413) res.setHeader("Connection", "close");
        jsonRpcError(res, parsed.status, null, -32700, parsed.error);
        return;
      }
      if (!parsed.data || typeof parsed.data !== "object" || Array.isArray(parsed.data)) {
        jsonRpcError(res, 400, null, -32600, "Invalid JSON-RPC request object");
        return;
      }

      const rpcReq = parsed.data as Partial<JsonRpcRequest>;
      const reqId: JsonRpcId =
        typeof rpcReq.id === "string" || typeof rpcReq.id === "number" || rpcReq.id === null
          ? rpcReq.id
          : null;

      if (rpcReq.jsonrpc !== "2.0" || typeof rpcReq.method !== "string" || rpcReq.method.length === 0) {
        jsonRpcError(res, 400, reqId, -32600, "Invalid JSON-RPC 2.0 request");
        return;
      }

      const message: JsonRpcRequest = {
        jsonrpc: "2.0",
        ...(rpcReq.id !== undefined ? { id: reqId } : {}),
        method: rpcReq.method,
        ...(rpcReq.params && typeof rpcReq.params === "object"
          ? { params: rpcReq.params }
          : {}),
      };

      // We did the handshake with the server ourselves.
      if (message.method === "notifications/initialized") {
        res.writeHead(202);
        res.end();
        return;
      }
      if (message.method === "initialize") {
        if (!withinRateLimit(reqId)) return;
        try {
          const reply = await initializeUpstream();
          const wanted = message.params?.protocolVersion;
          sendJson(res, 200, {
            jsonrpc: "2.0",
            id: reqId,
            result: {
              ...(reply.result as Record<string, unknown>),
              ...(typeof wanted === "string" && PROTOCOL_VERSIONS.has(wanted)
                ? { protocolVersion: wanted }
                : {}),
            },
          });
        } catch (err) {
          jsonRpcError(
            res,
            502,
            reqId,
            -32603,
            err instanceof Error ? err.message : "Upstream MCP error"
          );
        }
        return;
      }

      // Free discovery methods. Anything else, such as notifications/cancelled, could disturb
      // the paid calls of others.
      if (message.method !== "tools/call") {
        if (!FREE_METHODS.has(message.method)) {
          jsonRpcError(
            res,
            403,
            reqId,
            -32601,
            `Method "${message.method.slice(0, 100)}" is not available through this paywall`
          );
          return;
        }
        if (!withinRateLimit(reqId)) return;
        try {
          const upstreamRes = await sendUpstream(message);
          if (upstreamRes === null) {
            res.writeHead(202);
            res.end();
            return;
          }
          // Annotate tools/list with Nano402 pricing metadata.
          if (
            message.method === "tools/list" &&
            upstreamRes.result &&
            typeof upstreamRes.result === "object"
          ) {
            const resultObj = upstreamRes.result as { tools?: unknown };
            if (Array.isArray(resultObj.tools)) {
              const annotated = (resultObj.tools as McpToolDefinition[]).map((t) => {
                const raw = getPriceRawForTool(t.name);
                return {
                  ...t,
                  _meta: {
                    ...(t._meta ?? {}),
                    nano402: {
                      free: raw === 0n,
                      priceXno: raw === 0n ? "0" : rawToXno(raw),
                      priceRaw: raw.toString(),
                      asset: "XNO",
                      network,
                      payTo,
                    },
                  },
                };
              });
              sendJson(res, 200, {
                ...upstreamRes,
                result: { ...resultObj, tools: annotated },
              });
              return;
            }
          }
          sendJson(res, 200, upstreamRes);
        } catch (err) {
          jsonRpcError(
            res,
            502,
            reqId,
            -32603,
            err instanceof Error ? err.message : "Upstream MCP error"
          );
        }
        return;
      }

      // Paid `tools/call` handling — validate BEFORE charging!
      const params = message.params;
      const toolName =
        params && typeof params.name === "string" ? params.name : "";
      // The name that is priced must be exactly the name that is called.
      if (!toolName || toolName !== toolName.trim()) {
        jsonRpcError(
          res,
          400,
          reqId,
          -32602,
          "params.name must be a non-empty string without surrounding spaces"
        );
        return;
      }
      if (reqId === null) {
        jsonRpcError(res, 400, null, -32600, "tools/call needs an id, or its result would be lost");
        return;
      }

      // Strip any payment metadata before forwarding to upstream.
      const cleanMessage: JsonRpcRequest = {
        ...message,
        params: {
          name: toolName,
          ...(params?.arguments !== undefined ? { arguments: params.arguments } : {}),
        },
      };
      let metaPaymentHeader: string | undefined;
      if (
        params &&
        typeof params._meta === "object" &&
        params._meta !== null &&
        !Array.isArray(params._meta)
      ) {
        const metaCopy = { ...(params._meta as Record<string, unknown>) };
        if (typeof metaCopy["nano402/payment"] === "string") {
          metaPaymentHeader = metaCopy["nano402/payment"];
        }
        delete metaCopy["nano402/payment"];
        if (Object.keys(metaCopy).length > 0) cleanMessage.params!._meta = metaCopy;
      }

      const requiredRaw = getPriceRawForTool(toolName);
      if (requiredRaw === 0n) {
        if (!withinRateLimit(reqId)) return;
        try {
          const upstreamRes = await sendUpstream(cleanMessage);
          sendJson(res, 200, upstreamRes ?? { jsonrpc: "2.0", id: reqId, result: {} });
        } catch (err) {
          jsonRpcError(
            res,
            502,
            reqId,
            -32603,
            err instanceof Error ? err.message : "Upstream MCP error"
          );
        }
        return;
      }

      const requestReceivedAt = getNow();
      const resourceKey = `POST /mcp#tool:${toolName}`;
      const extraHeaders: Record<string, string> = {};
      let paidSession: { sessionId: string; amountRaw: string } | null = null;
      let paidOneShot: { hash: string; challengeId?: string } | null = null;
      let authenticated = false;

      // 1. Check Bearer session token
      const bearer = parseBearerToken(
        typeof req.headers.authorization === "string" ? req.headers.authorization : null
      );
      if (bearer) {
        const verified = await checkSessionToken(bearer, requestReceivedAt);
        if (verified.valid) {
          const debit = await ledger.debit(
            verified.payload.sid,
            requiredRaw.toString()
          );
          if (debit.ok) {
            extraHeaders["X-Nano402-Balance-Raw"] = debit.balanceRaw;
            paidSession = {
              sessionId: verified.payload.sid,
              amountRaw: requiredRaw.toString(),
            };
            authenticated = true;
          }
        }
      }

      // 2. Check PAYMENT-SIGNATURE header or params._meta["nano402/payment"]
      const sigHeader =
        !authenticated && typeof req.headers["payment-signature"] === "string"
          ? req.headers["payment-signature"]
          : !authenticated
            ? metaPaymentHeader
            : undefined;

      if (!authenticated && sigHeader) {
        if (!withinRateLimit(reqId)) return;
        const settled = await settlePaymentHeader(sigHeader, {
          ledger,
          rpc,
          resource: resourceKey,
          payTo,
          network,
          audience,
          priceRaw: requiredRaw,
          challengeSecret: sessionSecret,
          requireChallenge: true,
          requireConfirmed: true,
          strictTimestamp: true,
          confirmTimeoutMs: 3000,
          confirmPollIntervalMs: 250,
          maxBlockAgeSeconds: MAX_BLOCK_AGE_SECONDS,
          requestReceivedAt,
          nowSeconds: getNow,
        });
        if (!settled.ok) {
          // A temporary problem must not look like a final refusal, or the payer gives up.
          const temporary = isTemporary(settled.code);
          jsonRpcError(
            res,
            temporary ? 503 : settled.status,
            reqId,
            temporary ? -32603 : -32002,
            settled.error,
            { code: settled.code },
            temporary ? { "Retry-After": String(settled.retryAfterSeconds ?? 5) } : undefined
          );
          return;
        }
        limiter.giveBack(client);

        extraHeaders["PAYMENT-RESPONSE"] = encodePaymentResponse({
          success: true,
          transaction: settled.hash,
          network,
          payer: settled.payer,
        });
        paidOneShot = { hash: settled.hash, challengeId: settled.challengeId };
        authenticated = true;
      }

      // 3. Unpaid — issue fresh stateless HMAC x402 v2 challenge
      if (!authenticated) {
        if (!withinRateLimit(reqId)) return;
        const invoiceAmount = generateUniqueInvoiceAmount(requiredRaw, invoiceMode);
        const expiresAt = requestReceivedAt + maxTimeoutSeconds;
        const challengeId = await signChallengeToken(
          {
            cid: randomUUID(),
            r: resourceKey,
            p: payTo,
            a: invoiceAmount.toString(),
            n: network,
            iat: requestReceivedAt,
            exp: expiresAt,
            ex: true,
            ...(audience ? { aud: audience } : {}),
          },
          sessionSecret
        );
        const paymentRequired = buildPaymentRequired({
          resource: {
            url: `${advertisedBaseUrl}/mcp#tool:${encodeURIComponent(toolName)}`,
            description: `MCP tool call: ${toolName}`,
            mimeType: "application/json",
          },
          payTo,
          amountRaw: invoiceAmount,
          network,
          maxTimeoutSeconds,
          challengeId,
          expiresAt,
          wsUrl,
          exactAmount: true,
          error: "PAYMENT_REQUIRED",
          message: `Payment of ${rawToXno(requiredRaw)} XNO required for tool "${toolName}"`,
        });
        jsonRpcError(
          res,
          402,
          reqId,
          -32002,
          `Payment required: ${rawToXno(requiredRaw)} XNO for tool "${toolName}"`,
          paymentRequired,
          { "PAYMENT-REQUIRED": encodePaymentRequired(paymentRequired) }
        );
        return;
      }

      // 4. Paid — run the tool. When it certainly did not run, the payer gets the payment back:
      // session money returns to the balance, a single payment can be used again with the same
      // proof. When it may have run there is neither a refund nor a second run.
      const releasePayment = async (): Promise<{ refunded: boolean; resumable: boolean }> => {
        try {
          if (paidSession) {
            const { sessionId, amountRaw } = paidSession;
            const operationId = `refund:${randomUUID()}`;
            const credit = () => ledger.credit(sessionId, amountRaw, operationId);
            // Repeating is only safe when the ledger applies an operation id once.
            const refund = await credit().catch((err) => {
              if (ledger.idempotentCredit !== true) throw err;
              return credit();
            });
            extraHeaders["X-Nano402-Balance-Raw"] = refund.balanceRaw;
            return { refunded: true, resumable: false };
          }
          if (paidOneShot?.challengeId) {
            const res = await ledger.markRedemptionFailed?.({
              hash: paidOneShot.hash,
              challengeId: paidOneShot.challengeId,
            });
            return { refunded: false, resumable: res?.marked === true };
          }
        } catch (err) {
          warn(`Could not release a failed payment: ${err instanceof Error ? err.message : err}`);
        }
        return { refunded: false, resumable: false };
      };

      let upstreamRes: JsonRpcResponse | null;
      try {
        upstreamRes = await sendUpstream(cleanMessage);
      } catch (err) {
        const unknown = err instanceof UpstreamOutcomeUnknownError;
        const release = unknown
          ? { refunded: false, resumable: false }
          : await releasePayment();
        jsonRpcError(
          res,
          unknown ? 504 : 502,
          reqId,
          -32603,
          err instanceof Error ? err.message : "Upstream MCP error",
          {
            ...release,
            outcome: unknown ? "unknown" : "not_executed",
            ...(err instanceof UpstreamTimeoutError ? { reason: "timeout_outcome_unknown" } : {}),
          },
          extraHeaders
        );
        return;
      }

      let resumable = false;
      if (upstreamRes?.error && NOT_EXECUTED_RPC_CODES.has(upstreamRes.error.code)) {
        ({ resumable } = await releasePayment());
      }
      sendJson(
        res,
        // Not 200, so that an x402 client keeps its proof for the corrected call.
        resumable ? 502 : 200,
        upstreamRes ?? { jsonrpc: "2.0", id: reqId, result: {} },
        extraHeaders
      );
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  };

  let ownUrl = "";
  const server = http.createServer((req, res) => {
    void handleHttp(req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: "Internal server error" });
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, host, () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const actualPort = (server.address() as AddressInfo).port;
  const displayHost =
    host === "0.0.0.0" ? "127.0.0.1" : host === "::" ? "::1" : host;
  const formattedHost =
    displayHost.includes(":") && !displayHost.startsWith("[")
      ? `[${displayHost}]`
      : displayHost;
  const url = `http://${formattedHost}:${actualPort}`;
  ownUrl = url;

  // A misspelled name in the price list would silently sell the tool at the default price.
  const configuredTools = [...toolPricesRaw.keys(), ...freeTools];
  if (configuredTools.length > 0) {
    void (async () => {
      const listed = new Set<string>();
      let cursor: unknown;
      for (let page = 0; page < 20; page++) {
        const reply = await sendUpstream({
          jsonrpc: "2.0",
          id: `tools-${page}`,
          method: "tools/list",
          ...(typeof cursor === "string" ? { params: { cursor } } : {}),
        });
        const result = reply?.result as { tools?: unknown; nextCursor?: unknown } | undefined;
        if (!Array.isArray(result?.tools)) return;
        for (const tool of result.tools as McpToolDefinition[]) listed.add(tool.name);
        cursor = result.nextCursor;
        if (typeof cursor !== "string") break;
      }
      for (const name of configuredTools) {
        if (!listed.has(name)) {
          warn(`Warning: tool "${name}" has a configured price but the MCP server does not list it.`);
        }
      }
    })().catch(() => {});
  }

  return {
    host,
    port: actualPort,
    url,
    mcpUrl: `${url}/mcp`,
    payTo,
    network,
    ledger,
    close: async () => {
      try {
        await options.upstream.close();
      } finally {
        server.closeIdleConnections?.();
        server.closeAllConnections?.();
        await new Promise<void>((resolve) => server.close(() => resolve()));
        ownLedger?.close();
      }
    },
  };
}
