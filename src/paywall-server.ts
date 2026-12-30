import { randomBytes, randomUUID } from "node:crypto";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import type {
  JsonRpcId,
  JsonRpcRequest,
  McpPaywallOptions,
  McpToolDefinition,
} from "./mcp-types";
import {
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
  parseBearerToken,
  signSessionToken,
  verifySessionToken,
} from "./nano402/session";
import {
  buildPaymentRequired,
  decodePaymentSignature,
  encodePaymentRequired,
  encodePaymentResponse,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  resolveCandidateBlockHash,
  verifyAndSettleNanoPayment,
  xnoToRaw,
  type NanoNetwork,
} from "./nano402/x402";
import { PersistentLedgerClient } from "./persistent-ledger";
import { UpstreamTimeoutError } from "./upstream";

const MAX_BODY_BYTES = 256 * 1024;
const TOPUP_RESOURCE = "POST session:topup";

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
    publicBaseUrl = parsedPub.toString().replace(/\/+$/, "");
  }
  let advertisedBaseUrl =
    publicBaseUrl ??
    `http://${host.includes(":") && !host.startsWith("[") ? `[${host}]` : host}:${port}`;

  const isLoopbackHost = (h: string): boolean => {
    const lower = h.toLowerCase();
    return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
  };
  const boundToLoopback = isLoopbackHost(host);

  const ledger: LedgerClient =
    options.ledger ?? new PersistentLedgerClient(options.ledgerFile, getNow);
  const rpc: NanoRpcClient | null =
    options.rpcClient ??
    (options.rpcUrl ? new HttpNanoRpcClient(options.rpcUrl) : null);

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
      "Content-Type, Authorization, PAYMENT-SIGNATURE"
    );
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  };

  const handleHttp = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    setSecurityHeaders(res);
    // DNS-rebinding guard when bound to loopback without explicit wildcard CORS.
    if (boundToLoopback && options.corsOrigin !== "*" && typeof req.headers.host === "string") {
      try {
        const reqHostName = new URL(`http://${req.headers.host}`).hostname;
        if (!isLoopbackHost(reqHostName)) {
          sendJson(res, 403, { error: "Invalid Host header (DNS rebinding protection)" });
          return;
        }
      } catch {
        sendJson(res, 403, { error: "Invalid Host header" });
        return;
      }
    }

    applyCors(req, res);
    const method = (req.method ?? "GET").toUpperCase();
    const urlHost = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
    const url = new URL(req.url ?? "/", `http://${urlHost}:${port}`);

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
        ...(wsUrl ? { wsUrl } : {}),
      });
      return;
    }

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
        const verified = await verifySessionToken(bearer, sessionSecret, {
          nowSeconds: now,
        });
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
          nowSeconds: now,
          minAmountRaw: minTopupRaw,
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
        const verified = await verifySessionToken(bearer, sessionSecret, {
          nowSeconds: now,
        });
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
      const candidate = resolveCandidateBlockHash(proof);
      if (candidate && (await ledger.isBlockClaimed(candidate))) {
        sendJson(res, 409, { error: "Block already redeemed", code: "BLOCK_REPLAY" });
        return;
      }

      const verification = await verifyAndSettleNanoPayment(rpc, proof, {
        expectedPayTo: payTo,
        expectedRawAmount: BigInt(intent.a),
        exactAmount: intent.ex,
        requireConfirmed: true,
        minBlockTimestamp: intent.iat,
        nowSeconds: getNow,
      });
      if (!verification.valid || !verification.hash || !verification.amountRaw) {
        if (verification.code === "RPC_ERROR") {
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
        intentExpiresAt: intent.exp,
        nowSeconds: now,
      });
      if (!credit.credited || !credit.balanceRaw) {
        sendJson(res, credit.status, { error: credit.error, code: credit.code });
        return;
      }

      const token = await signSessionToken(sessionId, sessionSecret, {
        ttlSeconds: 86_400,
        nowSeconds: getNow(),
      });
      sendJson(res, 200, {
        sessionId,
        token,
        balanceRaw: credit.balanceRaw,
        balanceXno: rawToXno(credit.balanceRaw),
        transaction: verification.hash,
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
      const verified = await verifySessionToken(bearer, sessionSecret, {
        nowSeconds: getNow(),
      });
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

      // Block unauthenticated notifications/cancelled so strangers cannot abort others' paid tool calls.
      if (message.method === "notifications/cancelled") {
        jsonRpcError(res, 403, reqId, -32001, "Cancellation notifications are not permitted on paid proxy");
        return;
      }

      // Free discovery methods & notifications
      if (message.method !== "tools/call") {
        try {
          const upstreamRes = await options.upstream.send(message);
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
        params && typeof params.name === "string" ? params.name.trim() : "";
      if (!toolName) {
        jsonRpcError(res, 400, reqId, -32602, "params.name must be a non-empty string");
        return;
      }

      // Strip any payment metadata before forwarding to upstream.
      const cleanMessage: JsonRpcRequest = { ...message };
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
        cleanMessage.params = {
          ...params,
          ...(Object.keys(metaCopy).length > 0 ? { _meta: metaCopy } : {}),
        };
        if (Object.keys(metaCopy).length === 0) {
          delete cleanMessage.params._meta;
        }
      }

      const requiredRaw = getPriceRawForTool(toolName);
      if (requiredRaw === 0n) {
        try {
          const upstreamRes = await options.upstream.send(cleanMessage);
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
      let paidOneShotRaw: string | null = null;
      let authenticated = false;

      // 1. Check Bearer session token
      const bearer = parseBearerToken(
        typeof req.headers.authorization === "string" ? req.headers.authorization : null
      );
      if (bearer) {
        const verified = await verifySessionToken(bearer, sessionSecret, {
          nowSeconds: requestReceivedAt,
        });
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
        const decoded = decodePaymentSignature(sigHeader);
        if (!decoded.ok) {
          jsonRpcError(res, 402, reqId, -32002, decoded.error, {
            code: "INVALID_PAYMENT_HEADER",
          });
          return;
        }
        const payment = decoded.value;
        const accepted = payment.accepted;

        if (
          accepted.scheme !== "exact" ||
          accepted.network !== network ||
          accepted.asset !== "XNO" ||
          !isValidNanoAddress(accepted.payTo) ||
          normalizeNanoAddress(accepted.payTo) !== payTo
        ) {
          jsonRpcError(res, 402, reqId, -32002, "Payment requirements mismatch", {
            code: "INVALID_REQUIREMENTS",
          });
          return;
        }

        if (BigInt(accepted.amount) < requiredRaw) {
          jsonRpcError(
            res,
            402,
            reqId,
            -32002,
            "Accepted amount is below required tool price",
            { code: "INSUFFICIENT_AMOUNT" }
          );
          return;
        }

        const chalToken =
          typeof payment.payload.challengeId === "string"
            ? payment.payload.challengeId.trim()
            : typeof accepted.extra?.challengeId === "string"
              ? accepted.extra.challengeId.trim()
              : "";
        if (!chalToken) {
          jsonRpcError(res, 402, reqId, -32002, "Payment challengeId is required", {
            code: "CHALLENGE_REQUIRED",
          });
          return;
        }

        const verifiedChal = await verifyChallengeToken(chalToken, sessionSecret, {
          resource: resourceKey,
          payTo,
          network,
          nowSeconds: requestReceivedAt,
          minAmountRaw: requiredRaw,
        });
        if (!verifiedChal.valid) {
          jsonRpcError(res, verifiedChal.status, reqId, -32002, verifiedChal.error, {
            code: verifiedChal.code,
          });
          return;
        }
        if (BigInt(accepted.amount) !== BigInt(verifiedChal.payload.a)) {
          jsonRpcError(res, 402, reqId, -32002, "Amount does not match challenge", {
            code: "CHALLENGE_MISMATCH",
          });
          return;
        }

        const candidateHash = resolveCandidateBlockHash(payment.payload);
        if (candidateHash && (await ledger.isBlockClaimed(candidateHash))) {
          jsonRpcError(res, 409, reqId, -32002, "Block already redeemed", {
            code: "BLOCK_REPLAY",
          });
          return;
        }

        if (!rpc) {
          jsonRpcError(res, 500, reqId, -32603, "Gateway missing rpcUrl configuration");
          return;
        }

        const verification = await verifyAndSettleNanoPayment(rpc, payment.payload, {
          expectedPayTo: payTo,
          expectedRawAmount: BigInt(verifiedChal.payload.a),
          exactAmount: verifiedChal.payload.ex,
          requireConfirmed: true,
          minBlockTimestamp: verifiedChal.payload.iat,
          nowSeconds: getNow,
        });

        if (!verification.valid || !verification.hash) {
          if (verification.code === "RPC_ERROR") {
            jsonRpcError(
              res,
              503,
              reqId,
              -32603,
              verification.error ?? "Nano RPC unavailable",
              { code: verification.code },
              { "Retry-After": "5" }
            );
            return;
          }
          jsonRpcError(
            res,
            402,
            reqId,
            -32002,
            verification.error ?? "Payment verification failed",
            { code: verification.code }
          );
          return;
        }

        const redeem = await ledger.redeem({
          hash: verification.hash,
          challengeId: verifiedChal.payload.cid,
          requireChallenge: true,
          statelessChallenge: true,
          challengeExpiresAt: verifiedChal.payload.exp,
          resource: resourceKey,
          payTo,
          amountRaw: verification.amountRaw ?? verifiedChal.payload.a,
          network,
          payer: verification.payer,
          nowSeconds: requestReceivedAt,
        });
        if (!redeem.redeemed) {
          jsonRpcError(
            res,
            redeem.status,
            reqId,
            -32002,
            redeem.error ?? "Payment redemption failed",
            { code: redeem.code }
          );
          return;
        }

        extraHeaders["PAYMENT-RESPONSE"] = encodePaymentResponse({
          success: true,
          transaction: verification.hash,
          network,
          payer: verification.payer,
        });
        paidOneShotRaw = verification.amountRaw ?? verifiedChal.payload.a;
        authenticated = true;
      }

      // 3. Unpaid — issue fresh stateless HMAC x402 v2 challenge
      if (!authenticated) {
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

      // 4. Paid — execute upstream tool (auto-refund on definite non-timeout failure, NEVER on timeout!)
      try {
        const upstreamRes = await options.upstream.send(cleanMessage);
        sendJson(
          res,
          200,
          upstreamRes ?? { jsonrpc: "2.0", id: reqId, result: {} },
          extraHeaders
        );
      } catch (err) {
        delete extraHeaders["PAYMENT-RESPONSE"];
        const isTimeout = err instanceof UpstreamTimeoutError;
        let refunded = false;
        let refundToken: string | undefined;
        let balanceRaw: string | undefined;

        if (!isTimeout && paidSession) {
          try {
            const refund = await ledger.credit(
              paidSession.sessionId,
              paidSession.amountRaw
            );
            extraHeaders["X-Nano402-Balance-Raw"] = refund.balanceRaw;
            balanceRaw = refund.balanceRaw;
            refunded = true;
          } catch {
            refunded = false;
          }
        } else if (!isTimeout && paidOneShotRaw) {
          // Refund one-shot payment as a reusable prepaid session token so payers never lose XNO.
          try {
            const refundSid = randomUUID();
            const credit = await ledger.credit(refundSid, paidOneShotRaw);
            refundToken = await signSessionToken(refundSid, sessionSecret, {
              ttlSeconds: 86_400,
              nowSeconds: getNow(),
            });
            extraHeaders["X-Nano402-Balance-Raw"] = credit.balanceRaw;
            extraHeaders["X-Nano402-Session"] = refundToken;
            balanceRaw = credit.balanceRaw;
            refunded = true;
          } catch {
            refunded = false;
          }
        }

        jsonRpcError(
          res,
          isTimeout ? 504 : 502,
          reqId,
          -32603,
          err instanceof Error ? err.message : "Upstream MCP error",
          {
            refunded,
            ...(isTimeout ? { reason: "timeout_outcome_unknown" } : {}),
            ...(refundToken ? { refundToken, balanceRaw } : {}),
          },
          extraHeaders
        );
      }
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  };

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
  advertisedBaseUrl = publicBaseUrl ?? url;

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
      }
    },
  };
}
