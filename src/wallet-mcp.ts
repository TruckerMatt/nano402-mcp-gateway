import http from "node:http";
import https from "node:https";
import type { JsonRpcRequest, JsonRpcResponse, McpToolDefinition } from "./mcp-types";
import {
  decodePaymentRequired,
  encodeBase64Json,
  rawToXno,
  xnoToRaw,
  type NanoNetwork,
  type PaymentPayload,
} from "./nano402/x402";
import type { AgentSpendPolicy } from "./policy";
import { AmbiguousBroadcastError, type NanoAgentSigner } from "./signer";

const MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MB
const MAX_STDIN_LINE_BYTES = 256 * 1024; // 256 KB

async function readTextWithByteLimit(res: Response, maxBytes = MAX_RESPONSE_BYTES): Promise<string> {
  const reader = res.body?.getReader();
  if (!reader) return "";
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`HTTP response exceeded ${maxBytes} byte limit`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export interface AgentWalletMcpOptions {
  signer: NanoAgentSigner;
  policy: AgentSpendPolicy;
  network?: NanoNetwork;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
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
      "Send Nano (XNO) to a valid recipient address subject to strict per-call, daily, and recipient allowlist policies.",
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

export class AgentWalletMcpServer {
  private readonly signer: NanoAgentSigner;
  private readonly policy: AgentSpendPolicy;
  private readonly network: NanoNetwork;
  private readonly customFetch: boolean;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly nowSeconds: () => number;

  constructor(options: AgentWalletMcpOptions) {
    this.signer = options.signer;
    this.policy = options.policy;
    this.network = options.network ?? "nano:mainnet";
    this.customFetch = options.fetchImpl !== undefined;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.timeoutMs = options.timeoutMs ?? 20_000;
    this.nowSeconds = options.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  }

  /**
   * Executes an HTTP/HTTPS request pinned to a pre-validated IP address when using
   * the default Node transport (blocks DNS rebinding between validation and connect).
   */
  private pinnedRequest(
    url: URL,
    init: RequestInit,
    pinnedAddress: string,
    pinnedFamily: 4 | 6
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
      const req = transport.request(
        {
          protocol: url.protocol,
          hostname: url.hostname.replace(/^\[|\]$/g, ""),
          port: url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80,
          path: `${url.pathname}${url.search}`,
          method,
          headers: reqHeaders,
          servername: url.protocol === "https:" ? url.hostname : undefined,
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
            if (typeof v === "string") headers.set(k, v);
            else if (Array.isArray(v)) headers.set(k, v.join(", "));
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (c: Buffer) => {
            total += c.length;
            if (total > MAX_RESPONSE_BYTES + 1) {
              req.destroy(new Error(`HTTP response exceeded ${MAX_RESPONSE_BYTES} byte limit`));
              return;
            }
            chunks.push(c);
          });
          res.on("end", () => {
            const status = res.statusCode ?? 500;
            const body = status === 204 || status === 304 ? null : Buffer.concat(chunks);
            resolve(new Response(body, { status, headers }));
          });
          res.on("error", reject);
        }
      );
      const timer = setTimeout(() => {
        req.destroy(new Error(`HTTP request timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);
      req.on("close", () => clearTimeout(timer));
      req.on("error", reject);
      if (bodyStr !== undefined) req.write(bodyStr);
      req.end();
    });
  }

  private async fetchWithTimeout(
    url: URL,
    init: RequestInit,
    pinnedAddress?: string,
    pinnedFamily?: 4 | 6
  ): Promise<Response> {
    if (!this.customFetch && pinnedAddress && pinnedFamily) {
      return this.pinnedRequest(url, init, pinnedAddress, pinnedFamily);
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      return await this.fetchImpl(url.toString(), {
        ...init,
        redirect: "manual", // Never silently follow redirects to SSRF targets!
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  private async executePaidFetch(
    rawUrl: string,
    init: RequestInit,
    toolLabel?: string
  ): Promise<{
    response: Response;
    paid: boolean;
    dryRun?: boolean;
    txHash?: string;
    amountXno?: string;
    payTo?: string;
  }> {
    const resolved = await this.policy.resolveAndValidateHost(rawUrl);
    const parsedUrl = resolved.url;
    const firstRes = await this.fetchWithTimeout(
      parsedUrl,
      init,
      resolved.pinnedAddress,
      resolved.pinnedFamily
    );

    if (firstRes.status !== 402) {
      return { response: firstRes, paid: false };
    }

    const prHeader = firstRes.headers.get("PAYMENT-REQUIRED");
    if (!prHeader) {
      await firstRes.body?.cancel().catch(() => {});
      throw new Error("Server returned HTTP 402 without PAYMENT-REQUIRED header");
    }

    const decoded = decodePaymentRequired(prHeader);
    if (!decoded.ok) {
      await firstRes.body?.cancel().catch(() => {});
      throw new Error(`Invalid PAYMENT-REQUIRED header: ${decoded.error}`);
    }

    const accepted = decoded.value.accepts.find(
      (a) =>
        a.scheme === "exact" &&
        a.asset === "XNO" &&
        a.network === this.network
    );
    if (!accepted) {
      await firstRes.body?.cancel().catch(() => {});
      throw new Error(
        `No compatible x402 requirement for network "${this.network}"`
      );
    }

    // Verify challenge has not already expired.
    if (
      typeof accepted.extra?.expiresAt === "number" &&
      accepted.extra.expiresAt <= this.nowSeconds()
    ) {
      await firstRes.body?.cancel().catch(() => {});
      throw new Error("Server returned an already-expired 402 challenge");
    }

    // Verify resource URL origin matches the URL we actually requested.
    try {
      const resourceOrigin = new URL(decoded.value.resource.url).origin;
      if (resourceOrigin !== parsedUrl.origin) {
        await firstRes.body?.cancel().catch(() => {});
        throw new Error(
          `402 resource origin "${resourceOrigin}" does not match target "${parsedUrl.origin}"`
        );
      }
    } catch (err) {
      await firstRes.body?.cancel().catch(() => {});
      if (err instanceof Error && err.message.startsWith("402 resource origin")) {
        throw err;
      }
      throw new Error("Invalid resource.url in 402 PAYMENT-REQUIRED payload");
    }

    const amountRaw = BigInt(accepted.amount);
    let reservation: Awaited<ReturnType<AgentSpendPolicy["reserveSpend"]>>;
    try {
      reservation = await this.policy.reserveSpend(amountRaw, {
        to: accepted.payTo,
        host: parsedUrl.hostname,
        tool: toolLabel,
      });
    } catch (err) {
      await firstRes.body?.cancel().catch(() => {});
      throw err;
    }

    await firstRes.body?.cancel().catch(() => {});

    if (this.policy.dryRun) {
      reservation.rollback();
      return {
        response: firstRes,
        paid: false,
        dryRun: true,
        amountXno: rawToXno(amountRaw),
        payTo: accepted.payTo,
      };
    }

    let txHash: string | undefined;
    let paymentSig: string | undefined;
    try {
      const sent = await this.signer.send(accepted.payTo, amountRaw);
      txHash = sent.hash;
      // Once broadcast succeeds, commit spend immediately so daily cap reflects real outflow.
      reservation.commit(txHash);

      const paymentPayload: PaymentPayload = {
        x402Version: 2,
        accepted,
        payload: {
          hash: sent.hash,
          block: sent.block,
          challengeId:
            typeof accepted.extra?.challengeId === "string"
              ? accepted.extra.challengeId
              : undefined,
        },
        resource: decoded.value.resource,
      };

      paymentSig = encodeBase64Json(paymentPayload);
      const retryHeaders = new Headers(init.headers);
      retryHeaders.set("PAYMENT-SIGNATURE", paymentSig);

      const paidRes = await this.fetchWithTimeout(
        parsedUrl,
        {
          ...init,
          headers: retryHeaders,
        },
        resolved.pinnedAddress,
        resolved.pinnedFamily
      );

      return {
        response: paidRes,
        paid: true,
        txHash,
        amountXno: rawToXno(amountRaw),
        payTo: accepted.payTo,
      };
    } catch (err) {
      // NEVER rollback on AmbiguousBroadcastError — hold daily cap until reconciled!
      if (!txHash && !(err instanceof AmbiguousBroadcastError)) {
        reservation.rollback();
      }
      if (txHash && paymentSig) {
        throw new Error(
          `Paid request retry failed after broadcasting ${txHash} (${rawToXno(amountRaw)} XNO to ${accepted.payTo}): ${err instanceof Error ? err.message : String(err)}. Resume with PAYMENT-SIGNATURE: ${paymentSig}`
        );
      }
      throw err;
    }
  }

  private async handleToolCall(
    name: string,
    args: Record<string, unknown>
  ): Promise<ReturnType<typeof toolText>> {
    try {
      switch (name) {
        case "nano_wallet_info": {
          const bal = await this.signer.getBalance();
          return toolText({
            address: this.signer.address,
            balanceRaw: bal.balanceRaw,
            balanceXno: rawToXno(bal.balanceRaw),
            receivableRaw: bal.receivableRaw,
            receivableXno: rawToXno(bal.receivableRaw),
            policy: this.policy.getStatus(),
          });
        }

        case "nano_receive_pending": {
          if (this.policy.dryRun) {
            return toolText({ dryRun: true, received: [] });
          }
          const res = await this.signer.receivePending();
          const bal = await this.signer.getBalance();
          return toolText({
            received: res.received,
            balanceXno: rawToXno(bal.balanceRaw),
            receivableXno: rawToXno(bal.receivableRaw),
          });
        }

        case "nano_send": {
          const to = typeof args.to === "string" ? args.to.trim() : "";
          const amountXno = typeof args.amountXno === "string" ? args.amountXno.trim() : "";
          const amountRaw = xnoToRaw(amountXno);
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
          let txHash: string | undefined;
          try {
            const sent = await this.signer.send(to, amountRaw);
            txHash = sent.hash;
            reservation.commit(txHash);
            return toolText({
              sent: true,
              hash: txHash,
              to,
              amountXno: rawToXno(amountRaw),
            });
          } catch (err) {
            // NEVER rollback daily cap reservation on ambiguous broadcast outcome!
            if (!txHash && !(err instanceof AmbiguousBroadcastError)) {
              reservation.rollback();
            }
            throw err;
          }
        }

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
              if (typeof v === "string") headers.set(k, v);
            }
          }
          const body = typeof args.body === "string" ? args.body : undefined;
          const result = await this.executePaidFetch(
            url,
            { method, headers, ...(body !== undefined ? { body } : {}) },
            "nano_fetch_402"
          );
          if (result.dryRun) {
            return toolText({
              dryRun: true,
              status: 402,
              wouldPayXno: result.amountXno,
              payTo: result.payTo,
            });
          }
          const text = await readTextWithByteLimit(result.response);
          return toolText({
            status: result.response.status,
            paid: result.paid,
            txHash: result.txHash ?? null,
            amountXno: result.amountXno ?? null,
            body: text.slice(0, 16_384),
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
              headers: { "Content-Type": "application/json" },
              body: rpcPayload,
            },
            toolName
          );
          if (result.dryRun) {
            return toolText({
              dryRun: true,
              status: 402,
              toolName,
              wouldPayXno: result.amountXno,
              payTo: result.payTo,
            });
          }
          const text = await readTextWithByteLimit(result.response);
          let parsed: unknown = text;
          try {
            parsed = JSON.parse(text);
          } catch {
            // Leave as raw text
          }
          return toolText({
            status: result.response.status,
            paid: result.paid,
            txHash: result.txHash ?? null,
            amountXno: result.amountXno ?? null,
            mcpResponse: parsed,
          });
        }

        case "nano_policy_status":
          return toolText(this.policy.getStatus());

        default:
          return toolText({ error: `Unknown tool: ${name}` }, true);
      }
    } catch (err) {
      return toolText(
        { error: err instanceof Error ? err.message : "Tool execution failed" },
        true
      );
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
