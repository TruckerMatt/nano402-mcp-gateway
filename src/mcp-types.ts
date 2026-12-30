import type { UniqueInvoiceMode } from "./nano402/challenge";
import type { LedgerClient } from "./nano402/ledger-do";
import type { NanoRpcClient } from "./nano402/rpc";
import type { NanoNetwork } from "./nano402/x402";

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result?: unknown;
  error?: JsonRpcError;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  _meta?: Record<string, unknown>;
}

export interface McpUpstream {
  /**
   * Resolves with the server's reply. Reject with an UpstreamOutcomeUnknownError when the call
   * may have run (timeout, lost connection): it is then neither refunded nor repeated. Any other
   * error means that the call did not run, and gives the caller the payment back.
   */
  send(message: JsonRpcRequest): Promise<JsonRpcResponse | null>;
  close(): Promise<void>;
}

export interface McpPaywallOptions {
  upstream: McpUpstream;
  payTo: string;
  defaultPriceXno: string;
  toolPrices?: Record<string, string>;
  freeTools?: string[];
  rpcUrl?: string;
  rpcClient?: NanoRpcClient;
  wsUrl?: string;
  network?: NanoNetwork;
  sessionSecret?: string;
  minTopupXno?: string;
  maxTimeoutSeconds?: number;
  /** Only "raw" exists; the guessable "wallet" mode was removed and now throws. */
  invoiceMode?: UniqueInvoiceMode;
  ledger?: LedgerClient;
  ledgerFile?: string;
  host?: string;
  port?: number;
  /**
   * Public address of this gateway, e.g. "https://mcp.example.com". Advertised in 402 responses
   * and accepted in the Host header. Required behind a reverse proxy.
   */
  publicUrl?: string;
  /**
   * Fixed name of this gateway. Invoices are accepted only by the gateway that issued them, so
   * gateways that share a secret need different names. Defaults to publicUrl.
   */
  audience?: string;
  corsOrigin?: string;
  /** RPC nodes that must confirm a payment. Defaults to 2 when several URLs are set. */
  minAgreement?: number;
  /** Unpaid requests per minute and client address. Defaults to 120; 0 turns the limit off. */
  rateLimitPerMinute?: number;
  /** Take the client address from the last X-Forwarded-For entry (set by your reverse proxy). */
  trustProxy?: boolean;
  /** How long after expiry a session token can be exchanged at /sessions/renew. Default 30 days. */
  renewalGraceSeconds?: number;
  /** Receives configuration warnings. Defaults to console.error. */
  onWarning?: (message: string) => void;
  nowSeconds?: () => number;
}
