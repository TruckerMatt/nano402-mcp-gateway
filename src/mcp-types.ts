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
  invoiceMode?: UniqueInvoiceMode;
  ledger?: LedgerClient;
  ledgerFile?: string;
  host?: string;
  port?: number;
  /** External public URL advertised in 402 resource.url when behind a reverse proxy / remote host. */
  publicUrl?: string;
  corsOrigin?: string;
  nowSeconds?: () => number;
}
