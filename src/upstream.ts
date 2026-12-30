import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { JsonRpcId, JsonRpcRequest, JsonRpcResponse, McpUpstream } from "./mcp-types";

const MAX_MESSAGE_BYTES = 4 * 1024 * 1024; // 4 MB

/** The server may have run the call, but its answer is missing. Never refund or repeat it. */
export class UpstreamOutcomeUnknownError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamOutcomeUnknownError";
  }
}

export class UpstreamTimeoutError extends UpstreamOutcomeUnknownError {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamTimeoutError";
  }
}

/** The call certainly did not run: it never reached the server, or the server refused it. */
export class UpstreamNotExecutedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamNotExecutedError";
  }
}

function isJsonRpcReply(value: unknown): value is JsonRpcResponse {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !("method" in value) &&
    ("result" in value || "error" in value)
  );
}

/** Reads a Streamable HTTP event stream piece by piece until the wanted reply has arrived. */
export class SseReplyReader {
  private readonly decoder = new TextDecoder();
  private pending = "";
  private data: string[] = [];

  constructor(private readonly id: JsonRpcId) {}

  /** Returns the reply once it is complete. Pass null at the end of the stream. */
  push(chunk: Uint8Array | null): JsonRpcResponse | null {
    this.pending += chunk ? this.decoder.decode(chunk, { stream: true }) : `${this.decoder.decode()}\n\n`;
    for (;;) {
      const match = /\r\n|\n|\r/.exec(this.pending);
      // A trailing \r may be the first half of \r\n.
      if (!match || (chunk && match[0] === "\r" && match.index === this.pending.length - 1)) {
        return null;
      }
      const line = this.pending.slice(0, match.index);
      this.pending = this.pending.slice(match.index + match[0].length);
      if (line.startsWith("data:")) {
        this.data.push(line.slice(line[5] === " " ? 6 : 5));
      } else if (line === "" && this.data.length > 0) {
        const text = this.data.join("\n");
        this.data = [];
        try {
          const parsed: unknown = JSON.parse(text);
          if (isJsonRpcReply(parsed) && parsed.id === this.id) return parsed;
        } catch {
          // Not a JSON-RPC message.
        }
      }
    }
  }
}

const SAFE_ENV_KEYS = new Set([
  "PATH",
  "PATHEXT",
  "HOME",
  "USERPROFILE",
  "USER",
  "USERNAME",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LC_ALL",
  "TERM",
  "TMPDIR",
  "TEMP",
  "TMP",
  "SYSTEMROOT",
  "COMSPEC",
  "NODE_ENV",
  "APPDATA",
  "LOCALAPPDATA",
  "XDG_CONFIG_HOME",
  "XDG_CACHE_HOME",
]);

function buildSanitizedChildEnv(
  overrides?: Record<string, string | undefined>
): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v === undefined) continue;
    if (k === "NANO402_SESSION_SECRET" || k === "NANO_AGENT_SEED") continue;
    if (SAFE_ENV_KEYS.has(k.toUpperCase())) {
      env[k] = v;
    }
  }
  if (overrides) {
    for (const [k, v] of Object.entries(overrides)) {
      if (v === undefined) {
        delete env[k];
      } else {
        env[k] = v;
      }
    }
  }
  return env;
}

export interface StdioUpstreamOptions {
  command: string;
  args?: string[];
  env?: Record<string, string | undefined>;
  cwd?: string;
  timeoutMs?: number;
}

/**
 * Spawns an MCP server over stdio with shell: false and a sanitized child env
 * (never leaks NANO402_SESSION_SECRET or NANO_AGENT_SEED to child processes).
 */
export class StdioMcpUpstream implements McpUpstream {
  private readonly child: ChildProcessWithoutNullStreams;
  private readonly timeoutMs: number;
  private readonly pending = new Map<
    number,
    {
      originalId: JsonRpcResponse["id"];
      resolve: (res: JsonRpcResponse) => void;
      reject: (err: Error) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  private nextId = 1;
  private buf = Buffer.alloc(0);
  private discardingLine = false;
  private closed = false;
  private closePromise: Promise<void> | null = null;

  constructor(options: StdioUpstreamOptions) {
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.child = spawn(options.command, options.args ?? [], {
      shell: false,
      stdio: ["pipe", "pipe", "pipe"],
      cwd: options.cwd,
      env: buildSanitizedChildEnv(options.env),
    });

    this.child.stdin.on("error", () => {
      // Prevent uncaught EPIPE if child exits between writable check and write()
    });
    this.child.stdout.on("data", (chunk: Buffer) => this.onStdout(chunk));
    this.child.stderr.on("data", (chunk: Buffer) => {
      process.stderr.write(chunk);
    });
    this.child.on("exit", (code, signal) => {
      this.closed = true;
      const err = new UpstreamOutcomeUnknownError(
        `Upstream MCP process exited (code=${code ?? "null"}, signal=${signal ?? "null"})`
      );
      this.rejectAll(err);
    });
    this.child.on("error", (err) => {
      this.closed = true;
      // Without a pid the process never started, so nothing can have run.
      this.rejectAll(
        this.child.pid === undefined
          ? new UpstreamNotExecutedError(err.message)
          : new UpstreamOutcomeUnknownError(err.message)
      );
    });
  }

  private rejectAll(err: Error): void {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.reject(err);
    }
    this.pending.clear();
  }

  private onStdout(chunk: Buffer): void {
    let start = 0;
    while (start < chunk.length) {
      const nlIdx = chunk.indexOf(0x0a, start); // '\n'
      if (nlIdx === -1) {
        if (!this.discardingLine) {
          const rest = chunk.subarray(start);
          if (this.buf.length + rest.length > MAX_MESSAGE_BYTES) {
            this.buf = Buffer.alloc(0);
            this.discardingLine = true;
            this.rejectAll(
              new UpstreamOutcomeUnknownError("Upstream MCP stdout line exceeded 4 MB limit")
            );
          } else {
            this.buf = this.buf.length === 0 ? Buffer.from(rest) : Buffer.concat([this.buf, rest]);
          }
        }
        return;
      }

      if (this.discardingLine) {
        this.discardingLine = false;
        this.buf = Buffer.alloc(0);
        start = nlIdx + 1;
        continue;
      }

      const slice = chunk.subarray(start, nlIdx);
      start = nlIdx + 1;
      const lineBuf = this.buf.length === 0 ? slice : Buffer.concat([this.buf, slice]);
      this.buf = Buffer.alloc(0);

      if (lineBuf.length > MAX_MESSAGE_BYTES) {
        this.rejectAll(
              new UpstreamOutcomeUnknownError("Upstream MCP stdout line exceeded 4 MB limit")
            );
        continue;
      }

      const line = lineBuf.toString("utf8").trim();
      if (line.length > 0) {
        this.handleLine(line);
      }
    }
  }

  private handleLine(line: string): void {
    let msg: Record<string, unknown>;
    try {
      const parsed: unknown = JSON.parse(line);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
      msg = parsed as Record<string, unknown>;
    } catch {
      return;
    }

    // Ignore server-initiated requests (have `method`) and notifications.
    if (typeof msg.method === "string") return;
    if (!("result" in msg) && !("error" in msg)) return;

    const id = msg.id;
    if (typeof id !== "number") return;
    const waiter = this.pending.get(id);
    if (!waiter) return;
    this.pending.delete(id);
    clearTimeout(waiter.timer);
    waiter.resolve({
      jsonrpc: "2.0",
      id: waiter.originalId,
      ...(msg.result !== undefined ? { result: msg.result } : {}),
      ...(msg.error !== undefined ? { error: msg.error as JsonRpcResponse["error"] } : {}),
    });
  }

  send(message: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (this.closed || !this.child.stdin.writable) {
      return Promise.reject(new UpstreamNotExecutedError("Upstream MCP process is not running"));
    }

    const isNotification =
      message.method.startsWith("notifications/") || message.id === undefined;
    if (isNotification) {
      this.child.stdin.write(`${JSON.stringify(message)}\n`, () => {
        // Ignore async EPIPE on notification
      });
      return Promise.resolve(null);
    }

    const internalId = this.nextId++;
    const originalId = message.id ?? null;
    const outbound = { ...message, id: internalId };

    return new Promise<JsonRpcResponse>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(internalId);
        reject(new UpstreamTimeoutError(`Upstream MCP request timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      this.pending.set(internalId, { originalId, resolve, reject, timer });
      this.child.stdin.write(`${JSON.stringify(outbound)}\n`, (err) => {
        if (err) {
          this.pending.delete(internalId);
          clearTimeout(timer);
          reject(new UpstreamOutcomeUnknownError(err.message));
        }
      });
    });
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closed = true;
    this.rejectAll(new UpstreamOutcomeUnknownError("Upstream MCP closed"));
    if (this.child.exitCode !== null || this.child.signalCode !== null) {
      this.closePromise = Promise.resolve();
      return this.closePromise;
    }
    try {
      this.child.stdin.end();
    } catch {
      // Ignore
    }
    this.closePromise = new Promise<void>((resolve) => {
      const killTimer = setTimeout(() => {
        try {
          this.child.kill("SIGKILL");
        } catch {
          // Ignore
        }
        resolve();
      }, 1500);
      killTimer.unref?.();
      this.child.once("exit", () => {
        clearTimeout(killTimer);
        resolve();
      });
      try {
        this.child.kill("SIGTERM");
      } catch {
        clearTimeout(killTimer);
        resolve();
      }
    });
    return this.closePromise;
  }
}

export interface HttpUpstreamOptions {
  url: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

/** Connection errors that occur before any part of the request can have been processed. */
const NOT_CONNECTED_CODES = new Set([
  "ECONNREFUSED",
  "ENOTFOUND",
  "EAI_AGAIN",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "UND_ERR_CONNECT_TIMEOUT",
]);

function neverConnected(err: unknown): boolean {
  const cause = (err as { cause?: { code?: unknown; errors?: unknown } } | null)?.cause;
  // Several addresses tried: every attempt must have failed to connect.
  const errors: unknown[] = Array.isArray(cause?.errors) ? cause.errors : [cause];
  return errors.length > 0 && errors.every((e) => {
    const code = (e as { code?: unknown } | undefined)?.code;
    return typeof code === "string" && NOT_CONNECTED_CODES.has(code);
  });
}

class SessionLostError extends UpstreamNotExecutedError {
  constructor() {
    super("Upstream HTTP MCP no longer knows the session");
  }
}

interface HttpMcpSession {
  id: string | null;
  protocolVersion?: string;
}

/** MCP over Streamable HTTP, with plain JSON or event-stream replies and server sessions. */
export class HttpMcpUpstream implements McpUpstream {
  private readonly url: string;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  /** Many clients share this connection, so their ids are replaced by unique ones. */
  private nextId = 1;
  private session: HttpMcpSession = { id: null };
  private initializeParams?: Record<string, unknown>;
  private renewal: Promise<void> | null = null;

  constructor(options: HttpUpstreamOptions) {
    const parsed = new URL(options.url);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("upstreamUrl must use http:// or https://");
    }
    this.url = parsed.toString();
    this.headers = options.headers ?? {};
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  }

  async send(message: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (message.method === "initialize") {
      this.initializeParams = message.params ?? {};
      this.session = { id: null };
      return this.exchange(message, this.session);
    }
    const session = this.session;
    try {
      return await this.exchange(message, session);
    } catch (err) {
      // 404 means that the server forgot the session. The request was not processed.
      if (!(err instanceof SessionLostError) || !this.initializeParams) throw err;
      if (this.session === session) {
        this.renewal ??= this.renewSession().finally(() => {
          this.renewal = null;
        });
        await this.renewal;
      }
      return this.exchange(message, this.session);
    }
  }

  private async renewSession(): Promise<void> {
    const next: HttpMcpSession = { id: null };
    try {
      await this.exchange(
        { jsonrpc: "2.0", id: 0, method: "initialize", params: this.initializeParams },
        next
      );
      await this.exchange({ jsonrpc: "2.0", method: "notifications/initialized" }, next);
    } catch (err) {
      throw new UpstreamNotExecutedError(
        `Upstream HTTP MCP session could not be renewed: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    this.session = next;
  }

  private async exchange(
    message: JsonRpcRequest,
    session: HttpMcpSession
  ): Promise<JsonRpcResponse | null> {
    const isRequest = message.id !== undefined && !message.method.startsWith("notifications/");
    const id = isRequest ? this.nextId++ : undefined;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          ...this.headers,
          ...(session.id !== null ? { "Mcp-Session-Id": session.id } : {}),
          ...(session.protocolVersion ? { "MCP-Protocol-Version": session.protocolVersion } : {}),
        },
        body: JSON.stringify(isRequest ? { ...message, id } : message),
        redirect: "manual",
        signal: controller.signal,
      });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        if (res.status === 404 && session.id !== null) throw new SessionLostError();
        if (res.status >= 300 && res.status < 400) {
          throw new UpstreamNotExecutedError(
            `Upstream HTTP MCP attempted redirect (${res.status}), blocked`
          );
        }
        const text = `Upstream HTTP MCP returned ${res.status}`;
        // 4xx: the server refused the request. 408 and 5xx can also come after the call ran.
        throw res.status >= 400 && res.status < 500 && res.status !== 408
          ? new UpstreamNotExecutedError(text)
          : new UpstreamOutcomeUnknownError(text);
      }
      if (!isRequest) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      const reply = await this.readReply(res, id!);
      if (message.method === "initialize" && reply.result && typeof reply.result === "object") {
        session.id = res.headers.get("Mcp-Session-Id");
        const version = (reply.result as { protocolVersion?: unknown }).protocolVersion;
        if (typeof version === "string") session.protocolVersion = version;
      }
      return { ...reply, id: message.id ?? null };
    } catch (err) {
      if (err instanceof UpstreamNotExecutedError || err instanceof UpstreamOutcomeUnknownError) {
        throw err;
      }
      if (controller.signal.aborted) {
        throw new UpstreamTimeoutError(`Upstream HTTP MCP timed out after ${this.timeoutMs}ms`);
      }
      const text = `Upstream HTTP MCP: ${err instanceof Error ? err.message : String(err)}`;
      throw neverConnected(err)
        ? new UpstreamNotExecutedError(text)
        : new UpstreamOutcomeUnknownError(text);
    } finally {
      clearTimeout(timer);
    }
  }

  private async readReply(res: Response, id: number): Promise<JsonRpcResponse> {
    const isStream = (res.headers.get("content-type") ?? "")
      .toLowerCase()
      .includes("text/event-stream");
    const sse = isStream ? new SseReplyReader(id) : null;
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = res.body?.getReader();
    while (reader) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_MESSAGE_BYTES) {
        await reader.cancel().catch(() => {});
        throw new Error("response exceeded 4 MB limit");
      }
      if (!sse) {
        chunks.push(value);
        continue;
      }
      const reply = sse.push(value);
      if (reply) {
        // The server may keep the stream open; the rest is of no interest.
        await reader.cancel().catch(() => {});
        return reply;
      }
    }
    const reply = sse ? sse.push(null) : (JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown);
    if (!isJsonRpcReply(reply) || (reply.id !== id && !(reply.id === null && reply.error))) {
      throw new Error("no JSON-RPC reply to this request");
    }
    return reply;
  }

  async close(): Promise<void> {
    if (this.session.id === null) return;
    const id = this.session.id;
    this.session = { id: null };
    // Politeness only: tell the server that the session is over.
    await this.fetchImpl(this.url, {
      method: "DELETE",
      headers: { ...this.headers, "Mcp-Session-Id": id },
      redirect: "manual",
      signal: AbortSignal.timeout(1000),
    })
      .then((res) => res.body?.cancel())
      .catch(() => {});
  }
}
