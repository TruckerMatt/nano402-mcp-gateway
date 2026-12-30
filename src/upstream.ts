import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import type { JsonRpcRequest, JsonRpcResponse, McpUpstream } from "./mcp-types";

const MAX_MESSAGE_BYTES = 4 * 1024 * 1024; // 4 MB

export class UpstreamTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamTimeoutError";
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
      const err = new Error(
        `Upstream MCP process exited (code=${code ?? "null"}, signal=${signal ?? "null"})`
      );
      this.rejectAll(err);
    });
    this.child.on("error", (err) => {
      this.closed = true;
      this.rejectAll(err);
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
            this.rejectAll(new Error("Upstream MCP stdout line exceeded 4 MB limit"));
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
        this.rejectAll(new Error("Upstream MCP stdout line exceeded 4 MB limit"));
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
      return Promise.reject(new Error("Upstream MCP process is not running"));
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
          reject(err);
        }
      });
    });
  }

  close(): Promise<void> {
    if (this.closePromise) return this.closePromise;
    this.closed = true;
    this.rejectAll(new Error("Upstream MCP closed"));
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

export class HttpMcpUpstream implements McpUpstream {
  private readonly url: string;
  private readonly headers: Record<string, string>;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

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
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json, text/event-stream",
          ...this.headers,
        },
        body: JSON.stringify(message),
        redirect: "manual",
        signal: controller.signal,
      });
      if (res.status === 202 || res.status === 204) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      if (res.status >= 300 && res.status < 400) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`Upstream HTTP MCP attempted redirect (${res.status}), blocked`);
      }
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`Upstream HTTP MCP returned ${res.status}`);
      }
      const reader = res.body?.getReader();
      if (!reader) return null;
      const chunks: Uint8Array[] = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          total += value.byteLength;
          if (total > MAX_MESSAGE_BYTES) {
            await reader.cancel();
            throw new Error("Upstream HTTP MCP response exceeded 4 MB limit");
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
      const text = new TextDecoder().decode(merged).trim();
      if (!text) return null;
      const contentType = (res.headers.get("content-type") ?? "").toLowerCase();
      let jsonText = text;
      if (contentType.includes("text/event-stream")) {
        // Parse Streamable HTTP SSE response: take the matching JSON-RPC data frame.
        const lines = text.split(/\r?\n/);
        let matched: string | null = null;
        for (const line of lines) {
          if (!line.startsWith("data:")) continue;
          const payload = line.slice(5).trim();
          if (!payload || payload === "[DONE]") continue;
          try {
            const obj = JSON.parse(payload) as Record<string, unknown>;
            if (obj && typeof obj === "object" && ("result" in obj || "error" in obj)) {
              matched = payload;
              if (message.id === undefined || obj.id === message.id) break;
            }
          } catch {
            // Skip non-JSON SSE event
          }
        }
        if (!matched) {
          throw new Error("Upstream HTTP MCP SSE stream contained no JSON-RPC response");
        }
        jsonText = matched;
      }
      const parsed: unknown = JSON.parse(jsonText);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Upstream HTTP MCP returned non-object JSON");
      }
      return parsed as JsonRpcResponse;
    } catch (err) {
      if (timedOut || (err instanceof Error && err.name === "AbortError")) {
        throw new UpstreamTimeoutError(`Upstream HTTP MCP timed out after ${this.timeoutMs}ms`);
      }
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async close(): Promise<void> {
    // Stateless HTTP upstream requires no teardown.
  }
}
