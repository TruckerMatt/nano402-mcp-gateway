import { lookup as dnsLookup } from "node:dns/promises";
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { isValidNanoAddress, normalizeNanoAddress, rawToXno, xnoToRaw } from "./nano402/x402";

const DAY_MS = 24 * 60 * 60 * 1000;

export interface SpendRecord {
  id: string;
  timestampMs: number;
  amountRaw: string;
  to: string;
  status?: "pending" | "committed";
  host?: string;
  tool?: string;
  txHash?: string;
}

export interface AgentPolicyConfig {
  maxPerCallXno?: string;
  maxPerDayXno?: string;
  allowedHosts?: string[];
  allowedRecipients?: string[];
  /** Allows ONLY loopback (localhost, 127.0.0.1, [::1]) — NEVER cloud metadata or private LAN ranges. */
  allowLocalhost?: boolean;
  /** Simulates payments without signing/broadcasting real Nano blocks. */
  dryRun?: boolean;
  ledgerFile?: string;
  nowMs?: () => number;
}

export interface SpendReservation {
  id: string;
  amountRaw: bigint;
  commit(txHash?: string): void;
  rollback(): void;
}

function parseIpv4(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((p) => p < 0 || p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function isBlockedIpv4(ip: string, allowLocalhost: boolean): boolean {
  const n = parseIpv4(ip);
  if (n === null) return true; // fail closed on unparseable IPv4
  const a = (n >>> 24) & 0xff;
  const b = (n >>> 16) & 0xff;

  if (a === 127) return !allowLocalhost; // loopback
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 0) return true; // "this network"
  if (a === 10) return true; // RFC1918
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && ((n >>> 8) & 0xff) === 0) return true; // 192.0.0.0/24
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmark 198.18.0.0/15
  if (a >= 224) return true; // multicast & reserved & 255.255.255.255
  return false;
}

function parseIpv6ToBigInt(ip: string): bigint | null {
  const noZone = ip.split("%")[0];
  if (!noZone.includes(":")) return null;
  let normalized = noZone.toLowerCase();
  // Convert trailing dotted-quad IPv4 (e.g. ::ffff:127.0.0.1) to two hex groups.
  const lastColon = normalized.lastIndexOf(":");
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4(tail);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = normalized.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || missing < 0) return null;
  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;
  let out = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out = (out << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return out;
}

function isBlockedIpv6(ip: string, allowLocalhost: boolean): boolean {
  const n = parseIpv6ToBigInt(ip);
  if (n === null) return true; // fail closed on unparseable IPv6
  if (n === 0n) return true; // ::
  if (n === 1n) return !allowLocalhost; // ::1

  // IPv4-mapped (::ffff:0:0/96) & deprecated IPv4-compatible (::/96)
  if (n >> 32n === 0xffffn || (n >> 32n === 0n && n > 1n)) {
    const v4 = Number(n & 0xffffffffn);
    const ipStr = `${(v4 >>> 24) & 0xff}.${(v4 >>> 16) & 0xff}.${(v4 >>> 8) & 0xff}.${v4 & 0xff}`;
    return isBlockedIpv4(ipStr, allowLocalhost);
  }
  // NAT64 (64:ff9b::/96 and 64:ff9b:1::/48)
  if (n >> 32n === 0x0064ff9b0000000000000000n) return true;
  if (n >> 80n === 0x0064ff9b0001n) return true;
  // Discard prefix 100::/64
  if (n >> 64n === 0x0100000000000000n) return true;
  // Teredo 2001::/32
  if (n >> 96n === 0x20010000n) return true;
  // 6to4 2002::/16
  if (n >> 112n === 0x2002n) return true;
  // Unique local fc00::/7
  if ((n >> 121n) === 0x7en) return true;
  // Link-local fe80::/10
  if ((n >> 118n) === 0x3fan) return true;
  // Multicast ff00::/8
  if ((n >> 120n) === 0xffn) return true;

  return false;
}

export function isBlockedIp(ip: string, allowLocalhost: boolean): boolean {
  const clean = ip.toLowerCase().replace(/^\[|\]$/g, "");
  if (clean.includes(":")) return isBlockedIpv6(clean, allowLocalhost);
  return isBlockedIpv4(clean, allowLocalhost);
}

function isBlockedPrivateIpOrHost(hostname: string, allowLocalhost: boolean): boolean {
  // Strip brackets and FQDN trailing dots (e.g. "localhost." / "metadata.google.internal.").
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h) return true;

  if (h === "metadata.google.internal" || h.endsWith(".internal") || h.endsWith(".local")) {
    return true;
  }
  if (h === "localhost" || h.endsWith(".localhost")) {
    return !allowLocalhost;
  }
  if (parseIpv4(h) !== null) return isBlockedIpv4(h, allowLocalhost);
  if (h.includes(":")) return isBlockedIpv6(h, allowLocalhost);
  return false;
}

export class AgentSpendPolicy {
  public readonly maxPerCallRaw: bigint;
  public readonly maxPerDayRaw: bigint;
  public readonly allowedHosts: Set<string>;
  public readonly allowedRecipients: Set<string>;
  public readonly allowLocalhost: boolean;
  public readonly dryRun: boolean;

  private readonly ledgerFile?: string;
  private readonly nowMs: () => number;
  private entries: SpendRecord[] = [];
  private reserved = new Map<string, SpendRecord>();
  private queue: Promise<unknown> = Promise.resolve();
  private seq = 0;

  constructor(config: AgentPolicyConfig = {}) {
    this.maxPerCallRaw = xnoToRaw(config.maxPerCallXno ?? "0.01");
    this.maxPerDayRaw = xnoToRaw(config.maxPerDayXno ?? "0.1");
    if (this.maxPerCallRaw <= 0n || this.maxPerDayRaw <= 0n) {
      throw new Error("maxPerCallXno and maxPerDayXno must be greater than zero");
    }
    this.allowedHosts = new Set(
      (config.allowedHosts ?? [])
        .map((h) => h.trim().toLowerCase().replace(/\.+$/, ""))
        .filter(Boolean)
    );
    this.allowedRecipients = new Set(
      (config.allowedRecipients ?? [])
        .map((a) => a.trim())
        .filter(Boolean)
        .map((a) => {
          if (!isValidNanoAddress(a)) {
            throw new Error(`Invalid Nano address in allowedRecipients: ${a}`);
          }
          return normalizeNanoAddress(a);
        })
    );
    this.allowLocalhost = config.allowLocalhost === true;
    this.dryRun = config.dryRun === true;
    this.ledgerFile = config.ledgerFile;
    this.nowMs = config.nowMs ?? (() => Date.now());

    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    if (!this.ledgerFile || !existsSync(this.ledgerFile)) return;
    const raw = readFileSync(this.ledgerFile, "utf8");
    const parsed = JSON.parse(raw) as { version?: number; entries?: unknown };
    if (!parsed || typeof parsed !== "object" || parsed.version !== 1 || !Array.isArray(parsed.entries)) {
      throw new Error("Invalid agent spend ledger file format");
    }
    this.entries = parsed.entries.filter(
      (e): e is SpendRecord =>
        Boolean(e) &&
        typeof e === "object" &&
        typeof (e as SpendRecord).id === "string" &&
        typeof (e as SpendRecord).timestampMs === "number" &&
        typeof (e as SpendRecord).amountRaw === "string" &&
        /^\d+$/.test((e as SpendRecord).amountRaw) &&
        typeof (e as SpendRecord).to === "string"
    );
  }

  private writeEntriesToDisk(entries: SpendRecord[]): void {
    if (!this.ledgerFile) return;
    const tmp = `${this.ledgerFile}.tmp-${process.pid}-${++this.seq}`;
    try {
      writeFileSync(
        tmp,
        JSON.stringify({ version: 1, entries }, null, 2),
        { encoding: "utf8", mode: 0o600 }
      );
      renameSync(tmp, this.ledgerFile);
    } catch (err) {
      try {
        unlinkSync(tmp);
      } catch {
        // Ignore cleanup error
      }
      throw err;
    }
  }

  private persistCurrent(): void {
    this.pruneOld();
    const combined = [...this.entries, ...this.reserved.values()];
    this.writeEntriesToDisk(combined);
  }

  private pruneOld(): void {
    const cutoff = this.nowMs() - DAY_MS;
    this.entries = this.entries.filter((e) => e.timestampMs >= cutoff);
  }

  public assertHostAllowed(rawUrl: string): URL {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new Error(`Invalid URL: ${rawUrl}`);
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error(`Disallowed URL scheme "${parsed.protocol}" (only http/https permitted)`);
    }
    if (isBlockedPrivateIpOrHost(parsed.hostname, this.allowLocalhost)) {
      throw new Error(`Blocked destination host "${parsed.hostname}" (SSRF policy)`);
    }
    if (this.allowedHosts.size > 0) {
      const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, "");
      const hostWithPort = parsed.port ? `${hostname}:${parsed.port}` : hostname;
      if (!this.allowedHosts.has(hostname) && !this.allowedHosts.has(hostWithPort)) {
        throw new Error(`Host "${parsed.hostname}" is not in allowedHosts policy`);
      }
    }
    return parsed;
  }

  /** Resolves DNS and validates every returned IP against SSRF rules. */
  public async assertResolvedHostAllowed(rawUrl: string): Promise<URL> {
    const res = await this.resolveAndValidateHost(rawUrl);
    return res.url;
  }

  /** Resolves DNS, validates every returned IP, and returns pinned address info for connect-time pinning. */
  public async resolveAndValidateHost(
    rawUrl: string
  ): Promise<{ url: URL; pinnedAddress?: string; pinnedFamily?: 4 | 6 }> {
    const parsed = this.assertHostAllowed(rawUrl);
    const bare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (parseIpv4(bare) !== null || bare.includes(":")) {
      return { url: parsed };
    }
    const records = await dnsLookup(bare, { all: true, verbatim: true });
    if (records.length === 0) {
      throw new Error(`DNS resolution returned no addresses for "${bare}"`);
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address, this.allowLocalhost)) {
        throw new Error(
          `Blocked destination host "${bare}" resolving to "${rec.address}" (SSRF policy)`
        );
      }
    }
    const first = records[0];
    return {
      url: parsed,
      pinnedAddress: first.address,
      pinnedFamily: first.family === 6 ? 6 : 4,
    };
  }

  public assertRecipientAllowed(address: string): string {
    if (!isValidNanoAddress(address)) {
      throw new Error(`Invalid Nano recipient address: ${address}`);
    }
    const normalized = normalizeNanoAddress(address);
    if (this.allowedRecipients.size > 0 && !this.allowedRecipients.has(normalized)) {
      throw new Error(`Recipient "${normalized}" is not in allowedRecipients policy`);
    }
    return normalized;
  }

  private computeRollingSpendRaw(): bigint {
    this.pruneOld();
    let total = 0n;
    for (const e of this.entries) total += BigInt(e.amountRaw);
    for (const r of this.reserved.values()) total += BigInt(r.amountRaw);
    return total;
  }

  private withMutex<T>(fn: () => T | Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn);
    this.queue = next.catch(() => {});
    return next;
  }

  public reserveSpend(
    amountRaw: bigint,
    meta: { to: string; host?: string; tool?: string }
  ): Promise<SpendReservation> {
    return this.withMutex(() => {
      if (amountRaw <= 0n) {
        throw new Error("Spend amount must be greater than zero");
      }
      const normalizedTo = this.assertRecipientAllowed(meta.to);
      if (amountRaw > this.maxPerCallRaw) {
        throw new Error(
          `Requested spend ${rawToXno(amountRaw)} XNO exceeds per-call cap of ${rawToXno(this.maxPerCallRaw)} XNO`
        );
      }
      const current = this.computeRollingSpendRaw();
      if (current + amountRaw > this.maxPerDayRaw) {
        throw new Error(
          `Requested spend ${rawToXno(amountRaw)} XNO would exceed rolling 24h cap of ${rawToXno(this.maxPerDayRaw)} XNO (used/reserved: ${rawToXno(current)} XNO)`
        );
      }

      const id = `res_${Date.now()}_${++this.seq}`;
      const record: SpendRecord = {
        id,
        timestampMs: this.nowMs(),
        amountRaw: amountRaw.toString(),
        to: normalizedTo,
        status: "pending",
        host: meta.host,
        tool: meta.tool,
      };
      this.reserved.set(id, record);
      // WAL-persist pending reservation BEFORE signing/broadcasting so crashes cannot drop spends.
      try {
        this.persistCurrent();
      } catch (err) {
        this.reserved.delete(id);
        throw err;
      }

      let finalized = false;

      return {
        id,
        amountRaw,
        commit: (txHash?: string) => {
          if (finalized) return;
          const committed: SpendRecord = {
            ...record,
            status: "committed",
            ...(txHash ? { txHash } : {}),
          };
          this.pruneOld();
          const nextEntries = [...this.entries, committed];
          const remainingReserved = Array.from(this.reserved.values()).filter(
            (r) => r.id !== id
          );
          this.writeEntriesToDisk([...nextEntries, ...remainingReserved]);
          finalized = true;
          this.reserved.delete(id);
          this.entries = nextEntries;
        },
        rollback: () => {
          if (finalized) return;
          finalized = true;
          this.reserved.delete(id);
          try {
            this.persistCurrent();
          } catch {
            // Best-effort WAL cleanup on rollback
          }
        },
      };
    });
  }

  public getStatus() {
    this.pruneOld();
    let spent = 0n;
    for (const e of this.entries) spent += BigInt(e.amountRaw);
    let reserved = 0n;
    for (const r of this.reserved.values()) reserved += BigInt(r.amountRaw);
    const remaining =
      this.maxPerDayRaw > spent + reserved ? this.maxPerDayRaw - spent - reserved : 0n;

    return {
      maxPerCallXno: rawToXno(this.maxPerCallRaw),
      maxPerDayXno: rawToXno(this.maxPerDayRaw),
      spentLast24hXno: rawToXno(spent),
      reservedXno: rawToXno(reserved),
      remainingTodayXno: rawToXno(remaining),
      allowLocalhost: this.allowLocalhost,
      dryRun: this.dryRun,
      allowedHosts: Array.from(this.allowedHosts),
      allowedRecipients: Array.from(this.allowedRecipients),
      recentSpends: this.entries.slice(-10).reverse().map((e) => ({
        timestampIso: new Date(e.timestampMs).toISOString(),
        amountXno: rawToXno(e.amountRaw),
        to: e.to,
        host: e.host ?? null,
        tool: e.tool ?? null,
        txHash: e.txHash ?? null,
      })),
    };
  }
}
