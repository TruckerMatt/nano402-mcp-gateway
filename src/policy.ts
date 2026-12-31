import { randomUUID } from "node:crypto";
import { lookup as dnsLookup } from "node:dns/promises";
import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { assertLedgerLock, lockLedgerFile } from "./file-lock";
import { DuplicateBlockError } from "./signer";
import type { PendingPayment } from "./nano402/client";
import type { NanoSignedStateBlock } from "./nano402/rpc";
import {
  isValidBlockHash,
  isValidNanoAddress,
  normalizeNanoAddress,
  rawToXno,
  xnoToRaw,
} from "./nano402/x402";

const DAY_MS = 24 * 60 * 60 * 1000;
/** Payments with an open answer that are remembered at most. No more are made then; none is dropped. */
const MAX_UNREPORTED = 1000;

export interface SpendRecord {
  id: string;
  timestampMs: number;
  amountRaw: string;
  to: string;
  /**
   * pending: reserved, or broadcast with an unknown outcome. committed: paid.
   * refused: every node claimed to refuse the signed block. That is only a claim, and the block
   * stays valid, so all three count towards the cap until they leave the 24 hour window.
   */
  status?: "pending" | "committed" | "refused";
  host?: string;
  tool?: string;
  txHash?: string;
  /** The signed block, so that only this block is ever broadcast again for this payment. */
  block?: NanoSignedStateBlock;
  /** When the block was signed. It is offered for 24 hours, not longer. */
  signedAtMs?: number;
  /** Committed, but only one node says that it has the block. */
  unconfirmed?: boolean;
  /**
   * Was committed by the word of one node, and most likely reported as sent, before the others
   * turned out not to have it. It may be offered again when a new block is built on it.
   */
  retracted?: boolean;
  /** The request this payment belongs to. */
  paymentKey?: string;
  /**
   * Set until the caller has been told that the payment succeeded, or can no longer use it.
   * Without it, a payment that was not made is given up for good: its block is never offered again.
   */
  unreported?: boolean;
  /** For HTTP 402 payments: the invoice, so that the proof can still be used after a restart. */
  invoice?: PendingPayment;
}

/** What a signed payment is for. */
export interface PaymentPurpose {
  paymentKey?: string;
  invoice?: PendingPayment;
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
  /**
   * Records the signed block. Must succeed before the block is given to any node. From then on
   * the amount cannot be freed: whoever has the block can publish it.
   * With `takesOver`, an earlier payment that was not made gives this very block up. That happens
   * in the same write, so the block always belongs to one payment and counts once. Returns the
   * earlier payment.
   */
  attachBlock(
    txHash: string,
    block: NanoSignedStateBlock,
    purpose?: PaymentPurpose,
    takesOver?: boolean
  ): SpendRecord | undefined;
  commit(txHash?: string, confirmed?: boolean): void;
  /** Frees the amount if nothing was signed yet. Otherwise it stays counted. */
  rollback(): void;
}

function isSpendRecord(e: unknown): e is SpendRecord {
  if (!e || typeof e !== "object") return false;
  const r = e as Partial<SpendRecord>;
  const optionalString = (v: unknown) => v === undefined || typeof v === "string";
  return (
    typeof r.id === "string" &&
    typeof r.timestampMs === "number" &&
    Number.isFinite(r.timestampMs) &&
    typeof r.amountRaw === "string" &&
    /^\d{1,39}$/.test(r.amountRaw) &&
    typeof r.to === "string" &&
    (r.status === undefined || ["pending", "committed", "refused"].includes(r.status)) &&
    optionalString(r.host) &&
    optionalString(r.tool) &&
    optionalString(r.paymentKey) &&
    (r.signedAtMs === undefined || Number.isFinite(r.signedAtMs)) &&
    (r.unconfirmed === undefined || typeof r.unconfirmed === "boolean") &&
    (r.retracted === undefined || typeof r.retracted === "boolean") &&
    (r.unreported === undefined || typeof r.unreported === "boolean") &&
    (r.invoice === undefined ||
      (typeof r.invoice === "object" &&
        r.invoice !== null &&
        typeof r.invoice.url === "string" &&
        typeof r.invoice.method === "string" &&
        typeof r.invoice.accepted?.amount === "string" &&
        typeof r.invoice.accepted.payTo === "string" &&
        typeof r.invoice.resource?.url === "string")) &&
    (r.txHash === undefined || isValidBlockHash(r.txHash)) &&
    (r.block === undefined ||
      (typeof r.block === "object" && r.block !== null && r.txHash !== undefined))
  );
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
  // IPv4-translated (::ffff:0:0:0/96)
  if (n >> 32n === 0xffff0000n) return true;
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
  // Site-local fec0::/10 (deprecated, still routed in some private networks)
  if ((n >> 118n) === 0x3fbn) return true;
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
  private readonly unlock?: () => void;
  /**
   * Everything reserved, signed or paid in the last 24 hours, by record id. All of that counts.
   * Older ones are kept only to recognise a repeated call; see isAwaited().
   */
  private records = new Map<string, SpendRecord>();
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

    if (this.ledgerFile) this.unlock = lockLedgerFile(this.ledgerFile);
    try {
      this.loadFromDisk();
    } catch (err) {
      this.unlock?.();
      throw err;
    }
  }

  /** Gives the ledger file free for another process. */
  public close(): void {
    this.unlock?.();
  }

  private loadFromDisk(): void {
    if (!this.ledgerFile || !existsSync(this.ledgerFile)) return;
    const raw = readFileSync(this.ledgerFile, "utf8");
    const parsed = JSON.parse(raw) as { version?: number; entries?: unknown };
    if (!parsed || typeof parsed !== "object" || parsed.version !== 1 || !Array.isArray(parsed.entries)) {
      throw new Error("Invalid agent spend ledger file format");
    }
    parsed.entries.forEach((entry: unknown, i) => {
      // Skipping a damaged entry would silently raise the spend cap.
      if (!isSpendRecord(entry)) {
        throw new Error(
          `Agent spend ledger ${this.ledgerFile} is damaged (entry ${i + 1}). Repair or remove the file.`
        );
      }
      this.records.set(entry.id, entry);
    });
  }

  private writeEntriesToDisk(entries: SpendRecord[]): void {
    if (!this.ledgerFile) return;
    const tmp = `${this.ledgerFile}.tmp-${process.pid}-${++this.seq}`;
    try {
      assertLedgerLock(this.ledgerFile);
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

  /** Whether the amount counts towards the cap. */
  private counts(record: SpendRecord): boolean {
    return record.timestampMs >= this.nowMs() - DAY_MS;
  }

  /**
   * Whether the caller still has to be told how this payment ended. If its call is repeated, at
   * whatever time, it must not be paid twice, so the record stays until then. Payments of invoices
   * are left out: a repeated call gets a new invoice.
   */
  private isAwaited(record: SpendRecord): boolean {
    return record.unreported === true && record.block !== undefined && !record.invoice;
  }

  private pruneOld(): void {
    for (const [id, r] of this.records) {
      if (!this.counts(r) && !this.isAwaited(r)) this.records.delete(id);
    }
  }

  /** Changes the records and writes them to disk. If the write fails, nothing has changed. */
  private update(change: (records: Map<string, SpendRecord>) => void): void {
    this.pruneOld();
    const before = new Map(this.records);
    change(this.records);
    try {
      this.writeEntriesToDisk([...this.records.values()]);
    } catch (err) {
      this.records = before;
      throw err;
    }
  }

  private findByHash(txHash: string): SpendRecord | undefined {
    this.pruneOld();
    const hash = txHash.toUpperCase();
    return [...this.records.values()].find((r) => r.txHash?.toUpperCase() === hash);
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
  ): Promise<{ url: URL; pinnedAddress: string; pinnedFamily: 4 | 6 }> {
    const parsed = this.assertHostAllowed(rawUrl);
    const bare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
    if (parseIpv4(bare) !== null || bare.includes(":")) {
      return { url: parsed, pinnedAddress: bare, pinnedFamily: bare.includes(":") ? 6 : 4 };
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
    for (const r of this.records.values()) if (this.counts(r)) total += BigInt(r.amountRaw);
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

      const id = `res_${randomUUID()}`;
      const record: SpendRecord = {
        id,
        timestampMs: this.nowMs(),
        amountRaw: amountRaw.toString(),
        to: normalizedTo,
        status: "pending",
        host: meta.host,
        tool: meta.tool,
      };
      // WAL-persist pending reservation BEFORE signing/broadcasting so crashes cannot drop spends.
      this.update((records) => records.set(id, record));

      let latest = record;
      const save = (next: SpendRecord) => {
        this.update((records) => records.set(id, next));
        latest = next;
      };
      return {
        id,
        amountRaw,
        attachBlock: (txHash, block, purpose = {}, takesOver = false) => {
          const earlier = this.findByHash(txHash);
          const wasMade = earlier?.status === "committed" && !earlier.unconfirmed;
          // The signer no longer knows the block of an old payment after a restart.
          if (earlier && (wasMade || (!takesOver && this.counts(earlier)))) {
            throw new DuplicateBlockError(
              `Block ${txHash} already belongs to another payment. Nothing was sent. Try again in a moment.`,
              txHash
            );
          }
          const next: SpendRecord = {
            ...latest,
            ...purpose,
            timestampMs: this.nowMs(),
            signedAtMs: this.nowMs(),
            txHash: txHash.toUpperCase(),
            block,
            unreported: true,
          };
          // Earlier payments of the same request are given up now, and not before: if the call had
          // failed until here, its next repeat would still have to look for them.
          const others = [...this.records.values()].filter((r) => r !== earlier);
          const replaced = others.filter(
            (r) => r.unreported && r.paymentKey !== undefined && r.paymentKey === next.paymentKey
          );
          const awaited = others.filter((r) => !replaced.includes(r) && this.isAwaited(r));
          if (this.isAwaited(next) && awaited.length >= MAX_UNREPORTED) {
            throw new Error(
              `${MAX_UNREPORTED} earlier payments have an unknown outcome. Nothing was sent. Repeat their calls, or release them; nano_policy_status lists them.`
            );
          }
          this.update((records) => {
            if (earlier) records.delete(earlier.id);
            for (const r of replaced) records.set(r.id, this.givenUp(r));
            records.set(id, next);
          });
          latest = next;
          return earlier;
        },
        commit: (txHash, confirmed = true) =>
          save({
            ...latest,
            status: "committed",
            unconfirmed: !confirmed || undefined,
            timestampMs: this.nowMs(),
            ...(txHash ? { txHash: txHash.toUpperCase() } : {}),
          }),
        rollback: () => {
          if (latest.status !== "pending" || latest.block) return;
          try {
            this.update((records) => records.delete(id));
          } catch {
            // The file still lists the amount as pending, which only errs on the safe side.
            this.records.delete(id);
          }
        },
      };
    });
  }

  /** The signed payments of the last 24 hours, oldest first. */
  public signedPayments(): SpendRecord[] {
    this.pruneOld();
    return [...this.records.values()].filter((r) => r.block !== undefined && this.counts(r));
  }

  /** Whether the block of this payment may still be given to a node: for 24 hours after signing. */
  public isRecent(record: SpendRecord): boolean {
    // Ledger files of older versions do not have the time of signing.
    return (record.signedAtMs ?? record.timestampMs) >= this.nowMs() - DAY_MS;
  }

  /**
   * Call before a signed block is given to a node again: its amount then counts for another 24
   * hours. Returns false when it must not be offered any more: it was signed over 24 hours ago,
   * has left the window, or was given up. So repeated attempts cannot keep it open for ever.
   */
  public noteOffer(txHash: string): boolean {
    const record = this.findByHash(txHash);
    if (!record) return false;
    if (record.status !== "committed" && !record.unreported && !record.retracted) return false;
    if (!this.isRecent(record)) return false;
    const signedAtMs = record.signedAtMs ?? record.timestampMs;
    this.update((records) =>
      records.set(record.id, { ...record, signedAtMs, timestampMs: this.nowMs() })
    );
    return true;
  }

  /** Records what became of a signed payment. No outcome frees its amount. */
  public settlePayment(
    txHash: string,
    outcome: "accepted" | "refused" | "unknown",
    confirmed = true
  ): void {
    const record = this.findByHash(txHash);
    if (!record) return;
    const wasMade = record.status === "committed";
    // Only what a single node had claimed can turn out to be wrong.
    if (wasMade && (!record.unconfirmed || (outcome === "accepted" && !confirmed))) return;
    const status = { accepted: "committed", refused: "refused", unknown: "pending" } as const;
    this.update((records) =>
      records.set(record.id, {
        ...record,
        status: status[outcome],
        unconfirmed: (outcome === "accepted" && !confirmed) || undefined,
        retracted: (outcome !== "accepted" && (wasMade || record.retracted)) || undefined,
        // Learning something does not make it count longer; being made just now does.
        timestampMs:
          outcome === "accepted" && !wasMade && this.counts(record) ? this.nowMs() : record.timestampMs,
      })
    );
  }

  /**
   * The payment signed for an earlier, identical request whose success was never reported, however
   * long ago that was.
   */
  public findUnreported(paymentKey: string): SpendRecord | undefined {
    this.pruneOld();
    return [...this.records.values()]
      .reverse()
      .find((r) => r.unreported === true && r.paymentKey === paymentKey);
  }

  /**
   * The caller knows about this payment, or can no longer use it. If it was not made, it is
   * given up for good. Its amount still counts. With `paymentKey`, only if the block still
   * belongs to that request.
   */
  public markReported(txHash: string, paymentKey?: string): void {
    const record = this.findByHash(txHash);
    if (!record?.unreported) return;
    if (paymentKey !== undefined && record.paymentKey !== paymentKey) return;
    this.update((records) => records.set(record.id, this.givenUp(record)));
  }

  private givenUp({ unreported: _unreported, invoice: _invoice, ...rest }: SpendRecord): SpendRecord {
    return rest;
  }

  /**
   * Stops counting a signed payment. DANGEROUS: anyone who has the signed block, such as every
   * RPC node it was offered to, can still publish it, and the wallet then spends more than its
   * caps allow. Only for a person who knows that the block can no longer be confirmed.
   * A payment that was made cannot be released. If only one node said so, `unconfirmed: true`
   * releases it all the same.
   */
  public forceReleasePayment(
    txHash: string,
    options: { force: true; unconfirmed?: boolean }
  ): SpendRecord {
    if (options?.force !== true) {
      throw new Error("Releasing a signed payment can break the spend caps; it needs force: true");
    }
    const record = this.findByHash(txHash);
    if (!record) throw new Error(`No payment ${txHash} in the last 24 hours, and no older one with an unknown outcome`);
    if (record.status === "committed" && !(record.unconfirmed && options.unconfirmed)) {
      throw new Error(
        `Payment ${txHash} was made and cannot be released${
          record.unconfirmed ? ", unless you know that the only node that said so was wrong" : ""
        }`
      );
    }
    this.update((records) => records.delete(record.id));
    return record;
  }

  public getStatus() {
    this.pruneOld();
    const all = [...this.records.values()];
    const paid = all.filter((r) => this.counts(r) && (r.status ?? "committed") === "committed");
    const open = all.filter((r) => !paid.includes(r));
    const sum = (list: SpendRecord[]) => list.reduce((n, r) => n + BigInt(r.amountRaw), 0n);
    const spent = sum(paid);
    const reserved = sum(open.filter((r) => this.counts(r)));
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
      /**
       * Signed, but not proven to be paid. They count towards the cap for 24 hours. After that they
       * are listed until their call is repeated.
       */
      unresolvedPayments: open
        .filter((r) => r.block !== undefined)
        .map((r) => ({
          txHash: r.txHash,
          amountXno: rawToXno(r.amountRaw),
          to: r.to,
          status:
            r.status === "committed"
              ? "made, but its call was never answered"
              : r.status === "refused"
                ? `refused by the nodes${this.counts(r) ? ", still counted" : ""}`
                : "unknown",
          ...(this.counts(r) ? {} : { countsTowardsCap: false }),
          ...(r.retracted ? { hadBeenReportedAsSent: true } : r.unreported ? {} : { givenUp: true }),
        })),
      recentSpends: paid.slice(-10).reverse().map((e) => ({
        timestampIso: new Date(e.timestampMs).toISOString(),
        amountXno: rawToXno(e.amountRaw),
        to: e.to,
        host: e.host ?? null,
        tool: e.tool ?? null,
        txHash: e.txHash ?? null,
        ...(e.unconfirmed ? { confirmed: false } : {}),
      })),
    };
  }
}
