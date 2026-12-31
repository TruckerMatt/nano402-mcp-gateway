import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { assertLedgerLock, lockLedgerFile } from "./file-lock";
import {
  failRedemptionRecord,
  resumeRedemptionRecord,
} from "./nano402/ledger-do";
import type {
  CreditResult,
  ChallengeRecord,
  ClaimedBlockRecord,
  CreditFromBlockInput,
  CreditFromBlockResult,
  DebitResult,
  IssueChallengeInput,
  LedgerClient,
  RedeemInput,
  RedemptionRef,
  RedeemResult,
  ResumeRedemptionResult,
  TopupLookupResult,
  VerifyChallengeInput,
  VerifyChallengeResult,
} from "./nano402/ledger-do";
import { isValidBlockHash, normalizeNanoAddress } from "./nano402/x402";

const UINT_RE = /^\d+$/;
/** Used blocks and refund ids are kept at least this long, also those of an older release. */
const RETENTION_SECONDS = 7 * 86_400;

/** A credit that was made with an operation id. */
interface CreditOperation {
  sessionId: string;
  amountRaw: string;
  at: number;
}

function isCreditOperation(value: unknown): value is CreditOperation {
  const op = value as Partial<CreditOperation> | null;
  return (
    typeof op?.sessionId === "string" &&
    typeof op.amountRaw === "string" &&
    UINT_RE.test(op.amountRaw) &&
    Number.isFinite(op.at)
  );
}

interface PersistedGatewayLedger {
  version: 1;
  sessions: Array<[string, string]>;
  claimedBlocks: Array<[string, ClaimedBlockRecord]>;
  usedChallenges: Array<[string, number]>;
  revokedSessions?: string[];
  creditOperations?: Array<[string, CreditOperation]>;
}

function isClaimedBlockRecord(hash: string, value: unknown): value is ClaimedBlockRecord {
  if (!value || typeof value !== "object") return false;
  const r = value as Partial<ClaimedBlockRecord>;
  const optional = (v: unknown, type: "string" | "number") =>
    v === undefined || (typeof v === type && (type !== "number" || Number.isFinite(v)));
  return (
    typeof r.hash === "string" &&
    r.hash.toUpperCase() === hash.toUpperCase() &&
    typeof r.redeemedAt === "number" &&
    Number.isFinite(r.redeemedAt) &&
    optional(r.payer, "string") &&
    (r.amountRaw === undefined || (typeof r.amountRaw === "string" && UINT_RE.test(r.amountRaw))) &&
    optional(r.resource, "string") &&
    optional(r.challengeId, "string") &&
    optional(r.sessionId, "string") &&
    optional(r.expiresAt, "number") &&
    optional(r.failedAt, "number") &&
    optional(r.resumes, "number")
  );
}

/**
 * Atomic file-backed LedgerClient for standalone Node.js MCP gateways.
 * Survives process restarts so prepaid session balances and anti-replay persist.
 */
export class PersistentLedgerClient implements LedgerClient {
  readonly idempotentCredit = true;
  private readonly ledgerFile?: string;
  private readonly nowSeconds: () => number;
  private readonly unlock?: () => void;
  private sessions = new Map<string, string>();
  private claimedBlocks = new Map<string, ClaimedBlockRecord>();
  private usedChallenges = new Map<string, number>();
  private challenges = new Map<string, ChallengeRecord>();
  private revokedSessions = new Set<string>();
  private creditOperations = new Map<string, CreditOperation>();
  private seq = 0;

  constructor(ledgerFile?: string, nowSeconds: () => number = () => Math.floor(Date.now() / 1000)) {
    this.ledgerFile = ledgerFile;
    this.nowSeconds = nowSeconds;
    if (!ledgerFile) return;
    this.unlock = lockLedgerFile(ledgerFile);
    try {
      this.load(ledgerFile);
    } catch (err) {
      this.unlock();
      throw err;
    }
  }

  /** Gives the ledger file free for another process. */
  close(): void {
    this.unlock?.();
  }

  private load(ledgerFile: string): void {
    if (existsSync(ledgerFile)) {
      const parsed: unknown = JSON.parse(readFileSync(ledgerFile, "utf8"));
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Invalid gateway ledger file");
      }
      const data = parsed as Partial<PersistedGatewayLedger>;
      if (data.version !== 1) {
        throw new Error("Unsupported gateway ledger version");
      }
      if (!Array.isArray(data.sessions) || !Array.isArray(data.claimedBlocks) || !Array.isArray(data.usedChallenges)) {
        throw new Error("Corrupted gateway ledger schema");
      }
      for (const entry of data.sessions) {
        if (
          !Array.isArray(entry) ||
          entry.length !== 2 ||
          typeof entry[0] !== "string" ||
          typeof entry[1] !== "string" ||
          !UINT_RE.test(entry[1])
        ) {
          throw new Error("Invalid session entry in gateway ledger");
        }
        this.sessions.set(entry[0], entry[1]);
      }
      for (const entry of data.claimedBlocks) {
        if (
          !Array.isArray(entry) ||
          entry.length !== 2 ||
          typeof entry[0] !== "string" ||
          !isValidBlockHash(entry[0]) ||
          !isClaimedBlockRecord(entry[0], entry[1])
        ) {
          throw new Error("Invalid claimedBlock entry in gateway ledger");
        }
        this.claimedBlocks.set(entry[0].toUpperCase(), entry[1]);
      }
      for (const entry of data.usedChallenges) {
        if (
          !Array.isArray(entry) ||
          entry.length !== 2 ||
          typeof entry[0] !== "string" ||
          typeof entry[1] !== "number" ||
          !Number.isFinite(entry[1])
        ) {
          throw new Error("Invalid usedChallenge entry in gateway ledger");
        }
        this.usedChallenges.set(entry[0], entry[1]);
      }
      const revoked: unknown = data.revokedSessions ?? [];
      if (!Array.isArray(revoked) || revoked.some((sid) => typeof sid !== "string")) {
        throw new Error("Invalid revokedSessions in gateway ledger");
      }
      this.revokedSessions = new Set(revoked as string[]);
      const operations: unknown = data.creditOperations ?? [];
      if (
        !Array.isArray(operations) ||
        operations.some(
          (e) => !Array.isArray(e) || typeof e[0] !== "string" || !isCreditOperation(e[1])
        )
      ) {
        throw new Error("Invalid creditOperations in gateway ledger");
      }
      this.creditOperations = new Map(operations as Array<[string, CreditOperation]>);
    }
  }

  /** Applies a change and writes it to disk; if either fails, nothing has changed. */
  private transact<T>(now: number, change: () => T): T {
    const before = {
      sessions: new Map(this.sessions),
      claimedBlocks: new Map(this.claimedBlocks),
      usedChallenges: new Map(this.usedChallenges),
      challenges: new Map(this.challenges),
      revokedSessions: new Set(this.revokedSessions),
      creditOperations: new Map(this.creditOperations),
    };
    try {
      const result = change();
      this.save(now);
      return result;
    } catch (err) {
      Object.assign(this, before);
      throw err;
    }
  }

  private prune(now: number): void {
    for (const [h, rec] of this.claimedBlocks) {
      if (
        typeof rec.expiresAt === "number" &&
        rec.expiresAt > 0 &&
        Math.max(rec.expiresAt, rec.redeemedAt + RETENTION_SECONDS) <= now
      ) {
        this.claimedBlocks.delete(h);
      }
    }
    for (const [cid, exp] of this.usedChallenges) {
      if (exp > 0 && exp <= now) {
        this.usedChallenges.delete(cid);
      }
    }
    for (const [id, op] of this.creditOperations) {
      if (op.at + RETENTION_SECONDS <= now) this.creditOperations.delete(id);
    }
    for (const [cid, chal] of this.challenges) {
      if (chal.expiresAt + 120 <= now) {
        this.challenges.delete(cid);
      }
    }
  }

  private save(now: number): void {
    this.prune(now);
    if (!this.ledgerFile) return;
    const payload: PersistedGatewayLedger = {
      version: 1,
      sessions: Array.from(this.sessions.entries()),
      claimedBlocks: Array.from(this.claimedBlocks.entries()),
      usedChallenges: Array.from(this.usedChallenges.entries()),
      revokedSessions: Array.from(this.revokedSessions),
      creditOperations: Array.from(this.creditOperations.entries()),
    };
    const tmp = `${this.ledgerFile}.tmp-${process.pid}-${++this.seq}`;
    try {
      assertLedgerLock(this.ledgerFile);
      writeFileSync(tmp, JSON.stringify(payload, null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      renameSync(tmp, this.ledgerFile);
    } catch (err) {
      try {
        unlinkSync(tmp);
      } catch {
        // Ignore
      }
      throw err;
    }
  }

  private checkChallenge(
    record: ChallengeRecord | undefined,
    expected: {
      resource?: string;
      payTo?: string;
      amountRaw?: string;
      network?: string;
      nowSeconds: number;
      graceSeconds?: number;
    }
  ): VerifyChallengeResult {
    if (!record) {
      return { valid: false, status: 402, code: "CHALLENGE_NOT_FOUND", error: "Payment challenge not found" };
    }
    if (record.redeemed) {
      return { valid: false, status: 409, code: "CHALLENGE_REDEEMED", error: "Payment challenge already redeemed" };
    }
    if (expected.nowSeconds >= record.expiresAt + (expected.graceSeconds ?? 0)) {
      return { valid: false, status: 402, code: "CHALLENGE_EXPIRED", error: "Payment challenge expired" };
    }
    const amountOk =
      expected.amountRaw === undefined
        ? true
        : record.exactAmount
          ? record.amountRaw === expected.amountRaw
          : UINT_RE.test(expected.amountRaw) && BigInt(expected.amountRaw) >= BigInt(record.amountRaw);
    if (
      (expected.resource !== undefined && record.resource !== expected.resource) ||
      (expected.payTo !== undefined &&
        normalizeNanoAddress(record.payTo) !== normalizeNanoAddress(expected.payTo)) ||
      !amountOk ||
      (expected.network !== undefined && record.network !== expected.network)
    ) {
      return { valid: false, status: 402, code: "CHALLENGE_MISMATCH", error: "Challenge mismatch" };
    }
    return { valid: true, status: 200, challenge: record };
  }

  async issueChallenge(input: IssueChallengeInput): Promise<ChallengeRecord> {
    const now = input.nowSeconds ?? this.nowSeconds();
    const challengeId = input.challengeId ?? crypto.randomUUID();
    const record: ChallengeRecord = {
      challengeId,
      resource: input.resource,
      payTo: normalizeNanoAddress(input.payTo),
      amountRaw: input.amountRaw,
      network: input.network,
      exactAmount: input.exactAmount,
      issuedAt: now,
      expiresAt: now + (input.ttlSeconds ?? 120),
      redeemed: false,
    };
    this.challenges.set(challengeId, record);
    return record;
  }

  async verifyChallenge(input: VerifyChallengeInput): Promise<VerifyChallengeResult> {
    const now = input.nowSeconds ?? this.nowSeconds();
    return this.checkChallenge(this.challenges.get(input.challengeId), {
      resource: input.resource,
      payTo: input.payTo,
      amountRaw: input.amountRaw,
      network: input.network,
      nowSeconds: now,
      graceSeconds: input.graceSeconds,
    });
  }

  async isBlockClaimed(hash: string): Promise<boolean> {
    if (!isValidBlockHash(hash)) return false;
    return this.claimedBlocks.has(hash.toUpperCase());
  }

  async redeem(input: RedeemInput): Promise<RedeemResult> {
    const now = input.nowSeconds ?? this.nowSeconds();
    if (!isValidBlockHash(input.hash)) {
      return { redeemed: false, status: 400, code: "INVALID_REQUEST", error: "Invalid block hash" };
    }
    const upper = input.hash.toUpperCase();
    if (this.claimedBlocks.has(upper)) {
      return { redeemed: false, status: 409, code: "BLOCK_REPLAY", error: "Block already redeemed" };
    }
    if (input.requireChallenge !== false) {
      if (!input.challengeId) {
        return { redeemed: false, status: 402, code: "CHALLENGE_REQUIRED", error: "Challenge required" };
      }
      if (input.statelessChallenge) {
        if (this.usedChallenges.has(input.challengeId)) {
          return { redeemed: false, status: 409, code: "CHALLENGE_REDEEMED", error: "Challenge already redeemed" };
        }
      } else {
        const chal = this.challenges.get(input.challengeId);
        const check = this.checkChallenge(chal, {
          resource: input.resource,
          payTo: input.payTo,
          amountRaw: input.amountRaw,
          network: input.network,
          nowSeconds: now,
          graceSeconds: input.graceSeconds,
        });
        if (!check.valid || !chal) {
          return {
            redeemed: false,
            status: check.status,
            code: check.code,
            error: check.error,
          };
        }
      }
    }

    const expiresAt =
      input.blockTtlSeconds === null
        ? undefined
        : now + (input.blockTtlSeconds ?? 86_400);
    this.transact(now, () => {
      if (input.requireChallenge !== false && input.challengeId) {
        const stored = this.challenges.get(input.challengeId);
        if (input.statelessChallenge) {
          const exp = (input.challengeExpiresAt ?? now + 120) + 120;
          this.usedChallenges.set(input.challengeId, exp);
        } else if (stored) {
          this.challenges.set(input.challengeId, { ...stored, redeemed: true, blockHash: upper });
        }
      }
      this.claimedBlocks.set(upper, {
        hash: upper,
        payer: input.payer,
        amountRaw: input.amountRaw,
        resource: input.resource,
        challengeId: input.challengeId,
        redeemedAt: now,
        expiresAt,
      });
    });
    return { redeemed: true, status: 200, hash: upper };
  }

  async claimBlock(hash: string): Promise<{ claimed: boolean; status: number; error?: string }> {
    const now = this.nowSeconds();
    if (!isValidBlockHash(hash)) {
      return { claimed: false, status: 400, error: "Invalid block hash" };
    }
    const upper = hash.toUpperCase();
    if (this.claimedBlocks.has(upper)) {
      return { claimed: false, status: 409, error: "Block already redeemed" };
    }
    this.transact(now, () => {
      this.claimedBlocks.set(upper, { hash: upper, redeemedAt: now });
    });
    return { claimed: true, status: 200 };
  }

  async credit(
    sessionId: string,
    amountRaw: string,
    operationId?: string
  ): Promise<CreditResult> {
    if (!UINT_RE.test(amountRaw)) {
      throw new Error("Invalid amountRaw (expected non-negative integer string)");
    }
    const balance = this.sessions.get(sessionId) ?? "0";
    const earlier = operationId ? this.creditOperations.get(operationId) : undefined;
    if (earlier) {
      if (earlier.sessionId !== sessionId || earlier.amountRaw !== amountRaw) {
        throw new Error("operationId was already used for another credit");
      }
      return { balanceRaw: balance, duplicate: true };
    }
    const now = this.nowSeconds();
    const next = (BigInt(balance) + BigInt(amountRaw)).toString();
    this.transact(now, () => {
      this.sessions.set(sessionId, next);
      if (operationId) this.creditOperations.set(operationId, { sessionId, amountRaw, at: now });
    });
    return { balanceRaw: next };
  }

  async creditFromBlock(input: CreditFromBlockInput): Promise<CreditFromBlockResult> {
    const now = input.nowSeconds ?? this.nowSeconds();
    if (!isValidBlockHash(input.hash)) {
      return { credited: false, status: 400, code: "INVALID_REQUEST", error: "Invalid block hash" };
    }
    if (!UINT_RE.test(input.amountRaw) || BigInt(input.amountRaw) <= 0n) {
      return { credited: false, status: 400, code: "INVALID_REQUEST", error: "Invalid credit amountRaw" };
    }
    const upper = input.hash.toUpperCase();
    if (this.claimedBlocks.has(upper)) {
      return { credited: false, status: 409, code: "BLOCK_REPLAY", error: "Block already redeemed" };
    }
    if (input.intentId) {
      if (this.usedChallenges.has(input.intentId)) {
        return { credited: false, status: 409, code: "INTENT_REDEEMED", error: "Top-up intent already used" };
      }
    }
    const expiresAt =
      input.blockTtlSeconds === null
        ? undefined
        : now + (input.blockTtlSeconds ?? 86_400);
    const prev = BigInt(this.sessions.get(input.sessionId) ?? "0");
    const balanceRaw = (prev + BigInt(input.amountRaw)).toString();
    this.transact(now, () => {
      if (input.intentId) {
        this.usedChallenges.set(input.intentId, (input.intentExpiresAt ?? now + 300) + 120);
      }
      this.claimedBlocks.set(upper, {
        hash: upper,
        payer: input.payer,
        amountRaw: input.amountRaw,
        challengeId: input.intentId,
        sessionId: input.sessionId,
        redeemedAt: now,
        expiresAt,
      });
      this.sessions.set(input.sessionId, balanceRaw);
    });
    return {
      credited: true,
      status: 200,
      balanceRaw,
      hash: upper,
      sessionId: input.sessionId,
      creditedRaw: input.amountRaw,
    };
  }

  async debit(sessionId: string, costRaw: string): Promise<DebitResult> {
    if (!UINT_RE.test(costRaw)) {
      return {
        ok: false,
        status: 400,
        balanceRaw: this.sessions.get(sessionId) ?? "0",
        error: "Invalid costRaw (expected non-negative integer string)",
      };
    }
    const prev = BigInt(this.sessions.get(sessionId) ?? "0");
    if (this.revokedSessions.has(sessionId)) {
      return { ok: false, status: 401, balanceRaw: prev.toString(), error: "Session revoked" };
    }
    const cost = BigInt(costRaw);
    if (prev < cost) {
      return { ok: false, status: 402, balanceRaw: prev.toString(), error: "Insufficient session balance" };
    }
    const next = (prev - cost).toString();
    this.transact(this.nowSeconds(), () => this.sessions.set(sessionId, next));
    return { ok: true, status: 200, balanceRaw: next };
  }

  async balance(sessionId: string): Promise<{ balanceRaw: string }> {
    return { balanceRaw: this.sessions.get(sessionId) ?? "0" };
  }

  async markRedemptionFailed(input: RedemptionRef): Promise<{ marked: boolean }> {
    const now = this.nowSeconds();
    const key = input.hash.toUpperCase();
    const failed = failRedemptionRecord(
      this.claimedBlocks.get(key) ?? null,
      input.challengeId,
      now
    );
    if (failed) this.transact(now, () => this.claimedBlocks.set(key, failed));
    return { marked: failed !== null };
  }

  async resumeRedemption(
    input: RedemptionRef & { resource: string }
  ): Promise<ResumeRedemptionResult> {
    const key = input.hash.toUpperCase();
    const resumed = resumeRedemptionRecord(
      this.claimedBlocks.get(key) ?? null,
      input.challengeId,
      input.resource
    );
    if (!resumed) return { resumed: false };
    this.transact(this.nowSeconds(), () => this.claimedBlocks.set(key, resumed));
    return { resumed: true, payer: resumed.payer, amountRaw: resumed.amountRaw };
  }

  async findTopup(input: RedemptionRef): Promise<TopupLookupResult> {
    const record = this.claimedBlocks.get(input.hash.toUpperCase());
    if (!record?.sessionId || !input.challengeId || record.challengeId !== input.challengeId) {
      return { found: false };
    }
    return {
      found: true,
      sessionId: record.sessionId,
      creditedRaw: record.amountRaw,
      balanceRaw: this.sessions.get(record.sessionId) ?? "0",
      payer: record.payer,
    };
  }

  async revokeSession(sessionId: string): Promise<void> {
    if (!sessionId.trim()) throw new Error("Invalid sessionId");
    this.transact(this.nowSeconds(), () => this.revokedSessions.add(sessionId));
  }

  async isSessionRevoked(sessionId: string): Promise<boolean> {
    return this.revokedSessions.has(sessionId);
  }
}
