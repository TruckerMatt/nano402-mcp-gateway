import { existsSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import type {
  ChallengeRecord,
  ClaimedBlockRecord,
  CreditFromBlockInput,
  CreditFromBlockResult,
  DebitResult,
  IssueChallengeInput,
  LedgerClient,
  RedeemInput,
  RedeemResult,
  VerifyChallengeInput,
  VerifyChallengeResult,
} from "./nano402/ledger-do";
import { isValidBlockHash, normalizeNanoAddress } from "./nano402/x402";

const UINT_RE = /^\d+$/;

interface PersistedGatewayLedger {
  version: 1;
  sessions: Array<[string, string]>;
  claimedBlocks: Array<[string, ClaimedBlockRecord]>;
  usedChallenges: Array<[string, number]>;
}

/**
 * Atomic file-backed LedgerClient for standalone Node.js MCP gateways.
 * Survives process restarts so prepaid session balances and anti-replay persist.
 */
export class PersistentLedgerClient implements LedgerClient {
  private readonly ledgerFile?: string;
  private readonly nowSeconds: () => number;
  private readonly sessions = new Map<string, string>();
  private readonly claimedBlocks = new Map<string, ClaimedBlockRecord>();
  private readonly usedChallenges = new Map<string, number>();
  private readonly challenges = new Map<string, ChallengeRecord>();
  private seq = 0;

  constructor(ledgerFile?: string, nowSeconds: () => number = () => Math.floor(Date.now() / 1000)) {
    this.ledgerFile = ledgerFile;
    this.nowSeconds = nowSeconds;
    if (ledgerFile && existsSync(ledgerFile)) {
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
          !entry[1] ||
          typeof entry[1] !== "object"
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
    }
  }

  private prune(now: number): void {
    for (const [h, rec] of this.claimedBlocks) {
      if (typeof rec.expiresAt === "number" && rec.expiresAt > 0 && rec.expiresAt <= now) {
        this.claimedBlocks.delete(h);
      }
    }
    for (const [cid, exp] of this.usedChallenges) {
      if (exp > 0 && exp <= now) {
        this.usedChallenges.delete(cid);
      }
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
    };
    const tmp = `${this.ledgerFile}.tmp-${process.pid}-${++this.seq}`;
    try {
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
        const exp = (input.challengeExpiresAt ?? now + 120) + 120;
        this.usedChallenges.set(input.challengeId, exp);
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
        chal.redeemed = true;
        chal.blockHash = upper;
      }
    }

    const expiresAt =
      input.blockTtlSeconds === null
        ? undefined
        : now + (input.blockTtlSeconds ?? 86_400);
    this.claimedBlocks.set(upper, {
      hash: upper,
      payer: input.payer,
      amountRaw: input.amountRaw,
      resource: input.resource,
      challengeId: input.challengeId,
      redeemedAt: now,
      expiresAt,
    });
    this.save(now);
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
    this.claimedBlocks.set(upper, { hash: upper, redeemedAt: now });
    this.save(now);
    return { claimed: true, status: 200 };
  }

  async credit(sessionId: string, amountRaw: string): Promise<{ balanceRaw: string }> {
    if (!UINT_RE.test(amountRaw)) {
      throw new Error("Invalid amountRaw (expected non-negative integer string)");
    }
    const prev = BigInt(this.sessions.get(sessionId) ?? "0");
    const next = (prev + BigInt(amountRaw)).toString();
    this.sessions.set(sessionId, next);
    this.save(this.nowSeconds());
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
      this.usedChallenges.set(input.intentId, (input.intentExpiresAt ?? now + 300) + 120);
    }
    const expiresAt =
      input.blockTtlSeconds === null
        ? undefined
        : now + (input.blockTtlSeconds ?? 86_400);
    this.claimedBlocks.set(upper, {
      hash: upper,
      payer: input.payer,
      amountRaw: input.amountRaw,
      redeemedAt: now,
      expiresAt,
    });
    const prev = BigInt(this.sessions.get(input.sessionId) ?? "0");
    const balanceRaw = (prev + BigInt(input.amountRaw)).toString();
    this.sessions.set(input.sessionId, balanceRaw);
    this.save(now);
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
    const cost = BigInt(costRaw);
    if (prev < cost) {
      return { ok: false, status: 402, balanceRaw: prev.toString(), error: "Insufficient session balance" };
    }
    const next = (prev - cost).toString();
    this.sessions.set(sessionId, next);
    this.save(this.nowSeconds());
    return { ok: true, status: 200, balanceRaw: next };
  }

  async balance(sessionId: string): Promise<{ balanceRaw: string }> {
    return { balanceRaw: this.sessions.get(sessionId) ?? "0" };
  }
}
