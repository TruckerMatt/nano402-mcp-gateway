import { isValidBlockHash, normalizeNanoAddress } from "./x402";

const UNSIGNED_INT_RE = /^\d+$/;
const ALARM_INTERVAL_MS = 15 * 60 * 1000;
const DEFAULT_BLOCK_TTL_SECONDS = 24 * 3600;
const USED_CHALLENGE_SKEW_BUFFER_SECONDS = 120;
const DO_DELETE_BATCH_SIZE = 128;
/** Alarm pruning reads the ledger in pages, so memory stays bounded however large it grows. */
const PRUNE_PAGE_SIZE = 128;
const PRUNE_MAX_PAGES_PER_ALARM = 40;
const PRUNE_CONTINUE_DELAY_MS = 1000;
const PRUNE_CURSOR_KEY = "prune:cursor";
const PRUNE_PREFIXES = ["challenge:", "used_chal:", "block:", "credit_op:"];
/**
 * Stored blocks are never deleted earlier than this after their redemption, whatever their own
 * expiresAt says: records written by older releases expire before the newer late-proof window.
 */
const MIN_BLOCK_RETENTION_SECONDS = 7 * 86_400;
/** How long a payment whose handler failed can still be used, also after its challenge expired. */
export const FAILED_REDEMPTION_RETENTION_SECONDS = 7 * 86_400;
const CREDIT_OPERATION_TTL_SECONDS = 7 * 86_400;
/** How often one payment may be used again after the paid handler failed. */
const MAX_REDEMPTION_RESUMES = 5;

export interface ChallengeRecord {
  challengeId: string;
  resource: string;
  payTo: string;
  amountRaw: string;
  network: string;
  exactAmount?: boolean;
  issuedAt: number;
  expiresAt: number;
  redeemed: boolean;
  blockHash?: string;
}

export interface ClaimedBlockRecord {
  hash: string;
  payer?: string;
  amountRaw?: string;
  resource?: string;
  challengeId?: string;
  redeemedAt: number;
  expiresAt?: number;
  /** Session credited by this block (top-ups only). */
  sessionId?: string;
  /** Set while the paid handler is known to have failed, i.e. the payer got nothing yet. */
  failedAt?: number;
  /** Times the same proof was allowed to run the handler again. */
  resumes?: number;
}

export interface RedemptionRef {
  hash: string;
  /** The challenge the block was redeemed with. */
  challengeId: string;
}

export interface ResumeRedemptionResult {
  resumed: boolean;
  payer?: string;
  amountRaw?: string;
}

export interface TopupLookupResult {
  found: boolean;
  sessionId?: string;
  creditedRaw?: string;
  balanceRaw?: string;
  payer?: string;
}

export interface CreditResult {
  balanceRaw: string;
  /** True when this operationId was applied before and nothing was added now. */
  duplicate?: boolean;
}

interface CreditOperation {
  sessionId: string;
  amountRaw: string;
  expiresAt: number;
}

interface UsedChallengeMarker {
  challengeId: string;
  blockHash: string;
  redeemedAt: number;
  expiresAt: number;
}

export interface IssueChallengeInput {
  challengeId?: string;
  resource: string;
  payTo: string;
  amountRaw: string;
  network: string;
  exactAmount?: boolean;
  ttlSeconds?: number;
  nowSeconds?: number;
}

export interface VerifyChallengeInput {
  challengeId: string;
  resource: string;
  payTo: string;
  amountRaw?: string;
  network: string;
  nowSeconds?: number;
  graceSeconds?: number;
}

export interface VerifyChallengeResult {
  valid: boolean;
  status: number;
  challenge?: ChallengeRecord;
  code?:
    | "CHALLENGE_NOT_FOUND"
    | "CHALLENGE_REDEEMED"
    | "CHALLENGE_EXPIRED"
    | "CHALLENGE_MISMATCH";
  error?: string;
}

export interface RedeemInput {
  hash: string;
  challengeId?: string;
  requireChallenge?: boolean;
  /** When true, challengeId was verified via stateless HMAC token; DO only stores single-use marker. */
  statelessChallenge?: boolean;
  challengeExpiresAt?: number;
  /** Seconds before claimed block record may be pruned; null keeps block forever (required when strictTimestamp is false). */
  blockTtlSeconds?: number | null;
  graceSeconds?: number;
  resource?: string;
  payTo?: string;
  amountRaw?: string;
  network?: string;
  payer?: string;
  nowSeconds?: number;
}

export interface RedeemResult {
  redeemed: boolean;
  status: number;
  hash?: string;
  code?:
    | "INVALID_REQUEST"
    | "BLOCK_REPLAY"
    | "CHALLENGE_REQUIRED"
    | "CHALLENGE_NOT_FOUND"
    | "CHALLENGE_REDEEMED"
    | "CHALLENGE_EXPIRED"
    | "CHALLENGE_MISMATCH";
  error?: string;
}

export interface DebitResult {
  ok: boolean;
  status: number;
  balanceRaw: string;
  error?: string;
}

export interface CreditFromBlockInput {
  hash: string;
  sessionId: string;
  amountRaw: string;
  payer?: string;
  intentId?: string;
  intentExpiresAt?: number;
  /** Seconds before claimed block record may be pruned; null keeps block forever (required when strictTimestamp is false). */
  blockTtlSeconds?: number | null;
  nowSeconds?: number;
}

export interface CreditFromBlockResult {
  credited: boolean;
  status: number;
  hash?: string;
  sessionId?: string;
  creditedRaw?: string;
  balanceRaw?: string;
  code?: "INVALID_REQUEST" | "BLOCK_REPLAY" | "INTENT_REDEEMED";
  error?: string;
}

export interface WallMessage {
  id: string;
  author: string;
  text: string;
  transaction?: string;
  payer?: string;
  paidVia: "x402" | "session";
  amountXno: string;
  createdAt: number;
}

export interface AddWallMessageInput {
  text: string;
  author?: string;
  transaction?: string;
  payer?: string;
  paidVia?: "x402" | "session";
  amountXno?: string;
}

const WALL_STORAGE_KEY = "wall:messages";
const WALL_MAX_MESSAGES = 25;
const WALL_MAX_TEXT_LENGTH = 140;
const WALL_MAX_AUTHOR_LENGTH = 32;
const CONTROL_CHARS_RE = /[\u0000-\u001F\u007F]/g;

function sanitizeWallText(raw: string): string {
  return raw.replace(CONTROL_CHARS_RE, " ").replace(/\s+/g, " ").trim();
}

function truncateNanoAddress(address: string): string {
  if (address.length <= 16) return address;
  return `${address.slice(0, 10)}...${address.slice(-6)}`;
}

export interface LedgerClient {
  issueChallenge(input: IssueChallengeInput): Promise<ChallengeRecord>;
  verifyChallenge(input: VerifyChallengeInput): Promise<VerifyChallengeResult>;
  redeem(input: RedeemInput): Promise<RedeemResult>;
  isBlockClaimed(hash: string): Promise<boolean>;
  claimBlock(hash: string): Promise<{ claimed: boolean; status: number; error?: string }>;
  /**
   * Adds to a balance. With an operationId the same credit is applied once, however often it is
   * repeated (remembered for 7 days); reusing an id for another session or amount throws.
   */
  credit(
    sessionId: string,
    amountRaw: string,
    operationId?: string
  ): Promise<CreditResult>;
  /** True when credit() honours operationId. Without it a failed credit is never repeated. */
  readonly idempotentCredit?: boolean;
  creditFromBlock(input: CreditFromBlockInput): Promise<CreditFromBlockResult>;
  debit(sessionId: string, costRaw: string): Promise<DebitResult>;
  balance(sessionId: string): Promise<{ balanceRaw: string }>;

  // Optional so that existing custom stores keep working. Without them a failed handler still
  // consumes the payment, a lost top-up response cannot be fetched again, and expired session
  // tokens cannot be renewed.

  /** Records that the handler paid for by this block failed, so the same proof may resume. */
  markRedemptionFailed?(input: RedemptionRef): Promise<{ marked: boolean }>;
  /**
   * Atomically takes back a redemption marked as failed. Must succeed at most once per failure,
   * and only for the same block, challenge and resource.
   */
  resumeRedemption?(
    input: RedemptionRef & { resource: string }
  ): Promise<ResumeRedemptionResult>;
  /** Finds the session that this block and intent already credited. Never credits. */
  findTopup?(input: RedemptionRef): Promise<TopupLookupResult>;
  /** Permanently blocks a session: debits fail and its tokens can no longer be renewed. */
  revokeSession?(sessionId: string): Promise<void>;
  isSessionRevoked?(sessionId: string): Promise<boolean>;
}

function asClaimedRecord(
  value: boolean | ClaimedBlockRecord | undefined
): ClaimedBlockRecord | null {
  return value && typeof value === "object" ? value : null;
}

/** Returns the updated record, or null when this redemption cannot be marked as failed. */
export function failRedemptionRecord(
  record: ClaimedBlockRecord | null,
  challengeId: string,
  nowSeconds: number
): ClaimedBlockRecord | null {
  if (!record || !challengeId || record.challengeId !== challengeId) return null;
  if (record.sessionId !== undefined || record.failedAt !== undefined) return null;
  return {
    ...record,
    failedAt: nowSeconds,
    // Somebody is still owed a result: keep the record long enough to survive an outage.
    ...(record.expiresAt !== undefined
      ? {
          expiresAt: Math.max(
            record.expiresAt,
            nowSeconds + FAILED_REDEMPTION_RETENTION_SECONDS
          ),
        }
      : {}),
  };
}

function isSameCredit(op: CreditOperation, sessionId: string, amountRaw: string): boolean {
  return op.sessionId === sessionId && BigInt(op.amountRaw) === BigInt(amountRaw);
}

/** Returns the updated record, or null when this proof may not run the handler (again). */
export function resumeRedemptionRecord(
  record: ClaimedBlockRecord | null,
  challengeId: string,
  resource: string
): ClaimedBlockRecord | null {
  if (!record || !challengeId || record.challengeId !== challengeId) return null;
  if (record.resource !== resource || record.failedAt === undefined) return null;
  const resumes = record.resumes ?? 0;
  if (resumes >= MAX_REDEMPTION_RESUMES) return null;
  const { failedAt: _failedAt, ...rest } = record;
  return { ...rest, resumes: resumes + 1 };
}

function isNonNegativeIntString(v: unknown): v is string {
  return typeof v === "string" && UNSIGNED_INT_RE.test(v);
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

function generateChallengeId(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function checkChallengeRecord(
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
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_NOT_FOUND",
      error: "Payment challenge not found",
    };
  }
  if (record.redeemed) {
    return {
      valid: false,
      status: 409,
      code: "CHALLENGE_REDEEMED",
      error: "Payment challenge has already been redeemed",
    };
  }
  const grace = expected.graceSeconds ?? 0;
  if (expected.nowSeconds >= record.expiresAt + grace) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_EXPIRED",
      error: "Payment challenge has expired",
    };
  }
  const amountOk =
    expected.amountRaw === undefined
      ? true
      : record.exactAmount
        ? record.amountRaw === expected.amountRaw
        : BigInt(expected.amountRaw) >= BigInt(record.amountRaw);
  if (
    (expected.resource !== undefined && record.resource !== expected.resource) ||
    (expected.payTo !== undefined &&
      normalizeNanoAddress(record.payTo) !== normalizeNanoAddress(expected.payTo)) ||
    !amountOk ||
    (expected.network !== undefined && record.network !== expected.network)
  ) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_MISMATCH",
      error: "Payment challenge does not match request requirements",
    };
  }
  return { valid: true, status: 200, challenge: record };
}

type StorageLike = Pick<DurableObjectStorage, "get" | "put">;

export class Nano402Ledger implements DurableObject {
  constructor(private readonly state: DurableObjectState) {}

  private async runTxn<T>(fn: (txn: StorageLike) => Promise<T>): Promise<T> {
    if (typeof this.state.storage.transaction === "function") {
      return this.state.storage.transaction(async (txn) => fn(txn));
    }
    return fn(this.state.storage);
  }

  private async ensureAlarm(): Promise<void> {
    if (
      typeof this.state.storage.setAlarm !== "function" ||
      typeof this.state.storage.getAlarm !== "function"
    ) {
      return;
    }
    const existing = await this.state.storage.getAlarm();
    if (existing === null) {
      await this.state.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
    }
  }

  async alarm(): Promise<void> {
    const now = Math.floor(Date.now() / 1000);
    if (
      typeof this.state.storage.list !== "function" ||
      typeof this.state.storage.delete !== "function"
    ) {
      return;
    }

    const storage = this.state.storage;
    const cursor = await storage.get<{ prefix: string; after: string }>(PRUNE_CURSOR_KEY);
    let prefixIndex = cursor ? Math.max(0, PRUNE_PREFIXES.indexOf(cursor.prefix)) : 0;
    let after = cursor?.after;
    let hasRemaining = cursor !== undefined;
    let next: { prefix: string; after: string } | null = null;

    for (let page = 0; prefixIndex < PRUNE_PREFIXES.length; page++) {
      const prefix = PRUNE_PREFIXES[prefixIndex];
      if (page >= PRUNE_MAX_PAGES_PER_ALARM) {
        next = { prefix, after: after ?? prefix };
        break;
      }
      const entries = await storage.list<{ expiresAt?: number; redeemedAt?: number }>({
        prefix,
        limit: PRUNE_PAGE_SIZE,
        ...(after !== undefined ? { startAfter: after } : {}),
      });
      const expired: string[] = [];
      let lastKey: string | undefined;
      for (const [key, value] of entries) {
        lastKey = key;
        if (
          value &&
          typeof value === "object" &&
          typeof value.expiresAt === "number" &&
          value.expiresAt < now &&
          (prefix !== "block:" ||
            (value.redeemedAt ?? 0) + MIN_BLOCK_RETENTION_SECONDS < now)
        ) {
          expired.push(key);
        } else {
          hasRemaining = true;
        }
      }
      // Cloudflare Durable Objects enforce a 128-key maximum per storage.delete(keys[]) call.
      for (let i = 0; i < expired.length; i += DO_DELETE_BATCH_SIZE) {
        await storage.delete(expired.slice(i, i + DO_DELETE_BATCH_SIZE));
      }
      if (entries.size < PRUNE_PAGE_SIZE || lastKey === undefined) {
        prefixIndex += 1;
        after = undefined;
      } else {
        after = lastKey;
      }
    }

    if (next) await storage.put(PRUNE_CURSOR_KEY, next);
    else if (cursor) await storage.delete(PRUNE_CURSOR_KEY);

    if ((next || hasRemaining) && typeof storage.setAlarm === "function") {
      await storage.setAlarm(
        Date.now() + (next ? PRUNE_CONTINUE_DELAY_MS : ALARM_INTERVAL_MS)
      );
    }
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (request.method !== "POST") {
      return Response.json({ error: "Method not allowed" }, { status: 405 });
    }

    let body: Record<string, unknown>;
    try {
      const parsed: unknown = await request.json();
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return Response.json(
          { error: "Request body must be a JSON object" },
          { status: 400 }
        );
      }
      body = parsed as Record<string, unknown>;
    } catch {
      return Response.json({ error: "Invalid JSON body" }, { status: 400 });
    }

    if (url.pathname === "/is-block-claimed") {
      const { hash } = body;
      if (!isNonEmptyString(hash) || !isValidBlockHash(hash)) {
        return Response.json(
          { error: "Invalid block hash (expected 64 hex characters)" },
          { status: 400 }
        );
      }
      const existing = await this.state.storage.get<boolean | ClaimedBlockRecord>(
        `block:${hash.toUpperCase()}`
      );
      return Response.json({ claimed: Boolean(existing) }, { status: 200 });
    }

    if (
      url.pathname === "/mark-redemption-failed" ||
      url.pathname === "/resume-redemption" ||
      url.pathname === "/find-topup"
    ) {
      const { hash, challengeId, resource } = body;
      if (
        !isNonEmptyString(hash) ||
        !isValidBlockHash(hash) ||
        !isNonEmptyString(challengeId)
      ) {
        return Response.json({ error: "Invalid hash or challengeId" }, { status: 400 });
      }
      return this.runTxn(async (txn) => {
        const key = `block:${hash.toUpperCase()}`;
        const record = asClaimedRecord(
          await txn.get<boolean | ClaimedBlockRecord>(key)
        );
        if (url.pathname === "/mark-redemption-failed") {
          const failed = failRedemptionRecord(
            record,
            challengeId,
            Math.floor(Date.now() / 1000)
          );
          if (failed) await txn.put(key, failed);
          return Response.json({ marked: failed !== null });
        }
        if (url.pathname === "/resume-redemption") {
          const resumed = resumeRedemptionRecord(
            record,
            challengeId,
            typeof resource === "string" ? resource : ""
          );
          if (resumed) await txn.put(key, resumed);
          return Response.json({
            resumed: resumed !== null,
            ...(resumed
              ? { payer: resumed.payer, amountRaw: resumed.amountRaw }
              : {}),
          } satisfies ResumeRedemptionResult);
        }
        if (!record || record.challengeId !== challengeId || !record.sessionId) {
          return Response.json({ found: false } satisfies TopupLookupResult);
        }
        return Response.json({
          found: true,
          sessionId: record.sessionId,
          creditedRaw: record.amountRaw,
          balanceRaw: (await txn.get<string>(`bal:${record.sessionId}`)) ?? "0",
          payer: record.payer,
        } satisfies TopupLookupResult);
      });
    }

    if (
      url.pathname === "/revoke-session" ||
      url.pathname === "/is-session-revoked"
    ) {
      const { sessionId } = body;
      if (!isNonEmptyString(sessionId)) {
        return Response.json({ error: "Invalid sessionId" }, { status: 400 });
      }
      const key = `revoked:${sessionId}`;
      if (url.pathname === "/revoke-session") {
        await this.state.storage.put(key, Math.floor(Date.now() / 1000));
        return Response.json({ revoked: true });
      }
      const revoked = await this.state.storage.get<number>(key);
      return Response.json({ revoked: revoked !== undefined });
    }

    if (url.pathname === "/issue-challenge") {
      const {
        resource,
        payTo,
        amountRaw,
        network,
        exactAmount,
        ttlSeconds,
        nowSeconds,
        challengeId,
      } = body;
      if (
        !isNonEmptyString(resource) ||
        !isNonEmptyString(payTo) ||
        !isNonNegativeIntString(amountRaw) ||
        BigInt(amountRaw) <= 0n ||
        !isNonEmptyString(network)
      ) {
        return Response.json(
          { error: "Missing or invalid challenge parameters" },
          { status: 400 }
        );
      }

      const issuedAt =
        typeof nowSeconds === "number" && Number.isFinite(nowSeconds)
          ? Math.floor(nowSeconds)
          : Math.floor(Date.now() / 1000);
      const ttl =
        typeof ttlSeconds === "number" && Number.isFinite(ttlSeconds) && ttlSeconds > 0
          ? Math.floor(ttlSeconds)
          : 120;
      const id = isNonEmptyString(challengeId) ? challengeId : generateChallengeId();

      const res = await this.runTxn(async (txn) => {
        const key = `challenge:${id}`;
        const existing = await txn.get<ChallengeRecord>(key);
        if (existing) {
          return Response.json(
            { error: "Challenge ID already exists", code: "CHALLENGE_EXISTS" },
            { status: 409 }
          );
        }

        const record: ChallengeRecord = {
          challengeId: id,
          resource,
          payTo: normalizeNanoAddress(payTo),
          amountRaw,
          network,
          exactAmount: exactAmount === true,
          issuedAt,
          expiresAt: issuedAt + ttl,
          redeemed: false,
        };

        await txn.put(key, record);
        return Response.json(record, { status: 200 });
      });

      if (res.ok) await this.ensureAlarm();
      return res;
    }

    if (url.pathname === "/verify-challenge") {
      const {
        challengeId,
        resource,
        payTo,
        amountRaw,
        network,
        nowSeconds,
        graceSeconds,
      } = body;
      if (
        !isNonEmptyString(challengeId) ||
        !isNonEmptyString(resource) ||
        !isNonEmptyString(payTo) ||
        !isNonEmptyString(network)
      ) {
        return Response.json(
          { error: "Missing or invalid challenge verification parameters" },
          { status: 400 }
        );
      }

      const now =
        typeof nowSeconds === "number" && Number.isFinite(nowSeconds)
          ? Math.floor(nowSeconds)
          : Math.floor(Date.now() / 1000);

      const record = await this.state.storage.get<ChallengeRecord>(
        `challenge:${challengeId}`
      );
      const check = checkChallengeRecord(record, {
        resource,
        payTo,
        amountRaw: isNonNegativeIntString(amountRaw) ? amountRaw : undefined,
        network,
        nowSeconds: now,
        graceSeconds:
          typeof graceSeconds === "number" && Number.isFinite(graceSeconds)
            ? graceSeconds
            : 0,
      });

      return Response.json(check, { status: check.status });
    }

    if (url.pathname === "/redeem") {
      const res = await this.runTxn(async (txn) => {
        const {
          hash,
          challengeId,
          requireChallenge,
          statelessChallenge,
          challengeExpiresAt,
          blockTtlSeconds,
          graceSeconds,
          resource,
          payTo,
          amountRaw,
          network,
          payer,
          nowSeconds,
        } = body;

        if (!isNonEmptyString(hash) || !isValidBlockHash(hash)) {
          return Response.json(
            {
              redeemed: false,
              status: 400,
              code: "INVALID_REQUEST",
              error: "Invalid block hash (expected 64 hex characters)",
            } satisfies RedeemResult,
            { status: 400 }
          );
        }

        const normalizedHash = hash.toUpperCase();
        const blockKey = `block:${normalizedHash}`;
        const existingBlock = await txn.get<boolean | ClaimedBlockRecord>(blockKey);
        if (existingBlock) {
          return Response.json(
            {
              redeemed: false,
              status: 409,
              code: "BLOCK_REPLAY",
              error: "Block already redeemed",
            } satisfies RedeemResult,
            { status: 409 }
          );
        }

        const now =
          typeof nowSeconds === "number" && Number.isFinite(nowSeconds)
            ? Math.floor(nowSeconds)
            : Math.floor(Date.now() / 1000);

        const blockExpiresAt =
          blockTtlSeconds === null
            ? undefined
            : now +
              (typeof blockTtlSeconds === "number" &&
              Number.isFinite(blockTtlSeconds) &&
              blockTtlSeconds > 0
                ? Math.floor(blockTtlSeconds)
                : DEFAULT_BLOCK_TTL_SECONDS);

        const entries: Record<string, unknown> = {};
        const mustCheckChallenge =
          requireChallenge === true || isNonEmptyString(challengeId);

        if (mustCheckChallenge) {
          if (!isNonEmptyString(challengeId)) {
            return Response.json(
              {
                redeemed: false,
                status: 402,
                code: "CHALLENGE_REQUIRED",
                error: "Payment challengeId is required",
              } satisfies RedeemResult,
              { status: 402 }
            );
          }

          if (statelessChallenge === true) {
            const usedKey = `used_chal:${challengeId}`;
            const alreadyUsed = await txn.get<UsedChallengeMarker>(usedKey);
            if (alreadyUsed) {
              return Response.json(
                {
                  redeemed: false,
                  status: 409,
                  code: "CHALLENGE_REDEEMED",
                  error: "Payment challenge has already been redeemed",
                } satisfies RedeemResult,
                { status: 409 }
              );
            }
            const chalExpiresAt =
              typeof challengeExpiresAt === "number" &&
              Number.isFinite(challengeExpiresAt)
                ? Math.floor(challengeExpiresAt)
                : now + 300;
            entries[usedKey] = {
              challengeId,
              blockHash: normalizedHash,
              redeemedAt: now,
              expiresAt: Math.max(
                chalExpiresAt + USED_CHALLENGE_SKEW_BUFFER_SECONDS,
                now + 180
              ),
            } satisfies UsedChallengeMarker;
          } else {
            const challengeKey = `challenge:${challengeId}`;
            const record = await txn.get<ChallengeRecord>(challengeKey);
            const check = checkChallengeRecord(record, {
              resource: isNonEmptyString(resource) ? resource : undefined,
              payTo: isNonEmptyString(payTo) ? payTo : undefined,
              amountRaw: isNonNegativeIntString(amountRaw) ? amountRaw : undefined,
              network: isNonEmptyString(network) ? network : undefined,
              nowSeconds: now,
              graceSeconds:
                typeof graceSeconds === "number" && Number.isFinite(graceSeconds)
                  ? graceSeconds
                  : 0,
            });
            if (!check.valid || !check.challenge) {
              return Response.json(
                {
                  redeemed: false,
                  status: check.status,
                  code: check.code,
                  error: check.error,
                } satisfies RedeemResult,
                { status: check.status }
              );
            }
            entries[challengeKey] = {
              ...check.challenge,
              redeemed: true,
              blockHash: normalizedHash,
            } satisfies ChallengeRecord;
          }
        }

        entries[blockKey] = {
          hash: normalizedHash,
          payer: isNonEmptyString(payer) ? normalizeNanoAddress(payer) : undefined,
          amountRaw: isNonNegativeIntString(amountRaw) ? amountRaw : undefined,
          resource: isNonEmptyString(resource) ? resource : undefined,
          challengeId: isNonEmptyString(challengeId) ? challengeId : undefined,
          redeemedAt: now,
          ...(blockExpiresAt !== undefined ? { expiresAt: blockExpiresAt } : {}),
        } satisfies ClaimedBlockRecord;

        await txn.put(entries);

        return Response.json(
          {
            redeemed: true,
            status: 200,
            hash: normalizedHash,
          } satisfies RedeemResult,
          { status: 200 }
        );
      });

      if (res.ok) await this.ensureAlarm();
      return res;
    }

    if (url.pathname === "/claim-block") {
      const res = await this.runTxn(async (txn) => {
        const { hash } = body;
        if (!isNonEmptyString(hash) || !isValidBlockHash(hash)) {
          return Response.json(
            { claimed: false, error: "Invalid block hash (expected 64 hex characters)" },
            { status: 400 }
          );
        }
        const normalizedHash = hash.toUpperCase();
        const key = `block:${normalizedHash}`;
        const existing = await txn.get<boolean | ClaimedBlockRecord>(key);
        if (existing) {
          return Response.json(
            { claimed: false, error: "Block already redeemed" },
            { status: 409 }
          );
        }
        const now = Math.floor(Date.now() / 1000);
        await txn.put(key, {
          hash: normalizedHash,
          redeemedAt: now,
          expiresAt: now + DEFAULT_BLOCK_TTL_SECONDS,
        } satisfies ClaimedBlockRecord);
        return Response.json({ claimed: true });
      });

      if (res.ok) await this.ensureAlarm();
      return res;
    }

    if (url.pathname === "/credit-from-block") {
      const res = await this.runTxn(async (txn) => {
        const {
          hash,
          sessionId,
          amountRaw,
          payer,
          intentId,
          intentExpiresAt,
          blockTtlSeconds,
          nowSeconds,
        } = body;
        if (
          !isNonEmptyString(hash) ||
          !isValidBlockHash(hash) ||
          !isNonEmptyString(sessionId) ||
          !isNonNegativeIntString(amountRaw) ||
          BigInt(amountRaw) <= 0n
        ) {
          return Response.json(
            {
              credited: false,
              status: 400,
              code: "INVALID_REQUEST",
              error: "Invalid hash, sessionId, or amountRaw (must be > 0)",
            } satisfies CreditFromBlockResult,
            { status: 400 }
          );
        }

        const normalizedHash = hash.toUpperCase();
        const blockKey = `block:${normalizedHash}`;
        const existingBlock = await txn.get<boolean | ClaimedBlockRecord>(blockKey);
        if (existingBlock) {
          return Response.json(
            {
              credited: false,
              status: 409,
              code: "BLOCK_REPLAY",
              error: "Block already redeemed",
            } satisfies CreditFromBlockResult,
            { status: 409 }
          );
        }

        const now =
          typeof nowSeconds === "number" && Number.isFinite(nowSeconds)
            ? Math.floor(nowSeconds)
            : Math.floor(Date.now() / 1000);

        const entries: Record<string, unknown> = {};

        if (isNonEmptyString(intentId)) {
          const usedKey = `used_chal:${intentId}`;
          const used = await txn.get<UsedChallengeMarker>(usedKey);
          if (used) {
            return Response.json(
              {
                credited: false,
                status: 409,
                code: "INTENT_REDEEMED",
                error: "Top-up intent has already been redeemed",
              } satisfies CreditFromBlockResult,
              { status: 409 }
            );
          }
          const expiresAt =
            typeof intentExpiresAt === "number" && Number.isFinite(intentExpiresAt)
              ? Math.floor(intentExpiresAt)
              : now + 300;
          entries[usedKey] = {
            challengeId: intentId,
            blockHash: normalizedHash,
            redeemedAt: now,
            expiresAt: Math.max(
              expiresAt + USED_CHALLENGE_SKEW_BUFFER_SECONDS,
              now + 180
            ),
          } satisfies UsedChallengeMarker;
        }

        const blockExpiresAt =
          blockTtlSeconds === null
            ? undefined
            : now +
              (typeof blockTtlSeconds === "number" &&
              Number.isFinite(blockTtlSeconds) &&
              blockTtlSeconds > 0
                ? Math.floor(blockTtlSeconds)
                : DEFAULT_BLOCK_TTL_SECONDS);

        const balKey = `bal:${sessionId}`;
        const current = BigInt((await txn.get<string>(balKey)) ?? "0");
        const next = current + BigInt(amountRaw);

        entries[blockKey] = {
          hash: normalizedHash,
          payer: isNonEmptyString(payer) ? normalizeNanoAddress(payer) : undefined,
          amountRaw,
          resource: "session:topup",
          challengeId: isNonEmptyString(intentId) ? intentId : undefined,
          sessionId,
          redeemedAt: now,
          ...(blockExpiresAt !== undefined ? { expiresAt: blockExpiresAt } : {}),
        } satisfies ClaimedBlockRecord;
        entries[balKey] = next.toString();

        await txn.put(entries);

        return Response.json(
          {
            credited: true,
            status: 200,
            hash: normalizedHash,
            sessionId,
            creditedRaw: amountRaw,
            balanceRaw: next.toString(),
          } satisfies CreditFromBlockResult,
          { status: 200 }
        );
      });

      if (res.ok) await this.ensureAlarm();
      return res;
    }

    if (url.pathname === "/credit" || url.pathname === "/credit-once") {
      const once = url.pathname === "/credit-once";
      const res = await this.runTxn(async (txn) => {
        const { sessionId, amountRaw, operationId } = body;
        if (
          !isNonEmptyString(sessionId) ||
          !isNonNegativeIntString(amountRaw) ||
          (once && !isNonEmptyString(operationId))
        ) {
          return Response.json(
            { error: "Invalid sessionId, amountRaw or operationId" },
            { status: 400 }
          );
        }
        const key = `bal:${sessionId}`;
        const current = BigInt((await txn.get<string>(key)) ?? "0");
        const opKey = `credit_op:${String(operationId)}`;
        const earlier = once ? await txn.get<CreditOperation>(opKey) : undefined;
        if (earlier) {
          return isSameCredit(earlier, sessionId, amountRaw)
            ? Response.json({ balanceRaw: current.toString(), duplicate: true })
            : Response.json(
                { error: "operationId was already used for another credit" },
                { status: 409 }
              );
        }
        const next = current + BigInt(amountRaw);
        await txn.put({
          [key]: next.toString(),
          ...(once
            ? {
                [opKey]: {
                  sessionId,
                  amountRaw,
                  expiresAt: Math.floor(Date.now() / 1000) + CREDIT_OPERATION_TTL_SECONDS,
                } satisfies CreditOperation,
              }
            : {}),
        });
        return Response.json({ balanceRaw: next.toString() });
      });
      if (once && res.ok) await this.ensureAlarm();
      return res;
    }

    if (url.pathname === "/debit") {
      return this.runTxn(async (txn) => {
        const { sessionId, costRaw } = body;
        if (!isNonEmptyString(sessionId) || !isNonNegativeIntString(costRaw)) {
          return Response.json(
            { ok: false, error: "Invalid sessionId or costRaw" },
            { status: 400 }
          );
        }
        const key = `bal:${sessionId}`;
        const current = BigInt((await txn.get<string>(key)) ?? "0");
        const cost = BigInt(costRaw);
        if ((await txn.get<number>(`revoked:${sessionId}`)) !== undefined) {
          return Response.json(
            { ok: false, balanceRaw: current.toString(), error: "Session revoked" },
            { status: 401 }
          );
        }
        if (current < cost) {
          return Response.json(
            { ok: false, balanceRaw: current.toString() },
            { status: 402 }
          );
        }
        const next = current - cost;
        await txn.put(key, next.toString());
        return Response.json({ ok: true, balanceRaw: next.toString() });
      });
    }

    if (url.pathname === "/balance") {
      const { sessionId } = body;
      if (!isNonEmptyString(sessionId)) {
        return Response.json({ error: "Invalid sessionId" }, { status: 400 });
      }
      const key = `bal:${sessionId}`;
      const current = (await this.state.storage.get<string>(key)) ?? "0";
      return Response.json({ balanceRaw: current });
    }

    if (url.pathname === "/wall/list") {
      const messages =
        (await this.state.storage.get<WallMessage[]>(WALL_STORAGE_KEY)) ?? [];
      return Response.json({ messages });
    }

    if (url.pathname === "/wall/add") {
      return this.runTxn(async (txn) => {
        const rawText = typeof body.text === "string" ? body.text : "";
        const text = sanitizeWallText(rawText);
        if (text.length < 1 || text.length > WALL_MAX_TEXT_LENGTH) {
          return Response.json(
            {
              error: `Message text must be between 1 and ${WALL_MAX_TEXT_LENGTH} characters`,
            },
            { status: 400 }
          );
        }

        const payer =
          typeof body.payer === "string" && body.payer.trim().length > 0
            ? normalizeNanoAddress(body.payer.trim())
            : undefined;

        const rawAuthor = typeof body.author === "string" ? body.author : "";
        const cleanAuthor = sanitizeWallText(rawAuthor).slice(
          0,
          WALL_MAX_AUTHOR_LENGTH
        );
        const author =
          cleanAuthor.length > 0
            ? cleanAuthor
            : payer
              ? truncateNanoAddress(payer)
              : "Anonymous";

        let transaction: string | undefined;
        if (
          typeof body.transaction === "string" &&
          body.transaction.trim().length > 0
        ) {
          const tx = body.transaction.trim().toUpperCase();
          if (!isValidBlockHash(tx)) {
            return Response.json(
              { error: "Invalid transaction hash (expected 64 hex characters)" },
              { status: 400 }
            );
          }
          transaction = tx;
        }

        const paidVia: "x402" | "session" =
          body.paidVia === "session" ? "session" : "x402";
        const amountXno =
          typeof body.amountXno === "string" && body.amountXno.trim().length > 0
            ? body.amountXno.trim().slice(0, 32)
            : "0.0001";

        const message: WallMessage = {
          id: generateChallengeId(),
          author,
          text,
          ...(transaction ? { transaction } : {}),
          ...(payer ? { payer } : {}),
          paidVia,
          amountXno,
          createdAt: Math.floor(Date.now() / 1000),
        };

        const existing =
          (await txn.get<WallMessage[]>(WALL_STORAGE_KEY)) ?? [];
        const messages = [message, ...existing].slice(0, WALL_MAX_MESSAGES);
        await txn.put(WALL_STORAGE_KEY, messages);

        return Response.json({ message, messages }, { status: 201 });
      });
    }

    return Response.json({ error: "Not found" }, { status: 404 });
  }
}

export function createDurableObjectLedgerClient(
  namespace: DurableObjectNamespace,
  name = "global"
): LedgerClient {
  const getStub = () => namespace.get(namespace.idFromName(name));
  /** Operations sent to an object that cannot deduplicate them yet. Never send those twice. */
  const unprotectedCredits = new Set<string>();

  const post = async (path: string, body: Record<string, unknown>) => {
    const res = await getStub().fetch(`https://ledger${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    let data: Record<string, unknown>;
    try {
      const parsed: unknown = await res.json();
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Non-object JSON response");
      }
      data = parsed as Record<string, unknown>;
    } catch {
      throw new Error(
        `Ledger Durable Object returned invalid JSON for ${path} (HTTP ${res.status})`
      );
    }
    return { res, data };
  };

  return {
    idempotentCredit: true,

    async issueChallenge(input) {
      const { res, data } = await post("/issue-challenge", { ...input });
      if (!res.ok) {
        throw new Error(
          typeof data.error === "string" ? data.error : "Failed to issue challenge"
        );
      }
      return data as unknown as ChallengeRecord;
    },

    async verifyChallenge(input) {
      const { res, data } = await post("/verify-challenge", { ...input });
      return {
        ...(data as unknown as VerifyChallengeResult),
        status: res.status,
      };
    },

    async redeem(input) {
      const { res, data } = await post("/redeem", { ...input });
      return {
        ...(data as unknown as RedeemResult),
        status: res.status,
      };
    },

    async isBlockClaimed(hash) {
      const { res, data } = await post("/is-block-claimed", { hash });
      if (!res.ok) {
        throw new Error(
          typeof data.error === "string" ? data.error : "Failed to check block claim"
        );
      }
      return Boolean(data.claimed);
    },

    async claimBlock(hash) {
      const { res, data } = await post("/claim-block", { hash });
      return {
        claimed: Boolean(data.claimed),
        status: res.status,
        error: typeof data.error === "string" ? data.error : undefined,
      };
    },

    async credit(sessionId, amountRaw, operationId) {
      let { res, data } = await post(operationId ? "/credit-once" : "/credit", {
        sessionId,
        amountRaw,
        ...(operationId ? { operationId } : {}),
      });
      if (operationId && res.status === 404) {
        // During a rollout the object may still run the previous release, which credited nothing.
        if (unprotectedCredits.has(operationId)) {
          throw new Error("Credit outcome is unknown and cannot be repeated safely");
        }
        if (unprotectedCredits.size > 1000) unprotectedCredits.clear();
        unprotectedCredits.add(operationId);
        ({ res, data } = await post("/credit", { sessionId, amountRaw }));
      }
      if (!res.ok) {
        throw new Error(
          typeof data.error === "string" ? data.error : "Failed to credit session"
        );
      }
      return {
        balanceRaw: String(data.balanceRaw ?? "0"),
        ...(data.duplicate === true ? { duplicate: true } : {}),
      };
    },

    async creditFromBlock(input) {
      const { res, data } = await post("/credit-from-block", { ...input });
      return {
        ...(data as unknown as CreditFromBlockResult),
        status: res.status,
      };
    },

    async debit(sessionId, costRaw) {
      const { res, data } = await post("/debit", { sessionId, costRaw });
      return {
        ok: Boolean(data.ok),
        status: res.status,
        balanceRaw: String(data.balanceRaw ?? "0"),
        error: typeof data.error === "string" ? data.error : undefined,
      };
    },

    async balance(sessionId) {
      const { res, data } = await post("/balance", { sessionId });
      if (!res.ok) {
        throw new Error(
          typeof data.error === "string" ? data.error : "Failed to get balance"
        );
      }
      return { balanceRaw: String(data.balanceRaw ?? "0") };
    },

    async markRedemptionFailed(input) {
      const { data } = await post("/mark-redemption-failed", { ...input });
      return { marked: data.marked === true };
    },

    async resumeRedemption(input) {
      const { data } = await post("/resume-redemption", { ...input });
      return { ...(data as unknown as ResumeRedemptionResult), resumed: data.resumed === true };
    },

    async findTopup(input) {
      const { data } = await post("/find-topup", { ...input });
      return { ...(data as unknown as TopupLookupResult), found: data.found === true };
    },

    async revokeSession(sessionId) {
      const { res } = await post("/revoke-session", { sessionId });
      if (!res.ok) throw new Error("Failed to revoke session");
    },

    async isSessionRevoked(sessionId) {
      const { res, data } = await post("/is-session-revoked", { sessionId });
      if (!res.ok) throw new Error("Failed to check session revocation");
      return data.revoked === true;
    },
  };
}

export async function listWallMessages(
  namespace: DurableObjectNamespace,
  name = "global"
): Promise<WallMessage[]> {
  const stub = namespace.get(namespace.idFromName(name));
  const res = await stub.fetch("https://ledger/wall/list", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  if (!res.ok) {
    throw new Error(`Failed to list wall messages (HTTP ${res.status})`);
  }
  const data = (await res.json()) as { messages?: WallMessage[] };
  return Array.isArray(data.messages) ? data.messages : [];
}

export async function addWallMessage(
  namespace: DurableObjectNamespace,
  input: AddWallMessageInput,
  name = "global"
): Promise<{ message: WallMessage; messages: WallMessage[] }> {
  const stub = namespace.get(namespace.idFromName(name));
  const res = await stub.fetch("https://ledger/wall/add", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  const data = (await res.json()) as {
    error?: string;
    message?: WallMessage;
    messages?: WallMessage[];
  };
  if (!res.ok || !data.message || !Array.isArray(data.messages)) {
    throw new Error(
      typeof data.error === "string"
        ? data.error
        : `Failed to add wall message (HTTP ${res.status})`
    );
  }
  return { message: data.message, messages: data.messages };
}

export class InMemoryLedgerClient implements LedgerClient {
  readonly idempotentCredit = true;
  private readonly creditOperations = new Map<string, CreditOperation>();
  private readonly blocks = new Map<string, ClaimedBlockRecord>();
  private readonly challenges = new Map<string, ChallengeRecord>();
  private readonly usedChallenges = new Map<string, UsedChallengeMarker>();
  private readonly balances = new Map<string, bigint>();
  private readonly revokedSessions = new Set<string>();
  private opsSincePrune = 0;

  pruneExpired(nowSeconds = Math.floor(Date.now() / 1000)): number {
    let removed = 0;
    for (const [k, v] of this.challenges) {
      if (v.expiresAt < nowSeconds) {
        this.challenges.delete(k);
        removed += 1;
      }
    }
    for (const [k, v] of this.usedChallenges) {
      if (v.expiresAt < nowSeconds) {
        this.usedChallenges.delete(k);
        removed += 1;
      }
    }
    for (const [k, v] of this.blocks) {
      if (v.expiresAt !== undefined && v.expiresAt < nowSeconds) {
        this.blocks.delete(k);
        removed += 1;
      }
    }
    for (const [k, v] of this.creditOperations) {
      if (v.expiresAt < nowSeconds) this.creditOperations.delete(k);
    }
    return removed;
  }

  private maybePrune(nowSeconds: number): void {
    this.opsSincePrune += 1;
    if (this.opsSincePrune >= 256) {
      this.opsSincePrune = 0;
      this.pruneExpired(nowSeconds);
    }
  }

  async issueChallenge(input: IssueChallengeInput): Promise<ChallengeRecord> {
    if (
      !isNonEmptyString(input.resource) ||
      !isNonEmptyString(input.payTo) ||
      !isNonNegativeIntString(input.amountRaw) ||
      BigInt(input.amountRaw) <= 0n ||
      !isNonEmptyString(input.network)
    ) {
      throw new Error("Missing or invalid challenge parameters");
    }

    const issuedAt =
      input.nowSeconds !== undefined
        ? Math.floor(input.nowSeconds)
        : Math.floor(Date.now() / 1000);
    this.maybePrune(issuedAt);

    const ttl =
      input.ttlSeconds !== undefined && input.ttlSeconds > 0
        ? Math.floor(input.ttlSeconds)
        : 120;
    const challengeId = isNonEmptyString(input.challengeId)
      ? input.challengeId
      : generateChallengeId();

    if (this.challenges.has(challengeId)) {
      throw new Error("Challenge ID already exists");
    }

    const record: ChallengeRecord = {
      challengeId,
      resource: input.resource,
      payTo: normalizeNanoAddress(input.payTo),
      amountRaw: input.amountRaw,
      network: input.network,
      exactAmount: input.exactAmount === true,
      issuedAt,
      expiresAt: issuedAt + ttl,
      redeemed: false,
    };

    this.challenges.set(challengeId, record);
    return { ...record };
  }

  async verifyChallenge(input: VerifyChallengeInput): Promise<VerifyChallengeResult> {
    const now =
      input.nowSeconds !== undefined
        ? Math.floor(input.nowSeconds)
        : Math.floor(Date.now() / 1000);
    const record = this.challenges.get(input.challengeId);
    const result = checkChallengeRecord(record, {
      resource: input.resource,
      payTo: input.payTo,
      amountRaw: input.amountRaw,
      network: input.network,
      nowSeconds: now,
      graceSeconds: input.graceSeconds ?? 0,
    });
    return result.challenge
      ? { ...result, challenge: { ...result.challenge } }
      : result;
  }

  async isBlockClaimed(hash: string): Promise<boolean> {
    if (!isNonEmptyString(hash) || !isValidBlockHash(hash)) return false;
    return this.blocks.has(hash.toUpperCase());
  }

  async redeem(input: RedeemInput): Promise<RedeemResult> {
    if (!isNonEmptyString(input.hash) || !isValidBlockHash(input.hash)) {
      return {
        redeemed: false,
        status: 400,
        code: "INVALID_REQUEST",
        error: "Invalid block hash (expected 64 hex characters)",
      };
    }

    const normalizedHash = input.hash.toUpperCase();
    if (this.blocks.has(normalizedHash)) {
      return {
        redeemed: false,
        status: 409,
        code: "BLOCK_REPLAY",
        error: "Block already redeemed",
      };
    }

    const now =
      input.nowSeconds !== undefined
        ? Math.floor(input.nowSeconds)
        : Math.floor(Date.now() / 1000);
    this.maybePrune(now);

    const blockExpiresAt =
      input.blockTtlSeconds === null
        ? undefined
        : now +
          (input.blockTtlSeconds !== undefined && input.blockTtlSeconds > 0
            ? Math.floor(input.blockTtlSeconds)
            : DEFAULT_BLOCK_TTL_SECONDS);

    const mustCheckChallenge =
      input.requireChallenge === true || isNonEmptyString(input.challengeId);
    let updatedChallenge: ChallengeRecord | undefined;
    let usedMarker: UsedChallengeMarker | undefined;

    if (mustCheckChallenge) {
      if (!isNonEmptyString(input.challengeId)) {
        return {
          redeemed: false,
          status: 402,
          code: "CHALLENGE_REQUIRED",
          error: "Payment challengeId is required",
        };
      }

      if (input.statelessChallenge) {
        if (this.usedChallenges.has(input.challengeId)) {
          return {
            redeemed: false,
            status: 409,
            code: "CHALLENGE_REDEEMED",
            error: "Payment challenge has already been redeemed",
          };
        }
        usedMarker = {
          challengeId: input.challengeId,
          blockHash: normalizedHash,
          redeemedAt: now,
          expiresAt: Math.max(
            (input.challengeExpiresAt ?? now + 300) +
              USED_CHALLENGE_SKEW_BUFFER_SECONDS,
            now + 180
          ),
        };
      } else {
        const record = this.challenges.get(input.challengeId);
        const check = checkChallengeRecord(record, {
          resource: input.resource,
          payTo: input.payTo,
          amountRaw: input.amountRaw,
          network: input.network,
          nowSeconds: now,
          graceSeconds: input.graceSeconds ?? 0,
        });
        if (!check.valid || !check.challenge) {
          return {
            redeemed: false,
            status: check.status,
            code: check.code,
            error: check.error,
          };
        }
        updatedChallenge = {
          ...check.challenge,
          redeemed: true,
          blockHash: normalizedHash,
        };
      }
    }

    this.blocks.set(normalizedHash, {
      hash: normalizedHash,
      payer: input.payer ? normalizeNanoAddress(input.payer) : undefined,
      amountRaw: input.amountRaw,
      resource: input.resource,
      challengeId: input.challengeId,
      redeemedAt: now,
      ...(blockExpiresAt !== undefined ? { expiresAt: blockExpiresAt } : {}),
    });
    if (usedMarker) {
      this.usedChallenges.set(usedMarker.challengeId, usedMarker);
    }
    if (updatedChallenge) {
      this.challenges.set(updatedChallenge.challengeId, updatedChallenge);
    }

    return { redeemed: true, status: 200, hash: normalizedHash };
  }

  async claimBlock(
    hash: string
  ): Promise<{ claimed: boolean; status: number; error?: string }> {
    if (!isNonEmptyString(hash) || !isValidBlockHash(hash)) {
      return {
        claimed: false,
        status: 400,
        error: "Invalid block hash (expected 64 hex characters)",
      };
    }
    const normalizedHash = hash.toUpperCase();
    if (this.blocks.has(normalizedHash)) {
      return { claimed: false, status: 409, error: "Block already redeemed" };
    }
    const now = Math.floor(Date.now() / 1000);
    this.maybePrune(now);
    this.blocks.set(normalizedHash, {
      hash: normalizedHash,
      redeemedAt: now,
      expiresAt: now + DEFAULT_BLOCK_TTL_SECONDS,
    });
    return { claimed: true, status: 200 };
  }

  async credit(
    sessionId: string,
    amountRaw: string,
    operationId?: string
  ): Promise<CreditResult> {
    if (!isNonEmptyString(sessionId) || !isNonNegativeIntString(amountRaw)) {
      throw new Error("Invalid sessionId or amountRaw");
    }
    const current = this.balances.get(sessionId) ?? 0n;
    if (operationId) {
      const earlier = this.creditOperations.get(operationId);
      if (earlier) {
        if (!isSameCredit(earlier, sessionId, amountRaw)) {
          throw new Error("operationId was already used for another credit");
        }
        return { balanceRaw: current.toString(), duplicate: true };
      }
      this.creditOperations.set(operationId, {
        sessionId,
        amountRaw,
        expiresAt: Math.floor(Date.now() / 1000) + CREDIT_OPERATION_TTL_SECONDS,
      });
    }
    const next = current + BigInt(amountRaw);
    this.balances.set(sessionId, next);
    return { balanceRaw: next.toString() };
  }

  async creditFromBlock(input: CreditFromBlockInput): Promise<CreditFromBlockResult> {
    if (
      !isNonEmptyString(input.hash) ||
      !isValidBlockHash(input.hash) ||
      !isNonEmptyString(input.sessionId) ||
      !isNonNegativeIntString(input.amountRaw) ||
      BigInt(input.amountRaw) <= 0n
    ) {
      return {
        credited: false,
        status: 400,
        code: "INVALID_REQUEST",
        error: "Invalid hash, sessionId, or amountRaw (must be > 0)",
      };
    }

    const normalizedHash = input.hash.toUpperCase();
    if (this.blocks.has(normalizedHash)) {
      return {
        credited: false,
        status: 409,
        code: "BLOCK_REPLAY",
        error: "Block already redeemed",
      };
    }

    if (isNonEmptyString(input.intentId) && this.usedChallenges.has(input.intentId)) {
      return {
        credited: false,
        status: 409,
        code: "INTENT_REDEEMED",
        error: "Top-up intent has already been redeemed",
      };
    }

    const now =
      input.nowSeconds !== undefined
        ? Math.floor(input.nowSeconds)
        : Math.floor(Date.now() / 1000);
    this.maybePrune(now);

    const blockExpiresAt =
      input.blockTtlSeconds === null
        ? undefined
        : now +
          (input.blockTtlSeconds !== undefined && input.blockTtlSeconds > 0
            ? Math.floor(input.blockTtlSeconds)
            : DEFAULT_BLOCK_TTL_SECONDS);

    const current = this.balances.get(input.sessionId) ?? 0n;
    const next = current + BigInt(input.amountRaw);

    this.blocks.set(normalizedHash, {
      hash: normalizedHash,
      payer: input.payer ? normalizeNanoAddress(input.payer) : undefined,
      amountRaw: input.amountRaw,
      resource: "session:topup",
      challengeId: input.intentId,
      sessionId: input.sessionId,
      redeemedAt: now,
      ...(blockExpiresAt !== undefined ? { expiresAt: blockExpiresAt } : {}),
    });
    if (isNonEmptyString(input.intentId)) {
      this.usedChallenges.set(input.intentId, {
        challengeId: input.intentId,
        blockHash: normalizedHash,
        redeemedAt: now,
        expiresAt: Math.max(
          (input.intentExpiresAt ?? now + 300) +
            USED_CHALLENGE_SKEW_BUFFER_SECONDS,
          now + 180
        ),
      });
    }
    this.balances.set(input.sessionId, next);

    return {
      credited: true,
      status: 200,
      hash: normalizedHash,
      sessionId: input.sessionId,
      creditedRaw: input.amountRaw,
      balanceRaw: next.toString(),
    };
  }

  async debit(sessionId: string, costRaw: string): Promise<DebitResult> {
    if (!isNonEmptyString(sessionId) || !isNonNegativeIntString(costRaw)) {
      return {
        ok: false,
        status: 400,
        balanceRaw: "0",
        error: "Invalid sessionId or costRaw",
      };
    }
    const current = this.balances.get(sessionId) ?? 0n;
    const cost = BigInt(costRaw);
    if (this.revokedSessions.has(sessionId)) {
      return {
        ok: false,
        status: 401,
        balanceRaw: current.toString(),
        error: "Session revoked",
      };
    }
    if (current < cost) {
      return { ok: false, status: 402, balanceRaw: current.toString() };
    }
    const next = current - cost;
    this.balances.set(sessionId, next);
    return { ok: true, status: 200, balanceRaw: next.toString() };
  }

  async balance(sessionId: string): Promise<{ balanceRaw: string }> {
    const current = this.balances.get(sessionId) ?? 0n;
    return { balanceRaw: current.toString() };
  }

  async markRedemptionFailed(input: RedemptionRef): Promise<{ marked: boolean }> {
    const key = input.hash.toUpperCase();
    const failed = failRedemptionRecord(
      this.blocks.get(key) ?? null,
      input.challengeId,
      Math.floor(Date.now() / 1000)
    );
    if (failed) this.blocks.set(key, failed);
    return { marked: failed !== null };
  }

  async resumeRedemption(
    input: RedemptionRef & { resource: string }
  ): Promise<ResumeRedemptionResult> {
    const key = input.hash.toUpperCase();
    const resumed = resumeRedemptionRecord(
      this.blocks.get(key) ?? null,
      input.challengeId,
      input.resource
    );
    if (!resumed) return { resumed: false };
    this.blocks.set(key, resumed);
    return { resumed: true, payer: resumed.payer, amountRaw: resumed.amountRaw };
  }

  async findTopup(input: RedemptionRef): Promise<TopupLookupResult> {
    const record = this.blocks.get(input.hash.toUpperCase());
    if (!record?.sessionId || !input.challengeId || record.challengeId !== input.challengeId) {
      return { found: false };
    }
    return {
      found: true,
      sessionId: record.sessionId,
      creditedRaw: record.amountRaw,
      balanceRaw: (this.balances.get(record.sessionId) ?? 0n).toString(),
      payer: record.payer,
    };
  }

  async revokeSession(sessionId: string): Promise<void> {
    if (!isNonEmptyString(sessionId)) throw new Error("Invalid sessionId");
    this.revokedSessions.add(sessionId);
  }

  async isSessionRevoked(sessionId: string): Promise<boolean> {
    return this.revokedSessions.has(sessionId);
  }
}
