import { verifyChallengeToken } from "./challenge";
import type { LedgerClient } from "./ledger-do";
import type { NanoRpcClient } from "./rpc";
import {
  decodePaymentSignature,
  isValidNanoAddress,
  normalizeNanoAddress,
  resolveCandidateBlockHash,
  verifyAndSettleNanoPayment,
  type NanoNetwork,
  type NanoPaymentProof,
  type VerifyPaymentOptions,
  type VerifyPaymentResult,
} from "./x402";

/**
 * How long after a challenge expired its payment can still be handed in, provided the payment
 * itself was made in time. Lets a payer recover from a lost response or a server outage.
 */
export const DEFAULT_LATE_PROOF_GRACE_SECONDS = 3600;

export interface SettlementOptions {
  ledger: LedgerClient;
  rpc: NanoRpcClient | null;
  /** What is being bought, e.g. "GET /api/paid". */
  resource: string;
  payTo: string;
  network: NanoNetwork;
  priceRaw: bigint;
  challengeSecret?: string;
  /** Must equal the `aud` the challenge was signed with. Omit when tokens are not bound to a site. */
  audience?: string;
  requireChallenge: boolean;
  requireConfirmed: boolean;
  strictTimestamp: boolean;
  confirmTimeoutMs: number;
  confirmPollIntervalMs: number;
  maxBlockAgeSeconds: number;
  lateProofGraceSeconds?: number;
  /** Time the request arrived; challenge expiry is judged against this. */
  requestReceivedAt: number;
  nowSeconds: () => number;
}

export type SettlementResult =
  | {
      ok: true;
      hash: string;
      payer?: string;
      amountRaw: string;
      /** Pass to ledger.markRedemptionFailed when the paid handler fails. */
      challengeId?: string;
      /** True when an earlier attempt was paid but its handler failed. */
      resumed: boolean;
    }
  | {
      ok: false;
      status: number;
      code?: string;
      error: string;
      retryAfterSeconds?: number;
    };

function fail(status: number, error: string, code?: string): SettlementResult {
  return { ok: false, status, error, ...(code ? { code } : {}) };
}

function nonEmpty(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

/** How long a redeemed block must be remembered so that it cannot be redeemed twice. */
export function redeemedBlockTtlSeconds(opts: {
  strictTimestamp: boolean;
  maxBlockAgeSeconds: number;
  lateProofGraceSeconds: number;
  challengeLifetimeSeconds: number;
}): number | null {
  // Without a trusted timestamp an old block can never be told apart, so never forget it.
  if (!opts.strictTimestamp) return null;
  return Math.max(
    opts.maxBlockAgeSeconds + 300,
    opts.lateProofGraceSeconds + opts.challengeLifetimeSeconds + 300,
    3600
  );
}

/**
 * Verifies a payment for a challenge that may already have expired. A late proof is accepted
 * only when the payment was made before the expiry, and is never broadcast.
 */
export async function verifyProofForChallenge(
  rpc: NanoRpcClient,
  proof: NanoPaymentProof,
  opts: VerifyPaymentOptions & { maxBlockAgeSeconds: number },
  challenge: { issuedAt: number; expiresAt: number; late: boolean; graceSeconds: number } | null
): Promise<VerifyPaymentResult> {
  if (!challenge?.late) {
    return verifyAndSettleNanoPayment(rpc, proof, {
      ...opts,
      minBlockTimestamp: challenge?.issuedAt,
    });
  }
  const result = await verifyAndSettleNanoPayment(rpc, proof, {
    ...opts,
    minBlockTimestamp: challenge.issuedAt,
    maxBlockTimestamp: challenge.expiresAt,
    maxBlockAgeSeconds: Math.max(
      opts.maxBlockAgeSeconds,
      challenge.graceSeconds + (challenge.expiresAt - challenge.issuedAt) + 120
    ),
    strictTimestamp: true,
    broadcast: false,
  });
  const neverPaid =
    result.code === "BLOCK_TOO_NEW" ||
    (result.code === "RPC_ERROR" && /^block not found/i.test(result.error ?? ""));
  return neverPaid
    ? {
        valid: false,
        code: "CHALLENGE_EXPIRED",
        error: "Payment challenge has expired",
      }
    : result;
}

/**
 * Turns a PAYMENT-SIGNATURE header into a redeemed payment, or into the error to answer with.
 * Shared by every adapter so that they cannot drift apart.
 */
export async function settlePaymentHeader(
  header: string,
  opts: SettlementOptions
): Promise<SettlementResult> {
  const decoded = decodePaymentSignature(header);
  if (!decoded.ok) return fail(402, decoded.error, "INVALID_PAYMENT_HEADER");

  const { accepted, payload } = decoded.value;
  const payTo = normalizeNanoAddress(opts.payTo);

  if (accepted.network !== opts.network) {
    return fail(
      402,
      `Network mismatch: expected ${opts.network}, got ${accepted.network}`,
      "NETWORK_MISMATCH"
    );
  }
  if (
    !isValidNanoAddress(accepted.payTo) ||
    normalizeNanoAddress(accepted.payTo) !== payTo
  ) {
    return fail(
      402,
      "Payment destination does not match merchant address",
      "DESTINATION_MISMATCH"
    );
  }
  if (BigInt(accepted.amount) < opts.priceRaw) {
    return fail(402, "Accepted amount is below required price", "INSUFFICIENT_AMOUNT");
  }

  const payloadChallengeId = nonEmpty(payload.challengeId);
  const extraChallengeId = nonEmpty(accepted.extra?.challengeId);
  if (payloadChallengeId && extraChallengeId && payloadChallengeId !== extraChallengeId) {
    return fail(
      402,
      "Challenge ID mismatch between payload and accepted requirements",
      "CHALLENGE_MISMATCH"
    );
  }

  const candidateHash = resolveCandidateBlockHash(payload);
  const graceSeconds = Math.max(
    0,
    opts.lateProofGraceSeconds ?? DEFAULT_LATE_PROOF_GRACE_SECONDS
  );

  const resume = async (challengeId: string | undefined): Promise<SettlementResult | null> => {
    if (!candidateHash || !challengeId || !opts.ledger.resumeRedemption) return null;
    const res = await opts.ledger.resumeRedemption({
      hash: candidateHash,
      challengeId,
      resource: opts.resource,
    });
    return res.resumed
      ? {
          ok: true,
          hash: candidateHash,
          payer: res.payer,
          amountRaw: res.amountRaw ?? accepted.amount,
          challengeId,
          resumed: true,
        }
      : null;
  };

  let expectedRawAmount = opts.priceRaw;
  let exactAmount = false;
  let challengeId: string | undefined;
  let statelessChallenge = false;
  let challenge: {
    issuedAt: number;
    expiresAt: number;
    late: boolean;
    graceSeconds: number;
  } | null = null;

  if (opts.requireChallenge) {
    const tokenOrId = payloadChallengeId ?? extraChallengeId;
    if (!tokenOrId) {
      return fail(402, "Payment challengeId is required", "CHALLENGE_REQUIRED");
    }

    if (opts.challengeSecret && tokenOrId.includes(".")) {
      // Stateless HMAC challenge: nothing was stored when the 402 was issued.
      const expected = {
        resource: opts.resource,
        payTo,
        network: opts.network,
        audience: opts.audience,
        nowSeconds: opts.requestReceivedAt,
        minAmountRaw: opts.priceRaw,
        graceSeconds,
      };
      const verified = await verifyChallengeToken(tokenOrId, opts.challengeSecret, expected);
      if (!verified.valid) {
        if (verified.code === "CHALLENGE_EXPIRED") {
          // Too late for a new payment, but a recorded one whose handler failed is still owed.
          const signed = await verifyChallengeToken(tokenOrId, opts.challengeSecret, {
            ...expected,
            ignoreExpiry: true,
          });
          const resumed = signed.valid ? await resume(signed.payload.cid) : null;
          if (resumed) return resumed;
        }
        return fail(verified.status, verified.error, verified.code);
      }
      if (BigInt(accepted.amount) !== BigInt(verified.payload.a)) {
        return fail(
          402,
          "Accepted amount does not match signed challenge",
          "CHALLENGE_MISMATCH"
        );
      }
      challengeId = verified.payload.cid;
      expectedRawAmount = BigInt(verified.payload.a);
      exactAmount = verified.payload.ex;
      statelessChallenge = true;
      challenge = {
        issuedAt: verified.payload.iat,
        expiresAt: verified.payload.exp,
        late: opts.requestReceivedAt >= verified.payload.exp,
        graceSeconds,
      };
    } else {
      // Stateful challenge stored in the ledger (no secret configured). No late grace here:
      // unpaid challenges would otherwise have to be stored for much longer.
      const stored = await opts.ledger.verifyChallenge({
        challengeId: tokenOrId,
        resource: opts.resource,
        payTo,
        network: opts.network,
        nowSeconds: opts.requestReceivedAt,
      });
      if (!stored.valid || !stored.challenge) {
        const resumed = await resume(tokenOrId);
        if (resumed) return resumed;
        return fail(
          stored.status,
          stored.error ?? "Invalid payment challenge",
          stored.code
        );
      }
      if (BigInt(accepted.amount) !== BigInt(stored.challenge.amountRaw)) {
        return fail(
          402,
          "Accepted amount does not match issued challenge",
          "CHALLENGE_MISMATCH"
        );
      }
      challengeId = stored.challenge.challengeId;
      expectedRawAmount = BigInt(stored.challenge.amountRaw);
      exactAmount = stored.challenge.exactAmount === true;
      challenge = {
        issuedAt: stored.challenge.issuedAt,
        expiresAt: stored.challenge.expiresAt,
        late: false,
        graceSeconds: 0,
      };
    }
  }

  // Check for a replay BEFORE touching the Nano RPC (blocks RPC amplification).
  if (candidateHash && (await opts.ledger.isBlockClaimed(candidateHash))) {
    return (
      (await resume(challengeId)) ??
      fail(409, "Block already redeemed", "BLOCK_REPLAY")
    );
  }

  if (!opts.rpc) return fail(500, "Server misconfigured: missing NANO_RPC_URL");

  const verification = await verifyProofForChallenge(
    opts.rpc,
    payload,
    {
      expectedPayTo: payTo,
      expectedRawAmount,
      exactAmount,
      requireConfirmed: opts.requireConfirmed,
      confirmTimeoutMs: opts.confirmTimeoutMs,
      confirmPollIntervalMs: opts.confirmPollIntervalMs,
      maxBlockAgeSeconds: opts.maxBlockAgeSeconds,
      strictTimestamp: opts.strictTimestamp,
      nowSeconds: opts.nowSeconds,
    },
    challenge
  );

  if (!verification.valid || !verification.hash || !verification.amountRaw) {
    if (verification.code === "RPC_ERROR") {
      return {
        ok: false,
        status: 503,
        code: verification.code,
        error: verification.error ?? "Nano RPC unavailable",
        retryAfterSeconds: 5,
      };
    }
    return fail(
      402,
      verification.error ?? "Payment verification failed",
      verification.code
    );
  }

  const redeemed = await opts.ledger.redeem({
    hash: verification.hash,
    challengeId,
    requireChallenge: opts.requireChallenge,
    statelessChallenge,
    // The used-challenge marker must outlive the window in which the token is accepted.
    challengeExpiresAt: challenge
      ? challenge.expiresAt + challenge.graceSeconds
      : undefined,
    blockTtlSeconds: redeemedBlockTtlSeconds({
      strictTimestamp: opts.strictTimestamp,
      maxBlockAgeSeconds: opts.maxBlockAgeSeconds,
      lateProofGraceSeconds: graceSeconds,
      challengeLifetimeSeconds: challenge
        ? challenge.expiresAt - challenge.issuedAt
        : 0,
    }),
    resource: opts.resource,
    payTo,
    amountRaw: verification.amountRaw,
    network: opts.network,
    payer: verification.payer,
    // Judge expiry by arrival time so that confirmation polling does not burn funds.
    nowSeconds: opts.requestReceivedAt,
  });
  if (!redeemed.redeemed) {
    // The same proof was used by a parallel request, whose handler may have failed meanwhile.
    const resumed = redeemed.code === "BLOCK_REPLAY" ? await resume(challengeId) : null;
    if (resumed) return resumed;
    return fail(
      redeemed.status,
      redeemed.error ?? "Payment redemption failed",
      redeemed.code
    );
  }

  return {
    ok: true,
    hash: verification.hash,
    payer: verification.payer,
    amountRaw: verification.amountRaw,
    challengeId,
    resumed: false,
  };
}

/**
 * Undoes the effect of a payment whose handler definitely failed: the same proof may be used
 * again, or the prepaid session gets its money back. Never throws, because it runs while
 * another error is already being reported.
 */
export async function releaseFailedPayment(
  ledger: LedgerClient,
  paid:
    | { method: "x402"; hash: string; challengeId?: string }
    | {
        method: "session";
        sessionId: string;
        costRaw: string;
        /** Identifies this refund, so that repeating it cannot pay twice. Random by default. */
        operationId?: string;
      }
): Promise<void> {
  try {
    if (paid.method === "session") {
      const operationId = paid.operationId ?? `refund:${crypto.randomUUID()}`;
      // Repeating is only safe when the ledger promises to apply an operation id once.
      const attempts = ledger.idempotentCredit === true ? 3 : 1;
      for (let attempt = 1; ; attempt++) {
        try {
          await ledger.credit(paid.sessionId, paid.costRaw, operationId);
          break;
        } catch (err) {
          if (attempt >= attempts) throw err;
        }
      }
    } else if (paid.challengeId) {
      await ledger.markRedemptionFailed?.({
        hash: paid.hash,
        challengeId: paid.challengeId,
      });
    }
  } catch (err) {
    console.error("nano402: could not release a failed payment", err);
  }
}
