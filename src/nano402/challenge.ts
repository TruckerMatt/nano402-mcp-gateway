import {
  decodeBase64ToBytes,
  encodeBytesToBase64Url,
  normalizeNanoAddress,
  type NanoNetwork,
} from "./x402";

export interface StatelessChallengePayload {
  cid: string; // random unique challenge/intent ID
  r: string; // bound resource, e.g. "GET /api/paid" or "POST session:topup"
  p: string; // normalized merchant payTo
  a: string; // exact or min raw integer amount
  n: NanoNetwork;
  iat: number; // unix seconds
  exp: number; // unix seconds
  ex: boolean; // true if exact amount match is required
  sid?: string; // optional bound sessionId for top-up intents
  /** Site that issued the token. Another site with the same secret and address refuses it. */
  aud?: string;
  /** Set by signChallengeToken. Tokens without it come from releases before the late grace. */
  v?: number;
}

/**
 * Only tokens of this version may be used after they expired. Older releases forgot a redeemed
 * block after one hour, so an expired token of theirs may have been used already with no trace.
 */
export const CHALLENGE_TOKEN_VERSION = 2;

export interface VerifyChallengeTokenExpected {
  /** Omit to accept a token for any resource (read-only lookups only, never redemption). */
  resource?: string;
  payTo: string;
  network: NanoNetwork;
  nowSeconds: number;
  /** Extra time after expiry. Ignored for tokens older than CHALLENGE_TOKEN_VERSION. */
  graceSeconds?: number;
  /**
   * Accept an expired token of any age. Only for finding a payment that is already recorded,
   * never for accepting a new one.
   */
  ignoreExpiry?: boolean;
  /** Refuse tokens that were issued for another site. */
  audience?: string;
  minAmountRaw?: bigint;
  clockSkewSeconds?: number;
}

export type VerifyChallengeTokenResult =
  | { valid: true; status: 200; payload: StatelessChallengePayload }
  | {
      valid: false;
      status: 402;
      code:
        | "CHALLENGE_INVALID"
        | "CHALLENGE_EXPIRED"
        | "CHALLENGE_MISMATCH";
      error: string;
    };

/**
 * How invoice amounts are made unique. Only "raw" (a random 1..10^15 raw offset) exists: the old
 * "wallet" mode had 99 possible offsets, so amounts could be guessed and payments stolen.
 */
export type UniqueInvoiceMode = "raw";

/** Throws for the removed "wallet" mode instead of silently changing what a config means. */
export function assertUniqueInvoiceMode(mode: unknown): asserts mode is UniqueInvoiceMode {
  if (mode !== "raw") {
    throw new Error(
      `Unsupported uniqueInvoiceMode "${String(mode)}": only "raw" is available. The "wallet" mode was removed because its 99 possible amounts let one payer claim another payer's payment.`
    );
  }
}

/** Largest offset that a unique invoice amount can add to the base price. */
export const MAX_INVOICE_OFFSET_RAW = 10n ** 15n;

const STRICT_B64URL_RE = /^[A-Za-z0-9_-]+$/;
const UNSIGNED_INT_RE = /^\d+$/;
const UINT128_MAX = (1n << 128n) - 1n;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

const challengeKeyCache = new Map<string, CryptoKey>();

async function importChallengeKey(secret: string): Promise<CryptoKey> {
  const cached = challengeKeyCache.get(secret);
  if (cached) return cached;
  // Domain-separate challenge signing from session tokens when sharing one secret.
  const derived = await crypto.subtle.digest(
    "SHA-256",
    textEncoder.encode(`nano402:challenge:v1:${secret}`)
  );
  const key = await crypto.subtle.importKey(
    "raw",
    derived,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
  if (challengeKeyCache.size >= 8) {
    const oldest = challengeKeyCache.keys().next().value;
    if (oldest !== undefined) challengeKeyCache.delete(oldest);
  }
  challengeKeyCache.set(secret, key);
  return key;
}

export function generateUniqueInvoiceAmount(
  baseRaw: bigint,
  mode: UniqueInvoiceMode = "raw"
): bigint {
  if (baseRaw < 0n) {
    throw new Error("baseRaw must be non-negative");
  }
  assertUniqueInvoiceMode(mode);
  if (baseRaw + MAX_INVOICE_OFFSET_RAW > UINT128_MAX) {
    throw new Error("baseRaw is too large");
  }
  const buf = new Uint32Array(2);
  crypto.getRandomValues(buf);
  const rand = (BigInt(buf[0]) << 32n) | BigInt(buf[1]); // uniform in [0, 2^64 - 1]
  const offset = (rand % MAX_INVOICE_OFFSET_RAW) + 1n; // in [1, 10^15]
  return baseRaw + offset;
}

export async function signChallengeToken(
  payload: StatelessChallengePayload,
  secret: string
): Promise<string> {
  if (!secret) {
    throw new Error("secret must be a non-empty string");
  }
  const payloadB64 = encodeBytesToBase64Url(
    textEncoder.encode(JSON.stringify({ ...payload, v: CHALLENGE_TOKEN_VERSION }))
  );
  const key = await importChallengeKey(secret);
  const sig = await crypto.subtle.sign(
    "HMAC",
    key,
    textEncoder.encode(payloadB64)
  );
  const sigB64 = encodeBytesToBase64Url(new Uint8Array(sig));
  return `${payloadB64}.${sigB64}`;
}

export async function verifyChallengeToken(
  token: string,
  secret: string,
  expected: VerifyChallengeTokenExpected
): Promise<VerifyChallengeTokenResult> {
  if (!token || !secret) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Missing challenge token or secret",
    };
  }

  const parts = token.split(".");
  if (
    parts.length !== 2 ||
    !STRICT_B64URL_RE.test(parts[0]) ||
    !STRICT_B64URL_RE.test(parts[1])
  ) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Malformed challenge token",
    };
  }

  const [payloadB64, sigB64] = parts;
  let sigBytes: Uint8Array;
  try {
    sigBytes = decodeBase64ToBytes(sigB64);
  } catch {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Invalid challenge signature encoding",
    };
  }

  const key = await importChallengeKey(secret);
  const ok = await crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes as BufferSource,
    textEncoder.encode(payloadB64)
  );
  if (!ok) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Invalid challenge signature",
    };
  }

  let payload: Partial<StatelessChallengePayload>;
  try {
    payload = JSON.parse(
      textDecoder.decode(decodeBase64ToBytes(payloadB64))
    ) as Partial<StatelessChallengePayload>;
  } catch {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Invalid challenge payload JSON",
    };
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    typeof payload.cid !== "string" ||
    payload.cid.trim().length === 0 ||
    typeof payload.r !== "string" ||
    typeof payload.p !== "string" ||
    typeof payload.a !== "string" ||
    !UNSIGNED_INT_RE.test(payload.a) ||
    BigInt(payload.a) <= 0n ||
    typeof payload.n !== "string" ||
    typeof payload.iat !== "number" ||
    !Number.isFinite(payload.iat) ||
    typeof payload.exp !== "number" ||
    !Number.isFinite(payload.exp) ||
    typeof payload.ex !== "boolean" ||
    (payload.sid !== undefined &&
      (typeof payload.sid !== "string" || payload.sid.trim().length === 0)) ||
    (payload.aud !== undefined && typeof payload.aud !== "string") ||
    (payload.v !== undefined && typeof payload.v !== "number")
  ) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Invalid challenge claims",
    };
  }

  const clockSkewSeconds = expected.clockSkewSeconds ?? 60;
  if (payload.iat > expected.nowSeconds + clockSkewSeconds) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_INVALID",
      error: "Challenge issuedAt is in the future",
    };
  }

  const isCurrentVersion = (payload.v ?? 1) >= CHALLENGE_TOKEN_VERSION;
  const graceSeconds = isCurrentVersion ? (expected.graceSeconds ?? 0) : 0;
  if (!expected.ignoreExpiry && expected.nowSeconds >= payload.exp + graceSeconds) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_EXPIRED",
      error: "Payment challenge has expired",
    };
  }

  if (
    (expected.resource !== undefined && payload.r !== expected.resource) ||
    normalizeNanoAddress(payload.p) !== normalizeNanoAddress(expected.payTo) ||
    payload.n !== expected.network ||
    // A current token without a site was issued by a server that does not bind its tokens.
    (expected.audience !== undefined &&
      (isCurrentVersion || payload.aud !== undefined) &&
      payload.aud !== expected.audience)
  ) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_MISMATCH",
      error: "Payment challenge does not match request requirements",
    };
  }

  if (
    expected.minAmountRaw !== undefined &&
    BigInt(payload.a) < expected.minAmountRaw
  ) {
    return {
      valid: false,
      status: 402,
      code: "CHALLENGE_MISMATCH",
      error: "Challenge amount is below required price",
    };
  }

  return {
    valid: true,
    status: 200,
    payload: payload as StatelessChallengePayload,
  };
}
