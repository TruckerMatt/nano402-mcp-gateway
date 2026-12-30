import { decodeBase64ToBytes, encodeBytesToBase64Url } from "./x402";

export interface SessionTokenPayload {
  sid: string;
  iat: number;
  exp: number;
}

export interface SignSessionTokenOptions {
  ttlSeconds?: number;
  nowSeconds?: number;
}

export interface VerifySessionTokenOptions {
  nowSeconds?: number;
  requireExp?: boolean;
  clockSkewSeconds?: number;
  /** Also accept a correctly signed token that expired less than this long ago (renewal only). */
  expiredGraceSeconds?: number;
}

export type VerifySessionTokenResult =
  | { valid: true; payload: SessionTokenPayload }
  | { valid: false; error: string };

const PLACEHOLDER_SECRET_RE = /change[-_ ]?me|replace[-_ ]?me|your[-_ ]secret|placeholder/i;

/** True for the example values shipped in templates, which anyone could sign tokens with. */
export function isPlaceholderSecret(secret: string | undefined): boolean {
  return secret !== undefined && PLACEHOLDER_SECRET_RE.test(secret);
}

export const PLACEHOLDER_SECRET_ERROR =
  "Server misconfigured: SESSION_SECRET or CHALLENGE_SECRET is still the example value; set a long random secret";

const DEFAULT_SESSION_TTL_SECONDS = 86_400;
const STRICT_B64URL_RE = /^[A-Za-z0-9_-]+$/;
const BEARER_HEADER_RE = /^bearer\s+(\S+)$/i;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}

export function parseBearerToken(
  authHeader: string | undefined | null
): string | null {
  if (!authHeader) return null;
  const match = BEARER_HEADER_RE.exec(authHeader.trim());
  return match ? match[1] : null;
}

export function decodeSessionTokenUnsafe(
  token: string
): Partial<SessionTokenPayload> | null {
  if (!token) return null;
  const parts = token.split(".");
  if (
    parts.length !== 2 ||
    !STRICT_B64URL_RE.test(parts[0]) ||
    !STRICT_B64URL_RE.test(parts[1])
  ) {
    return null;
  }
  try {
    const bytes = decodeBase64ToBytes(parts[0]);
    const parsed = JSON.parse(textDecoder.decode(bytes)) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Partial<SessionTokenPayload>;
  } catch {
    return null;
  }
}

export async function signSessionToken(
  sessionId: string,
  secret: string,
  options: SignSessionTokenOptions = {}
): Promise<string> {
  if (!sessionId || !sessionId.trim()) {
    throw new Error("sessionId must be a non-empty string");
  }
  if (!secret) {
    throw new Error("secret must be a non-empty string");
  }

  const ttlSeconds = options.ttlSeconds ?? DEFAULT_SESSION_TTL_SECONDS;
  if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
    throw new Error("ttlSeconds must be a positive number");
  }

  const iat = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const payload: SessionTokenPayload = {
    sid: sessionId,
    iat,
    exp: iat + Math.floor(ttlSeconds),
  };

  const payloadB64 = encodeBytesToBase64Url(
    textEncoder.encode(JSON.stringify(payload))
  );
  const key = await importHmacKey(secret);
  const sigBuffer = await crypto.subtle.sign(
    "HMAC",
    key,
    textEncoder.encode(payloadB64)
  );
  const sigB64 = encodeBytesToBase64Url(new Uint8Array(sigBuffer));
  return `${payloadB64}.${sigB64}`;
}

export async function verifySessionToken(
  token: string,
  secret: string,
  options: VerifySessionTokenOptions = {}
): Promise<VerifySessionTokenResult> {
  if (!token || !secret) {
    return { valid: false, error: "Missing token or secret" };
  }

  const parts = token.split(".");
  if (
    parts.length !== 2 ||
    !STRICT_B64URL_RE.test(parts[0]) ||
    !STRICT_B64URL_RE.test(parts[1])
  ) {
    return { valid: false, error: "Malformed session token format" };
  }

  const [payloadB64, sigB64] = parts;

  let sigBytes: Uint8Array;
  try {
    sigBytes = decodeBase64ToBytes(sigB64);
  } catch {
    return { valid: false, error: "Invalid session token signature encoding" };
  }

  const key = await importHmacKey(secret);
  const isSigValid = await crypto.subtle.verify(
    "HMAC",
    key,
    sigBytes as BufferSource,
    textEncoder.encode(payloadB64)
  );

  if (!isSigValid) {
    return { valid: false, error: "Invalid session token signature" };
  }

  let payload: Partial<SessionTokenPayload>;
  try {
    const payloadBytes = decodeBase64ToBytes(payloadB64);
    payload = JSON.parse(
      textDecoder.decode(payloadBytes)
    ) as Partial<SessionTokenPayload>;
  } catch {
    return { valid: false, error: "Invalid session token payload" };
  }

  if (
    !payload ||
    typeof payload !== "object" ||
    typeof payload.sid !== "string" ||
    payload.sid.trim().length === 0 ||
    typeof payload.iat !== "number" ||
    !Number.isFinite(payload.iat)
  ) {
    return { valid: false, error: "Invalid session token claims" };
  }

  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const clockSkewSeconds = options.clockSkewSeconds ?? 60;
  if (payload.iat > now + clockSkewSeconds) {
    return { valid: false, error: "Session token iat is in the future" };
  }

  const requireExp = options.requireExp ?? true;
  if (payload.exp === undefined) {
    if (requireExp) {
      return { valid: false, error: "Session token missing exp claim" };
    }
  } else {
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
      return { valid: false, error: "Invalid session token exp claim" };
    }
    if (now >= payload.exp + Math.max(0, options.expiredGraceSeconds ?? 0)) {
      return { valid: false, error: "Session token expired" };
    }
  }

  return { valid: true, payload: payload as SessionTokenPayload };
}
