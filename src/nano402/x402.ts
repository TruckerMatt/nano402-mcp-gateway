import { computeStateBlockHash, nanoAddressToPublicKey } from "./blake2b";
import type { NanoRpcClient, NanoSignedStateBlock } from "./rpc";

export const RAW_PER_XNO = 10n ** 30n;
export const X402_VERSION = 2 as const;

export type NanoNetwork = "nano:mainnet" | "nano:beta" | "nano:test";

const VALID_NETWORKS = new Set<string>([
  "nano:mainnet",
  "nano:beta",
  "nano:test",
]);

export interface ResourceInfo {
  url: string;
  description?: string;
  mimeType?: string;
}

export interface PaymentRequirements {
  scheme: "exact";
  network: NanoNetwork;
  asset: "XNO";
  amount: string; // positive raw integer string
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: {
    challengeId?: string;
    expiresAt?: number;
    amountXno?: string;
    wsUrl?: string;
    exactAmount?: boolean;
    [key: string]: unknown;
  };
}

export interface PaymentRequired {
  x402Version: 2;
  error?: string;
  message?: string;
  resource: ResourceInfo;
  accepts: PaymentRequirements[];
}

export interface NanoPaymentProof {
  block?: NanoSignedStateBlock;
  hash?: string;
  challengeId?: string;
}

export interface PaymentPayload {
  x402Version: 2;
  accepted: PaymentRequirements;
  payload: NanoPaymentProof;
  resource?: ResourceInfo;
}

export interface SettleResponse {
  success: boolean;
  transaction: string;
  network: NanoNetwork;
  payer?: string;
  errorReason?: string;
}

export interface VerifyPaymentOptions {
  expectedPayTo: string;
  expectedRawAmount: bigint;
  /** When true, block amount must exactly equal expectedRawAmount (blocks front-running & collisions). */
  exactAmount?: boolean;
  requireConfirmed?: boolean;
  confirmTimeoutMs?: number;
  confirmPollIntervalMs?: number;
  maxPollAttempts?: number;
  minBlockTimestamp?: number;
  maxBlockAgeSeconds?: number;
  clockSkewSeconds?: number;
  /** Defaults to true whenever minBlockTimestamp or maxBlockAgeSeconds is specified. */
  strictTimestamp?: boolean;
  nowSeconds?: () => number;
}

export type VerifyPaymentErrorCode =
  | "INVALID_PROOF"
  | "BROADCAST_FAILED"
  | "RPC_ERROR"
  | "BLOCK_MISMATCH"
  | "WRONG_SUBTYPE"
  | "DESTINATION_MISMATCH"
  | "INSUFFICIENT_AMOUNT"
  | "AMOUNT_MISMATCH"
  | "NOT_CONFIRMED"
  | "BLOCK_TOO_OLD"
  | "TIMESTAMP_MISSING"
  | "TIMESTAMP_INVALID";

export interface VerifyPaymentResult {
  valid: boolean;
  hash?: string;
  payer?: string;
  amountRaw?: string;
  confirmed?: boolean;
  code?: VerifyPaymentErrorCode;
  error?: string;
}

const XNO_DECIMAL_RE = /^\d+(?:\.\d{1,30})?$/;
const UNSIGNED_INT_RE = /^\d+$/;
const UINT128_MAX = (1n << 128n) - 1n;
const BLOCK_HASH_RE = /^[0-9a-fA-F]{64}$/;
const SIGNATURE_RE = /^[0-9a-fA-F]{128}$/;
const WORK_RE = /^[0-9a-fA-F]{16}$/;
const ALREADY_EXISTS_RE = /old block|already exists|already known/i;

const MIN_POLL_INTERVAL_MS = 50;
const DEFAULT_MAX_POLL_ATTEMPTS = 20;

export function xnoToRaw(xno: string): bigint {
  const trimmed = xno.trim();
  if (!XNO_DECIMAL_RE.test(trimmed)) {
    throw new Error(
      `Invalid XNO amount "${xno}": expected non-negative decimal with up to 30 fractional digits`
    );
  }
  const [whole, frac = ""] = trimmed.split(".");
  const padded = frac.padEnd(30, "0");
  return BigInt(whole) * RAW_PER_XNO + BigInt(padded);
}

export function rawToXno(raw: bigint | string): string {
  let value: bigint;
  if (typeof raw === "bigint") {
    value = raw;
  } else {
    const trimmed = raw.trim();
    if (!UNSIGNED_INT_RE.test(trimmed)) {
      throw new Error(`Invalid raw amount "${raw}": expected non-negative integer`);
    }
    value = BigInt(trimmed);
  }
  if (value < 0n) {
    throw new Error(`Invalid raw amount "${raw}": must be non-negative`);
  }
  const whole = value / RAW_PER_XNO;
  const frac = value % RAW_PER_XNO;
  if (frac === 0n) {
    return whole.toString();
  }
  const fracStr = frac.toString().padStart(30, "0").replace(/0+$/, "");
  return `${whole.toString()}.${fracStr}`;
}

/** Validates Nano address syntax AND its 5-byte Blake2b-40 checksum. */
export function isValidNanoAddress(addr: string): boolean {
  return nanoAddressToPublicKey(addr) !== null;
}

export function normalizeNanoAddress(addr: string): string {
  if (addr.startsWith("xrb_")) {
    return `nano_${addr.slice(4)}`;
  }
  return addr;
}

export function isValidBlockHash(hash: string): boolean {
  return BLOCK_HASH_RE.test(hash);
}

export function encodeBytesToBase64(bytes: Uint8Array): string {
  const chunkSize = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    let chunk = "";
    for (let j = 0; j < slice.length; j += 1) {
      chunk += String.fromCharCode(slice[j]);
    }
    parts.push(chunk);
  }
  return btoa(parts.join(""));
}

export function encodeBytesToBase64Url(bytes: Uint8Array): string {
  return encodeBytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

export function decodeBase64ToBytes(encoded: string): Uint8Array {
  const trimmed = encoded.trim();
  if (/\s/.test(trimmed)) {
    throw new Error("Base64 header must not contain embedded whitespace");
  }
  const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  const remainder = normalized.length % 4;
  if (remainder === 1) {
    throw new Error("Invalid base64 length");
  }
  const padded =
    remainder === 0 ? normalized : normalized + "=".repeat(4 - remainder);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function encodeBase64Json(value: unknown): string {
  const json = JSON.stringify(value);
  const bytes = new TextEncoder().encode(json);
  return encodeBytesToBase64(bytes);
}

export function decodeBase64Json<T>(
  encoded: string
): { ok: true; value: T } | { ok: false; error: string } {
  if (!encoded || !encoded.trim()) {
    return { ok: false, error: "Empty base64 header" };
  }
  try {
    const bytes = decodeBase64ToBytes(encoded);
    const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(json) as T;
    return { ok: true, value: parsed };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : "Invalid base64 JSON",
    };
  }
}

export function isValidPaymentRequirements(
  value: unknown
): value is PaymentRequirements {
  if (!value || typeof value !== "object") return false;
  const req = value as Partial<PaymentRequirements>;
  if (
    req.scheme !== "exact" ||
    typeof req.network !== "string" ||
    !VALID_NETWORKS.has(req.network) ||
    req.asset !== "XNO" ||
    typeof req.amount !== "string" ||
    !UNSIGNED_INT_RE.test(req.amount) ||
    req.amount.length > 39 ||
    typeof req.payTo !== "string" ||
    !isValidNanoAddress(req.payTo) ||
    typeof req.maxTimeoutSeconds !== "number" ||
    !Number.isFinite(req.maxTimeoutSeconds) ||
    req.maxTimeoutSeconds <= 0
  ) {
    return false;
  }
  const amt = BigInt(req.amount);
  return amt > 0n && amt <= UINT128_MAX;
}

export function encodePaymentRequired(payload: PaymentRequired): string {
  return encodeBase64Json(payload);
}

export function decodePaymentRequired(
  header: string
): { ok: true; value: PaymentRequired } | { ok: false; error: string } {
  const decoded = decodeBase64Json<unknown>(header);
  if (!decoded.ok) return decoded;
  const val = decoded.value as Partial<PaymentRequired> | null;
  if (!val || typeof val !== "object") {
    return { ok: false, error: "PAYMENT-REQUIRED must be a JSON object" };
  }
  if (val.x402Version !== X402_VERSION) {
    return { ok: false, error: "Unsupported x402Version (expected 2)" };
  }
  if (!val.resource || typeof val.resource.url !== "string") {
    return { ok: false, error: "PAYMENT-REQUIRED missing resource.url" };
  }
  if (!Array.isArray(val.accepts) || val.accepts.length === 0) {
    return { ok: false, error: "PAYMENT-REQUIRED missing non-empty accepts array" };
  }
  for (let i = 0; i < val.accepts.length; i++) {
    if (!isValidPaymentRequirements(val.accepts[i])) {
      return {
        ok: false,
        error: `PAYMENT-REQUIRED contains invalid accepts[${i}] entry`,
      };
    }
  }
  return { ok: true, value: val as PaymentRequired };
}

export function decodePaymentSignature(
  header: string
): { ok: true; value: PaymentPayload } | { ok: false; error: string } {
  const decoded = decodeBase64Json<unknown>(header);
  if (!decoded.ok) return decoded;

  const val = decoded.value as Partial<PaymentPayload> | null;
  if (!val || typeof val !== "object") {
    return { ok: false, error: "PAYMENT-SIGNATURE must be a JSON object" };
  }
  if (val.x402Version !== X402_VERSION) {
    return { ok: false, error: "Unsupported x402Version (expected 2)" };
  }
  if (!isValidPaymentRequirements(val.accepted)) {
    return { ok: false, error: "PAYMENT-SIGNATURE has invalid accepted requirements" };
  }
  if (!val.payload || typeof val.payload !== "object" || Array.isArray(val.payload)) {
    return { ok: false, error: "PAYMENT-SIGNATURE missing payload object" };
  }
  return { ok: true, value: val as PaymentPayload };
}

export function encodePaymentResponse(payload: SettleResponse): string {
  return encodeBase64Json(payload);
}

export function decodePaymentResponse(
  header: string
): { ok: true; value: SettleResponse } | { ok: false; error: string } {
  const decoded = decodeBase64Json<unknown>(header);
  if (!decoded.ok) return decoded;
  const val = decoded.value as Partial<SettleResponse> | null;
  if (
    !val ||
    typeof val !== "object" ||
    typeof val.success !== "boolean" ||
    typeof val.transaction !== "string" ||
    typeof val.network !== "string"
  ) {
    return { ok: false, error: "Invalid PAYMENT-RESPONSE payload" };
  }
  return { ok: true, value: val as SettleResponse };
}

export interface BuildPaymentRequiredOptions {
  resource: ResourceInfo;
  payTo: string;
  amountRaw: bigint | string;
  network?: NanoNetwork;
  maxTimeoutSeconds?: number;
  challengeId?: string;
  expiresAt?: number;
  wsUrl?: string;
  exactAmount?: boolean;
  error?: string;
  message?: string;
}

export function buildPaymentRequired(
  opts: BuildPaymentRequiredOptions
): PaymentRequired {
  let amountBigInt: bigint;
  if (typeof opts.amountRaw === "bigint") {
    amountBigInt = opts.amountRaw;
  } else {
    if (!UNSIGNED_INT_RE.test(opts.amountRaw)) {
      throw new Error(
        `Invalid amountRaw "${opts.amountRaw}": expected positive base-10 integer string`
      );
    }
    amountBigInt = BigInt(opts.amountRaw);
  }
  if (amountBigInt <= 0n || amountBigInt > UINT128_MAX) {
    throw new Error("amountRaw must be between 1 and UINT128_MAX");
  }

  const network: NanoNetwork = opts.network ?? "nano:mainnet";
  const maxTimeoutSeconds = opts.maxTimeoutSeconds ?? 120;

  const extra: NonNullable<PaymentRequirements["extra"]> = {
    amountXno: rawToXno(amountBigInt),
  };
  if (opts.challengeId) extra.challengeId = opts.challengeId;
  if (opts.expiresAt !== undefined) extra.expiresAt = opts.expiresAt;
  if (opts.wsUrl) extra.wsUrl = opts.wsUrl;
  if (opts.exactAmount !== undefined) extra.exactAmount = opts.exactAmount;

  const paymentRequired: PaymentRequired = {
    x402Version: X402_VERSION,
    resource: opts.resource,
    accepts: [
      {
        scheme: "exact",
        network,
        asset: "XNO",
        amount: amountBigInt.toString(),
        payTo: normalizeNanoAddress(opts.payTo),
        maxTimeoutSeconds,
        extra,
      },
    ],
  };

  if (opts.error) paymentRequired.error = opts.error;
  if (opts.message) paymentRequired.message = opts.message;

  return paymentRequired;
}

export function isWellFormedSignedBlock(
  block: unknown
): block is NanoSignedStateBlock {
  if (!block || typeof block !== "object") return false;
  const b = block as Record<string, unknown>;
  return (
    b.type === "state" &&
    typeof b.account === "string" &&
    isValidNanoAddress(b.account) &&
    typeof b.previous === "string" &&
    isValidBlockHash(b.previous) &&
    typeof b.representative === "string" &&
    isValidNanoAddress(b.representative) &&
    typeof b.balance === "string" &&
    UNSIGNED_INT_RE.test(b.balance) &&
    b.balance.length <= 39 &&
    BigInt(b.balance) <= UINT128_MAX &&
    typeof b.link === "string" &&
    isValidBlockHash(b.link) &&
    typeof b.signature === "string" &&
    SIGNATURE_RE.test(b.signature) &&
    typeof b.work === "string" &&
    WORK_RE.test(b.work)
  );
}

function blockContentsMatch(
  submitted: NanoSignedStateBlock,
  ledgerContents?: Partial<NanoSignedStateBlock>
): boolean {
  if (!ledgerContents) return false;
  if (!ledgerContents.account || !ledgerContents.representative) return false;
  return (
    normalizeNanoAddress(ledgerContents.account) ===
      normalizeNanoAddress(submitted.account) &&
    normalizeNanoAddress(ledgerContents.representative) ===
      normalizeNanoAddress(submitted.representative) &&
    ledgerContents.previous?.toUpperCase() === submitted.previous.toUpperCase() &&
    ledgerContents.balance === submitted.balance &&
    ledgerContents.link?.toUpperCase() === submitted.link.toUpperCase() &&
    ledgerContents.signature?.toUpperCase() === submitted.signature.toUpperCase()
  );
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function resolveCandidateBlockHash(proof: NanoPaymentProof): string | null {
  // Always prefer computing hash from signed block so a fake proof.hash cannot bypass pre-RPC replay checks.
  if (proof.block && isWellFormedSignedBlock(proof.block)) {
    return computeStateBlockHash(proof.block);
  }
  if (typeof proof.hash === "string" && isValidBlockHash(proof.hash)) {
    return proof.hash.toUpperCase();
  }
  return null;
}

export async function verifyAndSettleNanoPayment(
  rpc: NanoRpcClient,
  proof: NanoPaymentProof,
  opts: VerifyPaymentOptions
): Promise<VerifyPaymentResult> {
  const hasBlock = proof.block !== undefined;
  const hasHash = typeof proof.hash === "string" && proof.hash.length > 0;

  if (!hasBlock && !hasHash) {
    return {
      valid: false,
      code: "INVALID_PROOF",
      error: "Payment proof must include a signed block or a block hash",
    };
  }

  if (hasBlock && !isWellFormedSignedBlock(proof.block)) {
    return {
      valid: false,
      code: "INVALID_PROOF",
      error: "Malformed Nano signed state block",
    };
  }

  if (hasHash && !isValidBlockHash(proof.hash!)) {
    return {
      valid: false,
      code: "INVALID_PROOF",
      error: "Invalid Nano block hash (expected 64 hex characters)",
    };
  }

  let resolvedHash: string;
  let verifyContentIntegrity = false;

  if (hasBlock) {
    const proc = await rpc.process(proof.block!, "send");
    if (proc.hash && isValidBlockHash(proc.hash)) {
      resolvedHash = proc.hash.toUpperCase();
      if (hasHash && proof.hash!.toUpperCase() !== resolvedHash) {
        return {
          valid: false,
          code: "BLOCK_MISMATCH",
          error: "Provided block hash does not match processed block hash",
        };
      }
    } else if (proc.error && ALREADY_EXISTS_RE.test(proc.error)) {
      const fallbackHash = hasHash
        ? proof.hash!.toUpperCase()
        : computeStateBlockHash(proof.block!);
      if (!fallbackHash) {
        return {
          valid: false,
          code: "BROADCAST_FAILED",
          error: proc.error,
        };
      }
      resolvedHash = fallbackHash;
      verifyContentIntegrity = true;
    } else {
      return {
        valid: false,
        code: "BROADCAST_FAILED",
        error: proc.error ?? "Block broadcast failed",
      };
    }
  } else {
    resolvedHash = proof.hash!.toUpperCase();
  }

  const requireConfirmed = opts.requireConfirmed ?? true;
  const confirmTimeoutMs = Math.max(0, opts.confirmTimeoutMs ?? 3000);
  const confirmPollIntervalMs = Math.max(
    MIN_POLL_INTERVAL_MS,
    opts.confirmPollIntervalMs ?? 250
  );
  const maxPollAttempts = Math.max(
    0,
    opts.maxPollAttempts ?? DEFAULT_MAX_POLL_ATTEMPTS
  );
  const deadline = Date.now() + confirmTimeoutMs;

  let info = await rpc.blockInfo(resolvedHash);
  if (info.error) {
    return {
      valid: false,
      code: "RPC_ERROR",
      error: info.error,
    };
  }

  let isConfirmed = info.confirmed === true || info.confirmed === "true";
  let attempts = 0;

  while (
    requireConfirmed &&
    !isConfirmed &&
    attempts < maxPollAttempts &&
    Date.now() < deadline
  ) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    await sleep(Math.min(confirmPollIntervalMs, remaining));
    attempts += 1;
    info = await rpc.blockInfo(resolvedHash);
    if (info.error) {
      return {
        valid: false,
        code: "RPC_ERROR",
        error: info.error,
      };
    }
    isConfirmed = info.confirmed === true || info.confirmed === "true";
  }

  if (verifyContentIntegrity && !blockContentsMatch(proof.block!, info.contents)) {
    return {
      valid: false,
      code: "BLOCK_MISMATCH",
      error: "Existing ledger block contents do not match submitted block",
    };
  }

  if (info.subtype !== "send") {
    return {
      valid: false,
      code: "WRONG_SUBTYPE",
      error: "Block subtype is not send",
    };
  }

  const dest = info.contents?.link_as_account;
  if (!dest || !isValidNanoAddress(dest)) {
    return {
      valid: false,
      code: "DESTINATION_MISMATCH",
      error: "Block is missing valid link_as_account destination",
    };
  }

  if (normalizeNanoAddress(dest) !== normalizeNanoAddress(opts.expectedPayTo)) {
    return {
      valid: false,
      code: "DESTINATION_MISMATCH",
      error: "Payment destination does not match merchant address",
    };
  }

  if (!info.amount || !UNSIGNED_INT_RE.test(info.amount)) {
    return {
      valid: false,
      code: "INSUFFICIENT_AMOUNT",
      error: "Block info is missing valid raw amount",
    };
  }

  const amountBigInt = BigInt(info.amount);
  if (opts.exactAmount) {
    if (amountBigInt !== opts.expectedRawAmount) {
      return {
        valid: false,
        code: "AMOUNT_MISMATCH",
        error: `Exact raw amount mismatch: received ${info.amount}, expected ${opts.expectedRawAmount.toString()}`,
      };
    }
  } else if (amountBigInt < opts.expectedRawAmount) {
    return {
      valid: false,
      code: "INSUFFICIENT_AMOUNT",
      error: `Insufficient raw amount: received ${info.amount}, required ${opts.expectedRawAmount.toString()}`,
    };
  }

  if (requireConfirmed && !isConfirmed) {
    return {
      valid: false,
      code: "NOT_CONFIRMED",
      error: "Block is not yet confirmed by the Nano network",
    };
  }

  // Block recency checks — default strictTimestamp to true whenever recency constraints are active.
  const hasRecencyConstraint =
    opts.minBlockTimestamp !== undefined || opts.maxBlockAgeSeconds !== undefined;
  const strictTimestamp = opts.strictTimestamp ?? hasRecencyConstraint;

  if (hasRecencyConstraint || strictTimestamp) {
    const rawTs = info.local_timestamp;
    const parsedTs =
      rawTs !== undefined && UNSIGNED_INT_RE.test(rawTs) ? Number(rawTs) : 0;

    if (!parsedTs) {
      if (strictTimestamp) {
        return {
          valid: false,
          code: "TIMESTAMP_MISSING",
          error: "Block info is missing a non-zero local_timestamp",
        };
      }
    } else {
      const clockSkewSeconds = opts.clockSkewSeconds ?? 60;
      if (
        opts.minBlockTimestamp !== undefined &&
        parsedTs < opts.minBlockTimestamp - clockSkewSeconds
      ) {
        return {
          valid: false,
          code: "BLOCK_TOO_OLD",
          error: "Block predates the issued payment challenge",
        };
      }

      const nowSec = opts.nowSeconds
        ? opts.nowSeconds()
        : Math.floor(Date.now() / 1000);
      if (parsedTs > nowSec + clockSkewSeconds) {
        return {
          valid: false,
          code: "TIMESTAMP_INVALID",
          error: "Block local_timestamp is in the future",
        };
      }

      if (opts.maxBlockAgeSeconds !== undefined && nowSec - parsedTs > opts.maxBlockAgeSeconds) {
        return {
          valid: false,
          code: "BLOCK_TOO_OLD",
          error: "Block exceeds maximum allowed age",
        };
      }
    }
  }

  const payerRaw = info.block_account ?? info.contents?.account ?? "";
  const payer = payerRaw ? normalizeNanoAddress(payerRaw) : undefined;

  return {
    valid: true,
    hash: resolvedHash,
    payer,
    amountRaw: info.amount,
    confirmed: isConfirmed,
  };
}
