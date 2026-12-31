import {
  bytesToHex,
  computeStateBlockHash,
  nanoAddressToPublicKey,
} from "./blake2b";
import type {
  BlockInfoResult,
  NanoRpcClient,
  NanoSignedStateBlock,
} from "./rpc";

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
  /**
   * False = never broadcast proof.block, only look its hash up. Used for proofs that arrive
   * after the challenge expired, where broadcasting would move money for nothing.
   */
  broadcast?: boolean;
  /** Reject blocks first seen after this unix time (plus clockSkewSeconds). */
  maxBlockTimestamp?: number;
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
  | "BLOCK_TOO_NEW"
  | "CHALLENGE_EXPIRED"
  | "AMOUNT_UNVERIFIABLE"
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
const BLOCK_NOT_FOUND_RE = /block not found/i;
const ZERO_HASH_RE = /^0{64}$/;
/** 39 integer digits (2^128 raw) + "." + 30 decimals, with slack for leading zeros. */
const MAX_XNO_STRING_LENGTH = 80;
const MAX_RAW_STRING_LENGTH = 39;

const MIN_POLL_INTERVAL_MS = 50;
const DEFAULT_MAX_POLL_ATTEMPTS = 20;

export function xnoToRaw(xno: string): bigint {
  // Cap the length before any regex or BigInt work: parsing cost grows quadratically.
  if (typeof xno !== "string" || xno.length > MAX_XNO_STRING_LENGTH) {
    throw new Error(
      `Invalid XNO amount: expected a decimal string of at most ${MAX_XNO_STRING_LENGTH} characters`
    );
  }
  const trimmed = xno.trim();
  if (!XNO_DECIMAL_RE.test(trimmed)) {
    throw new Error(
      `Invalid XNO amount "${xno}": expected non-negative decimal with up to 30 fractional digits`
    );
  }
  const [whole, frac = ""] = trimmed.split(".");
  const padded = frac.padEnd(30, "0");
  const raw = BigInt(whole) * RAW_PER_XNO + BigInt(padded);
  if (raw > UINT128_MAX) {
    throw new Error("Invalid XNO amount: exceeds the 128-bit raw limit");
  }
  return raw;
}

export function rawToXno(raw: bigint | string): string {
  let value: bigint;
  if (typeof raw === "bigint") {
    value = raw;
  } else {
    const trimmed = raw.trim();
    if (trimmed.length > MAX_RAW_STRING_LENGTH) {
      throw new Error("Invalid raw amount: too many digits");
    }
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
    if (
      opts.amountRaw.length > MAX_RAW_STRING_LENGTH ||
      !UNSIGNED_INT_RE.test(opts.amountRaw)
    ) {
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

/** Upper-case hex public key of an address (nano_ or xrb_), or null when it is invalid. */
export function nanoAddressToKeyHex(address: string): string | null {
  const key = nanoAddressToPublicKey(address);
  return key ? bytesToHex(key, true) : null;
}

export interface VerifiedStateBlock {
  hash: string;
  account: string;
  accountKey: string;
  previous: string;
  representative: string;
  balance: bigint;
  /** Upper-case hex link (destination public key of a send, source hash of a receive). */
  link: string;
}

/**
 * Recomputes the hash of the state block a node returned for `expectedHash` and returns only
 * hash-covered fields. Everything else in block_info (amount, subtype, link_as_account,
 * confirmed, local_timestamp) is an unproven claim by the node.
 */
export function verifyStateBlockContents(
  expectedHash: string,
  info: BlockInfoResult
): { ok: true; block: VerifiedStateBlock } | { ok: false; legacy: boolean; error: string } {
  const contents = info.contents as Record<string, unknown> | undefined;
  if (!contents || typeof contents !== "object") {
    return { ok: false, legacy: false, error: "Node did not return the block contents" };
  }
  if (contents.type !== "state") {
    return {
      ok: false,
      legacy: typeof contents.type === "string",
      error: "Block is not a state block",
    };
  }
  const { account, previous, representative, balance, link } = contents;
  if (
    typeof account !== "string" ||
    typeof previous !== "string" ||
    typeof representative !== "string" ||
    typeof balance !== "string" ||
    balance.length > MAX_RAW_STRING_LENGTH ||
    typeof link !== "string" ||
    !isValidBlockHash(link)
  ) {
    return { ok: false, legacy: false, error: "Node returned malformed block contents" };
  }
  const hash = computeStateBlockHash({ account, previous, representative, balance, link });
  const accountKey = nanoAddressToKeyHex(account);
  if (!hash || !accountKey || hash !== expectedHash.toUpperCase()) {
    return {
      ok: false,
      legacy: false,
      error: "Node returned contents that do not match the block hash",
    };
  }
  return {
    ok: true,
    block: {
      hash,
      account: normalizeNanoAddress(account),
      accountKey,
      previous: previous.toUpperCase(),
      representative: normalizeNanoAddress(representative),
      balance: BigInt(balance),
      link: link.toUpperCase(),
    },
  };
}

/** Amount sent by a verified block, proven by the hash-verified block before it. */
async function proveSentAmount(
  rpc: NanoRpcClient,
  block: { accountKey: string; previous: string; balance: bigint }
): Promise<
  | { ok: true; amount: bigint }
  | { ok: false; code: VerifyPaymentErrorCode; error: string }
> {
  if (ZERO_HASH_RE.test(block.previous)) {
    return { ok: false, code: "WRONG_SUBTYPE", error: "Block is not a send (it opens an account)" };
  }
  const info = await rpc.blockInfo(block.previous);
  if (info.error) {
    return {
      ok: false,
      code: "RPC_ERROR",
      error: `Could not load the payer's previous block: ${info.error}`,
    };
  }
  const previous = verifyStateBlockContents(block.previous, info);
  if (!previous.ok) {
    return previous.legacy
      ? {
          ok: false,
          code: "AMOUNT_UNVERIFIABLE",
          error:
            "The payer's previous block is a legacy block, so the amount cannot be verified. Send from an account whose latest block is a state block.",
        }
      : { ok: false, code: "RPC_ERROR", error: previous.error };
  }
  if (previous.block.accountKey !== block.accountKey) {
    return { ok: false, code: "BLOCK_MISMATCH", error: "Previous block belongs to another account" };
  }
  if (previous.block.balance <= block.balance) {
    return { ok: false, code: "WRONG_SUBTYPE", error: "Block is not a send" };
  }
  return { ok: true, amount: previous.block.balance - block.balance };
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

  const payToKey = nanoAddressToKeyHex(opts.expectedPayTo);
  if (!payToKey) {
    return {
      valid: false,
      code: "DESTINATION_MISMATCH",
      error: "Merchant address is invalid",
    };
  }

  const checkAmount = (amount: bigint): VerifyPaymentResult | null => {
    if (opts.exactAmount) {
      return amount === opts.expectedRawAmount
        ? null
        : {
            valid: false,
            code: "AMOUNT_MISMATCH",
            error: `Exact raw amount mismatch: received ${amount.toString()}, expected ${opts.expectedRawAmount.toString()}`,
          };
    }
    return amount >= opts.expectedRawAmount
      ? null
      : {
          valid: false,
          code: "INSUFFICIENT_AMOUNT",
          error: `Insufficient raw amount: received ${amount.toString()}, required ${opts.expectedRawAmount.toString()}`,
        };
  };
  const destinationMismatch: VerifyPaymentResult = {
    valid: false,
    code: "DESTINATION_MISMATCH",
    error: "Payment destination does not match merchant address",
  };

  let resolvedHash: string;
  let provenAmount: bigint | null = null;
  let broadcastError: { error: string; definitive: boolean } | null = null;

  if (hasBlock) {
    const block = proof.block!;
    const localHash = computeStateBlockHash(block);
    const accountKey = nanoAddressToKeyHex(block.account);
    if (!localHash || !accountKey) {
      return {
        valid: false,
        code: "INVALID_PROOF",
        error: "Malformed Nano signed state block",
      };
    }
    if (hasHash && proof.hash!.toUpperCase() !== localHash) {
      return {
        valid: false,
        code: "BLOCK_MISMATCH",
        error: "Provided block hash does not match the signed block",
      };
    }
    resolvedHash = localHash;

    // Check destination and amount BEFORE broadcasting, so a wrong payment never moves money.
    if (block.link.toUpperCase() !== payToKey) return destinationMismatch;
    const proven = await proveSentAmount(rpc, {
      accountKey,
      previous: block.previous.toUpperCase(),
      balance: BigInt(block.balance),
    });
    if (!proven.ok) return { valid: false, code: proven.code, error: proven.error };
    const amountError = checkAmount(proven.amount);
    if (amountError) return amountError;
    provenAmount = proven.amount;

    if (opts.broadcast !== false) {
      const proc = await rpc.process(block, "send");
      if (proc.hash?.toUpperCase() !== localHash) {
        // "Old block", a timeout, a 5xx or garbage all mean UNKNOWN: look our own hash up below.
        broadcastError = {
          error: proc.error ?? "Node returned an unexpected block hash",
          definitive: proc.rejected === true,
        };
      }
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

  const lookupFailed = (error: string): VerifyPaymentResult => {
    if (broadcastError?.definitive) {
      return { valid: false, code: "BROADCAST_FAILED", error: broadcastError.error };
    }
    if (broadcastError) {
      return {
        valid: false,
        code: "RPC_ERROR",
        error: `Broadcast result unknown (${broadcastError.error}). Do not pay again; resubmit the same proof.`,
      };
    }
    return { valid: false, code: "RPC_ERROR", error };
  };

  // Right after our own broadcast a node may not list the block yet: keep polling for it.
  const stillPropagating = (error: string | undefined): boolean =>
    hasBlock &&
    requireConfirmed &&
    opts.broadcast !== false &&
    broadcastError?.definitive !== true &&
    isBlockNotFoundError(error);

  let info = await rpc.blockInfo(resolvedHash);
  if (info.error && !stillPropagating(info.error)) return lookupFailed(info.error);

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
    if (info.error && !stillPropagating(info.error)) return lookupFailed(info.error);
    isConfirmed = info.confirmed === true || info.confirmed === "true";
  }
  if (info.error) return lookupFailed(info.error);

  const ledgerBlock = verifyStateBlockContents(resolvedHash, info);
  if (!ledgerBlock.ok) {
    return ledgerBlock.legacy
      ? {
          valid: false,
          code: "AMOUNT_UNVERIFIABLE",
          error: "Legacy blocks are not accepted as payment; send a state block",
        }
      : { valid: false, code: "RPC_ERROR", error: ledgerBlock.error };
  }

  // info.subtype is only a claim. That the block is a send follows from its link (checked here)
  // and from the lower balance than in the block before it (proveSentAmount).
  // Destination comes from the hash-covered link, never from the node's link_as_account.
  if (ledgerBlock.block.link !== payToKey) return destinationMismatch;

  if (provenAmount === null) {
    const proven = await proveSentAmount(rpc, ledgerBlock.block);
    if (!proven.ok) return { valid: false, code: proven.code, error: proven.error };
    const amountError = checkAmount(proven.amount);
    if (amountError) return amountError;
    provenAmount = proven.amount;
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
    opts.minBlockTimestamp !== undefined ||
    opts.maxBlockAgeSeconds !== undefined ||
    opts.maxBlockTimestamp !== undefined;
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

      if (
        opts.maxBlockTimestamp !== undefined &&
        parsedTs > opts.maxBlockTimestamp + clockSkewSeconds
      ) {
        return {
          valid: false,
          code: "BLOCK_TOO_NEW",
          error: "Payment was made after the challenge expired",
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

  return {
    valid: true,
    hash: resolvedHash,
    payer: ledgerBlock.block.account,
    amountRaw: provenAmount.toString(),
    confirmed: isConfirmed,
  };
}

/** True when an RPC error means "no node knows this block", as opposed to an outage. */
export function isBlockNotFoundError(error: string | undefined): boolean {
  return error !== undefined && BLOCK_NOT_FOUND_RE.test(error);
}

const MAX_PROOF_REDIRECTS = 5;

/** A request that carries a payment proof was redirected to a place the proof must not go. */
export class ProofRedirectError extends Error {}

function absoluteUrl(input: RequestInfo | URL): URL | null {
  const base = (globalThis as { location?: { href?: string } }).location?.href;
  try {
    return new URL(input instanceof Request ? input.url : String(input), base);
  } catch {
    return null;
  }
}

/**
 * Where to send the proof when the 402 answer came through a redirect: undefined means the
 * original URL. Throws, before anything is paid, when another site asks for the payment, or when
 * a browser could not deliver the proof: it hides where a redirect leads, see below.
 */
export function paymentSubmitUrl(
  input: RequestInfo | URL,
  method: string,
  res: Response
): string | undefined {
  const requested = absoluteUrl(input);
  if (!res.redirected || !res.url || !requested) return undefined;
  const { origin } = new URL(res.url);
  if (origin !== requested.origin) {
    throw new Error(
      `The request was redirected to another site, ${origin}, which asks for payment. Nothing was paid; call that URL directly if you trust it.`
    );
  }
  if (["GET", "HEAD"].includes(method.toUpperCase())) return res.url;
  if ((globalThis as { location?: unknown }).location) {
    throw new Error(
      `The request was redirected, and a browser cannot send a payment along with a redirected ${method.toUpperCase()} request. Nothing was paid; call ${res.url} directly.`
    );
  }
  return undefined;
}

/**
 * fetch() for a request that carries a payment proof. A plain fetch would hand the proof to
 * whatever site a redirect points to; here redirects are followed only within the same origin,
 * anything else throws a ProofRedirectError. Browsers hide the target of a redirect, so there
 * every redirect throws.
 */
export async function fetchWithPaymentProof(
  fetchImpl: typeof fetch,
  input: RequestInfo | URL,
  init: RequestInit
): Promise<Response> {
  const copy = (source: RequestInfo | URL) =>
    (source instanceof Request ? source.clone() : source) as RequestInfo | URL;
  if (init.redirect === "manual" || init.redirect === "error") {
    return fetchImpl(copy(input), init);
  }
  const start = absoluteUrl(input);
  let target = input;
  let current: RequestInit = { ...init, redirect: "manual" };
  for (let hop = 0; ; hop++) {
    const res = await fetchImpl(copy(target), current);
    const location = res.headers.get("Location");
    if (
      (res.type as string) !== "opaqueredirect" &&
      (![301, 302, 303, 307, 308].includes(res.status) || !location)
    ) {
      return res;
    }
    let next: URL | null = null;
    try {
      if (location) next = new URL(location, absoluteUrl(target) ?? undefined);
    } catch {
      // Handled below as a redirect that cannot be followed.
    }
    if (!start || !next || next.origin !== start.origin || hop >= MAX_PROOF_REDIRECTS) {
      throw new ProofRedirectError(
        `The server redirected the paid request${next ? ` to ${next.origin}` : ""}; the payment proof was not sent there`
      );
    }
    const method = (
      current.method ?? (target instanceof Request ? target.method : "GET")
    ).toUpperCase();
    if (
      (res.status === 303 && method !== "HEAD") ||
      ([301, 302].includes(res.status) && method === "POST")
    ) {
      const headers = new Headers(current.headers);
      headers.delete("Content-Type");
      headers.delete("Content-Length");
      current = { ...current, method: "GET", body: undefined, headers };
      target = next.href;
    } else {
      target =
        target instanceof Request
          ? new Request(next.href, target.clone() as unknown as RequestInit)
          : next.href;
    }
  }
}
