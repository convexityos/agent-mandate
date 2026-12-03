import { createHash, createPublicKey, sign as cryptoSign, timingSafeEqual, verify as cryptoVerify } from 'node:crypto';

import { type Caveats, type Effect, type Rate, type Settle, validateCaveats } from '../caveats.js';
import { type Ed25519Jwk, jwkThumbprint } from '../didkey.js';
import { type ErrorCode } from '../errors.js';
import type { LedgerStore, Reservation } from '../ledger/store.js';
import { type Money, fromScaled, isMoney, moneyLeq, moneyMin, toScaled } from '../money.js';
import { isQuoteHash, quotesMatch } from '../quote.js';
import { type PayResult, type RailStatus, type SettlementRail, toAtomicUnits } from '../rail/rail.js';
import { canonicalJson, sha256Hex } from '../receipt.js';
import { type AgentKey, signMandate } from '../sign.js';
import type { StatusSource } from '../status.js';
import {
  DEFAULT_SKEW_SECONDS,
  MAX_DEPTH,
  type MandateClaims,
  PROTOCOL_VERSION,
} from '../types.js';
import { canonicalizeUri, hostOfUri, parseHostPattern, parseUriPattern } from '../uri.js';
import {
  type ANY_LEDGER,
  type KeyResolver,
  type VerifyResult,
  didKeyResolver,
  verifyChain,
} from '../verify.js';

/**
 * Stripe/Tempo Machine Payments Protocol (MPP) fail-closed interop adapter
 * and SettlementRail (spec §12.5).
 *
 * Bridges metered/streaming MPP payment sessions onto `am/1` Ed25519 JWS
 * caveat lattices:
 *   1. Inbound (`mandateClaimsFromMppSession` / `issueMandateFromMppSession`):
 *      translates an MPP session pre-authorization into a root `am/1` mandate
 *      with finite cumulative `max_total`, per-tick/per-request `max_per_txn`,
 *      strict merchant allowlist, expiry/not-before bounds, and cryptographic
 *      binding between `session_id` and mandate `jti`.
 *   2. Verification (`verifyMppVoucher` / `MppSessionStateStore`):
 *      validates signed `MppPaymentVoucher` / `MppStreamDebit` messages against
 *      the full `am/1` delegation chain, enforcing Ed25519 proof-of-possession
 *      before touching replay state, exact 9-dp decimal cumulative accounting,
 *      strictly monotonic sequence numbers, voucher-id replay rejection, and
 *      currency/asset/network/recipient matching.
 *   3. Outbound (`MppRail`):
 *      integrates MPP stream debits with `Ledger` over `SqliteStore`,
 *      `PostgresStore`, or `MemoryLedgerStore`, preserving exact atomic-unit
 *      conversion (never rounding) and three-outcome settlement reconciliation.
 */

export const MPP_VOUCHER_TYP = 'mpp_voucher' as const;

/** Default atomic decimals for supported MPP fiat currencies and stablecoins. */
export const DEFAULT_MPP_ASSET_DECIMALS: Readonly<Record<string, number>> = Object.freeze({
  USD: 2,
  EUR: 2,
  GBP: 2,
  CAD: 2,
  AUD: 2,
  CHF: 2,
  JPY: 0,
  USDC: 6,
  USDT: 6,
  EURC: 6,
  PATHUSD: 6,
});

const DECIMAL_STR_RE = /^(0|[1-9][0-9]*)(\.[0-9]{1,9})?$/;
const CURRENCY_RE = /^[A-Z]{3,8}$/;
const SHA256_RE = /^sha256:[0-9a-f]{64}$/;

const ALLOWED_DEBIT_KEYS = new Set([
  'v',
  'typ',
  'voucher_id',
  'session_id',
  'mandate_jti',
  'session_binding',
  'sequence',
  'amount',
  'cumulative_amount',
  'currency',
  'asset',
  'network',
  'resource',
  'recipient',
  'iat',
  'exp',
  'quote_hash',
  'purpose',
  'effect',
]);

export interface MppSessionMandate {
  /** Unique MPP session identifier (no whitespace or slashes). */
  session_id: string;
  /** Fiat currency (e.g. 'USD') or stablecoin (e.g. 'USDC'). */
  currency: string;
  /** Optional explicit asset identifier (e.g. 'USD', 'USDC', contract address, or CAIP-19). */
  asset?: string;
  /** Optional settlement rail/network (e.g. 'stripe', 'tempo', 'eip155:8453'). */
  network?: string;
  /** Cumulative session spend cap in exact decimal (up to 9 dp, never float drift). */
  max_total: string | number;
  /** Optional per-tick spend cap in exact decimal (<= max_total). */
  max_per_tick?: string | number;
  /** Optional per-request spend cap in exact decimal (<= max_total). */
  max_per_request?: string | number;
  /** Non-empty allowlist of merchant hosts or https resource endpoints (no wildcards). */
  merchants: string[];
  /** Optional non-empty allowlist of recipient accounts, wallets, or DIDs (no wildcards). */
  recipients?: string[];
  /** Optional not-before timestamp (UNIX epoch seconds or ISO-8601 with explicit timezone). */
  not_before?: number | string;
  /** Mandatory expiry timestamp (UNIX epoch seconds or ISO-8601 with explicit timezone). */
  expires_at: number | string;
  /** Optional rate limit caveat for the session. */
  rate?: Rate;
  /** Optional payer funding account/wallet identifier. */
  payer?: string;
}

export interface MppStreamDebit {
  v: string;
  typ: 'mpp_voucher';
  voucher_id: string;
  session_id: string;
  mandate_jti: string;
  session_binding: string;
  /** Strictly monotonic sequence / nonce (>= 1). */
  sequence: number;
  /** Exact decimal amount for this single tick/request (9-dp). */
  amount: string;
  /** Exact cumulative spend across the session including this debit (9-dp). */
  cumulative_amount: string;
  currency: string;
  asset?: string;
  network?: string;
  resource: string;
  recipient: string;
  iat: number;
  exp: number;
  quote_hash?: string;
  purpose?: string;
  effect?: Effect;
}

export interface MppPaymentVoucher {
  debit: MppStreamDebit;
  /** Base64url detached Ed25519 signature over canonicalJson(debit). */
  signature: string;
  /** Signer DID (did:key:...) whose key thumbprint must match the leaf mandate cnf.jkt. */
  signer: string;
}

export interface MppSessionAdapterOptions {
  issuer: string;
  subject: string;
  subjectJkt: string;
  ledger: string;
  now: number;
  /** Optional tighter cumulative cap; when present, currencies must match and min wins. */
  maxTotal?: Money;
  /** Optional tighter per-tick / per-request cap; must be > 0 and <= effective max_total. */
  maxPerTick?: Money;
  /** Optional map from merchant aliases to canonical hosts or https URLs. */
  merchantMap?: Readonly<Record<string, string>>;
  /** Optional allowed currency precision table (defaults to DEFAULT_MPP_ASSET_DECIMALS). */
  assetDecimals?: Readonly<Record<string, number>>;
  jti?: string;
  nbf?: number;
  statusIdx?: number;
  maxDepth?: number;
  delegable?: boolean;
  settle?: Settle;
  purpose?: string[];
  effect?: Effect;
  payer?: string;
  stepUpOver?: Money;
}

export type MppAdapterResult =
  | { ok: true; claims: MandateClaims; provenanceHash: string; sessionBinding: string }
  | { ok: false; code: ErrorCode; detail: string };

export type MppIssueResult =
  | { ok: true; token: string; claims: MandateClaims; provenanceHash: string; sessionBinding: string }
  | { ok: false; code: ErrorCode; detail: string };

function decimalsForAsset(
  currency: string,
  overrides?: Readonly<Record<string, number>>,
): number | null {
  const upper = currency.trim().toUpperCase();
  if (overrides !== undefined && Object.prototype.hasOwnProperty.call(overrides, upper)) {
    const d = overrides[upper];
    return typeof d === 'number' && Number.isInteger(d) && d >= 0 && d <= 9 ? d : null;
  }
  const def = DEFAULT_MPP_ASSET_DECIMALS[upper];
  return def === undefined ? null : def;
}

/**
 * Parse an MPP decimal amount and currency into an exact 9-dp protocol `Money`.
 * Rejects floats with scientific notation, NaN, Infinity, negatives, >9 fractional
 * digits, or unsupported currency codes.
 */
export function mppAmountToMoney(
  value: unknown,
  currency: unknown,
  opts?: { assetDecimals?: Readonly<Record<string, number>>; allowUnlistedCurrency?: boolean },
): { ok: true; money: Money } | { ok: false; code: ErrorCode; detail: string } {
  if (typeof currency !== 'string' || currency.trim().length === 0) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP currency is required' };
  }
  const cur = currency.trim().toUpperCase();
  if (!CURRENCY_RE.test(cur)) {
    return { ok: false, code: 'chain_invalid', detail: `invalid MPP currency code: ${cur}` };
  }
  if (opts?.allowUnlistedCurrency !== true && decimalsForAsset(cur, opts?.assetDecimals) === null) {
    return {
      ok: false,
      code: 'currency_mismatch',
      detail: `unsupported MPP currency/asset ${cur}; supply assetDecimals if custom`,
    };
  }

  let amt: string;
  if (typeof value === 'string') {
    amt = value.trim();
  } else if (typeof value === 'number') {
    if (!Number.isFinite(value) || value < 0) {
      return { ok: false, code: 'chain_invalid', detail: 'MPP amount must be a non-negative finite number' };
    }
    const s = String(value);
    if (s.includes('e') || s.includes('E')) {
      return { ok: false, code: 'chain_invalid', detail: `MPP amount "${s}" must be a plain decimal string` };
    }
    amt = s;
  } else {
    return { ok: false, code: 'chain_invalid', detail: 'MPP amount must be a decimal string or number' };
  }

  if (!DECIMAL_STR_RE.test(amt)) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: `MPP amount "${amt}" is not a valid non-negative decimal (max 9 fractional digits)`,
    };
  }

  const money: Money = { cur, amt };
  if (!isMoney(money)) {
    return { ok: false, code: 'chain_invalid', detail: `invalid MPP Money: ${cur} ${amt}` };
  }
  return { ok: true, money };
}

function parseTimestampEpoch(
  raw: unknown,
  label: string,
): { ok: true; epoch: number } | { ok: false; detail: string } {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw <= 0) {
      return { ok: false, detail: `${label} must be a positive integer UNIX timestamp` };
    }
    return { ok: true, epoch: raw };
  }
  if (typeof raw === 'string' && raw.trim().length > 0) {
    const trimmed = raw.trim();
    if (!/(?:Z|[+-]\d{2}:\d{2})$/.test(trimmed)) {
      return { ok: false, detail: `${label} ISO timestamp must include an explicit timezone offset (e.g. Z)` };
    }
    const ms = Date.parse(trimmed);
    if (!Number.isFinite(ms) || ms <= 0) {
      return { ok: false, detail: `${label} is not a valid ISO-8601 timestamp` };
    }
    return { ok: true, epoch: Math.floor(ms / 1000) };
  }
  return { ok: false, detail: `${label} must be a UNIX epoch integer or ISO-8601 timestamp` };
}

function resolveMerchantEntry(
  raw: string,
  merchantMap?: Readonly<Record<string, string>>,
): { ok: true; host: string; resource?: string } | { ok: false; detail: string } {
  const mapped = merchantMap?.[raw] ?? raw;
  const trimmed = mapped.trim();
  if (trimmed.length === 0) {
    return { ok: false, detail: 'MPP merchant entry cannot be empty' };
  }
  if (trimmed.includes('*')) {
    return { ok: false, detail: `wildcard MPP merchant pattern refused: ${trimmed}` };
  }
  if (trimmed.includes('://')) {
    const canon = canonicalizeUri(trimmed);
    if (canon === null || !canon.startsWith('https://')) {
      return { ok: false, detail: `MPP merchant URL must be a valid https URI: ${trimmed}` };
    }
    const host = hostOfUri(canon);
    if (host === null) {
      return { ok: false, detail: `cannot extract host from MPP merchant URL: ${trimmed}` };
    }
    const pattern = canon.endsWith('/') ? `${canon}*` : `${canon}/*`;
    if (parseUriPattern(pattern) === null) {
      return { ok: false, detail: `invalid MPP merchant resource pattern: ${pattern}` };
    }
    return { ok: true, host, resource: pattern };
  }
  const hp = parseHostPattern(trimmed);
  if (hp === null || hp.wildcard) {
    return { ok: false, detail: `invalid MPP merchant host: ${trimmed}` };
  }
  return { ok: true, host: hp.host };
}

function validateSessionId(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed !== raw || /[\s/]/.test(trimmed)) return null;
  return trimmed;
}

/** Deterministic SHA-256 provenance digest over an MPP session pre-authorization. */
export function mppSessionDigest(session: MppSessionMandate): string {
  return sha256Hex(canonicalJson(session));
}

/**
 * Cryptographic domain-separated binding tying an MPP `session_id` to its
 * authorizing root mandate `jti`. Prevents cross-session replay and mandate swap.
 */
export function mppSessionBinding(sessionId: string, mandateJti: string): string {
  const digest = createHash('sha256')
    .update('am/1:mpp:session-bind\0', 'utf8')
    .update(sessionId, 'utf8')
    .update('\0', 'utf8')
    .update(mandateJti, 'utf8')
    .digest('hex');
  return `sha256:${digest}`;
}

function equalSha256(expected: string, actual: string): boolean {
  if (!SHA256_RE.test(expected) || !SHA256_RE.test(actual)) return false;
  return timingSafeEqual(Buffer.from(expected, 'ascii'), Buffer.from(actual, 'ascii'));
}

/** Deterministic idempotency key for MPP settlement requests, derived from `spendId`. */
export function mppIdempotencyKeyFor(spendId: string): string {
  return `am1-mpp-${spendId}`;
}

export function defaultMppSessionIdFor(reservation: Reservation): string | null {
  if (typeof reservation.taskId === 'string' && reservation.taskId.startsWith('mpp:')) {
    const id = reservation.taskId.slice('mpp:'.length).trim();
    if (id.length > 0 && !/[\s/]/.test(id)) return id;
  }
  const m = /\/mpp\/sessions\/([^/?#]+)/.exec(reservation.resource);
  if (m !== null && m[1] !== undefined && m[1].length > 0) return m[1];
  return null;
}

/**
 * Translate a Stripe/Tempo MPP session pre-authorization into root `am/1` MandateClaims.
 * Fails closed on unbounded caps, expired sessions, invalid timestamps, unknown currencies,
 * missing/wildcard merchant allowlists, invalid recipients, or per-tick caps exceeding max_total.
 */
export function mandateClaimsFromMppSession(
  session: MppSessionMandate,
  opts: MppSessionAdapterOptions,
): MppAdapterResult {
  if (!opts.issuer || !opts.subject || !opts.subjectJkt || !opts.ledger) {
    return { ok: false, code: 'chain_invalid', detail: 'issuer, subject, subjectJkt, and ledger are required' };
  }
  if (!Number.isSafeInteger(opts.now) || opts.now <= 0) {
    return { ok: false, code: 'chain_invalid', detail: 'now must be a positive integer epoch timestamp' };
  }
  if (opts.statusIdx !== undefined && (!Number.isInteger(opts.statusIdx) || opts.statusIdx < 0)) {
    return { ok: false, code: 'chain_invalid', detail: 'statusIdx must be a non-negative integer' };
  }
  if (typeof session !== 'object' || session === null) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP session mandate must be an object' };
  }

  const sessionId = validateSessionId(session.session_id);
  if (sessionId === null) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: 'MPP session_id must be a non-empty identifier without whitespace or slashes',
    };
  }

  if (session.asset !== undefined && (typeof session.asset !== 'string' || session.asset.trim().length === 0)) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP asset, when present, must be a non-empty string' };
  }
  if (session.network !== undefined && (typeof session.network !== 'string' || session.network.trim().length === 0)) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP network, when present, must be a non-empty string' };
  }

  const expParsed = parseTimestampEpoch(session.expires_at, 'expires_at');
  if (!expParsed.ok) return { ok: false, code: 'chain_invalid', detail: expParsed.detail };
  if (expParsed.epoch <= opts.now) {
    return { ok: false, code: 'mandate_expired', detail: 'MPP session pre-authorization is already expired' };
  }

  let nbf = opts.nbf ?? opts.now;
  if (!Number.isSafeInteger(nbf) || nbf <= 0) {
    return { ok: false, code: 'chain_invalid', detail: 'nbf must be a positive integer epoch timestamp' };
  }
  if (session.not_before !== undefined) {
    const nbfParsed = parseTimestampEpoch(session.not_before, 'not_before');
    if (!nbfParsed.ok) return { ok: false, code: 'chain_invalid', detail: nbfParsed.detail };
    nbf = Math.max(nbf, nbfParsed.epoch);
  }
  if (nbf >= expParsed.epoch) {
    return { ok: false, code: 'chain_invalid', detail: 'not_before must strictly precede expires_at' };
  }

  const maxTotalParsed = mppAmountToMoney(session.max_total, session.currency, {
    ...(opts.assetDecimals !== undefined ? { assetDecimals: opts.assetDecimals } : {}),
  });
  if (!maxTotalParsed.ok) return maxTotalParsed;
  let effectiveCap = maxTotalParsed.money;

  if (opts.maxTotal !== undefined) {
    if (!isMoney(opts.maxTotal)) {
      return { ok: false, code: 'chain_invalid', detail: 'opts.maxTotal is not valid Money' };
    }
    if (opts.maxTotal.cur !== effectiveCap.cur) {
      return {
        ok: false,
        code: 'currency_mismatch',
        detail: `MPP session currency ${effectiveCap.cur} disagrees with opts.maxTotal ${opts.maxTotal.cur}`,
      };
    }
    effectiveCap = moneyMin(effectiveCap, opts.maxTotal);
  }
  if (toScaled(effectiveCap) <= 0n) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP session max_total must be strictly positive' };
  }

  let maxPerTick = effectiveCap;
  for (const [label, rawCap] of [
    ['max_per_tick', session.max_per_tick],
    ['max_per_request', session.max_per_request],
  ] as const) {
    if (rawCap === undefined) continue;
    const parsed = mppAmountToMoney(rawCap, effectiveCap.cur, {
      ...(opts.assetDecimals !== undefined ? { assetDecimals: opts.assetDecimals } : {}),
    });
    if (!parsed.ok) return parsed;
    if (toScaled(parsed.money) <= 0n) {
      return { ok: false, code: 'chain_invalid', detail: `MPP ${label} must be strictly positive` };
    }
    const leq = moneyLeq(parsed.money, effectiveCap);
    if (!leq.ok) return leq;
    maxPerTick = moneyMin(maxPerTick, parsed.money);
  }
  if (opts.maxPerTick !== undefined) {
    if (!isMoney(opts.maxPerTick)) {
      return { ok: false, code: 'chain_invalid', detail: 'opts.maxPerTick is not valid Money' };
    }
    if (toScaled(opts.maxPerTick) <= 0n) {
      return { ok: false, code: 'chain_invalid', detail: 'opts.maxPerTick must be strictly positive' };
    }
    const leq = moneyLeq(opts.maxPerTick, effectiveCap);
    if (!leq.ok) return leq;
    maxPerTick = moneyMin(maxPerTick, opts.maxPerTick);
  }

  if (!Array.isArray(session.merchants) || session.merchants.length === 0) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: 'MPP session requires a non-empty merchants allowlist',
    };
  }
  const hosts = new Set<string>();
  const resourcePatterns = new Set<string>();
  for (const entry of session.merchants) {
    if (typeof entry !== 'string') {
      return { ok: false, code: 'chain_invalid', detail: 'MPP merchant entries must be strings' };
    }
    const resolved = resolveMerchantEntry(entry, opts.merchantMap);
    if (!resolved.ok) return { ok: false, code: 'chain_invalid', detail: resolved.detail };
    hosts.add(resolved.host);
    if (resolved.resource !== undefined) resourcePatterns.add(resolved.resource);
  }
  const aud = [...hosts].sort();
  const resources =
    resourcePatterns.size === session.merchants.length ? [...resourcePatterns].sort() : undefined;

  if (session.recipients !== undefined) {
    if (!Array.isArray(session.recipients) || session.recipients.length === 0) {
      return {
        ok: false,
        code: 'chain_invalid',
        detail: 'MPP recipients allowlist, when present, must be non-empty',
      };
    }
    for (const r of session.recipients) {
      if (typeof r !== 'string' || r.trim().length === 0 || r.includes('*')) {
        return {
          ok: false,
          code: 'chain_invalid',
          detail: 'MPP recipient entries must be non-empty strings without wildcards',
        };
      }
    }
  }

  const maxDepth = opts.maxDepth ?? 2;
  if (!Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_DEPTH) {
    return {
      ok: false,
      code: 'depth_exceeded',
      detail: `maxDepth must be an integer between 0 and ${MAX_DEPTH}`,
    };
  }

  const provenanceHash = mppSessionDigest(session);
  const hashSuffix = provenanceHash.slice('sha256:'.length, 'sha256:'.length + 16);
  const jti = opts.jti ?? `mnd_mpp_${hashSuffix}`;
  if (typeof jti !== 'string' || jti.trim().length === 0) {
    return { ok: false, code: 'chain_invalid', detail: 'jti must be a non-empty string' };
  }

  const cav: Caveats = {
    currency: effectiveCap.cur,
    max_total: effectiveCap,
    max_per_txn: maxPerTick,
    aud,
    depth: maxDepth,
    delegable: opts.delegable ?? true,
    task: `mpp:${sessionId}`,
  };
  if (resources !== undefined) cav.resources = resources;
  if (session.rate !== undefined) cav.rate = session.rate;
  if (opts.settle !== undefined) cav.settle = opts.settle;
  if (opts.purpose !== undefined) cav.purpose = opts.purpose;
  if (opts.effect !== undefined) cav.effect = opts.effect;
  const payer = opts.payer ?? session.payer;
  if (payer !== undefined) cav.payer = payer;
  if (opts.stepUpOver !== undefined) cav.step_up = { over: opts.stepUpOver };

  const cavCheck = validateCaveats(cav);
  if (!cavCheck.ok) return cavCheck;

  const claims: MandateClaims = {
    v: PROTOCOL_VERSION,
    typ: 'mandate',
    jti,
    iss: opts.issuer,
    sub: opts.subject,
    par: null,
    iat: opts.now,
    nbf,
    exp: expParsed.epoch,
    cnf: { jkt: opts.subjectJkt },
    ledger: opts.ledger,
    cav,
  };
  if (opts.statusIdx !== undefined) claims.st = opts.statusIdx;

  const sessionBinding = mppSessionBinding(sessionId, jti);
  return { ok: true, claims, provenanceHash, sessionBinding };
}

/** Validate and sign a root `am/1` mandate from an MPP session pre-authorization. */
export function issueMandateFromMppSession(
  session: MppSessionMandate,
  signer: AgentKey,
  opts: Omit<MppSessionAdapterOptions, 'issuer'> & { issuer?: string; kid?: string },
): MppIssueResult {
  const res = mandateClaimsFromMppSession(session, {
    ...opts,
    issuer: opts.issuer ?? signer.did,
  });
  if (!res.ok) return res;
  const token = signMandate(res.claims, signer, opts.kid);
  return {
    ok: true,
    token,
    claims: res.claims,
    provenanceHash: res.provenanceHash,
    sessionBinding: res.sessionBinding,
  };
}

// ------------------------------------------------------ Voucher Signing & Verification

export interface CreateMppDebitInput {
  voucherId: string;
  sessionId: string;
  mandateJti: string;
  sequence: number;
  amount: string;
  cumulativeAmount: string;
  currency: string;
  resource: string;
  recipient: string;
  iat: number;
  exp: number;
  asset?: string;
  network?: string;
  quoteHash?: string;
  purpose?: string;
  effect?: Effect;
}

/** Construct a canonical `MppStreamDebit` with derived `session_binding`. */
export function createMppStreamDebit(input: CreateMppDebitInput): MppStreamDebit {
  const currency = input.currency.trim().toUpperCase();
  const debit: MppStreamDebit = {
    v: PROTOCOL_VERSION,
    typ: MPP_VOUCHER_TYP,
    voucher_id: input.voucherId,
    session_id: input.sessionId,
    mandate_jti: input.mandateJti,
    session_binding: mppSessionBinding(input.sessionId, input.mandateJti),
    sequence: input.sequence,
    amount: input.amount,
    cumulative_amount: input.cumulativeAmount,
    currency,
    resource: input.resource,
    recipient: input.recipient,
    iat: input.iat,
    exp: input.exp,
  };
  if (input.asset !== undefined) debit.asset = input.asset;
  if (input.network !== undefined) debit.network = input.network;
  if (input.quoteHash !== undefined) debit.quote_hash = input.quoteHash;
  if (input.purpose !== undefined) debit.purpose = input.purpose;
  if (input.effect !== undefined) debit.effect = input.effect;
  return debit;
}

/** Deterministic signing bytes for an MPP stream debit voucher. */
export function mppVoucherSigningInput(debit: MppStreamDebit): Buffer {
  return Buffer.from(canonicalJson(debit), 'utf8');
}

/** Sign an `MppStreamDebit` with the leaf mandate holder's Ed25519 key. */
export function signMppVoucher(debit: MppStreamDebit, signer: AgentKey): MppPaymentVoucher {
  const signature = cryptoSign(null, mppVoucherSigningInput(debit), signer.privateKey).toString(
    'base64url',
  );
  return {
    debit,
    signature,
    signer: signer.did,
  };
}

/** Verify the detached Ed25519 signature over an `MppPaymentVoucher`. */
export function verifyMppVoucherSignature(voucher: MppPaymentVoucher, jwk: Ed25519Jwk): boolean {
  if (
    typeof voucher !== 'object' ||
    voucher === null ||
    typeof voucher.debit !== 'object' ||
    voucher.debit === null ||
    typeof voucher.signature !== 'string' ||
    !/^[A-Za-z0-9_-]+$/.test(voucher.signature)
  ) {
    return false;
  }
  const sigBuf = Buffer.from(voucher.signature, 'base64url');
  if (sigBuf.length !== 64) return false;
  try {
    const key = createPublicKey({ key: jwk as never, format: 'jwk' });
    return cryptoVerify(null, mppVoucherSigningInput(voucher.debit), key, sigBuf);
  } catch {
    return false;
  }
}

// ------------------------------------------------------ Session State Store

export interface MppSessionWatermark {
  sessionId: string;
  mandateJti: string;
  sessionBinding: string;
  currency: string;
  lastSequence: number;
  cumulativeScaled: bigint;
  updatedAt: number;
}

export interface MppCommitDebitInput {
  sessionId: string;
  mandateJti: string;
  sessionBinding: string;
  currency: string;
  voucherId: string;
  sequence: number;
  tickScaled: bigint;
  cumulativeScaled: bigint;
  maxTotalScaled: bigint;
  now: number;
  voucherExp: number;
  sessionExp: number;
}

export type MppCommitDebitResult =
  | { ok: true; watermark: MppSessionWatermark }
  | { ok: false; code: ErrorCode; detail: string };

/**
 * Persistence seam for MPP streaming session watermarks and voucher replay
 * protection. Implementations must serialize concurrent commits per session.
 */
export interface MppSessionStateStore {
  getSession(sessionId: string): Promise<MppSessionWatermark | undefined>;
  commitDebit(input: MppCommitDebitInput): Promise<MppCommitDebitResult>;
}

function checkWatermarkAdvance(
  existing: MppSessionWatermark | undefined,
  input: MppCommitDebitInput,
): { ok: true; next: MppSessionWatermark } | { ok: false; code: ErrorCode; detail: string } {
  const prevSeq = existing?.lastSequence ?? 0;
  const prevCum = existing?.cumulativeScaled ?? 0n;

  if (existing !== undefined) {
    if (existing.mandateJti !== input.mandateJti || existing.sessionBinding !== input.sessionBinding) {
      return {
        ok: false,
        code: 'chain_invalid',
        detail: `session ${input.sessionId} is already bound to mandate ${existing.mandateJti}`,
      };
    }
    if (existing.currency !== input.currency) {
      return {
        ok: false,
        code: 'currency_mismatch',
        detail: `session ${input.sessionId} currency ${existing.currency} disagrees with ${input.currency}`,
      };
    }
  }

  if (input.sequence <= prevSeq) {
    return {
      ok: false,
      code: 'token_replayed',
      detail: `MPP voucher sequence ${input.sequence} is not strictly greater than last accepted ${prevSeq}`,
    };
  }

  const expectedCum = prevCum + input.tickScaled;
  if (input.cumulativeScaled !== expectedCum) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: `MPP cumulative_amount ${fromScaled(input.cumulativeScaled, input.currency).amt} disagrees with expected ${fromScaled(expectedCum, input.currency).amt}`,
    };
  }

  if (input.cumulativeScaled > input.maxTotalScaled) {
    const rem = input.maxTotalScaled > prevCum ? input.maxTotalScaled - prevCum : 0n;
    return {
      ok: false,
      code: 'budget_exhausted',
      detail: `MPP cumulative spend ${fromScaled(input.cumulativeScaled, input.currency).amt} exceeds session cap ${fromScaled(input.maxTotalScaled, input.currency).amt} (${fromScaled(rem, input.currency).amt} remaining)`,
    };
  }

  return {
    ok: true,
    next: {
      sessionId: input.sessionId,
      mandateJti: input.mandateJti,
      sessionBinding: input.sessionBinding,
      currency: input.currency,
      lastSequence: input.sequence,
      cumulativeScaled: input.cumulativeScaled,
      updatedAt: input.now,
    },
  };
}

/** In-memory serialized MPP session state store for tests and single-process verifiers. */
export class MemoryMppSessionStore implements MppSessionStateStore {
  private readonly sessions = new Map<string, MppSessionWatermark>();
  private readonly seenVouchers = new Set<string>();
  private queue: Promise<unknown> = Promise.resolve();

  async getSession(sessionId: string): Promise<MppSessionWatermark | undefined> {
    const s = this.sessions.get(sessionId);
    return s === undefined ? undefined : { ...s };
  }

  async commitDebit(input: MppCommitDebitInput): Promise<MppCommitDebitResult> {
    const run = this.queue.then(async (): Promise<MppCommitDebitResult> => {
      const voucherKey = `${input.sessionId}\0${input.voucherId}`;
      if (this.seenVouchers.has(voucherKey)) {
        return {
          ok: false,
          code: 'token_replayed',
          detail: `MPP voucher_id ${input.voucherId} has already been consumed`,
        };
      }
      const checked = checkWatermarkAdvance(this.sessions.get(input.sessionId), input);
      if (!checked.ok) return checked;

      this.seenVouchers.add(voucherKey);
      this.sessions.set(input.sessionId, checked.next);
      return { ok: true, watermark: { ...checked.next } };
    });
    this.queue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }
}

const STATE_KEY_PREFIX = '__am1_mpp_state__:';
const VOUCHER_NONCE_PREFIX = '__am1_mpp_voucher__:';

/**
 * Durable MPP session state store backed by any `LedgerStore` (`SqliteStore`,
 * `PostgresStore`, or `MemoryLedgerStore`). Serializes watermark advances and
 * voucher-id replay checks inside the store's native transactional critical
 * section (`BEGIN IMMEDIATE` on SQLite, `pg_advisory_xact_lock` on Postgres)
 * with no extra schema migrations required.
 */
export class LedgerBackedMppSessionStore implements MppSessionStateStore {
  private readonly retentionBufferSeconds: number;

  constructor(
    private readonly store: LedgerStore,
    opts?: { retentionBufferSeconds?: number },
  ) {
    this.retentionBufferSeconds = opts?.retentionBufferSeconds ?? 86_400;
  }

  private stateKey(sessionId: string): string {
    return `${STATE_KEY_PREFIX}${sessionId}`;
  }

  private voucherNonceKey(sessionId: string, voucherId: string): string {
    return `${VOUCHER_NONCE_PREFIX}${sessionId}:${voucherId}`;
  }

  async getSession(sessionId: string): Promise<MppSessionWatermark | undefined> {
    return this.store.read(async (tx) => {
      const rec = await tx.getIdempotent(this.stateKey(sessionId));
      if (rec === undefined) return undefined;
      return rec.response as MppSessionWatermark;
    });
  }

  async commitDebit(input: MppCommitDebitInput): Promise<MppCommitDebitResult> {
    return this.store.transact(async (tx): Promise<MppCommitDebitResult> => {
      const key = this.stateKey(input.sessionId);
      const existingRec = await tx.getIdempotent(key);
      const existing =
        existingRec === undefined ? undefined : (existingRec.response as MppSessionWatermark);

      const checked = checkWatermarkAdvance(existing, input);
      if (!checked.ok) return checked;

      const nonceExp = Math.max(input.voucherExp, input.sessionExp, input.now) + this.retentionBufferSeconds;
      const fresh = await tx.consumeNonce(
        this.voucherNonceKey(input.sessionId, input.voucherId),
        nonceExp,
      );
      if (!fresh) {
        return {
          ok: false,
          code: 'token_replayed',
          detail: `MPP voucher_id ${input.voucherId} has already been consumed`,
        };
      }

      const stateExp = Math.max(input.sessionExp, input.now) + this.retentionBufferSeconds;
      await tx.putIdempotent({
        key,
        requestHash: input.sessionBinding,
        response: checked.next,
        createdAt: existingRec?.createdAt ?? input.now,
        expiresAt: stateExp,
      });

      return { ok: true, watermark: { ...checked.next } };
    });
  }
}

// ------------------------------------------------------ Voucher Verifier

export interface VerifyMppVoucherOptions {
  tokens: string[];
  voucher: MppPaymentVoucher;
  now: number;
  ledger: string | typeof ANY_LEDGER;
  isTrustedRootIssuer: (iss: string) => boolean;
  resolveKey?: KeyResolver;
  /** Optional MPP session pre-authorization for additional asset/network/recipient/cap pinning. */
  session?: MppSessionMandate;
  expectedCurrency?: string;
  expectedAsset?: string;
  expectedNetwork?: string;
  allowedRecipients?: readonly string[];
  expectedQuoteHash?: string;
  assetDecimals?: Readonly<Record<string, number>>;
  /** Durable or in-memory state store enforcing monotonic sequence & cumulative totals. */
  stateStore?: MppSessionStateStore;
  /** Optional stateless prior watermark when `stateStore` is not supplied. */
  previousWatermark?: MppSessionWatermark;
  maxDepth?: number;
  skewSeconds?: number;
  status?: StatusSource;
  requireStatus?: boolean;
  offline?: boolean;
}

export type VerifyMppVoucherResult =
  | {
      ok: true;
      verified: Extract<VerifyResult, { ok: true }>;
      amount: Money;
      cumulativeAmount: Money;
      sessionBinding: string;
      watermark: MppSessionWatermark;
    }
  | { ok: false; code: ErrorCode; detail: string };

function validateDebitStructure(
  debit: unknown,
  assetDecimals?: Readonly<Record<string, number>>,
):
  | {
      ok: true;
      debit: MppStreamDebit;
      tickMoney: Money;
      cumulativeMoney: Money;
      tickScaled: bigint;
      cumulativeScaled: bigint;
    }
  | { ok: false; code: ErrorCode; detail: string } {
  if (typeof debit !== 'object' || debit === null || Array.isArray(debit)) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP voucher debit must be an object' };
  }
  const d = debit as Record<string, unknown>;
  for (const key of Object.keys(d)) {
    if (!ALLOWED_DEBIT_KEYS.has(key)) {
      return { ok: false, code: 'chain_invalid', detail: `unknown MPP debit claim "${key}"` };
    }
  }
  if (d['v'] !== PROTOCOL_VERSION || d['typ'] !== MPP_VOUCHER_TYP) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit has invalid version or typ' };
  }
  if (typeof d['voucher_id'] !== 'string' || d['voucher_id'].trim().length === 0) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit missing voucher_id' };
  }
  if (validateSessionId(d['session_id']) === null) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit has invalid session_id' };
  }
  if (typeof d['mandate_jti'] !== 'string' || d['mandate_jti'].trim().length === 0) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit missing mandate_jti' };
  }
  if (typeof d['session_binding'] !== 'string' || !SHA256_RE.test(d['session_binding'])) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit has malformed session_binding' };
  }
  if (typeof d['sequence'] !== 'number' || !Number.isSafeInteger(d['sequence']) || d['sequence'] < 1) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit sequence must be a positive integer' };
  }
  if (typeof d['resource'] !== 'string' || d['resource'].trim().length === 0) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit missing resource' };
  }
  if (typeof d['recipient'] !== 'string' || d['recipient'].trim().length === 0) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit missing recipient' };
  }
  if (
    typeof d['iat'] !== 'number' ||
    !Number.isSafeInteger(d['iat']) ||
    typeof d['exp'] !== 'number' ||
    !Number.isSafeInteger(d['exp']) ||
    d['iat'] > d['exp']
  ) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit has invalid iat/exp timestamps' };
  }
  if (d['asset'] !== undefined && (typeof d['asset'] !== 'string' || d['asset'].trim().length === 0)) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit asset must be a non-empty string' };
  }
  if (d['network'] !== undefined && (typeof d['network'] !== 'string' || d['network'].trim().length === 0)) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit network must be a non-empty string' };
  }
  if (d['quote_hash'] !== undefined && !isQuoteHash(d['quote_hash'])) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit quote_hash is malformed' };
  }
  if (typeof d['amount'] !== 'string' || typeof d['cumulative_amount'] !== 'string') {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: 'MPP debit amount and cumulative_amount must be exact decimal strings',
    };
  }

  const tickParsed = mppAmountToMoney(d['amount'], d['currency'], {
    ...(assetDecimals !== undefined ? { assetDecimals } : {}),
  });
  if (!tickParsed.ok) return tickParsed;
  const cumParsed = mppAmountToMoney(d['cumulative_amount'], d['currency'], {
    ...(assetDecimals !== undefined ? { assetDecimals } : {}),
  });
  if (!cumParsed.ok) return cumParsed;

  const tickScaled = toScaled(tickParsed.money);
  const cumulativeScaled = toScaled(cumParsed.money);
  if (tickScaled <= 0n) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP debit amount must be strictly positive' };
  }
  if (cumulativeScaled < tickScaled) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: 'MPP debit cumulative_amount cannot be less than amount',
    };
  }

  return {
    ok: true,
    debit: d as unknown as MppStreamDebit,
    tickMoney: tickParsed.money,
    cumulativeMoney: cumParsed.money,
    tickScaled,
    cumulativeScaled,
  };
}

/**
 * Fail-closed verification of a signed `MppPaymentVoucher` against an `am/1`
 * mandate delegation chain and optional `MppSessionStateStore`.
 *
 * Security ordering:
 *   1. Structural and exact 9-dp decimal validation.
 *   2. Detached Ed25519 signature verification BEFORE touching replay state.
 *   3. Full `am/1` `verifyChain` (signatures, caveat lattice fold, window, aud/resources,
 *      max_per_txn, currency, task binding, leaf proof-of-possession).
 *   4. Cryptographic `session_id <-> mandate_jti` binding check.
 *   5. Currency/asset/network/recipient/quote checks and finite cumulative cap enforcement.
 *   6. Monotonic sequence and voucher-id replay commit.
 */
export async function verifyMppVoucher(
  opts: VerifyMppVoucherOptions,
): Promise<VerifyMppVoucherResult> {
  if (typeof opts.voucher !== 'object' || opts.voucher === null) {
    return { ok: false, code: 'chain_invalid', detail: 'MPP voucher must be an object' };
  }
  if (typeof opts.voucher.signer !== 'string' || opts.voucher.signer.trim().length === 0) {
    return { ok: false, code: 'pop_failed', detail: 'MPP voucher missing signer DID' };
  }
  if (!Number.isSafeInteger(opts.now) || opts.now <= 0) {
    return { ok: false, code: 'chain_invalid', detail: 'now must be a positive integer epoch timestamp' };
  }

  const parsed = validateDebitStructure(opts.voucher.debit, opts.assetDecimals);
  if (!parsed.ok) return parsed;
  const { debit, tickMoney, cumulativeMoney, tickScaled, cumulativeScaled } = parsed;

  const skew = opts.skewSeconds ?? DEFAULT_SKEW_SECONDS;
  if (opts.now + skew < debit.iat) {
    return { ok: false, code: 'token_expired', detail: 'MPP voucher is not yet valid' };
  }
  if (opts.now - skew > debit.exp) {
    return { ok: false, code: 'token_expired', detail: 'MPP voucher has expired' };
  }

  // Signature verification FIRST so an attacker cannot burn sequence/voucher state with forgeries.
  const resolveKey = opts.resolveKey ?? didKeyResolver;
  const signerJwk = await resolveKey(opts.voucher.signer);
  if (signerJwk === null) {
    return { ok: false, code: 'pop_failed', detail: `unresolvable MPP voucher signer ${opts.voucher.signer}` };
  }
  if (!verifyMppVoucherSignature(opts.voucher, signerJwk)) {
    return { ok: false, code: 'pop_failed', detail: 'MPP voucher Ed25519 signature verification failed' };
  }
  const presenterJkt = jwkThumbprint(signerJwk);

  const verified = await verifyChain(opts.tokens, {
    now: opts.now,
    ledger: opts.ledger,
    isTrustedRootIssuer: opts.isTrustedRootIssuer,
    resolveKey,
    presenterJkt,
    request: {
      resource: debit.resource,
      amount: tickMoney,
      taskId: `mpp:${debit.session_id}`,
      ...(debit.purpose !== undefined ? { purpose: debit.purpose } : {}),
      ...(debit.effect !== undefined ? { effect: debit.effect } : {}),
    },
    ...(opts.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
    skewSeconds: skew,
    ...(opts.status !== undefined ? { status: opts.status } : {}),
    ...(opts.requireStatus !== undefined ? { requireStatus: opts.requireStatus } : {}),
    ...(opts.offline !== undefined ? { offline: opts.offline } : {}),
  });
  if (!verified.ok) {
    return { ok: false, code: verified.code, detail: verified.detail };
  }

  // Cryptographic binding between MPP session_id and root mandate jti.
  const rootJti = verified.links[0]!.jti;
  if (debit.mandate_jti !== rootJti) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: `MPP voucher mandate_jti ${debit.mandate_jti} does not match root mandate ${rootJti}`,
    };
  }
  const expectedBinding = mppSessionBinding(debit.session_id, rootJti);
  if (!equalSha256(expectedBinding, debit.session_binding)) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: 'MPP voucher session_binding does not match session_id and root mandate jti',
    };
  }

  // Finite cumulative cap is mandatory for MPP streaming sessions.
  const effectiveMaxTotal = verified.effective.max_total;
  if (effectiveMaxTotal === undefined) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: 'MPP mandate chain must declare a finite max_total cap',
    };
  }
  if (effectiveMaxTotal.cur !== tickMoney.cur) {
    return {
      ok: false,
      code: 'currency_mismatch',
      detail: `MPP voucher currency ${tickMoney.cur} disagrees with mandate max_total ${effectiveMaxTotal.cur}`,
    };
  }

  let effectiveMaxTotalScaled = toScaled(effectiveMaxTotal);

  // Additional pinning from session pre-authorization or explicit verifier expectations.
  const expectedCurrency = (opts.expectedCurrency ?? opts.session?.currency)?.trim().toUpperCase();
  if (expectedCurrency !== undefined && tickMoney.cur !== expectedCurrency) {
    return {
      ok: false,
      code: 'currency_mismatch',
      detail: `MPP voucher currency ${tickMoney.cur} disagrees with expected ${expectedCurrency}`,
    };
  }

  const expectedAsset = opts.expectedAsset ?? opts.session?.asset;
  if (expectedAsset !== undefined && debit.asset !== expectedAsset) {
    return {
      ok: false,
      code: 'currency_mismatch',
      detail: `MPP voucher asset ${debit.asset ?? '(none)'} disagrees with expected ${expectedAsset}`,
    };
  }

  const expectedNetwork = opts.expectedNetwork ?? opts.session?.network;
  if (expectedNetwork !== undefined && debit.network !== expectedNetwork) {
    return {
      ok: false,
      code: 'chain_invalid',
      detail: `MPP voucher network ${debit.network ?? '(none)'} disagrees with expected ${expectedNetwork}`,
    };
  }

  const allowedRecipients = opts.allowedRecipients ?? opts.session?.recipients;
  if (allowedRecipients !== undefined && !allowedRecipients.includes(debit.recipient)) {
    return {
      ok: false,
      code: 'audience_mismatch',
      detail: `MPP voucher recipient ${debit.recipient} is not in session recipient allowlist`,
    };
  }

  if (opts.expectedQuoteHash !== undefined) {
    if (debit.quote_hash === undefined || !quotesMatch(opts.expectedQuoteHash, debit.quote_hash)) {
      return {
        ok: false,
        code: 'quote_mismatch',
        detail: 'MPP voucher quote_hash does not match expected challenge digest',
      };
    }
  }

  if (opts.session !== undefined) {
    if (opts.session.session_id !== debit.session_id) {
      return {
        ok: false,
        code: 'chain_invalid',
        detail: `MPP voucher session_id ${debit.session_id} disagrees with session ${opts.session.session_id}`,
      };
    }
    const sessCap = mppAmountToMoney(opts.session.max_total, opts.session.currency, {
      ...(opts.assetDecimals !== undefined ? { assetDecimals: opts.assetDecimals } : {}),
    });
    if (!sessCap.ok) return sessCap;
    if (sessCap.money.cur !== tickMoney.cur) {
      return {
        ok: false,
        code: 'currency_mismatch',
        detail: `MPP voucher currency ${tickMoney.cur} disagrees with session currency ${sessCap.money.cur}`,
      };
    }
    const sessScaled = toScaled(sessCap.money);
    if (sessScaled < effectiveMaxTotalScaled) {
      effectiveMaxTotalScaled = sessScaled;
    }
    for (const rawPer of [opts.session.max_per_tick, opts.session.max_per_request]) {
      if (rawPer === undefined) continue;
      const perParsed = mppAmountToMoney(rawPer, opts.session.currency, {
        ...(opts.assetDecimals !== undefined ? { assetDecimals: opts.assetDecimals } : {}),
      });
      if (!perParsed.ok) return perParsed;
      if (tickScaled > toScaled(perParsed.money)) {
        return {
          ok: false,
          code: 'amount_exceeds_cap',
          detail: `MPP tick amount ${tickMoney.amt} exceeds session per-tick cap ${perParsed.money.amt}`,
        };
      }
    }
  }

  const commitInput: MppCommitDebitInput = {
    sessionId: debit.session_id,
    mandateJti: rootJti,
    sessionBinding: expectedBinding,
    currency: tickMoney.cur,
    voucherId: debit.voucher_id,
    sequence: debit.sequence,
    tickScaled,
    cumulativeScaled,
    maxTotalScaled: effectiveMaxTotalScaled,
    now: opts.now,
    voucherExp: debit.exp,
    sessionExp: verified.window.exp,
  };

  let watermark: MppSessionWatermark;
  if (opts.stateStore !== undefined) {
    const committed = await opts.stateStore.commitDebit(commitInput);
    if (!committed.ok) return committed;
    watermark = committed.watermark;
  } else {
    const checked = checkWatermarkAdvance(opts.previousWatermark, commitInput);
    if (!checked.ok) return checked;
    watermark = checked.next;
  }

  return {
    ok: true,
    verified,
    amount: tickMoney,
    cumulativeAmount: cumulativeMoney,
    sessionBinding: expectedBinding,
    watermark,
  };
}

// ------------------------------------------------------------------ MppRail

export interface MppHttpRequest {
  method: 'GET' | 'POST';
  url: string;
  headers: Record<string, string>;
  body?: unknown;
}

export interface MppHttpResponse {
  status: number;
  headers?: Record<string, string | undefined>;
  body?: unknown;
}

/** Injected HTTP transport so `MppRail` performs no live network I/O by default. */
export type MppTransport = (req: MppHttpRequest) => Promise<MppHttpResponse>;

export interface MppRailConfig {
  /** Base URL of the Stripe/Tempo MPP facilitator or merchant endpoint. */
  sessionBaseUrl: string;
  /** Injected HTTP transport. */
  transport: MppTransport;
  /** Optional provider returning a signed `MppPaymentVoucher` for each reservation. */
  voucherFor?: (reservation: Reservation) => MppPaymentVoucher | Promise<MppPaymentVoucher>;
  /** Custom MPP session_id resolver (defaults to `defaultMppSessionIdFor`). */
  sessionIdFor?: (reservation: Reservation) => string | null;
  /**
   * Session state store tracking monotonic sequences and cumulative spend.
   * Pass `new LedgerBackedMppSessionStore(sqliteStore)` or `new LedgerBackedMppSessionStore(postgresStore)`
   * to persist watermarks durably alongside the ledger.
   */
  stateStore?: MppSessionStateStore;
  /** Optional expected currency (e.g. 'USD' or 'USDC'). */
  currency?: string;
  /** Optional expected asset identifier. */
  asset?: string;
  /** Optional expected settlement network (e.g. 'stripe', 'tempo'). */
  network?: string;
  /** Optional recipient allowlist. */
  allowedRecipients?: readonly string[];
  /** Optional hard session spend cap (exact Money). */
  sessionMaxTotal?: Money;
  /** Optional key resolver for voucher signature verification (defaults to didKeyResolver). */
  resolveKey?: KeyResolver;
  /** Custom asset decimals table (defaults to `DEFAULT_MPP_ASSET_DECIMALS`). */
  assetDecimals?: Readonly<Record<string, number>>;
  /** Clock returning UNIX epoch seconds. */
  clock?: () => number;
  /** Clock skew tolerance in seconds (default 60). */
  skewSeconds?: number;
  /** Optional static HTTP headers (e.g. API credentials supplied by deployment). */
  headers?: Readonly<Record<string, string>>;
}

interface ParsedMppDebitResponse {
  status: 'settled' | 'pending' | 'rejected' | 'failed';
  ref: string;
}

function parseMppDebitResponse(body: unknown): ParsedMppDebitResponse | null {
  if (typeof body !== 'object' || body === null) return null;
  const obj = body as Record<string, unknown>;
  const status = obj['status'];
  if (status !== 'settled' && status !== 'pending' && status !== 'rejected' && status !== 'failed') {
    return null;
  }
  const refCandidate = obj['receipt_id'] ?? obj['debit_id'] ?? obj['tx_hash'] ?? obj['id'];
  const ref = typeof refCandidate === 'string' && refCandidate.length > 0 ? refCandidate : '';
  return { status, ref };
}

/**
 * Outbound Stripe/Tempo MPP `SettlementRail` integrating with `Ledger` over
 * `SqliteStore`, `PostgresStore`, or `MemoryLedgerStore`.
 *
 * Enforces:
 *   - Exact atomic-unit conversion without rounding (`toAtomicUnits`).
 *   - Pre-flight signed `MppPaymentVoucher` cryptographic verification (signature,
 *     session_binding, mandate_jti, currency/asset/network/recipient, monotonic
 *     sequence, cumulative cap, and quote hash) before moving any funds.
 *   - Deterministic `Idempotency-Key` derived from `reservation.id`.
 *   - Three-outcome settlement: 4xx declines refund cleanly; 408/429/5xx and
 *     transport errors stay in `settling` for `Ledger.reconcile()`.
 */
function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--;
  return end === value.length ? value : value.slice(0, end);
}

export class MppRail implements SettlementRail {
  readonly name = 'mpp';
  private readonly baseUrl: string;
  private readonly cfg: MppRailConfig;
  private readonly clock: () => number;
  private readonly pendingCommits = new Map<string, MppCommitDebitInput>();

  constructor(cfg: MppRailConfig) {
    this.baseUrl = trimTrailingSlashes(cfg.sessionBaseUrl);
    this.cfg = cfg;
    this.clock = cfg.clock ?? (() => Math.floor(Date.now() / 1000));
  }

  private buildHeaders(idempotencyKey?: string): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      ...(this.cfg.headers ?? {}),
      ...(idempotencyKey !== undefined ? { 'Idempotency-Key': idempotencyKey } : {}),
    };
  }

  private sessionId(reservation: Reservation): string | null {
    return this.cfg.sessionIdFor
      ? this.cfg.sessionIdFor(reservation)
      : defaultMppSessionIdFor(reservation);
  }

  async pay(reservation: Reservation): Promise<PayResult> {
    const sid = this.sessionId(reservation);
    if (sid === null) {
      return { ok: false, terminal: true, detail: 'cannot determine MPP session_id for reservation' };
    }

    if (this.cfg.currency !== undefined) {
      const expectedCur = this.cfg.currency.trim().toUpperCase();
      if (reservation.amount.cur !== expectedCur) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP rail currency ${expectedCur} disagrees with reservation ${reservation.amount.cur}`,
        };
      }
    }

    const decimals = decimalsForAsset(reservation.amount.cur, this.cfg.assetDecimals);
    if (decimals === null) {
      return {
        ok: false,
        terminal: true,
        detail: `unknown atomic decimals for MPP currency ${reservation.amount.cur}`,
      };
    }

    const atomic = toAtomicUnits(reservation.amount, decimals);
    if (atomic === null) {
      return {
        ok: false,
        terminal: true,
        detail: `amount ${reservation.amount.amt} ${reservation.amount.cur} cannot be expressed in ${decimals}-decimal MPP atomic units without rounding`,
      };
    }
    if (atomic <= 0n) {
      return { ok: false, terminal: true, detail: 'MPP atomic amount must be strictly positive' };
    }

    const expectedBinding = mppSessionBinding(sid, reservation.root);
    let voucher: MppPaymentVoucher | undefined;
    let pendingCommit: MppCommitDebitInput | undefined;

    // Pre-flight voucher validation runs BEFORE HTTP submission, so any refusal
    // here is safely terminal (zero funds moved, ledger refunds budget).
    if (this.cfg.voucherFor !== undefined) {
      try {
        voucher = await this.cfg.voucherFor(reservation);
      } catch (err) {
        return {
          ok: false,
          terminal: true,
          detail: `failed to obtain MPP payment voucher: ${(err as Error).message}`,
        };
      }

      const parsed = validateDebitStructure(voucher?.debit, this.cfg.assetDecimals);
      if (!parsed.ok) {
        return { ok: false, terminal: true, detail: parsed.detail };
      }
      const { debit, tickMoney, tickScaled, cumulativeScaled } = parsed;

      const now = this.clock();
      const skew = this.cfg.skewSeconds ?? DEFAULT_SKEW_SECONDS;
      if (now + skew < debit.iat || now - skew > debit.exp) {
        return { ok: false, terminal: true, detail: 'MPP voucher is outside its validity window' };
      }

      const resolveKey = this.cfg.resolveKey ?? didKeyResolver;
      const jwk = await resolveKey(voucher.signer);
      if (jwk === null || !verifyMppVoucherSignature(voucher, jwk)) {
        return { ok: false, terminal: true, detail: 'MPP voucher signature verification failed' };
      }

      if (debit.session_id !== sid) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher session_id ${debit.session_id} disagrees with reservation session ${sid}`,
        };
      }
      if (debit.mandate_jti !== reservation.root) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher mandate_jti ${debit.mandate_jti} disagrees with reservation root ${reservation.root}`,
        };
      }
      if (!equalSha256(expectedBinding, debit.session_binding)) {
        return { ok: false, terminal: true, detail: 'MPP voucher session_binding mismatch' };
      }
      if (tickMoney.cur !== reservation.amount.cur || tickScaled !== reservation.amountScaled) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher amount ${tickMoney.amt} ${tickMoney.cur} disagrees with reservation ${reservation.amount.amt} ${reservation.amount.cur}`,
        };
      }
      const canonRes = canonicalizeUri(debit.resource);
      if (canonRes === null || canonRes !== reservation.resource) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher resource ${debit.resource} disagrees with reservation ${reservation.resource}`,
        };
      }
      if (this.cfg.asset !== undefined && debit.asset !== this.cfg.asset) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher asset ${debit.asset ?? '(none)'} disagrees with rail asset ${this.cfg.asset}`,
        };
      }
      if (this.cfg.network !== undefined && debit.network !== this.cfg.network) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher network ${debit.network ?? '(none)'} disagrees with rail network ${this.cfg.network}`,
        };
      }
      if (
        this.cfg.allowedRecipients !== undefined &&
        !this.cfg.allowedRecipients.includes(debit.recipient)
      ) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP voucher recipient ${debit.recipient} is not permitted`,
        };
      }
      if (reservation.quoteHash !== undefined) {
        if (debit.quote_hash === undefined || !quotesMatch(reservation.quoteHash, debit.quote_hash)) {
          return { ok: false, terminal: true, detail: 'MPP voucher quote_hash disagrees with reservation' };
        }
      }

      let maxTotalScaled = cumulativeScaled;
      if (this.cfg.sessionMaxTotal !== undefined) {
        if (this.cfg.sessionMaxTotal.cur !== tickMoney.cur) {
          return {
            ok: false,
            terminal: true,
            detail: `MPP sessionMaxTotal currency ${this.cfg.sessionMaxTotal.cur} disagrees with ${tickMoney.cur}`,
          };
        }
        maxTotalScaled = toScaled(this.cfg.sessionMaxTotal);
      }

      pendingCommit = {
        sessionId: sid,
        mandateJti: reservation.root,
        sessionBinding: expectedBinding,
        currency: tickMoney.cur,
        voucherId: debit.voucher_id,
        sequence: debit.sequence,
        tickScaled,
        cumulativeScaled,
        maxTotalScaled,
        now,
        voucherExp: debit.exp,
        sessionExp: Math.max(reservation.expiresAt, debit.exp),
      };

      if (this.cfg.stateStore !== undefined) {
        const current = await this.cfg.stateStore.getSession(sid);
        const preCheck = checkWatermarkAdvance(current, pendingCommit);
        if (!preCheck.ok) {
          return { ok: false, terminal: true, detail: preCheck.detail };
        }
      } else if (this.cfg.sessionMaxTotal !== undefined && cumulativeScaled > maxTotalScaled) {
        return {
          ok: false,
          terminal: true,
          detail: `MPP cumulative amount exceeds configured sessionMaxTotal ${this.cfg.sessionMaxTotal.amt}`,
        };
      }
    }

    const idempotencyKey = mppIdempotencyKeyFor(reservation.id);
    if (pendingCommit !== undefined) {
      this.pendingCommits.set(reservation.id, pendingCommit);
    }

    const payload: Record<string, unknown> = {
      spend_id: reservation.id,
      session_id: sid,
      mandate_jti: reservation.root,
      session_binding: expectedBinding,
      currency: reservation.amount.cur,
      amount: reservation.amount.amt,
      atomic_amount: atomic.toString(),
      resource: reservation.resource,
    };
    if (this.cfg.asset !== undefined) payload['asset'] = this.cfg.asset;
    if (this.cfg.network !== undefined) payload['network'] = this.cfg.network;
    if (voucher !== undefined) payload['voucher'] = voucher;

    let resp: MppHttpResponse;
    try {
      resp = await this.cfg.transport({
        method: 'POST',
        url: `${this.baseUrl}/sessions/${encodeURIComponent(sid)}/debits`,
        headers: this.buildHeaders(idempotencyKey),
        body: payload,
      });
    } catch (err) {
      return {
        ok: false,
        terminal: false,
        detail: `MPP debit transport error: ${(err as Error).message}`,
      };
    }

    if (resp.status >= 200 && resp.status < 300) {
      const parsedResp = parseMppDebitResponse(resp.body);
      if (parsedResp !== null && parsedResp.status === 'settled') {
        if (pendingCommit !== undefined && this.cfg.stateStore !== undefined) {
          const committed = await this.cfg.stateStore.commitDebit(pendingCommit);
          this.pendingCommits.delete(reservation.id);
          if (!committed.ok) {
            return {
              ok: false,
              terminal: false,
              detail: `MPP debit settled remotely but local watermark commit conflicted: ${committed.detail}`,
            };
          }
        } else {
          this.pendingCommits.delete(reservation.id);
        }
        return { ok: true, ref: parsedResp.ref || `mpp:${sid}:${idempotencyKey}` };
      }
      if (parsedResp !== null && (parsedResp.status === 'rejected' || parsedResp.status === 'failed')) {
        this.pendingCommits.delete(reservation.id);
        return {
          ok: false,
          terminal: true,
          detail: `MPP debit ${parsedResp.status} by facilitator`,
        };
      }
      return {
        ok: false,
        terminal: false,
        detail: `MPP debit returned HTTP ${resp.status} with non-settled status`,
      };
    }

    if (resp.status === 408 || resp.status === 429 || resp.status >= 500) {
      return {
        ok: false,
        terminal: false,
        detail: `MPP debit returned indeterminate HTTP ${resp.status}`,
      };
    }
    if (resp.status >= 400 && resp.status < 500) {
      this.pendingCommits.delete(reservation.id);
      return {
        ok: false,
        terminal: true,
        detail: `MPP debit declined with HTTP ${resp.status}`,
      };
    }
    return {
      ok: false,
      terminal: false,
      detail: `MPP debit returned unexpected HTTP ${resp.status}`,
    };
  }

  async status(reservation: Reservation): Promise<RailStatus> {
    const sid = this.sessionId(reservation);
    if (sid === null) {
      return { state: 'unknown', detail: 'cannot determine MPP session_id for reservation' };
    }
    const idempotencyKey = mppIdempotencyKeyFor(reservation.id);
    let resp: MppHttpResponse;
    try {
      resp = await this.cfg.transport({
        method: 'GET',
        url: `${this.baseUrl}/sessions/${encodeURIComponent(sid)}/debits/${encodeURIComponent(idempotencyKey)}`,
        headers: this.buildHeaders(),
      });
    } catch (err) {
      return { state: 'unknown', detail: `MPP status fetch failed: ${(err as Error).message}` };
    }

    if (resp.status === 404) {
      this.pendingCommits.delete(reservation.id);
      return { state: 'not_paid' };
    }
    if (resp.status < 200 || resp.status >= 300) {
      return { state: 'unknown', detail: `MPP status fetch returned HTTP ${resp.status}` };
    }
    const parsedResp = parseMppDebitResponse(resp.body);
    if (parsedResp === null) {
      return { state: 'unknown', detail: 'MPP status response unparseable' };
    }
    if (parsedResp.status === 'settled') {
      const pending = this.pendingCommits.get(reservation.id);
      if (pending !== undefined && this.cfg.stateStore !== undefined) {
        await this.cfg.stateStore.commitDebit(pending);
        this.pendingCommits.delete(reservation.id);
      }
      return { state: 'paid', ref: parsedResp.ref || `mpp:${sid}:${idempotencyKey}` };
    }
    if (parsedResp.status === 'rejected' || parsedResp.status === 'failed') {
      this.pendingCommits.delete(reservation.id);
      return { state: 'not_paid' };
    }
    return { state: 'unknown', detail: `MPP debit still ${parsedResp.status}` };
  }
}
