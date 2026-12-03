import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import {
  Ledger,
  LedgerBackedMppSessionStore,
  MemoryMppSessionStore,
  MppRail,
  type MppHttpRequest,
  type MppHttpResponse,
  type MppSessionMandate,
  createMppStreamDebit,
  fromScaled,
  generateAgentKey,
  issueMandateFromMppSession,
  mandateClaimsFromMppSession,
  mppAmountToMoney,
  mppIdempotencyKeyFor,
  mppSessionBinding,
  quoteHashForHttpChallenge,
  signMandate,
  signMppVoucher,
  toScaled,
  verifyMppVoucher,
} from '../src/index.js';
import { SqliteStore } from '../src/ledger/sql/sqlite.js';
import { PROTOCOL_VERSION } from '../src/types.js';

const NOW = 1_780_000_000;
const LEDGER_URL = 'https://ledger.example';

function makeUsdcSession(overrides: Partial<MppSessionMandate> = {}): MppSessionMandate {
  return {
    session_id: 'mpp_sess_tempo_01',
    currency: 'USDC',
    asset: 'tempo:usdc',
    network: 'tempo:mainnet',
    max_total: '5.00',
    max_per_tick: '1.50',
    merchants: ['https://stream.vendor.example/v1/infer'],
    recipients: ['tempo:0xmerchant01'],
    not_before: NOW - 60,
    expires_at: NOW + 3600,
    ...overrides,
  };
}

function makeUsdSession(overrides: Partial<MppSessionMandate> = {}): MppSessionMandate {
  return {
    session_id: 'mpp_sess_stripe_01',
    currency: 'USD',
    asset: 'USD',
    network: 'stripe',
    max_total: '10.00',
    max_per_request: '2.50',
    merchants: ['api.stripe-vendor.example'],
    recipients: ['acct_1VendorExample'],
    not_before: NOW - 60,
    expires_at: NOW + 3600,
    ...overrides,
  };
}

describe('MPP interop adapter: session pre-authorization and exact decimal parsing', () => {
  it('parses MPP fiat and stablecoin decimals strictly without float drift', () => {
    expect(mppAmountToMoney('12.50', 'usd')).toEqual({
      ok: true,
      money: { cur: 'USD', amt: '12.50' },
    });
    expect(mppAmountToMoney('0.000125', 'USDC')).toEqual({
      ok: true,
      money: { cur: 'USDC', amt: '0.000125' },
    });
    expect(mppAmountToMoney('0.000000001', 'USDC')).toEqual({
      ok: true,
      money: { cur: 'USDC', amt: '0.000000001' },
    });
    expect(mppAmountToMoney('-1.00', 'USD').ok).toBe(false);
    expect(mppAmountToMoney(Number.NaN, 'USD').ok).toBe(false);
    expect(mppAmountToMoney(1e-12, 'USDC').ok).toBe(false);
    expect(mppAmountToMoney('0.0000000001', 'USDC').ok).toBe(false);

    const unknown = mppAmountToMoney('1.00', 'XYZ');
    expect(unknown.ok).toBe(false);
    if (!unknown.ok) expect(unknown.code).toBe('currency_mismatch');

    const custom = mppAmountToMoney('1.00', 'XYZ', { assetDecimals: { XYZ: 6 } });
    expect(custom).toEqual({ ok: true, money: { cur: 'XYZ', amt: '1.00' } });
  });

  it('rejects unbounded, expired, inverted-window, wildcard-merchant, and over-cap sessions fail-closed', () => {
    const principal = generateAgentKey();
    const agent = generateAgentKey();
    const baseOpts = {
      issuer: principal.did,
      subject: agent.did,
      subjectJkt: agent.jkt,
      ledger: LEDGER_URL,
      now: NOW,
    };

    const zeroCap = mandateClaimsFromMppSession(makeUsdcSession({ max_total: '0' }), baseOpts);
    expect(zeroCap.ok).toBe(false);
    if (!zeroCap.ok) expect(zeroCap.code).toBe('chain_invalid');

    const tickExceedsTotal = mandateClaimsFromMppSession(
      makeUsdcSession({ max_total: '5.00', max_per_tick: '5.01' }),
      baseOpts,
    );
    expect(tickExceedsTotal.ok).toBe(false);
    if (!tickExceedsTotal.ok) expect(tickExceedsTotal.code).toBe('attenuation_violation');

    const expired = mandateClaimsFromMppSession(
      makeUsdcSession({ expires_at: NOW - 1 }),
      baseOpts,
    );
    expect(expired.ok).toBe(false);
    if (!expired.ok) expect(expired.code).toBe('mandate_expired');

    const invertedWindow = mandateClaimsFromMppSession(
      makeUsdcSession({ not_before: NOW + 7200, expires_at: NOW + 3600 }),
      baseOpts,
    );
    expect(invertedWindow.ok).toBe(false);
    if (!invertedWindow.ok) expect(invertedWindow.code).toBe('chain_invalid');

    const wildcardMerchant = mandateClaimsFromMppSession(
      makeUsdcSession({ merchants: ['*.vendor.example'] }),
      baseOpts,
    );
    expect(wildcardMerchant.ok).toBe(false);

    const emptyMerchants = mandateClaimsFromMppSession(
      makeUsdcSession({ merchants: [] }),
      baseOpts,
    );
    expect(emptyMerchants.ok).toBe(false);

    const wildcardRecipient = mandateClaimsFromMppSession(
      makeUsdcSession({ recipients: ['tempo:*'] }),
      baseOpts,
    );
    expect(wildcardRecipient.ok).toBe(false);
  });

  it('supports delegated caveat-lattice chains across fiat USD and stablecoin USDC streams', async () => {
    const principal = generateAgentKey();
    const orchestrator = generateAgentKey();
    const worker = generateAgentKey();

    // 1) Stablecoin USDC stream with 2-hop delegation
    const session = makeUsdcSession({ max_total: '5.00', max_per_tick: '1.50' });
    const root = issueMandateFromMppSession(session, principal, {
      subject: orchestrator.did,
      subjectJkt: orchestrator.jkt,
      ledger: LEDGER_URL,
      now: NOW,
    });
    expect(root.ok).toBe(true);
    if (!root.ok) return;

    const childToken = signMandate(
      {
        v: PROTOCOL_VERSION,
        typ: 'mandate',
        jti: 'mnd_mpp_worker_1',
        iss: orchestrator.did,
        sub: worker.did,
        par: root.claims.jti,
        iat: NOW,
        nbf: NOW,
        exp: NOW + 1800,
        cnf: { jkt: worker.jkt },
        ledger: LEDGER_URL,
        cav: {
          max_total: { cur: 'USDC', amt: '2.00' },
          max_per_txn: { cur: 'USDC', amt: '1.00' },
        },
      },
      orchestrator,
    );

    const stateStore = new MemoryMppSessionStore();
    const d1 = createMppStreamDebit({
      voucherId: 'vch_1',
      sessionId: session.session_id,
      mandateJti: root.claims.jti,
      sequence: 1,
      amount: '0.75',
      cumulativeAmount: '0.75',
      currency: 'USDC',
      asset: 'tempo:usdc',
      network: 'tempo:mainnet',
      resource: 'https://stream.vendor.example/v1/infer/tokens',
      recipient: 'tempo:0xmerchant01',
      iat: NOW,
      exp: NOW + 300,
    });
    const v1 = signMppVoucher(d1, worker);
    const r1 = await verifyMppVoucher({
      tokens: [root.token, childToken],
      voucher: v1,
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore,
    });
    expect(r1.ok).toBe(true);
    if (!r1.ok) return;
    expect(r1.watermark.lastSequence).toBe(1);
    expect(r1.watermark.cumulativeScaled).toBe(toScaled({ cur: 'USDC', amt: '0.75' }));

    // Tick 2 succeeds within delegated worker cap (0.75 + 1.00 = 1.75 <= 2.00)
    const d2 = createMppStreamDebit({
      voucherId: 'vch_2',
      sessionId: session.session_id,
      mandateJti: root.claims.jti,
      sequence: 2,
      amount: '1.00',
      cumulativeAmount: '1.75',
      currency: 'USDC',
      asset: 'tempo:usdc',
      network: 'tempo:mainnet',
      resource: 'https://stream.vendor.example/v1/infer/tokens',
      recipient: 'tempo:0xmerchant01',
      iat: NOW + 1,
      exp: NOW + 300,
    });
    const r2 = await verifyMppVoucher({
      tokens: [root.token, childToken],
      voucher: signMppVoucher(d2, worker),
      now: NOW + 1,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore,
    });
    expect(r2.ok).toBe(true);

    // Tick 3 exceeds delegated worker's 2.00 cap even though root had 5.00
    const d3 = createMppStreamDebit({
      voucherId: 'vch_3',
      sessionId: session.session_id,
      mandateJti: root.claims.jti,
      sequence: 3,
      amount: '0.50',
      cumulativeAmount: '2.25',
      currency: 'USDC',
      asset: 'tempo:usdc',
      network: 'tempo:mainnet',
      resource: 'https://stream.vendor.example/v1/infer/tokens',
      recipient: 'tempo:0xmerchant01',
      iat: NOW + 2,
      exp: NOW + 300,
    });
    const r3 = await verifyMppVoucher({
      tokens: [root.token, childToken],
      voucher: signMppVoucher(d3, worker),
      now: NOW + 2,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore,
    });
    expect(r3.ok).toBe(false);
    if (!r3.ok) expect(r3.code).toBe('budget_exhausted');

    // 2) Fiat USD session
    const usdSession = makeUsdSession();
    const usdRoot = issueMandateFromMppSession(usdSession, principal, {
      subject: worker.did,
      subjectJkt: worker.jkt,
      ledger: LEDGER_URL,
      now: NOW,
    });
    expect(usdRoot.ok).toBe(true);
    if (!usdRoot.ok) return;

    const usdDebit = createMppStreamDebit({
      voucherId: 'vch_usd_1',
      sessionId: usdSession.session_id,
      mandateJti: usdRoot.claims.jti,
      sequence: 1,
      amount: '2.50',
      cumulativeAmount: '2.50',
      currency: 'USD',
      asset: 'USD',
      network: 'stripe',
      resource: 'https://api.stripe-vendor.example/v1/meter',
      recipient: 'acct_1VendorExample',
      iat: NOW,
      exp: NOW + 300,
    });
    const usdRes = await verifyMppVoucher({
      tokens: [usdRoot.token],
      voucher: signMppVoucher(usdDebit, worker),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session: usdSession,
      stateStore,
    });
    expect(usdRes.ok).toBe(true);
  });
});

describe('MPP fail-closed security invariants', () => {
  it('rejects replayed, out-of-order, duplicate voucher_id, and cumulative-arithmetic-tampered vouchers', async () => {
    const principal = generateAgentKey();
    const agent = generateAgentKey();
    const session = makeUsdcSession({ max_total: '5.00', max_per_tick: '2.00' });
    const issued = issueMandateFromMppSession(session, principal, {
      subject: agent.did,
      subjectJkt: agent.jkt,
      ledger: LEDGER_URL,
      now: NOW,
    });
    expect(issued.ok).toBe(true);
    if (!issued.ok) return;

    const store = new MemoryMppSessionStore();
    const makeVoucher = (
      voucherId: string,
      sequence: number,
      amount: string,
      cumulativeAmount: string,
    ) =>
      signMppVoucher(
        createMppStreamDebit({
          voucherId,
          sessionId: session.session_id,
          mandateJti: issued.claims.jti,
          sequence,
          amount,
          cumulativeAmount,
          currency: 'USDC',
          asset: 'tempo:usdc',
          network: 'tempo:mainnet',
          resource: 'https://stream.vendor.example/v1/infer/tick',
          recipient: 'tempo:0xmerchant01',
          iat: NOW,
          exp: NOW + 300,
        }),
        agent,
      );

    // Accept sequence 2 first
    const ok1 = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: makeVoucher('v_a', 2, '1.00', '1.00'),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(ok1.ok).toBe(true);

    // Replay same sequence 2 -> token_replayed
    const replaySame = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: makeVoucher('v_b', 2, '1.00', '2.00'),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(replaySame.ok).toBe(false);
    if (!replaySame.ok) expect(replaySame.code).toBe('token_replayed');

    // Out-of-order lower sequence 1 -> token_replayed
    const lowerSeq = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: makeVoucher('v_c', 1, '1.00', '2.00'),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(lowerSeq.ok).toBe(false);
    if (!lowerSeq.ok) expect(lowerSeq.code).toBe('token_replayed');

    // Duplicate voucher_id even with higher sequence 3 -> token_replayed
    const dupId = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: makeVoucher('v_a', 3, '1.00', '2.00'),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(dupId.ok).toBe(false);
    if (!dupId.ok) expect(dupId.code).toBe('token_replayed');

    // Lying about cumulative_amount (claims 1.50 instead of 2.00) -> chain_invalid
    const badCum = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: makeVoucher('v_d', 3, '1.00', '1.50'),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(badCum.ok).toBe(false);
    if (!badCum.ok) expect(badCum.code).toBe('chain_invalid');

    // Watermark remained untouched at seq=2, cumulative=1.00
    const wm = await store.getSession(session.session_id);
    expect(wm?.lastSequence).toBe(2);
    expect(wm?.cumulativeScaled).toBe(toScaled({ cur: 'USDC', amt: '1.00' }));
  });

  it('rejects currency/asset/network mismatch, merchant/recipient violation, per-tick cap, expiry, not-before, tampered signature, and cross-session binding', async () => {
    const principal = generateAgentKey();
    const agent = generateAgentKey();
    const attacker = generateAgentKey();
    const session = makeUsdcSession({
      not_before: NOW + 300,
      expires_at: NOW + 3600,
      max_total: '5.00',
      max_per_tick: '1.00',
    });

    const issued = issueMandateFromMppSession(session, principal, {
      subject: agent.did,
      subjectJkt: agent.jkt,
      ledger: LEDGER_URL,
      now: NOW,
    });
    expect(issued.ok).toBe(true);
    if (!issued.ok) return;

    const activeNow = NOW + 400;
    const store = new MemoryMppSessionStore();
    const baseDebit = createMppStreamDebit({
      voucherId: 'v_base',
      sessionId: session.session_id,
      mandateJti: issued.claims.jti,
      sequence: 1,
      amount: '0.50',
      cumulativeAmount: '0.50',
      currency: 'USDC',
      asset: 'tempo:usdc',
      network: 'tempo:mainnet',
      resource: 'https://stream.vendor.example/v1/infer/tick',
      recipient: 'tempo:0xmerchant01',
      iat: activeNow,
      exp: activeNow + 300,
      quoteHash: quoteHashForHttpChallenge('https://stream.vendor.example/v1/infer/tick', 'price="0.50"'),
    });

    // Not yet valid (before not_before - skew) -> mandate_expired
    const tooEarly = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, iat: NOW, exp: NOW + 600 }, agent),
      now: NOW,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(tooEarly.ok).toBe(false);
    if (!tooEarly.ok) expect(tooEarly.code).toBe('mandate_expired');

    // Expired session -> mandate_expired
    const expiredSess = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, iat: NOW + 3700, exp: NOW + 4000 }, agent),
      now: NOW + 3700,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(expiredSess.ok).toBe(false);
    if (!expiredSess.ok) expect(expiredSess.code).toBe('mandate_expired');

    // Expired voucher -> token_expired
    const expiredVoucher = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, iat: activeNow - 400, exp: activeNow - 100 }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(expiredVoucher.ok).toBe(false);
    if (!expiredVoucher.ok) expect(expiredVoucher.code).toBe('token_expired');

    // Per-tick cap exceeded -> amount_exceeds_cap
    const overTick = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, amount: '1.01', cumulative_amount: '1.01' }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(overTick.ok).toBe(false);
    if (!overTick.ok) expect(overTick.code).toBe('amount_exceeds_cap');

    // Currency mismatch -> currency_mismatch
    const wrongCurrency = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, currency: 'USD' }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(wrongCurrency.ok).toBe(false);
    if (!wrongCurrency.ok) expect(wrongCurrency.code).toBe('currency_mismatch');

    // Asset mismatch -> currency_mismatch
    const wrongAsset = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, asset: 'tempo:fake-token' }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(wrongAsset.ok).toBe(false);
    if (!wrongAsset.ok) expect(wrongAsset.code).toBe('currency_mismatch');

    // Network mismatch -> chain_invalid
    const wrongNetwork = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, network: 'tempo:testnet' }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(wrongNetwork.ok).toBe(false);
    if (!wrongNetwork.ok) expect(wrongNetwork.code).toBe('chain_invalid');

    // Merchant host violation -> audience_mismatch
    const wrongMerchant = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, resource: 'https://evil.example/v1/infer/tick' }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(wrongMerchant.ok).toBe(false);
    if (!wrongMerchant.ok) expect(wrongMerchant.code).toBe('audience_mismatch');

    // Recipient violation -> audience_mismatch
    const wrongRecipient = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher({ ...baseDebit, recipient: 'tempo:0xattacker' }, agent),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(wrongRecipient.ok).toBe(false);
    if (!wrongRecipient.ok) expect(wrongRecipient.code).toBe('audience_mismatch');

    // Tampered session_binding -> chain_invalid
    const badBinding = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher(
        { ...baseDebit, session_binding: mppSessionBinding(session.session_id, 'mnd_other') },
        agent,
      ),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(badBinding.ok).toBe(false);
    if (!badBinding.ok) expect(badBinding.code).toBe('chain_invalid');

    // Tampered voucher signature MUST fail with pop_failed and MUST NOT consume sequence 1
    const goodVoucher = signMppVoucher(baseDebit, agent);
    const tamperedVoucher = {
      ...goodVoucher,
      debit: { ...goodVoucher.debit, amount: '0.49' },
    };
    const badSig = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: tamperedVoucher,
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(badSig.ok).toBe(false);
    if (!badSig.ok) expect(badSig.code).toBe('pop_failed');

    // Wrong signer key (attacker signs validly, fails PoP against leaf cnf.jkt)
    const wrongSigner = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: signMppVoucher(baseDebit, attacker),
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      stateStore: store,
    });
    expect(wrongSigner.ok).toBe(false);
    if (!wrongSigner.ok) expect(wrongSigner.code).toBe('pop_failed');

    // Quote hash mismatch -> quote_mismatch
    const wrongQuote = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: goodVoucher,
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      expectedQuoteHash: quoteHashForHttpChallenge('https://stream.vendor.example/v1/infer/tick', 'price="9.99"'),
      stateStore: store,
    });
    expect(wrongQuote.ok).toBe(false);
    if (!wrongQuote.ok) expect(wrongQuote.code).toBe('quote_mismatch');

    // After all those failed attacks, the genuine voucher for sequence 1 STILL succeeds!
    const validAfterAttacks = await verifyMppVoucher({
      tokens: [issued.token],
      voucher: goodVoucher,
      now: activeNow,
      ledger: LEDGER_URL,
      isTrustedRootIssuer: (iss) => iss === principal.did,
      session,
      expectedQuoteHash: baseDebit.quote_hash,
      stateStore: store,
    });
    expect(validAfterAttacks.ok).toBe(true);
  });
});

describe('MppRail integration with Ledger and durable SqliteStore', () => {
  it('settles streaming MPP debits on file-backed SqliteStore and preserves replay watermarks across restart', async () => {
    const tmpDir = mkdtempSync(join(tmpdir(), 'vitna-mpp-sqlite-'));
    const dbPath = join(tmpDir, 'ledger.db');

    try {
      const principal = generateAgentKey();
      const agent = generateAgentKey();
      const ledgerKey = generateAgentKey();
      const session = makeUsdcSession({ max_total: '3.00', max_per_tick: '1.00' });

      const issued = issueMandateFromMppSession(session, principal, {
        subject: agent.did,
        subjectJkt: agent.jkt,
        ledger: LEDGER_URL,
        now: NOW,
      });
      expect(issued.ok).toBe(true);
      if (!issued.ok) return;

      const calls: MppHttpRequest[] = [];
      let currentVoucher = signMppVoucher(
        createMppStreamDebit({
          voucherId: 'vch_sql_1',
          sessionId: session.session_id,
          mandateJti: issued.claims.jti,
          sequence: 1,
          amount: '1.00',
          cumulativeAmount: '1.00',
          currency: 'USDC',
          asset: 'tempo:usdc',
          network: 'tempo:mainnet',
          resource: 'https://stream.vendor.example/v1/infer/tick1',
          recipient: 'tempo:0xmerchant01',
          iat: NOW,
          exp: NOW + 600,
        }),
        agent,
      );

      const store1 = new SqliteStore({ location: dbPath, clock: () => NOW });
      const mppState1 = new LedgerBackedMppSessionStore(store1);
      const rail1 = new MppRail({
        sessionBaseUrl: 'https://mpp.tempo.example/v1',
        currency: 'USDC',
        asset: 'tempo:usdc',
        network: 'tempo:mainnet',
        allowedRecipients: ['tempo:0xmerchant01'],
        sessionMaxTotal: { cur: 'USDC', amt: '3.00' },
        stateStore: mppState1,
        voucherFor: () => currentVoucher,
        clock: () => NOW,
        transport: async (req): Promise<MppHttpResponse> => {
          calls.push(req);
          return {
            status: 200,
            body: { status: 'settled', receipt_id: `rcpt_${calls.length}` },
          };
        },
      });
      const ledger1 = new Ledger({
        url: LEDGER_URL,
        key: ledgerKey,
        isTrustedRootIssuer: (did) => did === principal.did,
        store: store1,
        rail: rail1,
        clock: () => NOW,
        breakers: { novelMerchant: 'off' },
      });

      const res1 = await ledger1.reserve({
        tokens: [issued.token],
        request: {
          resource: 'https://stream.vendor.example/v1/infer/tick1',
          amount: { cur: 'USDC', amt: '1.00' },
          taskId: `mpp:${session.session_id}`,
        },
        presenterJkt: agent.jkt,
      });
      expect(res1.ok).toBe(true);
      if (!res1.ok) return;

      const set1 = await ledger1.settle(res1.spendId, {
        respHash: 'sha256:' + 'a'.repeat(64),
        respBytes: 128,
      });
      expect(set1.ok).toBe(true);
      if (!set1.ok) return;
      expect(set1.status).toBe('settled');
      expect(calls).toHaveLength(1);
      expect(calls[0]?.headers['Idempotency-Key']).toBe(mppIdempotencyKeyFor(res1.spendId));
      expect((await ledger1.remaining(issued.claims.jti))?.amt).toBe('2');

      // Close SQLite database completely and reopen to prove crash-safe durability.
      store1.close();

      const store2 = new SqliteStore({ location: dbPath, clock: () => NOW + 10 });
      try {
        const mppState2 = new LedgerBackedMppSessionStore(store2);
        const persisted = await mppState2.getSession(session.session_id);
        expect(persisted?.lastSequence).toBe(1);
        expect(persisted?.cumulativeScaled).toBe(toScaled({ cur: 'USDC', amt: '1.00' }));

        let postCalledOnReplay = false;
        const rail2 = new MppRail({
          sessionBaseUrl: 'https://mpp.tempo.example/v1',
          currency: 'USDC',
          asset: 'tempo:usdc',
          network: 'tempo:mainnet',
          allowedRecipients: ['tempo:0xmerchant01'],
          sessionMaxTotal: { cur: 'USDC', amt: '3.00' },
          stateStore: mppState2,
          voucherFor: () => currentVoucher, // replays sequence 1!
          clock: () => NOW + 10,
          transport: async (): Promise<MppHttpResponse> => {
            postCalledOnReplay = true;
            return { status: 200, body: { status: 'settled', receipt_id: 'should_not_happen' } };
          },
        });
        const ledger2 = new Ledger({
          url: LEDGER_URL,
          key: ledgerKey,
          isTrustedRootIssuer: (did) => did === principal.did,
          store: store2,
          rail: rail2,
          clock: () => NOW + 10,
          breakers: { novelMerchant: 'off' },
        });

        // Replaying sequence 1 after restart fails pre-flight terminally and refunds cleanly!
        const resReplay = await ledger2.reserve({
          tokens: [issued.token],
          request: {
            resource: 'https://stream.vendor.example/v1/infer/tick1',
            amount: { cur: 'USDC', amt: '1.00' },
            taskId: `mpp:${session.session_id}`,
          },
          presenterJkt: agent.jkt,
        });
        expect(resReplay.ok).toBe(true);
        if (!resReplay.ok) return;

        const setReplay = await ledger2.settle(resReplay.spendId, {
          respHash: 'sha256:' + 'b'.repeat(64),
          respBytes: 64,
        });
        expect(postCalledOnReplay).toBe(false);
        expect(setReplay.ok).toBe(true);
        if (setReplay.ok) expect(setReplay.status).toBe('refunded');
        expect((await ledger2.remaining(issued.claims.jti))?.amt).toBe('2');
      } finally {
        store2.close();
      }
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects sub-atomic MPP precision without rounding and reconciles 503 indeterminate debits', async () => {
    const principal = generateAgentKey();
    const agent = generateAgentKey();
    const ledgerKey = generateAgentKey();
    const store = new SqliteStore({ location: ':memory:', clock: () => NOW });
    try {
      const mppState = new LedgerBackedMppSessionStore(store);
      const session = makeUsdSession({ max_total: '5.00', max_per_request: '2.00' });
      const issued = issueMandateFromMppSession(session, principal, {
        subject: agent.did,
        subjectJkt: agent.jkt,
        ledger: LEDGER_URL,
        now: NOW,
      });
      expect(issued.ok).toBe(true);
      if (!issued.ok) return;

      let remoteStatus: 'pending' | 'settled' = 'pending';
      let nextVoucher = signMppVoucher(
        createMppStreamDebit({
          voucherId: 'vch_503_1',
          sessionId: session.session_id,
          mandateJti: issued.claims.jti,
          sequence: 1,
          amount: '2.00',
          cumulativeAmount: '2.00',
          currency: 'USD',
          asset: 'USD',
          network: 'stripe',
          resource: 'https://api.stripe-vendor.example/v1/meter',
          recipient: 'acct_1VendorExample',
          iat: NOW,
          exp: NOW + 600,
        }),
        agent,
      );

      const rail = new MppRail({
        sessionBaseUrl: 'https://mpp.stripe.example/v1',
        currency: 'USD',
        asset: 'USD',
        network: 'stripe',
        allowedRecipients: ['acct_1VendorExample'],
        sessionMaxTotal: { cur: 'USD', amt: '5.00' },
        stateStore: mppState,
        voucherFor: () => nextVoucher,
        clock: () => NOW,
        transport: async (req): Promise<MppHttpResponse> => {
          if (req.method === 'POST') {
            remoteStatus = 'settled';
            return { status: 503, body: { error: 'gateway timeout' } };
          }
          return {
            status: 200,
            body: { status: remoteStatus, receipt_id: 'mpp_reconciled_01' },
          };
        },
      });

      // Sub-cent USD amount must fail terminally without touching transport.
      const subCent = await rail.pay({
        id: 'spn_subcent',
        path: [issued.claims.jti],
        root: issued.claims.jti,
        agent: agent.did,
        taskId: `mpp:${session.session_id}`,
        merchant: 'api.stripe-vendor.example',
        resource: 'https://api.stripe-vendor.example/v1/meter',
        amount: { cur: 'USD', amt: '0.005' },
        amountScaled: toScaled({ cur: 'USD', amt: '0.005' }),
        settle: 'immediate',
        schema: null,
        chainHash: 'sha256:' + '0'.repeat(64),
        status: 'reserved',
        createdAt: NOW,
        expiresAt: NOW + 60,
      });
      expect(subCent.ok).toBe(false);
      if (!subCent.ok) expect(subCent.terminal).toBe(true);

      // Indeterminate 503 stays in settling (budget debited), then reconciles cleanly.
      const ledger = new Ledger({
        url: LEDGER_URL,
        key: ledgerKey,
        isTrustedRootIssuer: (did) => did === principal.did,
        store,
        rail,
        clock: () => NOW,
        breakers: { novelMerchant: 'off' },
      });
      const reserved = await ledger.reserve({
        tokens: [issued.token],
        request: {
          resource: 'https://api.stripe-vendor.example/v1/meter',
          amount: { cur: 'USD', amt: '2.00' },
          taskId: `mpp:${session.session_id}`,
        },
        presenterJkt: agent.jkt,
      });
      expect(reserved.ok).toBe(true);
      if (!reserved.ok) return;

      const settled = await ledger.settle(reserved.spendId, {
        respHash: 'sha256:' + 'c'.repeat(64),
        respBytes: 128,
      });
      expect(settled.ok).toBe(false);
      expect((await ledger.reservation(reserved.spendId))?.status).toBe('settling');
      expect((await ledger.remaining(issued.claims.jti))?.amt).toBe('3');

      const report = await ledger.reconcile();
      expect(report).toEqual([{ spendId: reserved.spendId, outcome: 'settled' }]);
      const rec = await ledger.reservation(reserved.spendId);
      expect(rec?.status).toBe('settled');
      expect(rec?.railRef).toBe('mpp_reconciled_01');
      expect((await mppState.getSession(session.session_id))?.lastSequence).toBe(1);
    } finally {
      store.close();
    }
  });
});

describe('MPP stream property tests', () => {
  it(
    'never exceeds cumulative max_total or accepts non-monotonic sequences across arbitrary voucher streams',
    async () => {
      const principal = generateAgentKey();
      const agent = generateAgentKey();
      const session = makeUsdcSession({
        session_id: 'mpp_prop_01',
        max_total: '5.00',
        max_per_tick: '2.00',
      });
      const issued = issueMandateFromMppSession(session, principal, {
        subject: agent.did,
        subjectJkt: agent.jkt,
        ledger: LEDGER_URL,
        now: NOW,
      });
      expect(issued.ok).toBe(true);
      if (!issued.ok) return;

      const maxTotalScaled = toScaled({ cur: 'USDC', amt: '5.00' });
      const maxPerTickScaled = toScaled({ cur: 'USDC', amt: '2.00' });

      const arbOp = fc.record({
        seqDelta: fc.integer({ min: -2, max: 3 }),
        microAmount: fc.integer({ min: 10_000, max: 2_500_000 }), // 0.01 .. 2.50 USDC
        corruptCumulative: fc.boolean(),
        tamperSig: fc.boolean(),
      });

      await fc.assert(
        fc.asyncProperty(fc.array(arbOp, { minLength: 1, maxLength: 15 }), async (ops) => {
          const store = new MemoryMppSessionStore();
          let expectedSeq = 0;
          let expectedCum = 0n;

          for (let i = 0; i < ops.length; i++) {
            const op = ops[i]!;
            const tickScaled = BigInt(op.microAmount) * 1000n; // 6dp -> 9dp
            const seq = Math.max(1, expectedSeq + op.seqDelta);
            const claimedCum = op.corruptCumulative
              ? expectedCum + tickScaled + 1_000_000n
              : expectedCum + tickScaled;

            const debit = createMppStreamDebit({
              voucherId: `v_${i}_${seq}`,
              sessionId: session.session_id,
              mandateJti: issued.claims.jti,
              sequence: seq,
              amount: fromScaled(tickScaled, 'USDC').amt,
              cumulativeAmount: fromScaled(claimedCum, 'USDC').amt,
              currency: 'USDC',
              asset: 'tempo:usdc',
              network: 'tempo:mainnet',
              resource: 'https://stream.vendor.example/v1/infer/stream',
              recipient: 'tempo:0xmerchant01',
              iat: NOW,
              exp: NOW + 600,
            });
            const signed = signMppVoucher(debit, agent);
            const voucher = op.tamperSig
              ? { ...signed, signature: 'A'.repeat(86) }
              : signed;

            const res = await verifyMppVoucher({
              tokens: [issued.token],
              voucher,
              now: NOW,
              ledger: LEDGER_URL,
              isTrustedRootIssuer: (iss) => iss === principal.did,
              session,
              stateStore: store,
            });

            const shouldSucceed =
              !op.tamperSig &&
              !op.corruptCumulative &&
              seq > expectedSeq &&
              tickScaled <= maxPerTickScaled &&
              expectedCum + tickScaled <= maxTotalScaled;

            expect(res.ok).toBe(shouldSucceed);
            if (res.ok) {
              expect(seq).toBeGreaterThan(expectedSeq);
              expectedSeq = seq;
              expectedCum += tickScaled;
              expect(expectedCum <= maxTotalScaled).toBe(true);
              expect(res.watermark.cumulativeScaled).toBe(expectedCum);
              expect(res.watermark.lastSequence).toBe(expectedSeq);
            }
          }

          const wm = await store.getSession(session.session_id);
          expect(wm?.cumulativeScaled ?? 0n).toBe(expectedCum);
          expect((wm?.cumulativeScaled ?? 0n) <= maxTotalScaled).toBe(true);
        }),
        { numRuns: 60 },
      );
    },
    30_000,
  );
});
