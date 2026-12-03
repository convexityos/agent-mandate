"""Cross-language wire-compatibility tests between TypeScript `@vitna/mandate` and Python `vitna-mandate`."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from vitna_mandate import (
    agent_key_from_seed,
    canonical_json,
    quote_hash_for_http_challenge,
    quote_hash_for_x402_challenge,
)
from vitna_mandate.interop import acp, ap2, mpp

REPO_ROOT = Path(__file__).resolve().parents[2]
DIST_INDEX = REPO_ROOT / "dist" / "src" / "index.js"
NOW = 1_780_000_000
LEDGER_URL = "https://ledger.example"


def _run_node(script: str) -> dict:
    node = shutil.which("node")
    if node is None or not DIST_INDEX.exists():
        pytest.skip("Node or built dist/src/index.js not available")
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip())


def test_ts_to_python_and_python_to_ts_mpp_and_digests_wire_compatible() -> None:
    principal = agent_key_from_seed(bytes.fromhex("01" * 32))
    agent = agent_key_from_seed(bytes.fromhex("02" * 32))

    session = {
        "session_id": "mpp_xlang_01",
        "currency": "USDC",
        "asset": "tempo:usdc",
        "network": "tempo:mainnet",
        "max_total": "10.00",
        "max_per_tick": "2.50",
        "merchants": ["https://stream.vendor.example/v1/infer"],
        "recipients": ["tempo:0xmerchant01"],
        "not_before": NOW - 60,
        "expires_at": NOW + 3600,
    }

    py_issued = mpp.issue_mandate_from_mpp_session(
        session,
        principal,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
    )
    assert py_issued.ok is True
    assert py_issued.claims is not None and py_issued.token is not None

    py_debit = mpp.create_mpp_stream_debit(
        voucher_id="vch_py_1",
        session_id=session["session_id"],
        mandate_jti=py_issued.claims["jti"],
        sequence=1,
        amount="1.25",
        cumulative_amount="1.25",
        currency="USDC",
        asset="tempo:usdc",
        network="tempo:mainnet",
        resource="https://stream.vendor.example/v1/infer/tokens",
        recipient="tempo:0xmerchant01",
        iat=NOW,
        exp=NOW + 300,
    )
    py_voucher = mpp.sign_mpp_voucher(py_debit, agent)

    ap2_intent = {
        "user_cart_confirmation_required": False,
        "natural_language_description": "Cross-language digest test",
        "merchants": ["shop.example"],
        "intent_expiry": "2027-01-01T00:00:00Z",
        "max_amount": {"currency": "USD", "value": "50.00"},
    }
    acp_allowance = {
        "reason": "one_time",
        "max_amount": 2500,
        "currency": "USD",
        "checkout_session_id": "cs_xlang",
        "merchant_id": "merch_xlang",
        "expires_at": NOW + 3600,
    }

    node_script = f"""
import {{
  agentKeyFromSeed,
  canonicalJson,
  createMppStreamDebit,
  issueMandateFromMppSession,
  mppSessionBinding,
  mppSessionDigest,
  signMppVoucher,
  verifyMppVoucher,
  ap2IntentDigest,
  acpAllowanceDigest,
  quoteHashForHttpChallenge,
  quoteHashForX402Challenge,
}} from './dist/src/index.js';

const principal = agentKeyFromSeed(Uint8Array.from(Buffer.from('{'01' * 32}', 'hex')));
const agent = agentKeyFromSeed(Uint8Array.from(Buffer.from('{'02' * 32}', 'hex')));
const session = {json.dumps(session)};
const pyToken = {json.dumps(py_issued.token)};
const pyVoucher = {json.dumps(py_voucher)};

const verifyPyInTs = await verifyMppVoucher({{
  tokens: [pyToken],
  voucher: pyVoucher,
  now: {NOW},
  ledger: {json.dumps(LEDGER_URL)},
  isTrustedRootIssuer: (iss) => iss === principal.did,
  session,
}});

const tsIssued = issueMandateFromMppSession(session, principal, {{
  subject: agent.did,
  subjectJkt: agent.jkt,
  ledger: {json.dumps(LEDGER_URL)},
  now: {NOW},
}});
const tsDebit = createMppStreamDebit({{
  voucherId: 'vch_ts_1',
  sessionId: session.session_id,
  mandateJti: tsIssued.claims.jti,
  sequence: 1,
  amount: '1.25',
  cumulativeAmount: '1.25',
  currency: 'USDC',
  asset: 'tempo:usdc',
  network: 'tempo:mainnet',
  resource: 'https://stream.vendor.example/v1/infer/tokens',
  recipient: 'tempo:0xmerchant01',
  iat: {NOW},
  exp: {NOW + 300},
}});
const tsVoucher = signMppVoucher(tsDebit, agent);

console.log(JSON.stringify({{
  verifyPyInTsOk: verifyPyInTs.ok,
  tsToken: tsIssued.token,
  tsVoucher,
  tsJti: tsIssued.claims.jti,
  tsSessionDigest: mppSessionDigest(session),
  tsSessionBinding: mppSessionBinding(session.session_id, tsIssued.claims.jti),
  tsAp2Digest: ap2IntentDigest({json.dumps(ap2_intent)}),
  tsAcpDigest: acpAllowanceDigest({json.dumps(acp_allowance)}),
  tsHttpQuoteHash: quoteHashForHttpChallenge('https://api.example/x', 'price="1.00"'),
  tsX402QuoteHash: quoteHashForX402Challenge('https://api.example/x', 'payload'),
  tsCanonical: canonicalJson({{ b: 1, a: [true, null, 'ok'] }}),
}}));
"""

    ts_out = _run_node(node_script)
    assert ts_out["verifyPyInTsOk"] is True
    assert ts_out["tsJti"] == py_issued.claims["jti"]
    assert ts_out["tsSessionDigest"] == mpp.mpp_session_digest(session)
    assert ts_out["tsSessionBinding"] == py_issued.session_binding
    assert ts_out["tsAp2Digest"] == ap2.ap2_intent_digest(ap2_intent)
    assert ts_out["tsAcpDigest"] == acp.acp_allowance_digest(acp_allowance)
    assert ts_out["tsHttpQuoteHash"] == quote_hash_for_http_challenge("https://api.example/x", 'price="1.00"')
    assert ts_out["tsX402QuoteHash"] == quote_hash_for_x402_challenge("https://api.example/x", "payload")
    assert ts_out["tsCanonical"] == canonical_json({"b": 1, "a": [True, None, "ok"]})

    # Verify TypeScript-minted mandate and TypeScript-signed MPP voucher in Python!
    verify_ts_in_py = mpp.verify_mpp_voucher(
        tokens=[ts_out["tsToken"]],
        voucher=ts_out["tsVoucher"],
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=session,
    )
    assert verify_ts_in_py.ok is True
    assert verify_ts_in_py.session_binding == ts_out["tsSessionBinding"]
