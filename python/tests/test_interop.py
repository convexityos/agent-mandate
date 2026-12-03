"""Fail-closed interop verifier tests for AP2, ACP, x402, and MPP (including durable SQLite)."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path

from vitna_mandate import (
    PROTOCOL_VERSION,
    SqliteStore,
    agent_key_from_seed,
    generate_agent_key,
    quote_hash_for_http_challenge,
    quote_hash_from_x402_response,
    sign_mandate,
    to_scaled,
    verify_chain,
)
from vitna_mandate.interop import acp, ap2, mpp, x402

NOW = 1_780_000_000
EXP_ISO = datetime.fromtimestamp(NOW + 3600, tz=timezone.utc).isoformat().replace("+00:00", "Z")
PAST_ISO = datetime.fromtimestamp(NOW - 60, tz=timezone.utc).isoformat().replace("+00:00", "Z")
LEDGER_URL = "https://ledger.example"


def test_ap2_fail_closed_intent_and_cart_verification() -> None:
    principal = generate_agent_key()
    agent = generate_agent_key()

    # Missing spending cap fails closed
    no_cap = ap2.mandate_claims_from_ap2_intent(
        {
            "user_cart_confirmation_required": False,
            "natural_language_description": "Missing cap",
            "intent_expiry": EXP_ISO,
        },
        issuer=principal.did,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
    )
    assert no_cap.ok is False
    assert no_cap.code == "chain_invalid"

    # Expired intent fails closed
    expired = ap2.mandate_claims_from_ap2_intent(
        {
            "user_cart_confirmation_required": False,
            "natural_language_description": "Expired",
            "intent_expiry": PAST_ISO,
            "max_amount": {"currency": "USD", "value": "10.00"},
        },
        issuer=principal.did,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
    )
    assert expired.ok is False
    assert expired.code == "mandate_expired"

    # Refundability refuses immediate settlement
    bad_settle = ap2.mandate_claims_from_ap2_intent(
        {
            "user_cart_confirmation_required": False,
            "natural_language_description": "Hotel",
            "requires_refundability": True,
            "intent_expiry": EXP_ISO,
            "max_amount": {"currency": "USD", "value": "200.00"},
        },
        issuer=principal.did,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
        refundable_settle="immediate",
    )
    assert bad_settle.ok is False
    assert bad_settle.code == "attenuation_violation"

    # Valid CartMandate verification against chain
    cart = {
        "contents": {
            "id": "cart_99",
            "user_cart_confirmation_required": True,
            "merchant_name": "shoes.example",
            "merchant_url": "https://shoes.example/checkout/cart_99",
            "cart_expiry": EXP_ISO,
            "payment_request": {
                "details": {
                    "id": "ord_99",
                    "total": {"label": "Total", "amount": {"currency": "USD", "value": "120.00"}},
                }
            },
        },
        "merchant_authorization": "eyJhbGciOiJFZERTQSJ9.p.s",
    }
    issued_cart = ap2.issue_mandate_from_ap2_cart(
        cart,
        principal,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
        user_confirmed=True,
    )
    assert issued_cart.ok is True
    assert issued_cart.token is not None

    unconfirmed = ap2.verify_ap2_cart_against_chain(
        [issued_cart.token],
        cart,
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
        user_confirmed=False,
    )
    assert unconfirmed.ok is False
    assert unconfirmed.code == "step_up_required"

    confirmed = ap2.verify_ap2_cart_against_chain(
        [issued_cart.token],
        cart,
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
        user_confirmed=True,
    )
    assert confirmed.ok is True


def test_acp_fail_closed_allowance_and_checkout_verification() -> None:
    principal = generate_agent_key()
    agent = generate_agent_key()

    allowance = {
        "reason": "one_time",
        "max_amount": 2550,
        "currency": "usd",
        "checkout_session_id": "cs_py_1",
        "merchant_id": "merch_1",
        "expires_at": NOW + 3600,
    }
    issued = acp.issue_mandate_from_acp_allowance(
        allowance,
        principal,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
        merchant_resource="https://merchant.example/acp/checkout_sessions/cs_py_1",
    )
    assert issued.ok is True
    assert issued.claims is not None and issued.token is not None
    assert issued.claims["cav"]["max_total"] == {"cur": "USD", "amt": "25.5"}

    # Repriced checkout total fails closed with quote_mismatch
    repriced = acp.verify_acp_checkout_session(
        [issued.token],
        {
            "id": "cs_py_1",
            "status": "ready_for_payment",
            "currency": "USD",
            "totals": [{"type": "total", "display_text": "Total", "amount": 9900}],
        },
        resource="https://merchant.example/acp/checkout_sessions/cs_py_1",
        expected_amount={"cur": "USD", "amt": "25.50"},
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
    )
    assert repriced.ok is False
    assert repriced.code == "quote_mismatch"

    # Matching checkout passes
    matched = acp.verify_acp_checkout_session(
        [issued.token],
        {
            "id": "cs_py_1",
            "status": "ready_for_payment",
            "currency": "usd",
            "totals": [{"type": "total", "display_text": "Total", "amount": 2550}],
        },
        resource="https://merchant.example/acp/checkout_sessions/cs_py_1",
        expected_amount={"cur": "USD", "amt": "25.50"},
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
    )
    assert matched.ok is True


def test_x402_fail_closed_v2_and_v1_quote_verification() -> None:
    principal = generate_agent_key()
    agent = generate_agent_key()
    resource = "https://x402.vendor.example/v1/report"

    token = sign_mandate(
        {
            "v": PROTOCOL_VERSION,
            "typ": "mandate",
            "jti": "mnd_x402_1",
            "iss": principal.did,
            "sub": agent.did,
            "par": None,
            "iat": NOW,
            "nbf": NOW,
            "exp": NOW + 3600,
            "cnf": {"jkt": agent.jkt},
            "ledger": LEDGER_URL,
            "cav": {
                "currency": "USDC",
                "max_total": {"cur": "USDC", "amt": "1.00"},
                "max_per_txn": {"cur": "USDC", "amt": "0.10"},
                "aud": ["x402.vendor.example"],
            },
        },
        principal,
    )

    payload_obj = {
        "x402Version": 2,
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:8453",
                "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "amount": "50000",  # 0.05 USDC (6 decimals)
                "payTo": "0x1111111111111111111111111111111111111111",
            }
        ],
    }
    b64_hdr = base64.b64encode(json.dumps(payload_obj).encode("utf-8")).decode("ascii")
    resp = {"status": 402, "headers": {"PAYMENT-REQUIRED": b64_hdr}, "body": {}}
    qh = quote_hash_from_x402_response(resource, resp)
    assert qh is not None

    ok = x402.verify_x402_challenge(
        [token],
        resp,
        resource=resource,
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        asset_decimals=6,
        currency="USDC",
        expected_amount={"cur": "USDC", "amt": "0.05"},
        expected_quote_hash=qh,
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
    )
    assert ok.ok is True
    assert ok.atomic_amount == 50000

    # Tampered payTo invalidates quote hash binding
    tampered_obj = json.loads(json.dumps(payload_obj))
    tampered_obj["accepts"][0]["payTo"] = "0x2222222222222222222222222222222222222222"
    tampered_hdr = base64.b64encode(json.dumps(tampered_obj).encode("utf-8")).decode("ascii")
    bad = x402.verify_x402_challenge(
        [token],
        {"status": 402, "headers": {"PAYMENT-REQUIRED": tampered_hdr}, "body": {}},
        resource=resource,
        network="eip155:8453",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        asset_decimals=6,
        currency="USDC",
        expected_amount={"cur": "USDC", "amt": "0.05"},
        expected_quote_hash=qh,
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
    )
    assert bad.ok is False
    assert bad.code == "quote_mismatch"

    # x402 v1 JSON body form with maxAmountRequired also verifies cleanly
    v1_resp = {
        "status": 402,
        "headers": {},
        "body": {
            "x402Version": 1,
            "accepts": [
                {
                    "scheme": "exact",
                    "network": "base",
                    "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                    "maxAmountRequired": "25000",
                    "payTo": "0x1111111111111111111111111111111111111111",
                }
            ],
        },
    }
    v1_ok = x402.verify_x402_challenge(
        [token],
        v1_resp,
        resource=resource,
        network="base",
        asset="0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        asset_decimals=6,
        currency="USDC",
        expected_amount={"cur": "USDC", "amt": "0.025"},
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        presenter_jkt=agent.jkt,
    )
    assert v1_ok.ok is True
    assert v1_ok.atomic_amount == 25000


def test_mpp_fail_closed_streaming_and_sqlite_persistence(tmp_path: Path) -> None:
    principal = agent_key_from_seed(bytes.fromhex("01" * 32))
    orchestrator = agent_key_from_seed(bytes.fromhex("02" * 32))
    worker = agent_key_from_seed(bytes.fromhex("03" * 32))
    attacker = agent_key_from_seed(bytes.fromhex("05" * 32))

    session = {
        "session_id": "mpp_py_sess_01",
        "currency": "USDC",
        "asset": "tempo:usdc",
        "network": "tempo:mainnet",
        "max_total": "3.00",
        "max_per_tick": "1.25",
        "merchants": ["https://stream.vendor.example/v1/infer"],
        "recipients": ["tempo:0xmerchant01"],
        "not_before": NOW - 60,
        "expires_at": NOW + 3600,
    }
    issued = mpp.issue_mandate_from_mpp_session(
        session,
        principal,
        subject=orchestrator.did,
        subject_jkt=orchestrator.jkt,
        ledger=LEDGER_URL,
        now=NOW,
    )
    assert issued.ok is True
    assert issued.claims is not None and issued.token is not None

    child = sign_mandate(
        {
            "v": PROTOCOL_VERSION,
            "typ": "mandate",
            "jti": "mnd_mpp_py_worker",
            "iss": orchestrator.did,
            "sub": worker.did,
            "par": issued.claims["jti"],
            "iat": NOW,
            "nbf": NOW,
            "exp": NOW + 1800,
            "cnf": {"jkt": worker.jkt},
            "ledger": LEDGER_URL,
            "cav": {
                "max_total": {"cur": "USDC", "amt": "2.00"},
                "max_per_txn": {"cur": "USDC", "amt": "1.00"},
            },
        },
        orchestrator,
    )

    db_path = str(tmp_path / "mpp.db")
    qhash = quote_hash_for_http_challenge("https://stream.vendor.example/v1/infer/tick", 'price="1.00"')

    with SqliteStore(db_path, clock=lambda: NOW) as store:
        mpp_store = mpp.SqliteMppSessionStore(store)

        d1 = mpp.create_mpp_stream_debit(
            voucher_id="v_1",
            session_id=session["session_id"],
            mandate_jti=issued.claims["jti"],
            sequence=1,
            amount="1.00",
            cumulative_amount="1.00",
            currency="USDC",
            asset="tempo:usdc",
            network="tempo:mainnet",
            resource="https://stream.vendor.example/v1/infer/tick",
            recipient="tempo:0xmerchant01",
            iat=NOW,
            exp=NOW + 300,
            quote_hash=qhash,
        )

        # Forged signature fails with pop_failed and does NOT poison sequence 1!
        forged = mpp.sign_mpp_voucher(d1, attacker)
        bad_sig = mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=forged,
            now=NOW,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            expected_quote_hash=qhash,
            state_store=mpp_store,
        )
        assert bad_sig.ok is False
        assert bad_sig.code == "pop_failed"

        # Valid voucher 1 succeeds
        v1 = mpp.sign_mpp_voucher(d1, worker)
        ok1 = mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=v1,
            now=NOW,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            expected_quote_hash=qhash,
            state_store=mpp_store,
        )
        assert ok1.ok is True
        assert ok1.watermark is not None
        assert ok1.watermark.last_sequence == 1
        assert ok1.watermark.cumulative_scaled == to_scaled({"cur": "USDC", "amt": "1.00"})

        # Currency mismatch fails closed
        bad_cur = mpp.sign_mpp_voucher({**d1, "voucher_id": "v_cur", "sequence": 2, "currency": "USD", "cumulative_amount": "2.00"}, worker)
        r_cur = mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=bad_cur,
            now=NOW,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            state_store=mpp_store,
        )
        assert r_cur.ok is False
        assert r_cur.code == "currency_mismatch"

        # Merchant / recipient mismatch fails closed
        bad_recip = mpp.sign_mpp_voucher({**d1, "voucher_id": "v_rec", "sequence": 2, "recipient": "tempo:0xevil", "cumulative_amount": "2.00"}, worker)
        r_rec = mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=bad_recip,
            now=NOW,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            state_store=mpp_store,
        )
        assert r_rec.ok is False
        assert r_rec.code == "audience_mismatch"

        # Cumulative cap exhaustion (delegated cap is 2.00; 1.00 + 1.00 = 2.00 ok, then +0.01 fails!)
        d2 = mpp.create_mpp_stream_debit(
            voucher_id="v_2",
            session_id=session["session_id"],
            mandate_jti=issued.claims["jti"],
            sequence=2,
            amount="1.00",
            cumulative_amount="2.00",
            currency="USDC",
            asset="tempo:usdc",
            network="tempo:mainnet",
            resource="https://stream.vendor.example/v1/infer/tick",
            recipient="tempo:0xmerchant01",
            iat=NOW + 1,
            exp=NOW + 300,
        )
        assert mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=mpp.sign_mpp_voucher(d2, worker),
            now=NOW + 1,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            state_store=mpp_store,
        ).ok is True

        d3 = mpp.create_mpp_stream_debit(
            voucher_id="v_3",
            session_id=session["session_id"],
            mandate_jti=issued.claims["jti"],
            sequence=3,
            amount="0.01",
            cumulative_amount="2.01",
            currency="USDC",
            asset="tempo:usdc",
            network="tempo:mainnet",
            resource="https://stream.vendor.example/v1/infer/tick",
            recipient="tempo:0xmerchant01",
            iat=NOW + 2,
            exp=NOW + 300,
        )
        exhausted = mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=mpp.sign_mpp_voucher(d3, worker),
            now=NOW + 2,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            state_store=mpp_store,
        )
        assert exhausted.ok is False
        assert exhausted.code == "budget_exhausted"

    # Reopen SQLite file and verify monotonic replay protection persisted across restart!
    with SqliteStore(db_path, clock=lambda: NOW + 10) as reopened:
        reopened_mpp = mpp.SqliteMppSessionStore(reopened)
        wm = reopened_mpp.get_session(session["session_id"])
        assert wm is not None
        assert wm.last_sequence == 2
        assert wm.cumulative_scaled == to_scaled({"cur": "USDC", "amt": "2.00"})

        replay = mpp.verify_mpp_voucher(
            tokens=[issued.token, child],
            voucher=v1,
            now=NOW + 10,
            ledger=LEDGER_URL,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            session=session,
            state_store=reopened_mpp,
        )
        assert replay.ok is False
        assert replay.code == "token_replayed"


def test_mpp_edge_cases_fiat_usd_expiry_not_before_binding_and_tampering() -> None:
    principal = agent_key_from_seed(bytes.fromhex("01" * 32))
    agent = agent_key_from_seed(bytes.fromhex("02" * 32))

    usd_session = {
        "session_id": "mpp_usd_edge_01",
        "currency": "USD",
        "asset": "USD",
        "network": "stripe",
        "max_total": "10.00",
        "max_per_request": "2.50",
        "merchants": ["api.stripe-vendor.example"],
        "recipients": ["acct_1StripeVendor"],
        "not_before": NOW + 300,
        "expires_at": NOW + 3600,
    }
    issued = mpp.issue_mandate_from_mpp_session(
        usd_session,
        principal,
        subject=agent.did,
        subject_jkt=agent.jkt,
        ledger=LEDGER_URL,
        now=NOW,
    )
    assert issued.ok is True
    assert issued.claims is not None and issued.token is not None

    active_now = NOW + 400
    base = mpp.create_mpp_stream_debit(
        voucher_id="v_usd_1",
        session_id=usd_session["session_id"],
        mandate_jti=issued.claims["jti"],
        sequence=2,
        amount="2.00",
        cumulative_amount="2.00",
        currency="USD",
        asset="USD",
        network="stripe",
        resource="https://api.stripe-vendor.example/v1/usage",
        recipient="acct_1StripeVendor",
        iat=active_now,
        exp=active_now + 300,
    )

    store = mpp.MemoryMppSessionStore()

    # Before not_before -> mandate_expired
    early = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "iat": NOW, "exp": NOW + 600}, agent),
        now=NOW,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert early.ok is False and early.code == "mandate_expired"

    # Past session expiry -> mandate_expired
    late = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "iat": NOW + 3700, "exp": NOW + 4000}, agent),
        now=NOW + 3700,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert late.ok is False and late.code == "mandate_expired"

    # Expired voucher -> token_expired
    exp_v = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "iat": active_now - 400, "exp": active_now - 100}, agent),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert exp_v.ok is False and exp_v.code == "token_expired"

    # Per-request cap exceeded -> amount_exceeds_cap
    over_req = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "amount": "2.51", "cumulative_amount": "2.51"}, agent),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert over_req.ok is False and over_req.code == "amount_exceeds_cap"

    # Tampered session_binding -> chain_invalid
    bad_bind = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher(
            {**base, "session_binding": mpp.mpp_session_binding(usd_session["session_id"], "mnd_other")},
            agent,
        ),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert bad_bind.ok is False and bad_bind.code == "chain_invalid"

    # Unknown claim in debit fails closed
    extra_claim = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "unexpected_field": True}, agent),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert extra_claim.ok is False and extra_claim.code == "chain_invalid"

    # Tampered payload after signing -> pop_failed
    good = mpp.sign_mpp_voucher(base, agent)
    tampered = {**good, "debit": {**good["debit"], "amount": "1.99"}}
    bad_sig = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=tampered,
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert bad_sig.ok is False and bad_sig.code == "pop_failed"

    # Genuine voucher (sequence=2) succeeds
    ok = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=good,
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert ok.ok is True

    # Out-of-order sequence=1 -> token_replayed
    lower = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "voucher_id": "v_lower", "sequence": 1, "cumulative_amount": "4.00"}, agent),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert lower.ok is False and lower.code == "token_replayed"

    # Duplicate voucher_id with higher sequence=3 -> token_replayed
    dup_id = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "voucher_id": "v_usd_1", "sequence": 3, "cumulative_amount": "4.00"}, agent),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert dup_id.ok is False and dup_id.code == "token_replayed"

    # Lying about cumulative_amount on sequence=3 (claims 3.00 instead of 4.00) -> chain_invalid
    bad_cum = mpp.verify_mpp_voucher(
        tokens=[issued.token],
        voucher=mpp.sign_mpp_voucher({**base, "voucher_id": "v_bad_cum", "sequence": 3, "cumulative_amount": "3.00"}, agent),
        now=active_now,
        ledger=LEDGER_URL,
        is_trusted_root_issuer=lambda iss: iss == principal.did,
        session=usd_session,
        state_store=store,
    )
    assert bad_cum.ok is False and bad_cum.code == "chain_invalid"
