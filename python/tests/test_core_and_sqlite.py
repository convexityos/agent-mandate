"""Core unit tests: RFC 8785 canonical JSON, 9-dp Decimal money, SQLite ledger, and circuit breakers."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

import pytest

from vitna_mandate import (
    BreakerConfig,
    Ledger,
    Money,
    PROTOCOL_VERSION,
    SqliteStore,
    canonical_json,
    from_atomic_units,
    from_scaled,
    generate_agent_key,
    is_money,
    parse_decimal_amount,
    sign_mandate,
    to_atomic_units,
    to_decimal,
    to_scaled,
)

NOW = 1_780_000_000
LEDGER_URL = "https://ledger.example"


def test_rfc8785_canonical_json_ordering_and_types() -> None:
    obj = {"b": 1, "a": [True, False, None, -0.0, 1.5], "\u20ac": "eur", "z": "last"}
    encoded = canonical_json(obj)
    assert encoded == '{"a":[true,false,null,0,1.5],"b":1,"z":"last","\u20ac":"eur"}'

    # UTF-16 code unit ordering: U+E000 sorts before U+10000 surrogate pair (0xD800 < 0xE000!)
    utf16_obj = {"\ue000": 1, "\U00010000": 2}
    assert canonical_json(utf16_obj) == '{"\U00010000":2,"\ue000":1}'

    with pytest.raises(ValueError):
        canonical_json(float("nan"))
    with pytest.raises(ValueError):
        canonical_json(float("inf"))


def test_exact_9dp_money_rejects_floats_and_preserves_precision() -> None:
    m = Money(cur="USDC", amt="0.000000001")
    assert is_money(m)
    assert to_scaled(m) == 1
    assert to_decimal(m) == Decimal("0.000000001")
    assert from_scaled(1, "USDC") == m

    assert from_scaled(to_scaled({"cur": "USD", "amt": "12.50"}), "USD") == Money("USD", "12.5")
    assert to_atomic_units({"cur": "USD", "amt": "1.25"}, 2) == 125
    assert to_atomic_units({"cur": "USD", "amt": "1.005"}, 2) is None
    assert to_atomic_units({"cur": "USDC", "amt": "0.000001"}, 6) == 1
    assert to_atomic_units({"cur": "USDC", "amt": "0.0000005"}, 6) is None
    assert from_atomic_units(1250, 2, "USD") == Money("USD", "12.5")

    assert parse_decimal_amount("0.123456789") == Decimal("0.123456789")
    assert parse_decimal_amount("0.1234567891") is None
    assert parse_decimal_amount(0.1) is None  # floats refused
    assert parse_decimal_amount(True) is None
    assert parse_decimal_amount("-1.00") is None


def _make_root_and_child(
    principal: Any,
    agent_a: Any,
    agent_b: Any,
    *,
    root_budget: str = "20.00",
    child_budget: str = "10.00",
    root_jti: str = "mnd_root",
    child_jti: str = "mnd_child",
    root_extra_cav: dict | None = None,
) -> tuple[str, str]:
    root_cav = {
        "max_total": {"cur": "USD", "amt": root_budget},
        "max_per_txn": {"cur": "USD", "amt": "10.00"},
        "aud": ["api.vendor.example"],
        "depth": 2,
        "delegable": True,
        "currency": "USD",
    }
    if root_extra_cav:
        root_cav.update(root_extra_cav)

    root_tok = sign_mandate(
        {
            "v": PROTOCOL_VERSION,
            "typ": "mandate",
            "jti": root_jti,
            "iss": principal.did,
            "sub": agent_a.did,
            "par": None,
            "iat": NOW,
            "nbf": NOW,
            "exp": NOW + 86400,
            "cnf": {"jkt": agent_a.jkt},
            "ledger": LEDGER_URL,
            "cav": root_cav,
        },
        principal,
    )
    child_tok = sign_mandate(
        {
            "v": PROTOCOL_VERSION,
            "typ": "mandate",
            "jti": child_jti,
            "iss": agent_a.did,
            "sub": agent_b.did,
            "par": root_jti,
            "iat": NOW,
            "nbf": NOW,
            "exp": NOW + 3600,
            "cnf": {"jkt": agent_b.jkt},
            "ledger": LEDGER_URL,
            "cav": {"max_total": {"cur": "USD", "amt": child_budget}},
        },
        agent_a,
    )
    return root_tok, child_tok


def test_sqlite_ledger_path_walk_jti_binding_rate_refund_and_revocation() -> None:
    principal = generate_agent_key()
    agent_a = generate_agent_key()
    b1 = generate_agent_key()
    b2 = generate_agent_key()
    clock = [NOW]

    with SqliteStore(":memory:", clock=lambda: clock[0]) as store:
        ledger = Ledger(
            url=LEDGER_URL,
            store=store,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            breakers=BreakerConfig(novel_merchant="off"),
            clock=lambda: clock[0],
        )

        root_tok, left_tok = _make_root_and_child(
            principal,
            agent_a,
            b1,
            root_budget="15.00",
            child_budget="10.00",
            child_jti="mnd_left",
            root_extra_cav={"rate": {"n": 3, "per": "PT1H"}},
        )
        _, right_tok = _make_root_and_child(
            principal,
            agent_a,
            b2,
            root_budget="15.00",
            child_budget="10.00",
            child_jti="mnd_right",
            root_extra_cav={"rate": {"n": 3, "per": "PT1H"}},
        )

        req = {
            "resource": "https://api.vendor.example/v1/query",
            "amount": {"cur": "USD", "amt": "8.00"},
            "taskId": "tsk_1",
        }
        r1 = ledger.reserve(tokens=[root_tok, left_tok], request=req, presenter_jkt=b1.jkt, idempotency_key="idem_1")
        assert r1.ok is True
        assert ledger.remaining("mnd_root") == Money("USD", "7")
        assert ledger.remaining("mnd_left") == Money("USD", "2")

        # Idempotent replay returns identical spend_id without double debiting.
        r1_replay = ledger.reserve(tokens=[root_tok, left_tok], request=req, presenter_jkt=b1.jkt, idempotency_key="idem_1")
        assert r1_replay.ok is True
        assert r1_replay.spend_id == r1.spend_id
        assert ledger.remaining("mnd_root") == Money("USD", "7")

        # Reusing same idempotency key with different request fails closed.
        r1_conflict = ledger.reserve(
            tokens=[root_tok, left_tok],
            request={**req, "amount": {"cur": "USD", "amt": "1.00"}},
            presenter_jkt=b1.jkt,
            idempotency_key="idem_1",
        )
        assert r1_conflict.ok is False
        assert r1_conflict.code == "chain_invalid"

        # Sibling right has 10.00 own budget, but shared root only has 7.00 left!
        r2 = ledger.reserve(tokens=[root_tok, right_tok], request=req, presenter_jkt=b2.jkt)
        assert r2.ok is False
        assert r2.code == "budget_exhausted"

        # Refund credits budget back, but MUST NOT credit rate counters!
        assert r1.spend_id is not None
        assert ledger.refund(r1.spend_id) is True
        assert ledger.remaining("mnd_root") == Money("USD", "15")

        # Consume remaining 2 rate slots (3 total per PT1H).
        small = {"resource": "https://api.vendor.example/v1/query", "amount": {"cur": "USD", "amt": "1.00"}}
        assert ledger.reserve(tokens=[root_tok, left_tok], request=small, presenter_jkt=b1.jkt).ok is True
        assert ledger.reserve(tokens=[root_tok, left_tok], request=small, presenter_jkt=b1.jkt).ok is True
        rate_hit = ledger.reserve(tokens=[root_tok, left_tok], request=small, presenter_jkt=b1.jkt)
        assert rate_hit.ok is False
        assert rate_hit.code == "rate_exceeded"

        # Re-signing same jti with larger budget fails JTI content binding.
        reissued_root, _ = _make_root_and_child(principal, agent_a, b1, root_budget="500.00")
        clock[0] += 3601
        reissue_res = ledger.reserve(tokens=[reissued_root], request=small, presenter_jkt=agent_a.jkt)
        assert reissue_res.ok is False
        assert reissue_res.code == "chain_invalid"

        # Revocation halts all descendants immediately.
        ledger.revoke("mnd_root", "mnd_root")
        revoked_res = ledger.reserve(tokens=[root_tok, left_tok], request=small, presenter_jkt=b1.jkt)
        assert revoked_res.ok is False
        assert revoked_res.code == "mandate_revoked"


def test_circuit_breakers_velocity_burn_rate_novel_merchant_task_ceiling_and_kill(tmp_path: Path) -> None:
    principal = generate_agent_key()
    agent = generate_agent_key()
    clock = [NOW]
    db_file = str(tmp_path / "breakers.db")

    root_tok = sign_mandate(
        {
            "v": PROTOCOL_VERSION,
            "typ": "mandate",
            "jti": "mnd_brk_root",
            "iss": principal.did,
            "sub": agent.did,
            "par": None,
            "iat": NOW,
            "nbf": NOW,
            "exp": NOW + 86400 * 10,
            "cnf": {"jkt": agent.jkt},
            "ledger": LEDGER_URL,
            "cav": {
                "max_total": {"cur": "USD", "amt": "50.00"},
                "max_per_txn": {"cur": "USD", "amt": "20.00"},
                "aud": ["*.vendor.example"],
                "currency": "USD",
            },
        },
        principal,
    )

    with SqliteStore(db_file, clock=lambda: clock[0]) as store:
        # 1) Novel merchant block mode
        strict_ledger = Ledger(
            url=LEDGER_URL,
            store=store,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            breakers=BreakerConfig(novel_merchant="block"),
            clock=lambda: clock[0],
        )
        blocked_novel = strict_ledger.reserve(
            tokens=[root_tok],
            request={"resource": "https://new.vendor.example/x", "amount": {"cur": "USD", "amt": "1.00"}},
            presenter_jkt=agent.jkt,
        )
        assert blocked_novel.ok is False
        assert blocked_novel.code == "breaker_tripped"
        assert any(a.name == "novel_merchant" for a in blocked_novel.alerts)

        # 2) Build 6 baseline windows of $1.00/hour, then trigger velocity spike (> 5x) and burn alert
        ledger = Ledger(
            url=LEDGER_URL,
            store=store,
            is_trusted_root_issuer=lambda iss: iss == principal.did,
            breakers=BreakerConfig(
                velocity_multiple=5,
                velocity_window_seconds=3600,
                velocity_baseline_windows=12,
                velocity_min_samples=6,
                burn_rate_warn_seconds=50000,
                task_ceiling_scaled=to_scaled({"cur": "USD", "amt": "20.00"}),
                novel_merchant="alert",
            ),
            clock=lambda: clock[0],
        )

        for i in range(6):
            clock[0] = NOW + i * 3600
            r = ledger.reserve(
                tokens=[root_tok],
                request={
                    "resource": "https://api.vendor.example/tick",
                    "amount": {"cur": "USD", "amt": "1.00"},
                    "taskId": "tsk_base",
                },
                presenter_jkt=agent.jkt,
            )
            assert r.ok is True
            if i == 0:
                assert any(a.name == "novel_merchant" and a.severity == "alert" for a in r.alerts)
            else:
                assert not any(a.name == "novel_merchant" for a in r.alerts)

        # Next window: $6.00 > 5 * $1.00 median -> velocity_anomaly block!
        clock[0] = NOW + 6 * 3600 + 10
        spike = ledger.reserve(
            tokens=[root_tok],
            request={
                "resource": "https://api.vendor.example/tick",
                "amount": {"cur": "USD", "amt": "6.00"},
                "taskId": "tsk_spike",
            },
            presenter_jkt=agent.jkt,
        )
        assert spike.ok is False
        assert spike.code == "breaker_tripped"
        assert any(a.name == "velocity_anomaly" for a in spike.alerts)

        # Within velocity ($4.00 <= $5.00), triggers burn_rate alert!
        ok_burn = ledger.reserve(
            tokens=[root_tok],
            request={
                "resource": "https://api.vendor.example/tick",
                "amount": {"cur": "USD", "amt": "4.00"},
                "taskId": "tsk_burn",
            },
            presenter_jkt=agent.jkt,
        )
        assert ok_burn.ok is True
        assert any(a.name == "burn_rate" and a.severity == "alert" for a in ok_burn.alerts)

        # Task ceiling breach ($18 + $3 > $20)
        clock[0] = NOW + 8 * 3600
        for _ in range(4):
            clock[0] += 3601
            assert ledger.reserve(
                tokens=[root_tok],
                request={
                    "resource": "https://api.vendor.example/tick",
                    "amount": {"cur": "USD", "amt": "4.50"},
                    "taskId": "tsk_cap",
                },
                presenter_jkt=agent.jkt,
            ).ok is True
        clock[0] += 3601
        task_blocked = ledger.reserve(
            tokens=[root_tok],
            request={
                "resource": "https://api.vendor.example/tick",
                "amount": {"cur": "USD", "amt": "3.00"},
                "taskId": "tsk_cap",
            },
            presenter_jkt=agent.jkt,
        )
        assert task_blocked.ok is False
        assert task_blocked.code == "breaker_tripped"
        assert any(a.name == "task_ceiling" for a in task_blocked.alerts)

        # Global kill switch halts everything
        ledger.set_global_kill("mnd_brk_root", True)
        killed = ledger.reserve(
            tokens=[root_tok],
            request={
                "resource": "https://api.vendor.example/tick",
                "amount": {"cur": "USD", "amt": "0.10"},
            },
            presenter_jkt=agent.jkt,
        )
        assert killed.ok is False
        assert killed.code == "breaker_tripped"
        assert any(a.name == "global_kill" for a in killed.alerts)

    # Read-only open refuses writes and reads persisted state cleanly.
    with SqliteStore(db_file, read_only=True) as ro:
        node = ro.read(lambda tx: tx.get_node("mnd_brk_root"))
        assert node is not None
        assert node.spent_scaled > 0
        with pytest.raises(RuntimeError):
            ro.transact(lambda tx: tx.set_killed("mnd_brk_root", False))
