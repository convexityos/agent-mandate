"""Fail-closed OpenAI/Stripe ACP interop adapter and checkout verifier (spec section 12.5)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Sequence

from ..canonical import canonical_json, sha256_hex
from ..caveats import validate_caveats
from ..errors import ErrorCode
from ..jws import AgentKey, sign_mandate
from ..money import from_atomic_units, to_atomic_units, to_scaled
from ..uri import canonicalize_uri, host_of_uri, parse_host_pattern
from ..verify import MAX_DEPTH, PROTOCOL_VERSION, VerifyResult, verify_chain

DEFAULT_ACP_CURRENCY_DECIMALS: dict[str, int] = {
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "CAD": 2,
    "AUD": 2,
    "CHF": 2,
    "JPY": 0,
    "KRW": 0,
}

CUR_ALPHA_RE = re.compile(r"^[A-Za-z]{3,8}$")


@dataclass(frozen=True)
class AcpAdapterResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    claims: Optional[dict[str, Any]] = None
    token: Optional[str] = None
    provenance_hash: Optional[str] = None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def acp_allowance_digest(allowance: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(dict(allowance)))


def acp_idempotency_key_for(spend_id: str) -> str:
    return f"am1-acp-{spend_id}"


def _decimals_for_currency(
    currency: str,
    overrides: Optional[Mapping[str, int]] = None,
) -> Optional[int]:
    upper = currency.strip().upper()
    if overrides is not None and upper in overrides:
        d = overrides[upper]
        return d if _is_int(d) and 0 <= d <= 9 else None
    return DEFAULT_ACP_CURRENCY_DECIMALS.get(upper)


def mandate_claims_from_acp_allowance(
    allowance: Mapping[str, Any],
    *,
    issuer: str,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    merchant_resource: Optional[str] = None,
    merchant_host: Optional[str] = None,
    currency_decimals: Optional[Mapping[str, int]] = None,
    jti: Optional[str] = None,
    nbf: Optional[int] = None,
    delegable: Optional[bool] = None,
    max_depth: Optional[int] = None,
    settle: Optional[str] = None,
    purpose: Optional[list[str]] = None,
    effect: Optional[str] = None,
    payer: Optional[str] = None,
) -> AcpAdapterResult:
    if not (issuer and subject and subject_jkt and ledger):
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="issuer, subject, subject_jkt, and ledger are required")
    if not _is_int(now) or now <= 0:
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="now must be a positive integer")
    if not isinstance(allowance, Mapping):
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="ACP allowance must be an object")

    reason = allowance.get("reason")
    if reason not in ("one_time", "recurring"):
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="ACP allowance reason must be one_time or recurring")

    sid = allowance.get("checkout_session_id")
    if not isinstance(sid, str) or not sid.strip():
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="ACP allowance missing checkout_session_id")

    mid = allowance.get("merchant_id")
    if not isinstance(mid, str) or not mid.strip():
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="ACP allowance missing merchant_id")

    max_amt = allowance.get("max_amount")
    if not _is_int(max_amt) or max_amt <= 0:
        return AcpAdapterResult(
            ok=False,
            code="chain_invalid",
            detail="ACP allowance max_amount must be a positive integer in minor units",
        )

    exp = allowance.get("expires_at")
    if not _is_int(exp) or exp <= now:
        return AcpAdapterResult(ok=False, code="mandate_expired", detail="ACP allowance is expired or has invalid expires_at")

    eff_nbf = now if nbf is None else nbf
    if not _is_int(eff_nbf) or eff_nbf <= 0 or eff_nbf >= exp:
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="nbf must be positive and precede expires_at")

    raw_cur = allowance.get("currency")
    if not isinstance(raw_cur, str) or not CUR_ALPHA_RE.match(raw_cur.strip()):
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="ACP allowance has invalid currency code")
    cur = raw_cur.strip().upper()
    decimals = _decimals_for_currency(cur, currency_decimals)
    if decimals is None:
        return AcpAdapterResult(
            ok=False,
            code="currency_mismatch",
            detail=f"unknown minor-unit decimals for ACP currency {cur}; supply currency_decimals",
        )

    cap = from_atomic_units(max_amt, decimals, cur).to_dict()
    if to_scaled(cap) <= 0:
        return AcpAdapterResult(ok=False, code="chain_invalid", detail="ACP allowance cap must be strictly positive")

    host: Optional[str] = None
    resource: Optional[str] = None
    if merchant_resource is not None:
        canon = canonicalize_uri(merchant_resource)
        if canon is None or not canon.startswith("https://"):
            return AcpAdapterResult(ok=False, code="chain_invalid", detail=f"ACP merchant_resource must be https: {merchant_resource}")
        host = host_of_uri(canon)
        if host is None:
            return AcpAdapterResult(ok=False, code="chain_invalid", detail="cannot extract host from merchant_resource")
        resource = canon
    elif merchant_host is not None:
        hp = parse_host_pattern(merchant_host)
        if hp is None or hp.wildcard:
            return AcpAdapterResult(ok=False, code="chain_invalid", detail=f"invalid merchant_host: {merchant_host}")
        host = hp.host

    eff_depth = (0 if reason == "one_time" else 2) if max_depth is None else max_depth
    if not _is_int(eff_depth) or eff_depth < 0 or eff_depth > MAX_DEPTH:
        return AcpAdapterResult(ok=False, code="depth_exceeded", detail=f"max_depth must be 0..{MAX_DEPTH}")

    prov_hash = acp_allowance_digest(allowance)
    suffix = prov_hash[len("sha256:") : len("sha256:") + 16]

    cav: dict[str, Any] = {
        "currency": cur,
        "max_total": cap,
        "max_per_txn": cap,
        "depth": eff_depth,
        "delegable": (reason == "recurring") if delegable is None else delegable,
        "task": f"acp:{sid}",
    }
    if reason == "one_time":
        cav["rate"] = {"n": 1, "per": "PT24H"}
    if host is not None:
        cav["aud"] = [host]
    if resource is not None:
        cav["resources"] = [resource]
    if settle is not None:
        cav["settle"] = settle
    if purpose is not None:
        cav["purpose"] = purpose
    if effect is not None:
        cav["effect"] = effect
    if payer is not None:
        cav["payer"] = payer

    cav_check = validate_caveats(cav)
    if not cav_check.ok:
        return AcpAdapterResult(ok=False, code=cav_check.code, detail=cav_check.detail)

    claims = {
        "v": PROTOCOL_VERSION,
        "typ": "mandate",
        "jti": jti or f"mnd_acp_{suffix}",
        "iss": issuer,
        "sub": subject,
        "par": None,
        "iat": now,
        "nbf": eff_nbf,
        "exp": exp,
        "cnf": {"jkt": subject_jkt},
        "ledger": ledger,
        "cav": cav,
    }
    return AcpAdapterResult(ok=True, claims=claims, provenance_hash=prov_hash)


def issue_mandate_from_acp_allowance(
    allowance: Mapping[str, Any],
    signer: AgentKey,
    *,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    issuer: Optional[str] = None,
    kid: Optional[str] = None,
    **kwargs: Any,
) -> AcpAdapterResult:
    res = mandate_claims_from_acp_allowance(
        allowance,
        issuer=issuer or signer.did,
        subject=subject,
        subject_jkt=subject_jkt,
        ledger=ledger,
        now=now,
        **kwargs,
    )
    if not res.ok or res.claims is None:
        return res
    tok = sign_mandate(res.claims, signer, kid)
    return AcpAdapterResult(
        ok=True,
        claims=res.claims,
        token=tok,
        provenance_hash=res.provenance_hash,
    )


def verify_acp_checkout_session(
    tokens: Sequence[str],
    session: Mapping[str, Any],
    *,
    resource: str,
    expected_amount: Mapping[str, str],
    now: int,
    ledger: str,
    is_trusted_root_issuer: Callable[[str], bool],
    presenter_jkt: Optional[str] = None,
    currency_decimals: Optional[Mapping[str, int]] = None,
) -> VerifyResult:
    """Fail-closed verifier matching an ACP CheckoutSession total/currency to an `am/1` chain."""
    if not isinstance(session, Mapping):
        return VerifyResult(ok=False, code="chain_invalid", detail="ACP checkout session must be an object")
    sid = session.get("id")
    status = session.get("status")
    raw_cur = session.get("currency")
    totals = session.get("totals")
    if not isinstance(sid, str) or not sid or not isinstance(status, str) or not isinstance(raw_cur, str):
        return VerifyResult(ok=False, code="chain_invalid", detail="ACP checkout session missing id, status, or currency")
    if status in ("canceled", "not_ready_for_payment"):
        return VerifyResult(ok=False, code="chain_invalid", detail=f"ACP checkout session is {status}")
    if not isinstance(totals, list):
        return VerifyResult(ok=False, code="chain_invalid", detail="ACP checkout session missing totals")

    total_entry = next(
        (
            t
            for t in totals
            if isinstance(t, Mapping) and t.get("type") == "total" and _is_int(t.get("amount"))
        ),
        None,
    )
    if total_entry is None:
        return VerifyResult(ok=False, code="chain_invalid", detail="ACP checkout session missing integer total")

    cur = raw_cur.strip().upper()
    decimals = _decimals_for_currency(cur, currency_decimals)
    if decimals is None:
        return VerifyResult(ok=False, code="currency_mismatch", detail=f"unknown decimals for ACP currency {cur}")

    expected_minor = to_atomic_units(expected_amount, decimals)
    if expected_minor is None:
        return VerifyResult(
            ok=False,
            code="chain_invalid",
            detail="expected amount cannot be represented in ACP minor units without rounding",
        )
    if expected_amount["cur"] != cur:
        return VerifyResult(
            ok=False,
            code="currency_mismatch",
            detail=f"ACP session currency {cur} disagrees with expected {expected_amount['cur']}",
        )
    if total_entry["amount"] != expected_minor:
        return VerifyResult(
            ok=False,
            code="quote_mismatch",
            detail=f"ACP session total {total_entry['amount']} disagrees with authorized {expected_minor} minor units",
        )

    return verify_chain(
        list(tokens),
        now=now,
        ledger=ledger,
        is_trusted_root_issuer=is_trusted_root_issuer,
        presenter_jkt=presenter_jkt,
        request={
            "resource": resource,
            "amount": dict(expected_amount),
            "taskId": f"acp:{sid}",
        },
    )
