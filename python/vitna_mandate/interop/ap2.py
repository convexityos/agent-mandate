"""Fail-closed Google AP2 interop adapter and verifier (spec section 12.5)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Mapping, Optional, Sequence

from ..canonical import canonical_json, sha256_hex
from ..caveats import validate_caveats
from ..errors import ErrorCode
from ..jws import AgentKey, sign_mandate
from ..money import Money, is_money, money_leq, money_min, to_scaled
from ..uri import canonicalize_uri, host_of_uri, parse_host_pattern, parse_uri_pattern
from ..verify import MAX_DEPTH, PROTOCOL_VERSION, VerifyResult, verify_chain

DECIMAL_STR_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{1,9})?$")
TZ_OFFSET_RE = re.compile(r"(?:Z|[+-]\d{2}:\d{2})$")


@dataclass(frozen=True)
class Ap2AdapterResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    claims: Optional[dict[str, Any]] = None
    token: Optional[str] = None
    provenance_hash: Optional[str] = None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def ap2_money_to_money(inp: Any) -> tuple[Optional[Money], Optional[ErrorCode], Optional[str]]:
    """Parse an AP2 PaymentCurrencyAmount into exact 9-dp Money. Rejects floats with drift."""
    if not isinstance(inp, Mapping):
        return None, "chain_invalid", "AP2 money must be an object"
    raw_cur = inp.get("currency")
    if not isinstance(raw_cur, str) or len(raw_cur.strip()) == 0:
        return None, "chain_invalid", "AP2 money missing currency"
    cur = raw_cur.strip().upper()
    raw_val = inp.get("value")
    if isinstance(raw_val, bool):
        return None, "chain_invalid", "AP2 money value must be a string or integer"
    if isinstance(raw_val, str):
        amt = raw_val.strip()
    elif isinstance(raw_val, int):
        if raw_val < 0:
            return None, "chain_invalid", "AP2 money value must be non-negative"
        amt = str(raw_val)
    else:
        return None, "chain_invalid", "AP2 money value must be a plain decimal string (floats refused)"

    if not DECIMAL_STR_RE.match(amt):
        return (
            None,
            "chain_invalid",
            f'AP2 money value "{amt}" is not a valid non-negative decimal (max 9 fractional digits)',
        )
    cand = {"cur": cur, "amt": amt}
    if not is_money(cand):
        return None, "chain_invalid", f"invalid AP2 currency or amount: {cur} {amt}"
    return Money(cur=cur, amt=amt), None, None


def _parse_iso_epoch(raw: Any, label: str) -> tuple[Optional[int], Optional[str]]:
    if not isinstance(raw, str) or len(raw.strip()) == 0:
        return None, f"{label} must be a non-empty ISO-8601 timestamp"
    s = raw.strip()
    if not TZ_OFFSET_RE.search(s):
        return None, f"{label} must include an explicit timezone offset (e.g. Z)"
    iso = s[:-1] + "+00:00" if s.endswith("Z") else s
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None, f"{label} is not a valid ISO-8601 timestamp"
    return int(dt.timestamp()), None


def _resolve_merchant_entry(
    raw: str,
    merchant_map: Optional[Mapping[str, str]] = None,
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    mapped = merchant_map.get(raw, raw) if merchant_map is not None else raw
    trimmed = mapped.strip()
    if not trimmed:
        return None, None, "AP2 merchant entry cannot be empty"
    if "*" in trimmed:
        return None, None, f"wildcard merchant pattern refused: {trimmed}"
    if "://" in trimmed:
        canon = canonicalize_uri(trimmed)
        if canon is None or not canon.startswith("https://"):
            return None, None, f"AP2 merchant URL must be a valid https URI: {trimmed}"
        host = host_of_uri(canon)
        if host is None:
            return None, None, f"cannot extract host from AP2 merchant URL: {trimmed}"
        pattern = f"{canon}*" if canon.endswith("/") else f"{canon}/*"
        if parse_uri_pattern(pattern) is None:
            return None, None, f"invalid AP2 merchant resource pattern: {pattern}"
        return host, pattern, None
    hp = parse_host_pattern(trimmed)
    if hp is None or hp.wildcard:
        return None, None, f"invalid AP2 merchant host: {trimmed}"
    return hp.host, None, None


def ap2_intent_digest(intent: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(dict(intent)))


def ap2_cart_digest(contents: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(dict(contents)))


def mandate_claims_from_ap2_intent(
    intent: Mapping[str, Any],
    *,
    issuer: str,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    max_total: Optional[Mapping[str, str]] = None,
    max_per_txn: Optional[Mapping[str, str]] = None,
    merchant_map: Optional[Mapping[str, str]] = None,
    jti: Optional[str] = None,
    nbf: Optional[int] = None,
    max_depth: int = 2,
    delegable: bool = True,
    refundable_settle: str = "escrow_human",
    settle: Optional[str] = None,
    task_id: Optional[str] = None,
    purpose: Optional[list[str]] = None,
    effect: Optional[str] = None,
    payer: Optional[str] = None,
) -> Ap2AdapterResult:
    if not (issuer and subject and subject_jkt and ledger):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="issuer, subject, subject_jkt, and ledger are required")
    if not _is_int(now) or now <= 0:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="now must be a positive integer epoch timestamp")
    if not isinstance(intent, Mapping):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 IntentMandate must be an object")
    if not isinstance(intent.get("user_cart_confirmation_required"), bool):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 IntentMandate missing boolean user_cart_confirmation_required")
    desc = intent.get("natural_language_description")
    if not isinstance(desc, str) or not desc.strip():
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 IntentMandate missing natural_language_description")

    exp, exp_err = _parse_iso_epoch(intent.get("intent_expiry"), "intent_expiry")
    if exp_err is not None or exp is None:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail=exp_err)
    if exp <= now:
        return Ap2AdapterResult(ok=False, code="mandate_expired", detail="AP2 IntentMandate is already expired")

    eff_nbf = now if nbf is None else nbf
    if not _is_int(eff_nbf) or eff_nbf <= 0 or eff_nbf >= exp:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="nbf must be positive and precede intent_expiry")

    intent_cap: Optional[dict[str, str]] = None
    if "max_amount" in intent and intent["max_amount"] is not None:
        parsed_m, m_code, m_err = ap2_money_to_money(intent["max_amount"])
        if parsed_m is None:
            return Ap2AdapterResult(ok=False, code=m_code, detail=m_err)
        intent_cap = parsed_m.to_dict()

    if max_total is not None and not is_money(max_total):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="max_total is not valid Money")

    if intent_cap is not None and max_total is not None:
        if intent_cap["cur"] != max_total["cur"]:
            return Ap2AdapterResult(
                ok=False,
                code="currency_mismatch",
                detail=f"AP2 intent max_amount currency {intent_cap['cur']} disagrees with max_total {max_total['cur']}",
            )
        effective_cap = money_min(intent_cap, max_total)
    elif intent_cap is not None:
        effective_cap = intent_cap
    elif max_total is not None:
        effective_cap = dict(max_total)
    else:
        return Ap2AdapterResult(
            ok=False,
            code="chain_invalid",
            detail="AP2 IntentMandate requires a spending cap via intent.max_amount or max_total",
        )

    if to_scaled(effective_cap) <= 0:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="spending cap must be strictly positive")

    eff_per_txn = effective_cap
    if max_per_txn is not None:
        if not is_money(max_per_txn):
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail="max_per_txn is not valid Money")
        leq = money_leq(max_per_txn, effective_cap)
        if not leq.ok:
            return Ap2AdapterResult(ok=False, code=leq.code, detail=leq.detail)
        if to_scaled(max_per_txn) <= 0:
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail="max_per_txn must be strictly positive")
        eff_per_txn = dict(max_per_txn)

    if not _is_int(max_depth) or max_depth < 0 or max_depth > MAX_DEPTH:
        return Ap2AdapterResult(ok=False, code="depth_exceeded", detail=f"max_depth must be 0..{MAX_DEPTH}")

    eff_settle = settle
    if intent.get("requires_refundability") is True:
        if refundable_settle == "immediate":
            return Ap2AdapterResult(
                ok=False,
                code="attenuation_violation",
                detail="AP2 IntentMandate requires_refundability=true cannot map to immediate settlement",
            )
        eff_settle = refundable_settle

    aud: Optional[list[str]] = None
    resources: Optional[list[str]] = None
    if "merchants" in intent and intent["merchants"] is not None:
        merchants = intent["merchants"]
        if not isinstance(merchants, list) or len(merchants) == 0:
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 merchants allowlist must be non-empty")
        hosts: set[str] = set()
        res_pats: set[str] = set()
        for entry in merchants:
            if not isinstance(entry, str):
                return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 merchant entries must be strings")
            h, pat, err = _resolve_merchant_entry(entry, merchant_map)
            if err is not None or h is None:
                return Ap2AdapterResult(ok=False, code="chain_invalid", detail=err)
            hosts.add(h)
            if pat is not None:
                res_pats.add(pat)
        aud = sorted(hosts)
        if len(res_pats) == len(merchants):
            resources = sorted(res_pats)

    prov_hash = ap2_intent_digest(intent)
    suffix = prov_hash[len("sha256:") : len("sha256:") + 16]

    cav: dict[str, Any] = {
        "currency": effective_cap["cur"],
        "max_total": effective_cap,
        "max_per_txn": eff_per_txn,
        "depth": max_depth,
        "delegable": delegable,
        "task": task_id or f"ap2:{suffix}",
    }
    if aud is not None:
        cav["aud"] = aud
    if resources is not None:
        cav["resources"] = resources
    if eff_settle is not None:
        cav["settle"] = eff_settle
    if purpose is not None:
        cav["purpose"] = purpose
    if effect is not None:
        cav["effect"] = effect
    if payer is not None:
        cav["payer"] = payer
    if intent["user_cart_confirmation_required"]:
        cav["step_up"] = {"over": {"cur": effective_cap["cur"], "amt": "0"}}

    cav_check = validate_caveats(cav)
    if not cav_check.ok:
        return Ap2AdapterResult(ok=False, code=cav_check.code, detail=cav_check.detail)

    claims = {
        "v": PROTOCOL_VERSION,
        "typ": "mandate",
        "jti": jti or f"mnd_ap2_{suffix}",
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
    return Ap2AdapterResult(ok=True, claims=claims, provenance_hash=prov_hash)


def issue_mandate_from_ap2_intent(
    intent: Mapping[str, Any],
    signer: AgentKey,
    *,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    issuer: Optional[str] = None,
    kid: Optional[str] = None,
    **kwargs: Any,
) -> Ap2AdapterResult:
    res = mandate_claims_from_ap2_intent(
        intent,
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
    return Ap2AdapterResult(
        ok=True,
        claims=res.claims,
        token=tok,
        provenance_hash=res.provenance_hash,
    )


def mandate_claims_from_ap2_cart(
    cart: Mapping[str, Any],
    *,
    issuer: str,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    resource: Optional[str] = None,
    merchant_host: Optional[str] = None,
    require_merchant_authorization: bool = True,
    verify_merchant_authorization: Optional[Callable[[Mapping[str, Any]], bool]] = None,
    user_confirmed: bool = False,
    parent_intent: Optional[Mapping[str, Any]] = None,
    merchant_map: Optional[Mapping[str, str]] = None,
    delegable: bool = False,
    settle: Optional[str] = None,
    jti: Optional[str] = None,
    nbf: Optional[int] = None,
) -> Ap2AdapterResult:
    if not (issuer and subject and subject_jkt and ledger):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="issuer, subject, subject_jkt, and ledger are required")
    if not _is_int(now) or now <= 0:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="now must be a positive integer")
    if not isinstance(cart, Mapping) or not isinstance(cart.get("contents"), Mapping):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate must contain contents")
    c = cart["contents"]
    cart_id = c.get("id")
    if not isinstance(cart_id, str) or not cart_id.strip():
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate contents.id is required")
    merchant_name = c.get("merchant_name")
    if not isinstance(merchant_name, str) or not merchant_name.strip():
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate contents.merchant_name is required")
    if not isinstance(c.get("user_cart_confirmation_required"), bool):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate missing boolean user_cart_confirmation_required")

    if require_merchant_authorization:
        ma = cart.get("merchant_authorization")
        if not isinstance(ma, str) or not ma.strip():
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate missing required merchant_authorization")
    if verify_merchant_authorization is not None and not verify_merchant_authorization(cart):
        return Ap2AdapterResult(ok=False, code="pop_failed", detail="AP2 CartMandate merchant_authorization signature failed")

    exp, exp_err = _parse_iso_epoch(c.get("cart_expiry"), "cart_expiry")
    if exp_err is not None or exp is None:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail=exp_err)
    if exp <= now:
        return Ap2AdapterResult(ok=False, code="mandate_expired", detail="AP2 CartMandate is already expired")

    eff_nbf = now if nbf is None else nbf
    if not _is_int(eff_nbf) or eff_nbf <= 0 or eff_nbf >= exp:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="nbf must precede cart_expiry")

    pr = c.get("payment_request")
    details = pr.get("details") if isinstance(pr, Mapping) else None
    total_item = details.get("total") if isinstance(details, Mapping) else None
    if not isinstance(total_item, Mapping):
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate missing payment_request.details.total")

    total_m, m_code, m_err = ap2_money_to_money(total_item.get("amount"))
    if total_m is None:
        return Ap2AdapterResult(ok=False, code=m_code, detail=m_err)
    total = total_m.to_dict()
    if to_scaled(total) <= 0:
        return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 CartMandate total must be strictly positive")

    display_items = details.get("display_items")
    if display_items is not None:
        if not isinstance(display_items, list):
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail="AP2 display_items must be a list")
        for item in display_items:
            im, ic, ie = ap2_money_to_money(item.get("amount") if isinstance(item, Mapping) else None)
            if im is None:
                return Ap2AdapterResult(ok=False, code=ic, detail=ie)
            if im.cur != total["cur"]:
                return Ap2AdapterResult(
                    ok=False,
                    code="currency_mismatch",
                    detail=f"AP2 display item currency {im.cur} does not match total {total['cur']}",
                )

    host: Optional[str] = None
    res_pattern: Optional[str] = None
    raw_res = resource if resource is not None else c.get("merchant_url")
    if raw_res is not None:
        canon = canonicalize_uri(raw_res)
        if canon is None or not canon.startswith("https://"):
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail=f"invalid AP2 cart merchant URL: {raw_res}")
        host = host_of_uri(canon)
        if host is None:
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail=f"cannot determine host from URL: {raw_res}")
        res_pattern = canon
    elif merchant_host is not None:
        hp = parse_host_pattern(merchant_host)
        if hp is None or hp.wildcard:
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail=f"invalid merchant_host: {merchant_host}")
        host = hp.host

    eff_settle = settle
    if parent_intent is not None:
        p_exp, p_err = _parse_iso_epoch(parent_intent.get("intent_expiry"), "parent_intent.intent_expiry")
        if p_err is not None or p_exp is None:
            return Ap2AdapterResult(ok=False, code="chain_invalid", detail=p_err)
        if exp > p_exp:
            return Ap2AdapterResult(
                ok=False,
                code="attenuation_violation",
                detail="AP2 CartMandate cart_expiry exceeds parent IntentMandate intent_expiry",
            )
        if parent_intent.get("max_amount") is not None:
            p_cap, pc, pe = ap2_money_to_money(parent_intent["max_amount"])
            if p_cap is None:
                return Ap2AdapterResult(ok=False, code=pc, detail=pe)
            cap_chk = money_leq(total, p_cap.to_dict())
            if not cap_chk.ok:
                return Ap2AdapterResult(ok=False, code=cap_chk.code, detail=cap_chk.detail)
        p_merchants = parent_intent.get("merchants")
        if isinstance(p_merchants, list) and len(p_merchants) > 0:
            allowed_names = set(p_merchants)
            allowed_hosts: set[str] = set()
            for m in p_merchants:
                if isinstance(m, str):
                    mh, _, merr = _resolve_merchant_entry(m, merchant_map)
                    if merr is None and mh is not None:
                        allowed_hosts.add(mh)
            if merchant_name not in allowed_names and (host is None or host not in allowed_hosts):
                return Ap2AdapterResult(
                    ok=False,
                    code="audience_mismatch",
                    detail=f'AP2 CartMandate merchant "{merchant_name}" is not in parent IntentMandate allowlist',
                )
        if parent_intent.get("requires_refundability") is True:
            if eff_settle == "immediate":
                return Ap2AdapterResult(
                    ok=False,
                    code="attenuation_violation",
                    detail="parent IntentMandate requires_refundability=true forbids immediate settlement",
                )
            eff_settle = eff_settle or "escrow_human"

    prov_hash = ap2_cart_digest(c)
    suffix = prov_hash[len("sha256:") : len("sha256:") + 16]

    cav: dict[str, Any] = {
        "currency": total["cur"],
        "max_total": total,
        "max_per_txn": total,
        "rate": {"n": 1, "per": "PT24H"},
        "depth": 0,
        "delegable": delegable,
        "task": f"ap2cart:{cart_id}",
    }
    if host is not None:
        cav["aud"] = [host]
    if res_pattern is not None:
        cav["resources"] = [res_pattern]
    if eff_settle is not None:
        cav["settle"] = eff_settle
    if c["user_cart_confirmation_required"] and not user_confirmed:
        cav["step_up"] = {"over": {"cur": total["cur"], "amt": "0"}}

    cav_check = validate_caveats(cav)
    if not cav_check.ok:
        return Ap2AdapterResult(ok=False, code=cav_check.code, detail=cav_check.detail)

    claims = {
        "v": PROTOCOL_VERSION,
        "typ": "mandate",
        "jti": jti or f"mnd_ap2c_{suffix}",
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
    return Ap2AdapterResult(ok=True, claims=claims, provenance_hash=prov_hash)


def issue_mandate_from_ap2_cart(
    cart: Mapping[str, Any],
    signer: AgentKey,
    *,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    issuer: Optional[str] = None,
    kid: Optional[str] = None,
    **kwargs: Any,
) -> Ap2AdapterResult:
    res = mandate_claims_from_ap2_cart(
        cart,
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
    return Ap2AdapterResult(
        ok=True,
        claims=res.claims,
        token=tok,
        provenance_hash=res.provenance_hash,
    )


def verify_ap2_cart_against_chain(
    tokens: Sequence[str],
    cart: Mapping[str, Any],
    *,
    now: int,
    ledger: str,
    is_trusted_root_issuer: Callable[[str], bool],
    presenter_jkt: Optional[str] = None,
    resource: Optional[str] = None,
    require_merchant_authorization: bool = True,
    verify_merchant_authorization: Optional[Callable[[Mapping[str, Any]], bool]] = None,
    user_confirmed: bool = False,
) -> VerifyResult:
    """Fail-closed verifier checking an AP2 CartMandate against an `am/1` chain."""
    if not isinstance(cart, Mapping) or not isinstance(cart.get("contents"), Mapping):
        return VerifyResult(ok=False, code="chain_invalid", detail="AP2 CartMandate missing contents")
    c = cart["contents"]
    if require_merchant_authorization:
        ma = cart.get("merchant_authorization")
        if not isinstance(ma, str) or not ma.strip():
            return VerifyResult(ok=False, code="chain_invalid", detail="AP2 CartMandate missing merchant_authorization")
    if verify_merchant_authorization is not None and not verify_merchant_authorization(cart):
        return VerifyResult(ok=False, code="pop_failed", detail="AP2 merchant_authorization verification failed")
    if c.get("user_cart_confirmation_required") is True and not user_confirmed:
        return VerifyResult(ok=False, code="step_up_required", detail="AP2 CartMandate requires user confirmation")

    exp, exp_err = _parse_iso_epoch(c.get("cart_expiry"), "cart_expiry")
    if exp_err is not None or exp is None:
        return VerifyResult(ok=False, code="chain_invalid", detail=exp_err)
    if exp <= now:
        return VerifyResult(ok=False, code="mandate_expired", detail="AP2 CartMandate is expired")

    pr = c.get("payment_request")
    details = pr.get("details") if isinstance(pr, Mapping) else None
    total_item = details.get("total") if isinstance(details, Mapping) else None
    total_m, m_code, m_err = ap2_money_to_money(total_item.get("amount") if isinstance(total_item, Mapping) else None)
    if total_m is None:
        return VerifyResult(ok=False, code=m_code, detail=m_err)

    target_resource = resource or c.get("merchant_url")
    if not isinstance(target_resource, str) or not target_resource:
        return VerifyResult(ok=False, code="chain_invalid", detail="AP2 CartMandate missing merchant_url/resource")

    return verify_chain(
        list(tokens),
        now=now,
        ledger=ledger,
        is_trusted_root_issuer=is_trusted_root_issuer,
        presenter_jkt=presenter_jkt,
        request={
            "resource": target_resource,
            "amount": total_m.to_dict(),
            "taskId": f"ap2cart:{c.get('id', '')}",
        },
    )
