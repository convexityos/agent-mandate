"""Fail-closed HTTP 402 / x402 v1 and v2 challenge verifier."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Sequence

from ..errors import ErrorCode
from ..money import from_atomic_units, to_atomic_units
from ..quote import quote_hash_from_x402_response, quotes_match
from ..uri import canonicalize_uri
from ..verify import VerifyResult, verify_chain

PAYMENT_REQUIRED_HEADER = "PAYMENT-REQUIRED"
PAYMENT_SIGNATURE_HEADER = "PAYMENT-SIGNATURE"


@dataclass(frozen=True)
class X402VerifyResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    quote_hash: Optional[str] = None
    accepts: Optional[dict[str, Any]] = None
    atomic_amount: Optional[int] = None
    verified: Optional[VerifyResult] = None


def _header_of(headers: Mapping[str, Any], name: str) -> Optional[str]:
    needle = name.lower()
    for k, v in headers.items():
        if k.lower() == needle and isinstance(v, str) and len(v) > 0:
            return v
    return None


def _decode_b64_json(val: Optional[str]) -> Optional[dict[str, Any]]:
    if not val:
        return None
    try:
        raw = base64.b64decode(val)
        parsed = json.loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def nonce_for(spend_id: str) -> str:
    """Deterministic EIP-3009 nonce derived from spend_id."""
    h = hashlib.sha256(f"am/1:x402:{spend_id}".encode("utf-8")).hexdigest()
    return f"0x{h}"


def ref_for(from_address: str, spend_id: str) -> str:
    return f"eip3009:{from_address.lower()}:{nonce_for(spend_id)}"


def parse_x402_challenge(res: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    """Parse an x402 v2 header challenge or v1 JSON body challenge."""
    headers = res.get("headers") if isinstance(res.get("headers"), Mapping) else {}
    from_hdr = _decode_b64_json(_header_of(headers, PAYMENT_REQUIRED_HEADER))
    body = res.get("body")
    raw = from_hdr if from_hdr is not None else (dict(body) if isinstance(body, Mapping) else None)
    if raw is None:
        return None
    accepts = raw.get("accepts")
    version = raw.get("x402Version")
    if not isinstance(accepts, list) or len(accepts) == 0:
        return None
    if not isinstance(version, int) or isinstance(version, bool):
        return None
    return raw


def verify_x402_challenge(
    tokens: Sequence[str],
    response: Mapping[str, Any],
    *,
    resource: str,
    network: str,
    asset: str,
    asset_decimals: int,
    currency: str,
    now: int,
    ledger: str,
    is_trusted_root_issuer: Callable[[str], bool],
    expected_amount: Optional[Mapping[str, str]] = None,
    expected_quote_hash: Optional[str] = None,
    scheme: str = "exact",
    presenter_jkt: Optional[str] = None,
    task_id: Optional[str] = None,
    purpose: Optional[str] = None,
) -> X402VerifyResult:
    """Fail-closed verification of an x402 402 response against an `am/1` mandate chain."""
    if response.get("status") != 402:
        return X402VerifyResult(
            ok=False,
            code="chain_invalid",
            detail=f"expected HTTP 402 challenge, got {response.get('status')}",
        )

    canon = canonicalize_uri(resource)
    if canon is None:
        return X402VerifyResult(ok=False, code="resource_not_covered", detail="uncanonicalizable resource")

    challenge = parse_x402_challenge(response)
    if challenge is None:
        return X402VerifyResult(ok=False, code="chain_invalid", detail="unparseable x402 challenge")

    live_quote_hash = quote_hash_from_x402_response(canon, response)
    if live_quote_hash is None:
        return X402VerifyResult(ok=False, code="chain_invalid", detail="could not derive x402 quote hash")

    if expected_quote_hash is not None and not quotes_match(expected_quote_hash, live_quote_hash):
        return X402VerifyResult(
            ok=False,
            code="quote_mismatch",
            detail=f"x402 challenge digest mismatch: expected {expected_quote_hash}, got {live_quote_hash}",
        )

    matched = None
    for opt in challenge["accepts"]:
        if not isinstance(opt, Mapping):
            continue
        if (
            opt.get("scheme") == scheme
            and isinstance(opt.get("asset"), str)
            and opt["asset"].lower() == asset.lower()
            and opt.get("network") == network
        ):
            matched = dict(opt)
            break

    if matched is None:
        return X402VerifyResult(
            ok=False,
            code="chain_invalid",
            detail=f"no matching {network} / {asset} ({scheme}) option in x402 challenge",
        )

    raw_req = matched.get("amount") if matched.get("amount") is not None else matched.get("maxAmountRequired")
    if not isinstance(raw_req, str) or not raw_req.isdigit():
        return X402VerifyResult(ok=False, code="chain_invalid", detail="x402 challenge states invalid atomic amount")
    required_atomic = int(raw_req)
    if required_atomic <= 0:
        return X402VerifyResult(ok=False, code="chain_invalid", detail="x402 required atomic amount must be positive")

    challenge_money = from_atomic_units(required_atomic, asset_decimals, currency.strip().upper()).to_dict()

    if expected_amount is not None:
        if expected_amount["cur"] != challenge_money["cur"]:
            return X402VerifyResult(
                ok=False,
                code="currency_mismatch",
                detail=f"expected currency {expected_amount['cur']} disagrees with {challenge_money['cur']}",
            )
        expected_atomic = to_atomic_units(expected_amount, asset_decimals)
        if expected_atomic is None:
            return X402VerifyResult(
                ok=False,
                code="chain_invalid",
                detail=f"amount needs more precision than {asset_decimals} decimals",
            )
        if expected_atomic != required_atomic:
            return X402VerifyResult(
                ok=False,
                code="quote_mismatch",
                detail=f"reserved {expected_atomic} atomic units, merchant requires {required_atomic}",
            )

    req: dict[str, Any] = {"resource": canon, "amount": challenge_money}
    if task_id is not None:
        req["taskId"] = task_id
    if purpose is not None:
        req["purpose"] = purpose

    verified = verify_chain(
        list(tokens),
        now=now,
        ledger=ledger,
        is_trusted_root_issuer=is_trusted_root_issuer,
        presenter_jkt=presenter_jkt,
        request=req,
    )
    if not verified.ok:
        return X402VerifyResult(ok=False, code=verified.code, detail=verified.detail)

    return X402VerifyResult(
        ok=True,
        quote_hash=live_quote_hash,
        accepts=matched,
        atomic_amount=required_atomic,
        verified=verified,
    )
