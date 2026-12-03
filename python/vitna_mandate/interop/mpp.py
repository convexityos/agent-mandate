"""Fail-closed Stripe/Tempo Machine Payments Protocol (MPP) adapter and verifier.

Wire-compatible with TypeScript `@vitna/mandate/interop/mpp`.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Mapping, Optional, Sequence

from ..canonical import canonical_json, sha256_hex
from ..caveats import validate_caveats
from ..didkey import jwk_thumbprint
from ..errors import ErrorCode
from ..jws import AgentKey, sign_detached, sign_mandate, verify_detached
from ..money import Money, from_scaled, is_money, money_leq, money_min, to_scaled
from ..quote import is_quote_hash, quotes_match
from ..store import IdempotencyRecord, SqliteStore, SqliteTx
from ..uri import canonicalize_uri, host_of_uri, parse_host_pattern, parse_uri_pattern
from ..verify import (
    DEFAULT_SKEW_SECONDS,
    MAX_DEPTH,
    PROTOCOL_VERSION,
    VerifyResult,
    did_key_resolver,
    verify_chain,
)

MPP_VOUCHER_TYP = "mpp_voucher"

DEFAULT_MPP_ASSET_DECIMALS: dict[str, int] = {
    "USD": 2,
    "EUR": 2,
    "GBP": 2,
    "CAD": 2,
    "AUD": 2,
    "CHF": 2,
    "JPY": 0,
    "USDC": 6,
    "USDT": 6,
    "EURC": 6,
    "PATHUSD": 6,
}

DECIMAL_STR_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{1,9})?$")
CURRENCY_RE = re.compile(r"^[A-Z]{3,8}$")
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TZ_OFFSET_RE = re.compile(r"(?:Z|[+-]\d{2}:\d{2})$")
SESSION_ID_BAD_RE = re.compile(r"[\s/]")

ALLOWED_DEBIT_KEYS = frozenset(
    {
        "v",
        "typ",
        "voucher_id",
        "session_id",
        "mandate_jti",
        "session_binding",
        "sequence",
        "amount",
        "cumulative_amount",
        "currency",
        "asset",
        "network",
        "resource",
        "recipient",
        "iat",
        "exp",
        "quote_hash",
        "purpose",
        "effect",
    }
)

STATE_KEY_PREFIX = "__am1_mpp_state__:"
VOUCHER_NONCE_PREFIX = "__am1_mpp_voucher__:"


@dataclass(frozen=True)
class MppAdapterResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    claims: Optional[dict[str, Any]] = None
    token: Optional[str] = None
    provenance_hash: Optional[str] = None
    session_binding: Optional[str] = None


@dataclass(frozen=True)
class MppSessionWatermark:
    session_id: str
    mandate_jti: str
    session_binding: str
    currency: str
    last_sequence: int
    cumulative_scaled: int
    updated_at: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "sessionId": self.session_id,
            "mandateJti": self.mandate_jti,
            "sessionBinding": self.session_binding,
            "currency": self.currency,
            "lastSequence": self.last_sequence,
            "cumulativeScaled": {"$bigint": str(self.cumulative_scaled)},
            "updatedAt": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MppSessionWatermark":
        raw_cum = data["cumulativeScaled"]
        cum = int(raw_cum["$bigint"]) if isinstance(raw_cum, Mapping) and "$bigint" in raw_cum else int(raw_cum)
        return cls(
            session_id=str(data["sessionId"]),
            mandate_jti=str(data["mandateJti"]),
            session_binding=str(data["sessionBinding"]),
            currency=str(data["currency"]),
            last_sequence=int(data["lastSequence"]),
            cumulative_scaled=cum,
            updated_at=int(data["updatedAt"]),
        )


@dataclass(frozen=True)
class MppCommitResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    watermark: Optional[MppSessionWatermark] = None


@dataclass(frozen=True)
class VerifyMppVoucherResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    verified: Optional[VerifyResult] = None
    amount: Optional[Money] = None
    cumulative_amount: Optional[Money] = None
    session_binding: Optional[str] = None
    watermark: Optional[MppSessionWatermark] = None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _decimals_for_asset(
    currency: str,
    overrides: Optional[Mapping[str, int]] = None,
) -> Optional[int]:
    upper = currency.strip().upper()
    if overrides is not None and upper in overrides:
        d = overrides[upper]
        return d if _is_int(d) and 0 <= d <= 9 else None
    return DEFAULT_MPP_ASSET_DECIMALS.get(upper)


def mpp_amount_to_money(
    value: Any,
    currency: Any,
    *,
    asset_decimals: Optional[Mapping[str, int]] = None,
    allow_unlisted_currency: bool = False,
) -> tuple[Optional[Money], Optional[ErrorCode], Optional[str]]:
    """Parse an MPP decimal amount and currency strictly to 9-dp Money (rejects floats)."""
    if not isinstance(currency, str) or not currency.strip():
        return None, "chain_invalid", "MPP currency is required"
    cur = currency.strip().upper()
    if not CURRENCY_RE.match(cur):
        return None, "chain_invalid", f"invalid MPP currency code: {cur}"
    if not allow_unlisted_currency and _decimals_for_asset(cur, asset_decimals) is None:
        return None, "currency_mismatch", f"unsupported MPP currency/asset {cur}; supply asset_decimals if custom"

    if isinstance(value, bool) or isinstance(value, float):
        return None, "chain_invalid", "MPP amount must be an exact decimal string (floats refused)"
    if isinstance(value, str):
        amt = value.strip()
    elif isinstance(value, int):
        if value < 0:
            return None, "chain_invalid", "MPP amount must be non-negative"
        amt = str(value)
    else:
        return None, "chain_invalid", "MPP amount must be a decimal string or non-negative integer"

    if not DECIMAL_STR_RE.match(amt):
        return None, "chain_invalid", f'MPP amount "{amt}" is not a valid non-negative decimal (max 9 dp)'

    cand = {"cur": cur, "amt": amt}
    if not is_money(cand):
        return None, "chain_invalid", f"invalid MPP Money: {cur} {amt}"
    return Money(cur=cur, amt=amt), None, None


def _parse_timestamp_epoch(raw: Any, label: str) -> tuple[Optional[int], Optional[str]]:
    if _is_int(raw):
        if raw <= 0:
            return None, f"{label} must be a positive integer UNIX timestamp"
        return raw, None
    if isinstance(raw, str) and raw.strip():
        s = raw.strip()
        if not TZ_OFFSET_RE.search(s):
            return None, f"{label} ISO timestamp must include an explicit timezone offset (e.g. Z)"
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            return None, f"{label} is not a valid ISO-8601 timestamp"
        ts = int(dt.timestamp())
        if ts <= 0:
            return None, f"{label} must be a positive timestamp"
        return ts, None
    return None, f"{label} must be a UNIX epoch integer or ISO-8601 timestamp"


def _validate_session_id(raw: Any) -> Optional[str]:
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip()
    if not trimmed or trimmed != raw or SESSION_ID_BAD_RE.search(trimmed):
        return None
    return trimmed


def _resolve_merchant_entry(
    raw: str,
    merchant_map: Optional[Mapping[str, str]] = None,
) -> tuple[Optional[str], Optional[str], Optional[str]]:
    mapped = merchant_map.get(raw, raw) if merchant_map is not None else raw
    trimmed = mapped.strip()
    if not trimmed:
        return None, None, "MPP merchant entry cannot be empty"
    if "*" in trimmed:
        return None, None, f"wildcard MPP merchant pattern refused: {trimmed}"
    if "://" in trimmed:
        canon = canonicalize_uri(trimmed)
        if canon is None or not canon.startswith("https://"):
            return None, None, f"MPP merchant URL must be a valid https URI: {trimmed}"
        host = host_of_uri(canon)
        if host is None:
            return None, None, f"cannot extract host from MPP merchant URL: {trimmed}"
        pattern = f"{canon}*" if canon.endswith("/") else f"{canon}/*"
        if parse_uri_pattern(pattern) is None:
            return None, None, f"invalid MPP merchant resource pattern: {pattern}"
        return host, pattern, None
    hp = parse_host_pattern(trimmed)
    if hp is None or hp.wildcard:
        return None, None, f"invalid MPP merchant host: {trimmed}"
    return hp.host, None, None


def mpp_session_digest(session: Mapping[str, Any]) -> str:
    return sha256_hex(canonical_json(dict(session)))


def mpp_session_binding(session_id: str, mandate_jti: str) -> str:
    """Domain-separated SHA-256 cryptographically binding session_id to root mandate jti."""
    h = hashlib.sha256()
    h.update(b"am/1:mpp:session-bind\0")
    h.update(session_id.encode("utf-8"))
    h.update(b"\0")
    h.update(mandate_jti.encode("utf-8"))
    return f"sha256:{h.hexdigest()}"


def _equal_sha256(expected: str, actual: Any) -> bool:
    if not isinstance(actual, str):
        return False
    if not SHA256_RE.match(expected) or not SHA256_RE.match(actual):
        return False
    return hmac.compare_digest(expected.encode("ascii"), actual.encode("ascii"))


def mpp_idempotency_key_for(spend_id: str) -> str:
    return f"am1-mpp-{spend_id}"


def mandate_claims_from_mpp_session(
    session: Mapping[str, Any],
    *,
    issuer: str,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    max_total: Optional[Mapping[str, str]] = None,
    max_per_tick: Optional[Mapping[str, str]] = None,
    merchant_map: Optional[Mapping[str, str]] = None,
    asset_decimals: Optional[Mapping[str, int]] = None,
    jti: Optional[str] = None,
    nbf: Optional[int] = None,
    max_depth: int = 2,
    delegable: bool = True,
    settle: Optional[str] = None,
    purpose: Optional[list[str]] = None,
    effect: Optional[str] = None,
    payer: Optional[str] = None,
    step_up_over: Optional[Mapping[str, str]] = None,
) -> MppAdapterResult:
    if not (issuer and subject and subject_jkt and ledger):
        return MppAdapterResult(ok=False, code="chain_invalid", detail="issuer, subject, subject_jkt, and ledger are required")
    if not _is_int(now) or now <= 0:
        return MppAdapterResult(ok=False, code="chain_invalid", detail="now must be a positive integer")
    if not isinstance(session, Mapping):
        return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP session mandate must be an object")

    sid = _validate_session_id(session.get("session_id"))
    if sid is None:
        return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP session_id must be a non-empty identifier without whitespace or slashes")

    if "asset" in session and session["asset"] is not None:
        if not isinstance(session["asset"], str) or not session["asset"].strip():
            return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP asset must be a non-empty string")
    if "network" in session and session["network"] is not None:
        if not isinstance(session["network"], str) or not session["network"].strip():
            return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP network must be a non-empty string")

    exp, exp_err = _parse_timestamp_epoch(session.get("expires_at"), "expires_at")
    if exp_err is not None or exp is None:
        return MppAdapterResult(ok=False, code="chain_invalid", detail=exp_err)
    if exp <= now:
        return MppAdapterResult(ok=False, code="mandate_expired", detail="MPP session pre-authorization is already expired")

    eff_nbf = now if nbf is None else nbf
    if not _is_int(eff_nbf) or eff_nbf <= 0:
        return MppAdapterResult(ok=False, code="chain_invalid", detail="nbf must be a positive integer")
    if "not_before" in session and session["not_before"] is not None:
        s_nbf, s_err = _parse_timestamp_epoch(session["not_before"], "not_before")
        if s_err is not None or s_nbf is None:
            return MppAdapterResult(ok=False, code="chain_invalid", detail=s_err)
        eff_nbf = max(eff_nbf, s_nbf)
    if eff_nbf >= exp:
        return MppAdapterResult(ok=False, code="chain_invalid", detail="not_before must strictly precede expires_at")

    cap_m, m_code, m_err = mpp_amount_to_money(
        session.get("max_total"),
        session.get("currency"),
        asset_decimals=asset_decimals,
    )
    if cap_m is None:
        return MppAdapterResult(ok=False, code=m_code, detail=m_err)
    effective_cap = cap_m.to_dict()

    if max_total is not None:
        if not is_money(max_total):
            return MppAdapterResult(ok=False, code="chain_invalid", detail="max_total is not valid Money")
        if max_total["cur"] != effective_cap["cur"]:
            return MppAdapterResult(
                ok=False,
                code="currency_mismatch",
                detail=f"MPP session currency {effective_cap['cur']} disagrees with max_total {max_total['cur']}",
            )
        effective_cap = money_min(effective_cap, max_total)

    if to_scaled(effective_cap) <= 0:
        return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP session max_total must be strictly positive")

    eff_per_tick = effective_cap
    for label in ("max_per_tick", "max_per_request"):
        raw_per = session.get(label)
        if raw_per is None:
            continue
        pm, pc, pe = mpp_amount_to_money(raw_per, effective_cap["cur"], asset_decimals=asset_decimals)
        if pm is None:
            return MppAdapterResult(ok=False, code=pc, detail=pe)
        if to_scaled(pm) <= 0:
            return MppAdapterResult(ok=False, code="chain_invalid", detail=f"MPP {label} must be strictly positive")
        leq = money_leq(pm, effective_cap)
        if not leq.ok:
            return MppAdapterResult(ok=False, code=leq.code, detail=leq.detail)
        eff_per_tick = money_min(eff_per_tick, pm.to_dict())

    if max_per_tick is not None:
        if not is_money(max_per_tick):
            return MppAdapterResult(ok=False, code="chain_invalid", detail="max_per_tick is not valid Money")
        if to_scaled(max_per_tick) <= 0:
            return MppAdapterResult(ok=False, code="chain_invalid", detail="max_per_tick must be strictly positive")
        leq = money_leq(max_per_tick, effective_cap)
        if not leq.ok:
            return MppAdapterResult(ok=False, code=leq.code, detail=leq.detail)
        eff_per_tick = money_min(eff_per_tick, max_per_tick)

    merchants = session.get("merchants")
    if not isinstance(merchants, list) or len(merchants) == 0:
        return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP session requires a non-empty merchants allowlist")
    hosts: set[str] = set()
    res_pats: set[str] = set()
    for entry in merchants:
        if not isinstance(entry, str):
            return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP merchant entries must be strings")
        h, pat, err = _resolve_merchant_entry(entry, merchant_map)
        if err is not None or h is None:
            return MppAdapterResult(ok=False, code="chain_invalid", detail=err)
        hosts.add(h)
        if pat is not None:
            res_pats.add(pat)
    aud = sorted(hosts)
    resources = sorted(res_pats) if len(res_pats) == len(merchants) else None

    if "recipients" in session and session["recipients"] is not None:
        recips = session["recipients"]
        if not isinstance(recips, list) or len(recips) == 0:
            return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP recipients allowlist must be non-empty")
        for r in recips:
            if not isinstance(r, str) or not r.strip() or "*" in r:
                return MppAdapterResult(ok=False, code="chain_invalid", detail="MPP recipient entries must be non-empty strings without wildcards")

    if not _is_int(max_depth) or max_depth < 0 or max_depth > MAX_DEPTH:
        return MppAdapterResult(ok=False, code="depth_exceeded", detail=f"max_depth must be 0..{MAX_DEPTH}")

    prov_hash = mpp_session_digest(session)
    suffix = prov_hash[len("sha256:") : len("sha256:") + 16]
    resolved_jti = jti or f"mnd_mpp_{suffix}"
    if not isinstance(resolved_jti, str) or not resolved_jti.strip():
        return MppAdapterResult(ok=False, code="chain_invalid", detail="jti must be a non-empty string")

    cav: dict[str, Any] = {
        "currency": effective_cap["cur"],
        "max_total": effective_cap,
        "max_per_txn": eff_per_tick,
        "aud": aud,
        "depth": max_depth,
        "delegable": delegable,
        "task": f"mpp:{sid}",
    }
    if resources is not None:
        cav["resources"] = resources
    if "rate" in session and session["rate"] is not None:
        cav["rate"] = session["rate"]
    if settle is not None:
        cav["settle"] = settle
    if purpose is not None:
        cav["purpose"] = purpose
    if effect is not None:
        cav["effect"] = effect
    eff_payer = payer if payer is not None else session.get("payer")
    if eff_payer is not None:
        cav["payer"] = eff_payer
    if step_up_over is not None:
        cav["step_up"] = {"over": dict(step_up_over)}

    cav_check = validate_caveats(cav)
    if not cav_check.ok:
        return MppAdapterResult(ok=False, code=cav_check.code, detail=cav_check.detail)

    claims = {
        "v": PROTOCOL_VERSION,
        "typ": "mandate",
        "jti": resolved_jti,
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
    binding = mpp_session_binding(sid, resolved_jti)
    return MppAdapterResult(
        ok=True,
        claims=claims,
        provenance_hash=prov_hash,
        session_binding=binding,
    )


def issue_mandate_from_mpp_session(
    session: Mapping[str, Any],
    signer: AgentKey,
    *,
    subject: str,
    subject_jkt: str,
    ledger: str,
    now: int,
    issuer: Optional[str] = None,
    kid: Optional[str] = None,
    **kwargs: Any,
) -> MppAdapterResult:
    res = mandate_claims_from_mpp_session(
        session,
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
    return MppAdapterResult(
        ok=True,
        claims=res.claims,
        token=tok,
        provenance_hash=res.provenance_hash,
        session_binding=res.session_binding,
    )


def create_mpp_stream_debit(
    *,
    voucher_id: str,
    session_id: str,
    mandate_jti: str,
    sequence: int,
    amount: str,
    cumulative_amount: str,
    currency: str,
    resource: str,
    recipient: str,
    iat: int,
    exp: int,
    asset: Optional[str] = None,
    network: Optional[str] = None,
    quote_hash: Optional[str] = None,
    purpose: Optional[str] = None,
    effect: Optional[str] = None,
) -> dict[str, Any]:
    debit: dict[str, Any] = {
        "v": PROTOCOL_VERSION,
        "typ": MPP_VOUCHER_TYP,
        "voucher_id": voucher_id,
        "session_id": session_id,
        "mandate_jti": mandate_jti,
        "session_binding": mpp_session_binding(session_id, mandate_jti),
        "sequence": sequence,
        "amount": amount,
        "cumulative_amount": cumulative_amount,
        "currency": currency.strip().upper(),
        "resource": resource,
        "recipient": recipient,
        "iat": iat,
        "exp": exp,
    }
    if asset is not None:
        debit["asset"] = asset
    if network is not None:
        debit["network"] = network
    if quote_hash is not None:
        debit["quote_hash"] = quote_hash
    if purpose is not None:
        debit["purpose"] = purpose
    if effect is not None:
        debit["effect"] = effect
    return debit


def mpp_voucher_signing_input(debit: Mapping[str, Any]) -> bytes:
    return canonical_json(dict(debit)).encode("utf-8")


def sign_mpp_voucher(debit: Mapping[str, Any], signer: AgentKey) -> dict[str, Any]:
    sig = sign_detached(mpp_voucher_signing_input(debit), signer)
    return {
        "debit": dict(debit),
        "signature": sig,
        "signer": signer.did,
    }


def verify_mpp_voucher_signature(voucher: Any, jwk: Mapping[str, str]) -> bool:
    if not isinstance(voucher, Mapping):
        return False
    debit = voucher.get("debit")
    sig = voucher.get("signature")
    if not isinstance(debit, Mapping) or not isinstance(sig, str):
        return False
    return verify_detached(mpp_voucher_signing_input(debit), sig, jwk)


def _check_watermark_advance(
    existing: Optional[MppSessionWatermark],
    *,
    session_id: str,
    mandate_jti: str,
    session_binding: str,
    currency: str,
    sequence: int,
    tick_scaled: int,
    cumulative_scaled: int,
    max_total_scaled: int,
    now: int,
) -> MppCommitResult:
    prev_seq = existing.last_sequence if existing is not None else 0
    prev_cum = existing.cumulative_scaled if existing is not None else 0

    if existing is not None:
        if existing.mandate_jti != mandate_jti or existing.session_binding != session_binding:
            return MppCommitResult(
                ok=False,
                code="chain_invalid",
                detail=f"session {session_id} is already bound to mandate {existing.mandate_jti}",
            )
        if existing.currency != currency:
            return MppCommitResult(
                ok=False,
                code="currency_mismatch",
                detail=f"session {session_id} currency {existing.currency} disagrees with {currency}",
            )

    if sequence <= prev_seq:
        return MppCommitResult(
            ok=False,
            code="token_replayed",
            detail=f"MPP voucher sequence {sequence} is not strictly greater than last accepted {prev_seq}",
        )

    expected_cum = prev_cum + tick_scaled
    if cumulative_scaled != expected_cum:
        return MppCommitResult(
            ok=False,
            code="chain_invalid",
            detail=f"MPP cumulative_amount {from_scaled(cumulative_scaled, currency).amt} disagrees with expected {from_scaled(expected_cum, currency).amt}",
        )

    if cumulative_scaled > max_total_scaled:
        rem = max(0, max_total_scaled - prev_cum)
        return MppCommitResult(
            ok=False,
            code="budget_exhausted",
            detail=f"MPP cumulative spend {from_scaled(cumulative_scaled, currency).amt} exceeds session cap {from_scaled(max_total_scaled, currency).amt} ({from_scaled(rem, currency).amt} remaining)",
        )

    return MppCommitResult(
        ok=True,
        watermark=MppSessionWatermark(
            session_id=session_id,
            mandate_jti=mandate_jti,
            session_binding=session_binding,
            currency=currency,
            last_sequence=sequence,
            cumulative_scaled=cumulative_scaled,
            updated_at=now,
        ),
    )


class MemoryMppSessionStore:
    """Thread-safe in-memory MPP session state store."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, MppSessionWatermark] = {}
        self._seen_vouchers: set[tuple[str, str]] = set()

    def get_session(self, session_id: str) -> Optional[MppSessionWatermark]:
        with self._lock:
            return self._sessions.get(session_id)

    def commit_debit(
        self,
        *,
        session_id: str,
        mandate_jti: str,
        session_binding: str,
        currency: str,
        voucher_id: str,
        sequence: int,
        tick_scaled: int,
        cumulative_scaled: int,
        max_total_scaled: int,
        now: int,
        voucher_exp: int,
        session_exp: int,
    ) -> MppCommitResult:
        with self._lock:
            if (session_id, voucher_id) in self._seen_vouchers:
                return MppCommitResult(
                    ok=False,
                    code="token_replayed",
                    detail=f"MPP voucher_id {voucher_id} has already been consumed",
                )
            res = _check_watermark_advance(
                self._sessions.get(session_id),
                session_id=session_id,
                mandate_jti=mandate_jti,
                session_binding=session_binding,
                currency=currency,
                sequence=sequence,
                tick_scaled=tick_scaled,
                cumulative_scaled=cumulative_scaled,
                max_total_scaled=max_total_scaled,
                now=now,
            )
            if not res.ok or res.watermark is None:
                return res
            self._seen_vouchers.add((session_id, voucher_id))
            self._sessions[session_id] = res.watermark
            return res


class SqliteMppSessionStore:
    """Durable MPP session state store backed by `SqliteStore`."""

    def __init__(self, store: SqliteStore, *, retention_buffer_seconds: int = 86400) -> None:
        self._store = store
        self._retention = retention_buffer_seconds

    def get_session(self, session_id: str) -> Optional[MppSessionWatermark]:
        def _rd(tx: SqliteTx) -> Optional[MppSessionWatermark]:
            rec = tx.get_idempotent(f"{STATE_KEY_PREFIX}{session_id}")
            return None if rec is None else MppSessionWatermark.from_dict(rec.response)

        return self._store.read(_rd)

    def commit_debit(
        self,
        *,
        session_id: str,
        mandate_jti: str,
        session_binding: str,
        currency: str,
        voucher_id: str,
        sequence: int,
        tick_scaled: int,
        cumulative_scaled: int,
        max_total_scaled: int,
        now: int,
        voucher_exp: int,
        session_exp: int,
    ) -> MppCommitResult:
        key = f"{STATE_KEY_PREFIX}{session_id}"
        nonce_key = f"{VOUCHER_NONCE_PREFIX}{session_id}:{voucher_id}"

        def _tx(tx: SqliteTx) -> MppCommitResult:
            existing_rec = tx.get_idempotent(key)
            existing = None if existing_rec is None else MppSessionWatermark.from_dict(existing_rec.response)
            checked = _check_watermark_advance(
                existing,
                session_id=session_id,
                mandate_jti=mandate_jti,
                session_binding=session_binding,
                currency=currency,
                sequence=sequence,
                tick_scaled=tick_scaled,
                cumulative_scaled=cumulative_scaled,
                max_total_scaled=max_total_scaled,
                now=now,
            )
            if not checked.ok or checked.watermark is None:
                return checked

            nonce_exp = max(voucher_exp, session_exp, now) + self._retention
            if not tx.consume_nonce(nonce_key, nonce_exp):
                return MppCommitResult(
                    ok=False,
                    code="token_replayed",
                    detail=f"MPP voucher_id {voucher_id} has already been consumed",
                )

            state_exp = max(session_exp, now) + self._retention
            tx.put_idempotent(
                IdempotencyRecord(
                    key=key,
                    request_hash=session_binding,
                    response=checked.watermark.to_dict(),
                    created_at=existing_rec.created_at if existing_rec is not None else now,
                    expires_at=state_exp,
                )
            )
            return checked

        return self._store.transact(_tx)


def _validate_debit_structure(
    debit: Any,
    asset_decimals: Optional[Mapping[str, int]] = None,
) -> tuple[
    Optional[dict[str, Any]],
    Optional[Money],
    Optional[Money],
    int,
    int,
    Optional[ErrorCode],
    Optional[str],
]:
    if not isinstance(debit, Mapping):
        return None, None, None, 0, 0, "chain_invalid", "MPP voucher debit must be an object"
    for k in debit.keys():
        if k not in ALLOWED_DEBIT_KEYS:
            return None, None, None, 0, 0, "chain_invalid", f'unknown MPP debit claim "{k}"'
    if debit.get("v") != PROTOCOL_VERSION or debit.get("typ") != MPP_VOUCHER_TYP:
        return None, None, None, 0, 0, "chain_invalid", "MPP debit has invalid version or typ"
    if not isinstance(debit.get("voucher_id"), str) or not debit["voucher_id"].strip():
        return None, None, None, 0, 0, "chain_invalid", "MPP debit missing voucher_id"
    if _validate_session_id(debit.get("session_id")) is None:
        return None, None, None, 0, 0, "chain_invalid", "MPP debit has invalid session_id"
    if not isinstance(debit.get("mandate_jti"), str) or not debit["mandate_jti"].strip():
        return None, None, None, 0, 0, "chain_invalid", "MPP debit missing mandate_jti"
    if not isinstance(debit.get("session_binding"), str) or not SHA256_RE.match(debit["session_binding"]):
        return None, None, None, 0, 0, "chain_invalid", "MPP debit has malformed session_binding"
    seq = debit.get("sequence")
    if not _is_int(seq) or seq < 1:
        return None, None, None, 0, 0, "chain_invalid", "MPP debit sequence must be a positive integer"
    if not isinstance(debit.get("resource"), str) or not debit["resource"].strip():
        return None, None, None, 0, 0, "chain_invalid", "MPP debit missing resource"
    if not isinstance(debit.get("recipient"), str) or not debit["recipient"].strip():
        return None, None, None, 0, 0, "chain_invalid", "MPP debit missing recipient"
    iat = debit.get("iat")
    exp = debit.get("exp")
    if not _is_int(iat) or not _is_int(exp) or iat > exp:
        return None, None, None, 0, 0, "chain_invalid", "MPP debit has invalid iat/exp timestamps"
    if "asset" in debit and (not isinstance(debit["asset"], str) or not debit["asset"].strip()):
        return None, None, None, 0, 0, "chain_invalid", "MPP debit asset must be a non-empty string"
    if "network" in debit and (not isinstance(debit["network"], str) or not debit["network"].strip()):
        return None, None, None, 0, 0, "chain_invalid", "MPP debit network must be a non-empty string"
    if "quote_hash" in debit and not is_quote_hash(debit["quote_hash"]):
        return None, None, None, 0, 0, "chain_invalid", "MPP debit quote_hash is malformed"
    if not isinstance(debit.get("amount"), str) or not isinstance(debit.get("cumulative_amount"), str):
        return None, None, None, 0, 0, "chain_invalid", "MPP debit amount and cumulative_amount must be exact decimal strings"

    tick_m, tc, te = mpp_amount_to_money(debit["amount"], debit.get("currency"), asset_decimals=asset_decimals)
    if tick_m is None:
        return None, None, None, 0, 0, tc, te
    cum_m, cc, ce = mpp_amount_to_money(debit["cumulative_amount"], debit.get("currency"), asset_decimals=asset_decimals)
    if cum_m is None:
        return None, None, None, 0, 0, cc, ce

    tick_scaled = to_scaled(tick_m)
    cum_scaled = to_scaled(cum_m)
    if tick_scaled <= 0:
        return None, None, None, 0, 0, "chain_invalid", "MPP debit amount must be strictly positive"
    if cum_scaled < tick_scaled:
        return None, None, None, 0, 0, "chain_invalid", "MPP debit cumulative_amount cannot be less than amount"

    return dict(debit), tick_m, cum_m, tick_scaled, cum_scaled, None, None


def verify_mpp_voucher(
    *,
    tokens: Sequence[str],
    voucher: Mapping[str, Any],
    now: int,
    ledger: str,
    is_trusted_root_issuer: Callable[[str], bool],
    resolve_key: Optional[Callable[[str], Optional[dict[str, str]]]] = None,
    session: Optional[Mapping[str, Any]] = None,
    expected_currency: Optional[str] = None,
    expected_asset: Optional[str] = None,
    expected_network: Optional[str] = None,
    allowed_recipients: Optional[Sequence[str]] = None,
    expected_quote_hash: Optional[str] = None,
    asset_decimals: Optional[Mapping[str, int]] = None,
    state_store: Optional[MemoryMppSessionStore | SqliteMppSessionStore] = None,
    previous_watermark: Optional[MppSessionWatermark] = None,
    max_depth: int = MAX_DEPTH,
    skew_seconds: int = DEFAULT_SKEW_SECONDS,
    offline: bool = False,
) -> VerifyMppVoucherResult:
    """Fail-closed verifier for signed MPP payment vouchers against an `am/1` chain."""
    if not isinstance(voucher, Mapping):
        return VerifyMppVoucherResult(ok=False, code="chain_invalid", detail="MPP voucher must be an object")
    signer = voucher.get("signer")
    if not isinstance(signer, str) or not signer.strip():
        return VerifyMppVoucherResult(ok=False, code="pop_failed", detail="MPP voucher missing signer DID")
    if not _is_int(now) or now <= 0:
        return VerifyMppVoucherResult(ok=False, code="chain_invalid", detail="now must be a positive integer")

    debit, tick_m, cum_m, tick_scaled, cum_scaled, err_code, err_detail = _validate_debit_structure(
        voucher.get("debit"), asset_decimals
    )
    if debit is None or tick_m is None or cum_m is None:
        return VerifyMppVoucherResult(ok=False, code=err_code, detail=err_detail)

    if now + skew_seconds < debit["iat"]:
        return VerifyMppVoucherResult(ok=False, code="token_expired", detail="MPP voucher is not yet valid")
    if now - skew_seconds > debit["exp"]:
        return VerifyMppVoucherResult(ok=False, code="token_expired", detail="MPP voucher has expired")

    # Signature verification FIRST before touching any replay state.
    resolver = resolve_key or did_key_resolver
    signer_jwk = resolver(signer)
    if signer_jwk is None:
        return VerifyMppVoucherResult(ok=False, code="pop_failed", detail=f"unresolvable MPP voucher signer {signer}")
    if not verify_mpp_voucher_signature(voucher, signer_jwk):
        return VerifyMppVoucherResult(ok=False, code="pop_failed", detail="MPP voucher Ed25519 signature verification failed")
    presenter_jkt = jwk_thumbprint(signer_jwk)

    req: dict[str, Any] = {
        "resource": debit["resource"],
        "amount": tick_m.to_dict(),
        "taskId": f"mpp:{debit['session_id']}",
    }
    if "purpose" in debit:
        req["purpose"] = debit["purpose"]
    if "effect" in debit:
        req["effect"] = debit["effect"]

    verified = verify_chain(
        list(tokens),
        now=now,
        ledger=ledger,
        is_trusted_root_issuer=is_trusted_root_issuer,
        resolve_key=resolver,
        presenter_jkt=presenter_jkt,
        request=req,
        max_depth=max_depth,
        skew_seconds=skew_seconds,
        offline=offline,
    )
    if not verified.ok:
        return VerifyMppVoucherResult(ok=False, code=verified.code, detail=verified.detail)

    assert verified.links is not None and verified.effective is not None and verified.window is not None
    root_jti = verified.links[0]["jti"]
    if debit["mandate_jti"] != root_jti:
        return VerifyMppVoucherResult(
            ok=False,
            code="chain_invalid",
            detail=f"MPP voucher mandate_jti {debit['mandate_jti']} does not match root mandate {root_jti}",
        )
    expected_binding = mpp_session_binding(debit["session_id"], root_jti)
    if not _equal_sha256(expected_binding, debit["session_binding"]):
        return VerifyMppVoucherResult(
            ok=False,
            code="chain_invalid",
            detail="MPP voucher session_binding does not match session_id and root mandate jti",
        )

    eff_max_total = verified.effective.get("max_total")
    if eff_max_total is None:
        return VerifyMppVoucherResult(ok=False, code="chain_invalid", detail="MPP mandate chain must declare finite max_total")
    if eff_max_total["cur"] != tick_m.cur:
        return VerifyMppVoucherResult(
            ok=False,
            code="currency_mismatch",
            detail=f"MPP voucher currency {tick_m.cur} disagrees with mandate max_total {eff_max_total['cur']}",
        )
    effective_max_total_scaled = to_scaled(eff_max_total)

    eff_cur = expected_currency or (session.get("currency") if session is not None else None)
    if eff_cur is not None and tick_m.cur != eff_cur.strip().upper():
        return VerifyMppVoucherResult(
            ok=False,
            code="currency_mismatch",
            detail=f"MPP voucher currency {tick_m.cur} disagrees with expected {eff_cur.strip().upper()}",
        )

    eff_asset = expected_asset if expected_asset is not None else (session.get("asset") if session is not None else None)
    if eff_asset is not None and debit.get("asset") != eff_asset:
        return VerifyMppVoucherResult(
            ok=False,
            code="currency_mismatch",
            detail=f"MPP voucher asset {debit.get('asset', '(none)')} disagrees with expected {eff_asset}",
        )

    eff_net = expected_network if expected_network is not None else (session.get("network") if session is not None else None)
    if eff_net is not None and debit.get("network") != eff_net:
        return VerifyMppVoucherResult(
            ok=False,
            code="chain_invalid",
            detail=f"MPP voucher network {debit.get('network', '(none)')} disagrees with expected {eff_net}",
        )

    eff_recips = allowed_recipients if allowed_recipients is not None else (session.get("recipients") if session is not None else None)
    if eff_recips is not None and debit["recipient"] not in eff_recips:
        return VerifyMppVoucherResult(
            ok=False,
            code="audience_mismatch",
            detail=f"MPP voucher recipient {debit['recipient']} is not in session recipient allowlist",
        )

    if expected_quote_hash is not None:
        if "quote_hash" not in debit or not quotes_match(expected_quote_hash, debit["quote_hash"]):
            return VerifyMppVoucherResult(
                ok=False,
                code="quote_mismatch",
                detail="MPP voucher quote_hash does not match expected challenge digest",
            )

    if session is not None:
        if session.get("session_id") != debit["session_id"]:
            return VerifyMppVoucherResult(
                ok=False,
                code="chain_invalid",
                detail=f"MPP voucher session_id {debit['session_id']} disagrees with session {session.get('session_id')}",
            )
        sc, scc, sce = mpp_amount_to_money(session.get("max_total"), session.get("currency"), asset_decimals=asset_decimals)
        if sc is None:
            return VerifyMppVoucherResult(ok=False, code=scc, detail=sce)
        if sc.cur != tick_m.cur:
            return VerifyMppVoucherResult(ok=False, code="currency_mismatch", detail="MPP voucher currency disagrees with session")
        effective_max_total_scaled = min(effective_max_total_scaled, to_scaled(sc))
        for field_name in ("max_per_tick", "max_per_request"):
            if session.get(field_name) is not None:
                pm, pc, pe = mpp_amount_to_money(session[field_name], session.get("currency"), asset_decimals=asset_decimals)
                if pm is None:
                    return VerifyMppVoucherResult(ok=False, code=pc, detail=pe)
                if tick_scaled > to_scaled(pm):
                    return VerifyMppVoucherResult(
                        ok=False,
                        code="amount_exceeds_cap",
                        detail=f"MPP tick amount {tick_m.amt} exceeds session per-tick cap {pm.amt}",
                    )

    if state_store is not None:
        committed = state_store.commit_debit(
            session_id=debit["session_id"],
            mandate_jti=root_jti,
            session_binding=expected_binding,
            currency=tick_m.cur,
            voucher_id=debit["voucher_id"],
            sequence=debit["sequence"],
            tick_scaled=tick_scaled,
            cumulative_scaled=cum_scaled,
            max_total_scaled=effective_max_total_scaled,
            now=now,
            voucher_exp=debit["exp"],
            session_exp=verified.window.exp,
        )
        if not committed.ok or committed.watermark is None:
            return VerifyMppVoucherResult(ok=False, code=committed.code, detail=committed.detail)
        watermark = committed.watermark
    else:
        checked = _check_watermark_advance(
            previous_watermark,
            session_id=debit["session_id"],
            mandate_jti=root_jti,
            session_binding=expected_binding,
            currency=tick_m.cur,
            sequence=debit["sequence"],
            tick_scaled=tick_scaled,
            cumulative_scaled=cum_scaled,
            max_total_scaled=effective_max_total_scaled,
            now=now,
        )
        if not checked.ok or checked.watermark is None:
            return VerifyMppVoucherResult(ok=False, code=checked.code, detail=checked.detail)
        watermark = checked.watermark

    return VerifyMppVoucherResult(
        ok=True,
        verified=verified,
        amount=tick_m,
        cumulative_amount=cum_m,
        session_binding=expected_binding,
        watermark=watermark,
    )
