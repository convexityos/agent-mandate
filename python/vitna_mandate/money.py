"""Exact 9-decimal-place monetary arithmetic (spec section 4.3).

All monetary values are represented as exact decimal strings with up to 9
fractional digits and validated via Decimal / exact integer scaling. Binary
floating-point arithmetic never touches an amount anywhere in the pipeline.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Mapping, Optional

from .errors import Check, OK, fail

MONEY_SCALE = 9
SCALE_FACTOR = 10**MONEY_SCALE

AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{1,9})?$")
CURRENCY_RE = re.compile(r"^[A-Z]{3,8}$")


@dataclass(frozen=True)
class Money:
    cur: str
    amt: str

    def to_dict(self) -> dict[str, str]:
        return {"cur": self.cur, "amt": self.amt}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Money":
        if not is_money(data):
            raise ValueError(f"invalid Money object: {data!r}")
        return cls(cur=str(data["cur"]), amt=str(data["amt"]))


def _extract_money_fields(v: Any) -> Optional[tuple[str, str]]:
    if isinstance(v, Money):
        cur, amt = v.cur, v.amt
    elif isinstance(v, Mapping):
        if len(v) != 2 or "cur" not in v or "amt" not in v:
            return None
        cur, amt = v["cur"], v["amt"]
    else:
        return None
    if not isinstance(cur, str) or not isinstance(amt, str):
        return None
    if not CURRENCY_RE.match(cur) or not AMOUNT_RE.match(amt):
        return None
    return cur, amt


def is_money(v: Any) -> bool:
    """Validate that `v` is a well-formed protocol Money with exact 9-dp string."""
    return _extract_money_fields(v) is not None


def parse_decimal_amount(raw: Any) -> Optional[Decimal]:
    """Strictly parse a non-negative decimal string (max 9 dp). Rejects floats."""
    if isinstance(raw, float) or isinstance(raw, bool):
        return None
    if isinstance(raw, Decimal):
        if not raw.is_finite() or raw < 0:
            return None
        raw_str = format(raw, "f")
    elif isinstance(raw, int):
        if raw < 0:
            return None
        raw_str = str(raw)
    elif isinstance(raw, str):
        raw_str = raw.strip()
    else:
        return None

    if not AMOUNT_RE.match(raw_str):
        return None
    try:
        dec = Decimal(raw_str)
    except InvalidOperation:
        return None
    if not dec.is_finite() or dec < 0:
        return None
    exp = dec.as_tuple().exponent
    if not isinstance(exp, int) or exp < -MONEY_SCALE:
        return None
    return dec


def to_decimal(m: Money | Mapping[str, Any]) -> Decimal:
    """Convert validated Money to an exact Decimal (scale <= 9)."""
    fields = _extract_money_fields(m)
    if fields is None:
        raise ValueError(f"invalid Money: {m!r}")
    return Decimal(fields[1])


def to_scaled(m: Money | Mapping[str, Any]) -> int:
    """Exact 9-dp scaled integer representation (10**9 units per 1.0)."""
    fields = _extract_money_fields(m)
    if fields is None:
        raise ValueError(f"invalid Money: {m!r}")
    _, amt = fields
    dot = amt.find(".")
    if dot == -1:
        return int(amt) * SCALE_FACTOR
    whole = amt[:dot]
    frac = amt[dot + 1 :].ljust(MONEY_SCALE, "0")
    return int(whole) * SCALE_FACTOR + int(frac)


def from_scaled(n: int, cur: str) -> Money:
    """Render an exact non-negative 9-dp scaled integer back to minimal Money."""
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValueError(f"scaled amount must be a non-negative int, got {n!r}")
    if not isinstance(cur, str) or not CURRENCY_RE.match(cur):
        raise ValueError(f"invalid currency code: {cur!r}")
    whole = n // SCALE_FACTOR
    frac = str(n % SCALE_FACTOR).zfill(MONEY_SCALE).rstrip("0")
    amt = f"{whole}.{frac}" if frac else str(whole)
    return Money(cur=cur, amt=amt)


def to_atomic_units(m: Money | Mapping[str, Any], decimals: int) -> Optional[int]:
    """Convert exact Money to rail atomic units without rounding. Returns None on loss."""
    fields = _extract_money_fields(m)
    if fields is None:
        return None
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0 or decimals > MONEY_SCALE:
        return None
    _, amt = fields
    if "." in amt:
        whole, frac = amt.split(".", 1)
    else:
        whole, frac = amt, ""
    if len(frac) > decimals:
        if any(ch != "0" for ch in frac[decimals:]):
            return None
    padded = frac[:decimals].ljust(decimals, "0")
    return int(whole) * (10**decimals) + (int(padded) if padded else 0)


def from_atomic_units(units: int, decimals: int, cur: str) -> Money:
    """Convert exact integer atomic units into protocol Money."""
    if isinstance(units, bool) or not isinstance(units, int) or units < 0:
        raise ValueError(f"atomic units must be a non-negative int, got {units!r}")
    if isinstance(decimals, bool) or not isinstance(decimals, int) or decimals < 0 or decimals > MONEY_SCALE:
        raise ValueError(f"decimals must be an integer 0..{MONEY_SCALE}, got {decimals!r}")
    if not isinstance(cur, str) or not CURRENCY_RE.match(cur):
        raise ValueError(f"invalid currency code: {cur!r}")
    if decimals == 0:
        return Money(cur=cur, amt=str(units))
    divisor = 10**decimals
    whole = units // divisor
    frac = str(units % divisor).zfill(decimals).rstrip("0")
    amt = f"{whole}.{frac}" if frac else str(whole)
    return Money(cur=cur, amt=amt)


def money_leq(child: Money | Mapping[str, Any], parent: Money | Mapping[str, Any]) -> Check:
    """Fail-closed comparison `child <= parent` in the same currency."""
    c = _extract_money_fields(child)
    p = _extract_money_fields(parent)
    if c is None or p is None:
        return fail("chain_invalid", "malformed Money value")
    if c[0] != p[0]:
        return fail("currency_mismatch", f"cannot compare {c[0]} against {p[0]}")
    if to_scaled(child) <= to_scaled(parent):
        return OK
    return fail("attenuation_violation", f"{c[1]} exceeds {p[1]} {p[0]}")


def money_min(a: Mapping[str, str], b: Mapping[str, str]) -> dict[str, str]:
    """Lower bound of two same-currency Money dicts."""
    if a["cur"] != b["cur"]:
        return {"cur": b["cur"], "amt": b["amt"]}
    chosen = a if to_scaled(a) <= to_scaled(b) else b
    return {"cur": chosen["cur"], "amt": chosen["amt"]}


def money_eq(a: Money | Mapping[str, Any], b: Money | Mapping[str, Any]) -> bool:
    fa = _extract_money_fields(a)
    fb = _extract_money_fields(b)
    if fa is None or fb is None:
        return False
    return fa[0] == fb[0] and to_scaled(a) == to_scaled(b)
