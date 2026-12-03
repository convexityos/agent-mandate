"""Caveat registry and attenuation lattice (spec section 6).

Every caveat declares a partial order oriented by authority granted:
  - Absence means TOP (maximum authority on that dimension).
  - A child link is valid iff `child.cav <= parent.cav` (`narrows`).
  - `meet_caveats` computes a symmetric lower bound, returning `BOTTOM` where
    two operands have no common lower bound (e.g. different tasks or currencies).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from .canonical import canonical_json
from .duration import is_duration, parse_duration
from .errors import Check, OK, fail
from .money import is_money, money_eq, money_leq, money_min
from .uri import host_set_contains, uri_set_contains

SETTLE_ORDER: tuple[str, ...] = ("immediate", "escrow_schema", "escrow_human")
EFFECT_ORDER: tuple[str, ...] = ("irreversible", "write", "read")


class _BottomType:
    """Sentinel representing lattice BOTTOM (unsatisfiable caveat meet)."""

    def __repr__(self) -> str:
        return "BOTTOM"


BOTTOM = _BottomType()


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_string_array(v: Any) -> bool:
    return isinstance(v, list) and len(v) > 0 and all(isinstance(x, str) and len(x) > 0 for x in v)


def _set_leq(child: list[str], parent: list[str], what: str) -> Check:
    p = set(parent)
    extra = [c for c in child if c not in p]
    if not extra:
        return OK
    return fail("attenuation_violation", f"{what} not granted by parent: {', '.join(extra)}")


def _pattern_meet(
    a: list[str],
    b: list[str],
    contains: Callable[[Sequence[str], Sequence[str]], bool],
) -> list[str]:
    kept = [x for x in a if contains(b, [x])] + [x for x in b if contains(a, [x])]
    return sorted(set(kept))


@dataclass(frozen=True)
class _CaveatSpec:
    validate: Callable[[Any], bool]
    leq: Callable[[Any, Any], Check]
    meet: Callable[[Any, Any], Any]


def _validate_rate(v: Any) -> bool:
    if not isinstance(v, Mapping):
        return False
    return _is_int(v.get("n")) and v["n"] > 0 and is_duration(v.get("per"))


def _leq_rate(c: Mapping[str, Any], p: Mapping[str, Any]) -> Check:
    cp = parse_duration(c["per"])
    pp = parse_duration(p["per"])
    assert cp is not None and pp is not None
    if c["n"] <= p["n"] and cp >= pp:
        return OK
    return fail(
        "attenuation_violation",
        f"rate {c['n']}/{c['per']} is not uniformly narrower than {p['n']}/{p['per']}",
    )


def _meet_rate(a: Mapping[str, Any], b: Mapping[str, Any]) -> dict[str, Any]:
    da = parse_duration(a["per"])
    db = parse_duration(b["per"])
    assert da is not None and db is not None
    if da == db:
        per = a["per"] if a["per"] <= b["per"] else b["per"]
    else:
        per = a["per"] if da > db else b["per"]
    return {"n": min(a["n"], b["n"]), "per": per}


def _validate_step_up(v: Any) -> bool:
    return isinstance(v, Mapping) and len(v) == 1 and "over" in v and is_money(v["over"])


def _validate_currency(v: Any) -> bool:
    return isinstance(v, str) and len(v) >= 3 and len(v) <= 8 and v.isalpha() and v.isupper()


REGISTRY: dict[str, _CaveatSpec] = {
    "max_total": _CaveatSpec(
        validate=is_money,
        leq=lambda c, p: money_leq(c, p),
        meet=lambda a, b: money_min(a, b) if a["cur"] == b["cur"] else BOTTOM,
    ),
    "max_per_txn": _CaveatSpec(
        validate=is_money,
        leq=lambda c, p: money_leq(c, p),
        meet=lambda a, b: money_min(a, b) if a["cur"] == b["cur"] else BOTTOM,
    ),
    "rate": _CaveatSpec(
        validate=_validate_rate,
        leq=_leq_rate,
        meet=_meet_rate,
    ),
    "aud": _CaveatSpec(
        validate=_is_string_array,
        leq=lambda c, p: (
            OK
            if host_set_contains(p, c)
            else fail("attenuation_violation", f"aud {','.join(c)} not contained by {','.join(p)}")
        ),
        meet=lambda a, b: _pattern_meet(a, b, host_set_contains),
    ),
    "resources": _CaveatSpec(
        validate=_is_string_array,
        leq=lambda c, p: (
            OK
            if uri_set_contains(p, c)
            else fail("attenuation_violation", f"resources {','.join(c)} not contained by {','.join(p)}")
        ),
        meet=lambda a, b: _pattern_meet(a, b, uri_set_contains),
    ),
    "purpose": _CaveatSpec(
        validate=_is_string_array,
        leq=lambda c, p: _set_leq(c, p, "purpose"),
        meet=lambda a, b: sorted(set(x for x in a if x in set(b))),
    ),
    "task": _CaveatSpec(
        validate=lambda v: isinstance(v, str) and len(v) > 0,
        leq=lambda c, p: OK if c == p else fail("attenuation_violation", f"task {c} differs from parent {p}"),
        meet=lambda a, b: a if a == b else BOTTOM,
    ),
    "payer": _CaveatSpec(
        validate=lambda v: isinstance(v, str) and len(v) > 0,
        leq=lambda c, p: OK if c == p else fail("attenuation_violation", f"payer {c} differs from parent {p}"),
        meet=lambda a, b: a if a == b else BOTTOM,
    ),
    "depth": _CaveatSpec(
        validate=lambda v: _is_int(v) and v >= 0,
        leq=lambda c, p: OK if c <= p else fail("depth_exceeded", f"depth {c} exceeds parent {p}"),
        meet=lambda a, b: min(a, b),
    ),
    "delegable": _CaveatSpec(
        validate=lambda v: isinstance(v, bool),
        leq=lambda c, p: OK if (p or not c) else fail("attenuation_violation", "cannot restore delegable on a sealed mandate"),
        meet=lambda a, b: a and b,
    ),
    "currency": _CaveatSpec(
        validate=_validate_currency,
        leq=lambda c, p: OK if c == p else fail("currency_mismatch", f"currency {c} differs from parent {p}"),
        meet=lambda a, b: a if a == b else BOTTOM,
    ),
    "settle": _CaveatSpec(
        validate=lambda v: isinstance(v, str) and v in SETTLE_ORDER,
        leq=lambda c, p: (
            OK
            if SETTLE_ORDER.index(c) >= SETTLE_ORDER.index(p)
            else fail("attenuation_violation", f"settle {c} is looser than parent {p}")
        ),
        meet=lambda a, b: a if SETTLE_ORDER.index(a) >= SETTLE_ORDER.index(b) else b,
    ),
    "step_up": _CaveatSpec(
        validate=_validate_step_up,
        leq=lambda c, p: money_leq(c["over"], p["over"]),
        meet=lambda a, b: {"over": money_min(a["over"], b["over"])} if a["over"]["cur"] == b["over"]["cur"] else BOTTOM,
    ),
    "effect": _CaveatSpec(
        validate=lambda v: isinstance(v, str) and v in EFFECT_ORDER,
        leq=lambda c, p: (
            OK
            if EFFECT_ORDER.index(c) >= EFFECT_ORDER.index(p)
            else fail("attenuation_violation", f"effect {c} is broader than parent {p}")
        ),
        meet=lambda a, b: a if EFFECT_ORDER.index(a) >= EFFECT_ORDER.index(b) else b,
    ),
}

REGISTERED_CAVEATS: tuple[str, ...] = tuple(REGISTRY.keys())


def validate_caveats(cav: Any) -> Check:
    """Validate a single link's caveat dict. Unregistered keys fail closed."""
    if not isinstance(cav, Mapping):
        return fail("chain_invalid", "cav must be an object")
    for key, value in cav.items():
        spec = REGISTRY.get(key)
        if spec is None:
            return fail("unknown_caveat", f'unregistered caveat "{key}"')
        if value is BOTTOM:
            return fail("chain_invalid", f'caveat "{key}" is unsatisfiable')
        if not spec.validate(value):
            return fail("chain_invalid", f'malformed caveat "{key}"')
    return OK


def narrows(child: Mapping[str, Any], parent: Mapping[str, Any]) -> Check:
    """Return OK iff `child` is no more authoritative than `parent` on every key in `child`."""
    for key, cv in child.items():
        spec = REGISTRY.get(key)
        if spec is None:
            return fail("unknown_caveat", f'unregistered caveat "{key}"')
        if not spec.validate(cv):
            return fail("chain_invalid", f'malformed caveat "{key}"')
        if key not in parent:
            continue
        pv = parent[key]
        if not spec.validate(pv):
            return fail("chain_invalid", f'malformed parent caveat "{key}"')
        r = spec.leq(cv, pv)
        if not r.ok:
            return r
    return OK


def meet_caveats(a: Mapping[str, Any], b: Mapping[str, Any]) -> dict[str, Any]:
    """Symmetric lower bound of two caveat dicts. Absence is TOP."""
    out: dict[str, Any] = {}
    keys = list(a.keys()) + [k for k in b.keys() if k not in a]
    for key in keys:
        has_a = key in a
        has_b = key in b
        if not has_a and not has_b:
            continue
        if not has_a:
            out[key] = b[key]
            continue
        if not has_b:
            out[key] = a[key]
            continue
        spec = REGISTRY.get(key)
        if spec is None:
            continue
        out[key] = spec.meet(a[key], b[key])
    return out


def fold_meet(links: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Fold effective caveats across an ordered sequence of links."""
    acc: dict[str, Any] = {}
    for link in links:
        acc = meet_caveats(acc, link)
    return acc


def caveats_equal(a: Mapping[str, Any], b: Mapping[str, Any]) -> bool:
    keys = set(a.keys()) | set(b.keys())
    for k in keys:
        if (k in a) != (k in b):
            return False
        x, y = a[k], b[k]
        if x is BOTTOM or y is BOTTOM:
            if x is not y:
                return False
            continue
        if k in ("max_total", "max_per_txn"):
            if not money_eq(x, y):
                return False
        elif k == "step_up":
            if not money_eq(x["over"], y["over"]):
                return False
        elif isinstance(x, list) and isinstance(y, list):
            if sorted(x) != sorted(y):
                return False
        elif isinstance(x, Mapping) and isinstance(y, Mapping):
            if canonical_json(dict(x)) != canonical_json(dict(y)):
                return False
        elif x != y:
            return False
    return True
