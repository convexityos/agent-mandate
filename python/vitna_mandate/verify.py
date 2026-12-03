"""Chain verification (spec section 7), request coverage (section 8), and offline profile (section 13)."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Sequence

from .caveats import EFFECT_ORDER, meet_caveats, narrows, validate_caveats
from .didkey import jwk_from_did_key
from .errors import Check, ErrorCode, OK, fail
from .jws import MANDATE_TYP, ParsedJws, parse_compact_jws, verify_jws_signature
from .money import is_money, to_scaled
from .uri import canonicalize_uri, host_of_uri, host_set_contains, uri_set_contains

PROTOCOL_VERSION = "am/1"
MAX_DEPTH = 4
DEFAULT_SKEW_SECONDS = 60
MAX_OFFLINE_WINDOW_SECONDS = 3600

NO_REQUEST = "\0no-request"
ANY_LEDGER = "\0any-ledger"

ALLOWED_TOP_LEVEL_CLAIMS = frozenset(
    {
        "v",
        "typ",
        "jti",
        "iss",
        "sub",
        "par",
        "iat",
        "nbf",
        "exp",
        "cnf",
        "ledger",
        "cav",
        "st",
    }
)


@dataclass(frozen=True)
class Window:
    nbf: int
    exp: int


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None
    link: Optional[int] = None
    effective: Optional[dict[str, Any]] = None
    window: Optional[Window] = None
    leaf: Optional[dict[str, Any]] = None
    links: Optional[list[dict[str, Any]]] = None
    path: Optional[list[str]] = None
    chain_hash: Optional[str] = None


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def did_key_resolver(kid: str) -> Optional[dict[str, str]]:
    return jwk_from_did_key(kid)


def chain_hash(tokens: Sequence[str]) -> str:
    joined = "\n".join(tokens).encode("ascii")
    return f"sha256:{hashlib.sha256(joined).hexdigest()}"


def _parse_claims(payload: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    for k in payload.keys():
        if k not in ALLOWED_TOP_LEVEL_CLAIMS:
            return None

    v = payload.get("v")
    typ = payload.get("typ")
    jti = payload.get("jti")
    iss = payload.get("iss")
    sub = payload.get("sub")
    par = payload.get("par")
    iat = payload.get("iat")
    nbf = payload.get("nbf")
    exp = payload.get("exp")
    cnf = payload.get("cnf")
    ledger = payload.get("ledger")
    cav = payload.get("cav")

    if v != PROTOCOL_VERSION or typ != "mandate":
        return None
    if not isinstance(jti, str) or len(jti) == 0:
        return None
    if not isinstance(iss, str) or not isinstance(sub, str):
        return None
    if par is not None and not isinstance(par, str):
        return None
    if not (_is_int(iat) and _is_int(nbf) and _is_int(exp)):
        return None
    if nbf > exp:
        return None
    if not isinstance(cnf, Mapping) or len(cnf) != 1 or not isinstance(cnf.get("jkt"), str):
        return None
    if not isinstance(ledger, str) or len(ledger) == 0:
        return None
    if not isinstance(cav, Mapping):
        return None

    out: dict[str, Any] = {
        "v": v,
        "typ": "mandate",
        "jti": jti,
        "iss": iss,
        "sub": sub,
        "par": par,
        "iat": iat,
        "nbf": nbf,
        "exp": exp,
        "cnf": {"jkt": cnf["jkt"]},
        "ledger": ledger,
        "cav": dict(cav),
    }

    if "st" in payload:
        st = payload["st"]
        if not _is_int(st) or st < 0:
            return None
        out["st"] = st

    return out


def check_offline_profile(eff: Mapping[str, Any], window: Window) -> Check:
    """Enforce the section 13 conjunctive offline profile bounds."""
    aud = eff.get("aud")
    if not isinstance(aud, list) or len(aud) != 1:
        count = len(aud) if isinstance(aud, list) else 0
        return fail(
            "offline_profile_violated",
            f"offline mandates must name exactly one host, got {count}",
        )
    host = aud[0]
    if "*" in host:
        return fail("offline_profile_violated", f"offline aud must not be a wildcard: {host}")
    if "max_total" not in eff:
        return fail("offline_profile_violated", "offline mandates must declare max_total")
    span = window.exp - window.nbf
    if span > MAX_OFFLINE_WINDOW_SECONDS:
        return fail(
            "offline_profile_violated",
            f"offline window is {span}s, over the {MAX_OFFLINE_WINDOW_SECONDS}s cap",
        )
    if eff.get("settle") != "immediate":
        return fail(
            "offline_profile_violated",
            f"offline settlement must be immediate, got {eff.get('settle', '(unconstrained)')}",
        )
    return OK


def check_request(eff: Mapping[str, Any], req: Mapping[str, Any]) -> Check:
    """Enforce section 8 request coverage against folded effective caveats."""
    if not isinstance(req, Mapping):
        return fail("chain_invalid", "request must be an object")

    uri = canonicalize_uri(req.get("resource"))
    if uri is None:
        return fail("resource_not_covered", "uncanonicalizable resource")

    host = host_of_uri(uri)
    if host is None:
        return fail("resource_not_covered", "resource has no host")

    amount = req.get("amount")
    if not is_money(amount):
        return fail("chain_invalid", "malformed request amount")

    if "aud" in eff and not host_set_contains(eff["aud"], [host]):
        return fail("audience_mismatch", f"{host} not in aud")

    if "resources" in eff and not uri_set_contains(eff["resources"], [uri]):
        return fail("resource_not_covered", f"{uri} not in resources")

    if "purpose" in eff:
        purpose = req.get("purpose")
        if not isinstance(purpose, str) or purpose not in eff["purpose"]:
            return fail("purpose_not_covered", f"purpose {purpose or '(none)'} not granted")

    if "task" in eff:
        task_id = req.get("taskId")
        if task_id is None:
            task_id = req.get("task_id")
        if task_id != eff["task"]:
            return fail("purpose_not_covered", f"task {task_id or '(none)'} not granted")

    if "effect" in eff:
        need = req.get("effect") or "irreversible"
        if need not in EFFECT_ORDER or EFFECT_ORDER.index(need) < EFFECT_ORDER.index(eff["effect"]):
            return fail("effect_not_permitted", f"effect {need} exceeds granted {eff['effect']}")

    if "currency" in eff and amount["cur"] != eff["currency"]:
        return fail("currency_mismatch", f"{amount['cur']} != {eff['currency']}")

    if "max_per_txn" in eff:
        cap = eff["max_per_txn"]
        if amount["cur"] != cap["cur"]:
            return fail("currency_mismatch", f"{amount['cur']} != {cap['cur']}")
        if to_scaled(amount) > to_scaled(cap):
            return fail("amount_exceeds_cap", f"{amount['amt']} exceeds {cap['amt']}")

    return OK


def _bad(code: ErrorCode, detail: str, link: Optional[int] = None) -> VerifyResult:
    return VerifyResult(ok=False, code=code, detail=detail, link=link)


def verify_chain(
    tokens: Sequence[str],
    *,
    now: int,
    request: Mapping[str, Any] | str,
    ledger: str,
    is_trusted_root_issuer: Callable[[str], bool],
    resolve_key: Optional[Callable[[str], Optional[dict[str, str]]]] = None,
    presenter_jkt: Optional[str] = None,
    max_depth: int = MAX_DEPTH,
    skew_seconds: int = DEFAULT_SKEW_SECONDS,
    offline: bool = False,
) -> VerifyResult:
    """Verify an `am/1` Ed25519 JWS delegation chain (spec section 7)."""
    resolver = resolve_key or did_key_resolver

    if not isinstance(tokens, (list, tuple)) or len(tokens) < 1 or len(tokens) > max_depth:
        got = len(tokens) if isinstance(tokens, (list, tuple)) else "non-list"
        return _bad("chain_invalid", f"chain length must be 1..{max_depth}, got {got}")

    parsed: list[ParsedJws] = []
    links: list[dict[str, Any]] = []
    for i, tok in enumerate(tokens):
        jws = parse_compact_jws(tok)
        if jws is None:
            return _bad("chain_invalid", "malformed JWS", i)
        typ = jws.header.get("typ")
        if typ is not None and typ != MANDATE_TYP:
            return _bad("chain_invalid", f'unexpected typ "{typ}"', i)
        claims = _parse_claims(jws.payload)
        if claims is None:
            return _bad("chain_invalid", "malformed mandate claims", i)
        cav_check = validate_caveats(claims["cav"])
        if not cav_check.ok:
            assert cav_check.code is not None and cav_check.detail is not None
            return _bad(cav_check.code, cav_check.detail, i)
        parsed.append(jws)
        links.append(claims)

    root = links[0]
    chain_ledger = root["ledger"]
    for i in range(1, len(links)):
        if links[i]["ledger"] != chain_ledger:
            return _bad("chain_invalid", "links disagree on ledger", i)

    if ledger != ANY_LEDGER:
        if chain_ledger.rstrip("/") != ledger.rstrip("/"):
            return _bad(
                "chain_invalid",
                f"mandate names ledger {chain_ledger}, this party serves {ledger}",
                0,
            )

    if root["par"] is not None:
        return _bad("chain_invalid", "root has a parent", 0)
    if not is_trusted_root_issuer(root["iss"]):
        return _bad("chain_invalid", f"untrusted root issuer {root['iss']}", 0)

    root_key = resolver(root["iss"])
    if root_key is None:
        return _bad("chain_invalid", f"unresolvable issuer {root['iss']}", 0)
    if not verify_jws_signature(parsed[0], root_key):
        return _bad("chain_invalid", "root signature verification failed", 0)

    acc: dict[str, Any] = dict(root["cav"])
    remaining_depth: Optional[int] = root["cav"].get("depth")

    for i in range(1, len(links)):
        parent = links[i - 1]
        child = links[i]

        if child["par"] != parent["jti"]:
            return _bad("chain_invalid", "par does not match parent jti", i)
        if child["iss"] != parent["sub"]:
            return _bad("chain_invalid", "child issuer is not the parent subject", i)

        parent_key = resolver(parent["sub"])
        if parent_key is None:
            return _bad("chain_invalid", f"unresolvable subject {parent['sub']}", i)
        if not verify_jws_signature(parsed[i], parent_key):
            return _bad("chain_invalid", "link signature verification failed", i)

        if acc.get("delegable") is False:
            return _bad("attenuation_violation", "an ancestor mandate is not delegable", i)

        child_depth = child["cav"].get("depth")
        if remaining_depth is not None:
            next_depth = remaining_depth - 1
            remaining_depth = min(child_depth, next_depth) if child_depth is not None else next_depth
        elif child_depth is not None:
            remaining_depth = child_depth

        if remaining_depth is not None and remaining_depth < 0:
            return _bad("depth_exceeded", "delegation deeper than the grant permits", i)

        if child["exp"] > parent["exp"]:
            return _bad("attenuation_violation", "child outlives parent", i)
        if child["nbf"] < parent["nbf"]:
            return _bad("attenuation_violation", "child predates parent", i)

        n = narrows(child["cav"], acc)
        if not n.ok:
            assert n.code is not None and n.detail is not None
            return _bad(n.code, n.detail, i)

        acc = meet_caveats(acc, child["cav"])

    effective = dict(acc)
    if remaining_depth is not None:
        effective["depth"] = remaining_depth

    wf = validate_caveats(effective)
    if not wf.ok:
        assert wf.code is not None and wf.detail is not None
        return _bad(wf.code, f"effective authority: {wf.detail}")

    window = Window(
        nbf=max(link["nbf"] for link in links),
        exp=min(link["exp"] for link in links),
    )

    for i, link in enumerate(links):
        post = narrows(effective, link["cav"])
        if not post.ok:
            return _bad("chain_invalid", f"effective authority exceeds link {i}: {post.detail}", i)

    if now + skew_seconds < window.nbf:
        return _bad("mandate_expired", "not yet valid")
    if now - skew_seconds > window.exp:
        return _bad("mandate_expired", "expired")

    if offline:
        prof = check_offline_profile(effective, window)
        if not prof.ok:
            assert prof.code is not None and prof.detail is not None
            return _bad(prof.code, prof.detail)

    if request != NO_REQUEST:
        assert isinstance(request, Mapping)
        cover = check_request(effective, request)
        if not cover.ok:
            assert cover.code is not None and cover.detail is not None
            return _bad(cover.code, cover.detail)

    leaf = links[-1]
    if presenter_jkt is not None and presenter_jkt != leaf["cnf"]["jkt"]:
        return _bad("pop_failed", "presenter key does not match leaf cnf.jkt")

    return VerifyResult(
        ok=True,
        effective=effective,
        window=window,
        leaf=leaf,
        links=links,
        path=[link["jti"] for link in links],
        chain_hash=chain_hash(tokens),
    )
