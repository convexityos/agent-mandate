"""Error codes from Agent Mandate Protocol v1 (spec section 15).

Verifiers return structured Check/Result values rather than raising exceptions
on untrusted inputs so callers cannot accidentally swallow a security failure
into an allow verdict.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Optional

ErrorCode = Literal[
    "chain_invalid",
    "unknown_caveat",
    "attenuation_violation",
    "depth_exceeded",
    "mandate_expired",
    "mandate_revoked",
    "status_unknown",
    "offline_profile_violated",
    "pop_failed",
    "resource_not_covered",
    "audience_mismatch",
    "purpose_not_covered",
    "effect_not_permitted",
    "currency_mismatch",
    "amount_exceeds_cap",
    "budget_exhausted",
    "rate_exceeded",
    "step_up_required",
    "token_expired",
    "token_replayed",
    "breaker_tripped",
    "quote_mismatch",
    "quote_expired",
]

HTTP_STATUS: dict[str, int] = {
    "chain_invalid": 400,
    "unknown_caveat": 400,
    "attenuation_violation": 403,
    "depth_exceeded": 403,
    "mandate_expired": 403,
    "mandate_revoked": 403,
    "status_unknown": 503,
    "offline_profile_violated": 403,
    "pop_failed": 401,
    "resource_not_covered": 403,
    "audience_mismatch": 403,
    "purpose_not_covered": 403,
    "effect_not_permitted": 403,
    "currency_mismatch": 400,
    "amount_exceeds_cap": 403,
    "budget_exhausted": 402,
    "rate_exceeded": 429,
    "step_up_required": 403,
    "token_expired": 401,
    "token_replayed": 409,
    "breaker_tripped": 403,
    "quote_mismatch": 409,
    "quote_expired": 409,
}

PROBLEM_TYPE_BASE = "https://agentmandate.org/errors/"


@dataclass(frozen=True)
class Check:
    ok: bool
    code: Optional[ErrorCode] = None
    detail: Optional[str] = None


OK = Check(ok=True)


def fail(code: ErrorCode, detail: str) -> Check:
    return Check(ok=False, code=code, detail=detail)
