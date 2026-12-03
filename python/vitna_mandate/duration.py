"""Fixed-length ISO 8601 duration parser for `rate` caveat windows."""

from __future__ import annotations

import re
from decimal import Decimal
from typing import Any, Optional

DURATION_RE = re.compile(
    r"^P(?!$)(?:(\d+)W|(?:(\d+)D)?(?:T(?!$)(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?)$"
)


def parse_duration(s: Any) -> Optional[Decimal]:
    """Return exact duration in seconds, or None if unparseable or calendar-relative."""
    if not isinstance(s, str):
        return None
    m = DURATION_RE.match(s)
    if m is None:
        return None
    w, d, h, mins, sec = m.groups()
    total = Decimal(0)
    if w is not None:
        total += Decimal(w) * Decimal(604800)
    if d is not None:
        total += Decimal(d) * Decimal(86400)
    if h is not None:
        total += Decimal(h) * Decimal(3600)
    if mins is not None:
        total += Decimal(mins) * Decimal(60)
    if sec is not None:
        total += Decimal(sec)
    if not total.is_finite() or total <= 0:
        return None
    return total


def is_duration(v: Any) -> bool:
    return isinstance(v, str) and parse_duration(v) is not None
