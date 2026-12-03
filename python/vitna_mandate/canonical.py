"""RFC 8785 (JCS) canonical JSON serialization and SHA-256 helpers."""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal
from typing import Any


def _utf16_sort_key(s: str) -> bytes:
    """RFC 8785 section 3.2.3 sorts object property names by UTF-16 code units."""
    return s.encode("utf-16-be")


def _encode_jcs_number(value: int | float) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        raise ValueError(f"RFC 8785 forbids non-finite JSON number: {value!r}")
    if value == 0.0:
        return "0"
    # Match ECMAScript Number.prototype.toString() formatting used by RFC 8785.
    abs_val = abs(value)
    sign = "-" if value < 0 else ""
    d = Decimal(repr(abs_val)).normalize()
    _, digits, exp = d.as_tuple()
    assert isinstance(exp, int)
    digit_str = "".join(str(x) for x in digits)
    n = exp + len(digit_str)  # position of decimal point relative to first digit
    k = len(digit_str)

    if k <= n <= 21:
        return sign + digit_str + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digit_str[:n] + "." + digit_str[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digit_str
    exp_val = n - 1
    exp_sign = "+" if exp_val >= 0 else "-"
    if k == 1:
        return f"{sign}{digit_str}e{exp_sign}{abs(exp_val)}"
    return f"{sign}{digit_str[0]}.{digit_str[1:]}e{exp_sign}{abs(exp_val)}"


def canonical_json(value: Any) -> str:
    """Serialize a JSON-compatible value according to RFC 8785 (JCS)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _encode_jcs_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda kv: _utf16_sort_key(str(kv[0])))
        parts = []
        for k, v in items:
            if not isinstance(k, str):
                raise TypeError(f"JSON object keys must be strings, got {type(k).__name__}")
            parts.append(f"{json.dumps(k, ensure_ascii=False)}:{canonical_json(v)}")
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for canonical JSON: {type(value).__name__}")


def sha256_hex(data: str | bytes) -> str:
    """Compute a `sha256:<hex>` digest over UTF-8 string or raw bytes."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"
