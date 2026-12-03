"""Cryptographic quote binding for HTTP 402 and x402 challenges (spec section 14)."""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Mapping, Optional

from .canonical import canonical_json

QUOTE_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def quote_hash_for_http_challenge(canonical_uri: str, accept_payment_header: str) -> str:
    h = hashlib.sha256()
    h.update(b"am/1:quote:http\0")
    h.update(canonical_uri.encode("utf-8"))
    h.update(b"\0")
    h.update(accept_payment_header.encode("utf-8"))
    return f"sha256:{h.hexdigest()}"


def quote_hash_for_x402_challenge(canonical_uri: str, raw_challenge: str | bytes) -> str:
    h = hashlib.sha256()
    h.update(b"am/1:quote:x402\0")
    h.update(canonical_uri.encode("utf-8"))
    h.update(b"\0")
    h.update(raw_challenge.encode("utf-8") if isinstance(raw_challenge, str) else raw_challenge)
    return f"sha256:{h.hexdigest()}"


def _header_lookup(headers: Mapping[str, Any], name: str) -> Optional[str]:
    needle = name.lower()
    for k, v in headers.items():
        if k.lower() == needle:
            if isinstance(v, list):
                return v[0] if v and isinstance(v[0], str) else None
            return v if isinstance(v, str) else None
    return None


def raw_x402_challenge_bytes(res: Mapping[str, Any]) -> Optional[str]:
    if res.get("status") != 402:
        return None
    headers = res.get("headers") or {}
    if isinstance(headers, Mapping):
        hdr = _header_lookup(headers, "payment-required")
        if hdr:
            return hdr
    body = res.get("body")
    if isinstance(body, str) and len(body) > 0:
        return body
    if isinstance(body, Mapping):
        accepts = body.get("accepts")
        if isinstance(accepts, list) and len(accepts) > 0:
            return canonical_json(dict(body))
    return None


def quote_hash_from_x402_response(canonical_uri: str, res: Mapping[str, Any]) -> Optional[str]:
    raw = raw_x402_challenge_bytes(res)
    return None if raw is None else quote_hash_for_x402_challenge(canonical_uri, raw)


def is_quote_hash(value: Any) -> bool:
    return isinstance(value, str) and QUOTE_HASH_RE.match(value) is not None


def quotes_match(expected: Any, actual: Any) -> bool:
    if not is_quote_hash(expected) or not is_quote_hash(actual):
        return False
    return hmac.compare_digest(expected.encode("ascii"), actual.encode("ascii"))
