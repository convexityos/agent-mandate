"""URI canonicalization and decidable pattern containment (spec section 6.4).

Decodes RFC 3986 unreserved percent-escapes BEFORE resolving dot-segments so
%2E%2E/ resolves away while reserved delimiters (%2F) stay encoded.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional, Sequence

URI_RE = re.compile(
    r"^([a-zA-Z][a-zA-Z0-9+.\-]*)://([^/?#]*)([^?#]*)(?:\?[^#]*)?(?:#.*)?$"
)
CANON_URI_RE = re.compile(r"^([a-z0-9+.\-]+)://([^/]+)(/.*)$")
HOST_OF_URI_RE = re.compile(r"^[a-z0-9+.\-]+://([^/]+)/")
PCT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
UNRESERVED_RE = re.compile(r"^[A-Za-z0-9\-._~]$")
DIGITS_RE = re.compile(r"^\d*$")

DEFAULT_PORTS: dict[str, str] = {"http": "80", "https": "443"}


@dataclass(frozen=True)
class UriPattern:
    scheme: str
    host: str
    host_wildcard: bool
    path: str
    path_wildcard: bool


@dataclass(frozen=True)
class HostPattern:
    host: str
    wildcard: bool


def _decode_unreserved(s: str) -> str:
    def repl(match: re.Match[str]) -> str:
        esc = match.group(0)
        ch = chr(int(esc[1:], 16))
        return ch if UNRESERVED_RE.match(ch) else esc.upper()

    return PCT_RE.sub(repl, s)


def _remove_dot_segments(path: str) -> str:
    segs = path.split("/")
    out: list[str] = []
    last_idx = len(segs) - 1
    for i, seg in enumerate(segs):
        is_last = i == last_idx
        if seg == ".":
            if is_last:
                out.append("")
            continue
        if seg == "..":
            if len(out) > 1:
                out.pop()
            if is_last:
                out.append("")
            continue
        out.append(seg)
    res = "/".join(out)
    return res if res.startswith("/") else f"/{res}"


def _normalize_host(authority: str) -> Optional[str]:
    if "@" in authority:
        return None
    if "[" in authority:
        return None
    if authority == "":
        return None

    colon = authority.rfind(":")
    host = authority
    port: Optional[str] = None
    if colon != -1:
        maybe_port = authority[colon + 1 :]
        if not DIGITS_RE.match(maybe_port):
            return None
        host = authority[:colon]
        port = None if maybe_port == "" else maybe_port

    host = host.lower()
    if host == "" or ".." in host or host.startswith("."):
        return None
    if host.endswith("."):
        host = host[:-1]

    return host if port is None else f"{host}:{port}"


def canonicalize_uri(raw: Any) -> Optional[str]:
    """Canonicalize URI to `scheme://host[:port]/path`, dropping query/fragment."""
    if not isinstance(raw, str) or len(raw) == 0:
        return None
    m = URI_RE.match(raw)
    if m is None:
        return None

    scheme = m.group(1).lower()
    authority = m.group(2)
    raw_path = m.group(3)

    host = _normalize_host(authority)
    if host is None:
        return None

    colon = host.rfind(":")
    if colon != -1:
        port = host[colon + 1 :]
        if DEFAULT_PORTS.get(scheme) == port:
            host = host[:colon]

    decoded = _decode_unreserved("/" if raw_path == "" else raw_path)
    path = _remove_dot_segments(decoded)
    if ".." in path.split("/"):
        return None

    return f"{scheme}://{host}{path}"


def parse_uri_pattern(raw: Any) -> Optional[UriPattern]:
    if not isinstance(raw, str):
        return None

    body = raw
    path_wildcard = False
    if body.endswith("*"):
        body = body[:-1]
        path_wildcard = True

    m = URI_RE.match(body)
    if m is None:
        return None
    scheme = m.group(1).lower()
    authority = m.group(2)
    raw_path = m.group(3)

    host_wildcard = False
    if authority.startswith("*."):
        host_wildcard = True
        authority = authority[2:]
    if "*" in authority or "*" in raw_path:
        return None

    host = _normalize_host(authority)
    if host is None:
        return None
    colon = host.rfind(":")
    if colon != -1 and DEFAULT_PORTS.get(scheme) == host[colon + 1 :]:
        host = host[:colon]

    decoded = _decode_unreserved("/" if raw_path == "" else raw_path)
    path = _remove_dot_segments(decoded)
    if ".." in path.split("/"):
        return None

    if raw_path == "" or raw_path == "/":
        path_wildcard = True

    return UriPattern(
        scheme=scheme,
        host=host,
        host_wildcard=host_wildcard,
        path=path,
        path_wildcard=path_wildcard,
    )


def parse_host_pattern(raw: Any) -> Optional[HostPattern]:
    if not isinstance(raw, str) or len(raw) == 0:
        return None
    wildcard = False
    body = raw
    if body.startswith("*."):
        wildcard = True
        body = body[2:]
    if "*" in body:
        return None
    host = _normalize_host(body)
    if host is None:
        return None
    return HostPattern(host=host, wildcard=wildcard)


def host_matches(p: HostPattern, host: str) -> bool:
    h = host.lower()
    if not p.wildcard:
        return h == p.host
    suffix = f".{p.host}"
    if not h.endswith(suffix):
        return False
    label = h[: -len(suffix)]
    return len(label) > 0 and "." not in label


def host_pattern_contains(parent: HostPattern, child: HostPattern) -> bool:
    if not parent.wildcard:
        return (not child.wildcard) and parent.host == child.host
    if child.wildcard:
        return child.host == parent.host
    return host_matches(parent, child.host)


def uri_matches(p: UriPattern, canonical_uri: str) -> bool:
    m = CANON_URI_RE.match(canonical_uri)
    if m is None:
        return False
    scheme, host, path = m.group(1), m.group(2), m.group(3)
    if scheme != p.scheme:
        return False
    if not host_matches(HostPattern(host=p.host, wildcard=p.host_wildcard), host):
        return False
    return path.startswith(p.path) if p.path_wildcard else path == p.path


def uri_pattern_contains(parent: UriPattern, child: UriPattern) -> bool:
    if parent.scheme != child.scheme:
        return False
    if not host_pattern_contains(
        HostPattern(host=parent.host, wildcard=parent.host_wildcard),
        HostPattern(host=child.host, wildcard=child.host_wildcard),
    ):
        return False
    if parent.path_wildcard:
        return child.path.startswith(parent.path)
    return (not child.path_wildcard) and child.path == parent.path


def uri_set_contains(parent_patterns: Sequence[str], child_patterns: Sequence[str]) -> bool:
    parents: list[UriPattern] = []
    for p in parent_patterns:
        parsed = parse_uri_pattern(p)
        if parsed is None:
            return False
        parents.append(parsed)
    for c in child_patterns:
        parsed = parse_uri_pattern(c)
        if parsed is None:
            return False
        if not any(uri_pattern_contains(p, parsed) for p in parents):
            return False
    return True


def host_set_contains(parent_patterns: Sequence[str], child_patterns: Sequence[str]) -> bool:
    parents: list[HostPattern] = []
    for p in parent_patterns:
        parsed = parse_host_pattern(p)
        if parsed is None:
            return False
        parents.append(parsed)
    for c in child_patterns:
        parsed = parse_host_pattern(c)
        if parsed is None:
            return False
        if not any(host_pattern_contains(p, parsed) for p in parents):
            return False
    return True


def host_of_uri(canonical_uri: str) -> Optional[str]:
    m = HOST_OF_URI_RE.match(canonical_uri)
    return m.group(1) if m is not None else None
