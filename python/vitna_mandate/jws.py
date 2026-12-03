"""Ed25519 JWS compact serialization signing and verification."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .canonical import canonical_json
from .didkey import b64url_decode, b64url_encode, did_key_from_ed25519, jwk_thumbprint

ALLOWED_ALGS = frozenset({"EdDSA"})
MANDATE_TYP = "application/agent-mandate+jwt"
COMPACT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$")
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True)
class ParsedJws:
    header: dict[str, Any]
    payload: dict[str, Any]
    signing_input: str
    signature: bytes


@dataclass(frozen=True)
class AgentKey:
    private_key: Ed25519PrivateKey
    public_key: bytes
    jwk: dict[str, str]
    did: str
    jkt: str


def _agent_key_from_private(priv: Ed25519PrivateKey) -> AgentKey:
    raw_pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(raw_pub)}
    return AgentKey(
        private_key=priv,
        public_key=raw_pub,
        jwk=jwk,
        did=did_key_from_ed25519(raw_pub),
        jkt=jwk_thumbprint(jwk),
    )


def generate_agent_key() -> AgentKey:
    """Generate a fresh random Ed25519 AgentKey."""
    return _agent_key_from_private(Ed25519PrivateKey.generate())


def agent_key_from_seed(seed: bytes) -> AgentKey:
    """Derive a deterministic Ed25519 AgentKey from a 32-byte RFC 8032 seed."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed) if isinstance(seed, (bytes, bytearray)) else type(seed).__name__}")
    return _agent_key_from_private(Ed25519PrivateKey.from_private_bytes(bytes(seed)))


def _decode_json_segment(seg: str) -> Optional[dict[str, Any]]:
    raw = b64url_decode(seg)
    if raw is None:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def encode_segment(obj: Any) -> str:
    return b64url_encode(canonical_json(obj).encode("utf-8"))


def parse_compact_jws(token: Any) -> Optional[ParsedJws]:
    if not isinstance(token, str) or not COMPACT_RE.match(token):
        return None
    h, p, s = token.split(".")
    header = _decode_json_segment(h)
    payload = _decode_json_segment(p)
    if header is None or payload is None:
        return None

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in ALLOWED_ALGS:
        return None
    typ = header.get("typ")
    if typ is not None and not isinstance(typ, str):
        return None
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        return None

    sig = b64url_decode(s)
    if sig is None:
        return None

    clean_header: dict[str, Any] = {"alg": alg}
    if typ is not None:
        clean_header["typ"] = typ
    if kid is not None:
        clean_header["kid"] = kid

    return ParsedJws(
        header=clean_header,
        payload=payload,
        signing_input=f"{h}.{p}",
        signature=sig,
    )


def _public_key_from_jwk(jwk: Mapping[str, Any]) -> Optional[Ed25519PublicKey]:
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        return None
    x = jwk.get("x")
    if not isinstance(x, str):
        return None
    raw = b64url_decode(x)
    if raw is None or len(raw) != 32:
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except Exception:
        return None


def verify_jws_signature(jws: ParsedJws, jwk: Mapping[str, Any]) -> bool:
    if len(jws.signature) != 64:
        return False
    pub = _public_key_from_jwk(jwk)
    if pub is None:
        return False
    try:
        pub.verify(jws.signature, jws.signing_input.encode("ascii"))
        return True
    except (InvalidSignature, ValueError):
        return False


def sign_mandate(claims: Mapping[str, Any], signer: AgentKey, kid: Optional[str] = None) -> str:
    """Sign an `am/1` mandate compact JWS using Ed25519."""
    resolved_kid = kid if kid is not None else f"{signer.did}#{signer.did[len('did:key:'):]}"
    header = {
        "alg": "EdDSA",
        "typ": MANDATE_TYP,
        "kid": resolved_kid,
    }
    signing_input = f"{encode_segment(header)}.{encode_segment(dict(claims))}"
    sig = signer.private_key.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{b64url_encode(sig)}"


def sign_detached(payload: bytes, signer: AgentKey) -> str:
    """Produce a base64url detached Ed25519 signature over raw payload bytes."""
    return b64url_encode(signer.private_key.sign(payload))


def verify_detached(payload: bytes, signature: Any, jwk: Mapping[str, Any]) -> bool:
    """Verify a base64url detached Ed25519 signature over raw payload bytes."""
    if not isinstance(signature, str) or not B64URL_RE.match(signature):
        return False
    sig = b64url_decode(signature)
    if sig is None or len(sig) != 64:
        return False
    pub = _public_key_from_jwk(jwk)
    if pub is None:
        return False
    try:
        pub.verify(sig, payload)
        return True
    except (InvalidSignature, ValueError):
        return False
