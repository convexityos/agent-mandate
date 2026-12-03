"""did:key for Ed25519 and RFC 7638 JWK thumbprints."""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Mapping, Optional

B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {ch: idx for idx, ch in enumerate(B58_ALPHABET)}
ED25519_MULTICODEC = bytes([0xED, 0x01])


def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(B58_ALPHABET[rem])
    for b in data:
        if b != 0:
            break
        chars.append("1")
    return "".join(reversed(chars)) if chars else "1"


def base58_decode(s: str) -> Optional[bytes]:
    if not isinstance(s, str) or len(s) == 0:
        return None
    n = 0
    for ch in s:
        v = B58_MAP.get(ch)
        if v is None:
            return None
        n = n * 58 + v
    out = bytearray()
    while n > 0:
        out.append(n & 0xFF)
        n >>= 8
    out.reverse()
    leading_zeros = 0
    for ch in s:
        if ch != "1":
            break
        leading_zeros += 1
    return bytes([0] * leading_zeros) + bytes(out)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(s: str) -> Optional[bytes]:
    if not isinstance(s, str) or len(s) == 0:
        return None
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    try:
        return base64.urlsafe_b64decode(s + pad)
    except Exception:
        return None


def did_key_from_ed25519(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError(f"Ed25519 public key must be 32 bytes, got {len(public_key)}")
    return f"did:key:z{base58_encode(ED25519_MULTICODEC + public_key)}"


def ed25519_from_did_key(did: Any) -> Optional[bytes]:
    """Extract raw 32-byte Ed25519 public key from `did:key:zX` or `did:key:zX#zX`."""
    if not isinstance(did, str):
        return None
    bare = did.split("#", 1)[0]
    if not bare.startswith("did:key:z"):
        return None
    decoded = base58_decode(bare[len("did:key:z") :])
    if decoded is None or len(decoded) != 34:
        return None
    if decoded[0] != 0xED or decoded[1] != 0x01:
        return None
    if "#" in did:
        frag = did.split("#", 1)[1]
        if frag != bare[len("did:key:") :]:
            return None
    return decoded[2:]


def jwk_from_did_key(did: Any) -> Optional[dict[str, str]]:
    raw = ed25519_from_did_key(did)
    if raw is None:
        return None
    return {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(raw)}


def jwk_thumbprint(jwk: Mapping[str, str]) -> str:
    """RFC 7638 thumbprint for an OKP Ed25519 public JWK."""
    canonical = f'{{"crv":"{jwk["crv"]}","kty":"{jwk["kty"]}","x":"{jwk["x"]}"}}'
    digest = hashlib.sha256(canonical.encode("utf-8")).digest()
    return b64url_encode(digest)


def thumbprint_of_did_key(did: Any) -> Optional[str]:
    jwk = jwk_from_did_key(did)
    return None if jwk is None else jwk_thumbprint(jwk)
