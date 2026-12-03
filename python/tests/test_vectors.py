"""Run the repository's shared `vectors/` conformance suite against `vitna_mandate`."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from vitna_mandate import (
    ANY_LEDGER,
    BOTTOM,
    agent_key_from_seed,
    canonicalize_uri,
    host_set_contains,
    meet_caveats,
    narrows,
    parse_compact_jws,
    uri_set_contains,
    validate_caveats,
    verify_chain,
    verify_jws_signature,
)

VECTORS_DIR = Path(__file__).resolve().parents[2] / "vectors"


def _load_json(name: str) -> Any:
    return json.loads((VECTORS_DIR / name).read_text(encoding="utf-8"))


INDEX = _load_json("index.json")
KEYS = _load_json("keys.json")["keys"]
URI_VECTORS = _load_json("uri.json")["vectors"]
CAVEAT_VECTORS = _load_json("caveats.json")["vectors"]
CHAIN_VECTORS = _load_json("chain.json")["vectors"]


def test_vector_manifest_counts_match_disk() -> None:
    counts = {s["file"]: s["count"] for s in INDEX["suites"]}
    assert len(CHAIN_VECTORS) == counts["chain.json"]
    assert len(CAVEAT_VECTORS) == counts["caveats.json"]
    assert len(URI_VECTORS) == counts["uri.json"]
    assert len(CHAIN_VECTORS) >= 30
    assert len(KEYS) >= 5


@pytest.mark.parametrize("key_entry", KEYS, ids=lambda k: k["name"])
def test_key_vectors_derive_identical_did_jwk_and_thumbprint(key_entry: dict[str, Any]) -> None:
    seed = bytes.fromhex(key_entry["seedHex"])
    assert len(seed) == 32
    derived = agent_key_from_seed(seed)
    assert derived.did == key_entry["did"]
    assert derived.jkt == key_entry["jkt"]
    assert derived.jwk == key_entry["jwk"]


def test_raw_jws_signature_verifies_from_published_seed() -> None:
    principal = next(k for k in KEYS if k["name"] == "principal")
    derived = agent_key_from_seed(bytes.fromhex(principal["seedHex"]))
    root_vec = next(v for v in CHAIN_VECTORS if v["id"] == "chain/root-only-accepted")
    parsed = parse_compact_jws(root_vec["tokens"][0])
    assert parsed is not None
    assert verify_jws_signature(parsed, derived.jwk) is True


@pytest.mark.parametrize("vec", URI_VECTORS, ids=lambda v: v["id"])
def test_uri_conformance_vectors(vec: dict[str, Any]) -> None:
    op = vec["op"]
    if op == "canonicalize":
        assert canonicalize_uri(vec["input"]) == vec["expect"]["output"], vec["why"]
    elif op == "uriSetContains":
        assert uri_set_contains(vec["parent"], vec["child"]) == vec["expect"]["result"], vec["why"]
    elif op == "hostSetContains":
        assert host_set_contains(vec["parent"], vec["child"]) == vec["expect"]["result"], vec["why"]
    else:
        pytest.fail(f"unexpected URI vector op: {op}")


@pytest.mark.parametrize("vec", CAVEAT_VECTORS, ids=lambda v: v["id"])
def test_caveat_conformance_vectors(vec: dict[str, Any]) -> None:
    op = vec["op"]
    if op == "narrows":
        res = narrows(vec["child"], vec["parent"])
        assert res.ok == vec["expect"]["ok"], vec["why"]
        if not vec["expect"]["ok"]:
            assert res.code == vec["expect"]["code"], vec["why"]
    elif op == "validate":
        res = validate_caveats(vec["value"])
        assert res.ok == vec["expect"]["ok"], vec["why"]
        if not vec["expect"]["ok"]:
            assert res.code == vec["expect"]["code"], vec["why"]
    elif op == "meet":
        met = meet_caveats(vec["a"], vec["b"])
        if "bottom" in vec["expect"]:
            assert any(val is BOTTOM for val in met.values()), vec["why"]
            assert any(val is BOTTOM for val in meet_caveats(vec["b"], vec["a"]).values())
        else:
            assert met == vec["expect"]["result"], vec["why"]
            assert meet_caveats(vec["b"], vec["a"]) == met, "meet must commute"
    else:
        pytest.fail(f"unexpected caveat vector op: {op}")


@pytest.mark.parametrize("vec", CHAIN_VECTORS, ids=lambda v: v["id"])
def test_chain_conformance_vectors(vec: dict[str, Any]) -> None:
    trusted = set(vec["trustedRootIssuers"])
    kwargs: dict[str, Any] = {
        "now": vec["now"],
        "request": vec["request"],
        "ledger": ANY_LEDGER,
        "is_trusted_root_issuer": lambda iss: iss in trusted,
    }
    if "presenterJkt" in vec:
        kwargs["presenter_jkt"] = vec["presenterJkt"]
    if "maxDepth" in vec:
        kwargs["max_depth"] = vec["maxDepth"]

    res = verify_chain(vec["tokens"], **kwargs)
    assert res.ok == vec["expect"]["ok"], f"{vec['id']}: {res.detail} ({vec['why']})"
    if not vec["expect"]["ok"]:
        assert res.code == vec["expect"]["code"], vec["why"]
    elif "effective" in vec["expect"]:
        assert res.effective == vec["expect"]["effective"], vec["why"]
