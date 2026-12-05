"""Public tests for DKIM selector records."""

from __future__ import annotations

import hashlib

import pytest

from dkimsel import (
    MAX_AGE,
    STAGES,
    canonical_message,
    check_keys,
    check_signatures,
    digest_of,
    judge_policy,
    parse_selector,
    profile,
    run_selector,
)

NOW = 1_700_000_000
KEY_TEXT = "A" * 64


def key(selector="s1", k="rsa", h=("sha256",), t=(), p=None):
    return {
        "selector": selector,
        "v": "DKIM1",
        "k": k,
        "h": list(h),
        "t": list(t),
        "p": KEY_TEXT if p is None else p,
    }


def sig(
    selector="s1",
    algo="rsa-sha256",
    d="example.com",
    i="user@example.com",
    bh=None,
    b="ab" * 32,
    timestamp=NOW - 100,
    expires=0,
):
    return {
        "selector": selector,
        "algo": algo,
        "d": d,
        "i": i,
        "bh": hashlib.sha256(b"body").hexdigest() if bh is None else bh,
        "b": b,
        "timestamp": timestamp,
        "expires": expires,
    }


def document(keys=None, signatures=None):
    return {
        "domain": "example.com",
        "keys": [key()] if keys is None else list(keys),
        "signatures": [sig()] if signatures is None else list(signatures),
    }


def staged(raw):
    return check_signatures(check_keys(parse_selector(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["key_types"] == ["rsa", "ed25519"]
    assert front["strict_hashes"] == ["sha256"]
    assert front["max_age"] == MAX_AGE
    assert canonical_message({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_selector(document())
    assert parsed["state"] == "selector" and parsed["stages"] == ["selector"]
    assert digest_of(document()) == hashlib.sha256(canonical_message(document())).hexdigest()
    with pytest.raises(ValueError):
        profile("loose")


def test_selector_names_and_key_tags():
    with pytest.raises(ValueError):
        parse_selector(document(keys=[key(selector="S1")]))
    with pytest.raises(ValueError):
        parse_selector(document(keys=[key(selector="s 1")]))
    with pytest.raises(ValueError):
        parse_selector(document(keys=[key("s1"), key("s1")]))
    with pytest.raises(ValueError):
        check_keys(parse_selector(document(keys=[key(h=("sha256", "sha256"))])))
    with pytest.raises(ValueError):
        check_keys(parse_selector(document(keys=[key(h=("md5",))])))
    with pytest.raises(ValueError):
        check_keys(parse_selector(document(keys=[key(t=("x",))])))

    revoked = check_keys(parse_selector(document(keys=[key(p="")])))
    assert revoked["keys"][0]["revoked"] is True
    assert revoked["stages"] == list(STAGES[:2])


def test_signature_binding_and_identity():
    with pytest.raises(ValueError):
        staged((document(keys=[key(k="ed25519")])))
    with pytest.raises(ValueError):
        staged((document(keys=[key(h=("sha1",))])))
    with pytest.raises(ValueError):
        staged((document(keys=[key(p="")])))
    with pytest.raises(ValueError):
        staged(document(keys=[key(h=("sha256",), t=("s",))], signatures=[sig(i="user@sub.example.com")]))
    with pytest.raises(ValueError):
        staged((document(signatures=[sig(d="evilexample.com", i="user@evilexample.com")])))
    with pytest.raises(ValueError):
        staged((document(signatures=[sig(b="abc")])))

    kept = staged(document(signatures=[sig(i="user@sub.example.com")]))
    assert kept["state"] == "signature" and kept["stages"] == list(STAGES[:3])
    assert kept["signatures"][0]["hash"] == "sha256"


def test_policy_freshness_and_expiry():
    with pytest.raises(ValueError):
        judge_policy(staged(document(signatures=[sig(timestamp=NOW + 1)])), "relaxed", NOW)
    edge = staged(document(signatures=[sig(timestamp=NOW - 100, expires=NOW)]))
    with pytest.raises(ValueError):
        judge_policy(edge, "relaxed", NOW)
    aged = staged(document(signatures=[sig(timestamp=NOW - MAX_AGE, expires=0)]))
    assert judge_policy(aged, "relaxed", NOW)["state"] == "judged"
    with pytest.raises(ValueError):
        judge_policy(staged(document(signatures=[sig(timestamp=NOW - MAX_AGE - 1)])), "relaxed", NOW)

    legacy = document(keys=[key(h=("sha1",))], signatures=[sig(algo="rsa-sha1")])
    with pytest.raises(ValueError):
        judge_policy(staged(legacy), "strict", NOW)
    soft = judge_policy(staged(legacy), "relaxed", NOW)
    assert soft["weak"] is True and soft["stages"] == list(STAGES[:4])


def test_run_stages_and_refusal_slices():
    out = run_selector(document(keys=[key(selector="S1")]), "relaxed", NOW)
    assert out["stage"] == "selector" and out["stages"] == ["selector"]

    out = run_selector(document(keys=[key(h=("md5",))]), "relaxed", NOW)
    assert out["stage"] == "key" and out["stages"] == list(STAGES[:2])

    out = run_selector(document(keys=[key(p="")]), "relaxed", NOW)
    assert out["stage"] == "signature" and out["stages"] == list(STAGES[:3])

    out = run_selector(document(signatures=[sig(timestamp=NOW + 1)]), "relaxed", NOW)
    assert out["stage"] == "policy" and out["stages"] == list(STAGES[:4])

    good = run_selector(document(), "strict", NOW)
    assert good["state"] == "accepted" and good["stages"] == list(STAGES)
    assert good["domain"] == "example.com" and good["used"] == ["s1"]
    assert good["weak"] is False