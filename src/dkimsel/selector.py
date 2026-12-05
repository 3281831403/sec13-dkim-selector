"""DKIM selector records: key publication, signature binding and rotation policy."""

from __future__ import annotations

import hashlib
import json

ERROR = "selector refused"
STAGES = ("selector", "key", "signature", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
KEY_TYPES = ("rsa", "ed25519")
HASHES = ("sha1", "sha256")
STRICT_HASHES = ("sha256",)
FLAGS = ("s", "y")
VERSION = "DKIM1"
ALGOS = {
    "rsa-sha1": ("rsa", "sha1"),
    "rsa-sha256": ("rsa", "sha256"),
    "ed25519-sha256": ("ed25519", "sha256"),
}
MAX_KEYS = 8
MAX_SIGNATURES = 8
MAX_AGE = 2_592_000
MIN_KEY_TEXT = 64
MAX_KEY_TEXT = 512


def _text(value, limit, allow_empty=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not value and not allow_empty:
        raise ValueError(ERROR)
    if len(value) > limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _selector(value):
    text = _text(value, 32)
    if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in text):
        raise ValueError(ERROR)
    return text


def _hex(value, length):
    text = _text(value, length)
    if len(text) != length:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_message(raw):
    """Serialize a selector bundle into the bytes a monitor compares."""
    return json.dumps(raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a selector bundle."""
    return hashlib.sha256(canonical_message(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the DKIM vocabulary and the selector budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "key_types": list(KEY_TYPES),
        "hashes": list(HASHES),
        "strict_hashes": list(STRICT_HASHES),
        "flags": list(FLAGS),
        "algos": sorted(ALGOS),
        "max_keys": MAX_KEYS,
        "max_signatures": MAX_SIGNATURES,
        "max_age": MAX_AGE,
        "stages": list(STAGES),
    }


def parse_selector(raw):
    """Validate the bundle envelope, the domain and the selector names."""
    if not isinstance(raw, dict) or set(raw) != {"domain", "keys", "signatures"}:
        raise ValueError(ERROR)
    domain = _text(raw["domain"], 64)
    if domain.count(".") < 1 or domain != domain.lower():
        raise ValueError(ERROR)
    keys = raw["keys"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= MAX_KEYS:
        raise ValueError(ERROR)
    signatures = raw["signatures"]
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= MAX_SIGNATURES:
        raise ValueError(ERROR)
    names = []
    for item in keys:
        if not isinstance(item, dict) or set(item) != {"selector", "v", "k", "h", "t", "p"}:
            raise ValueError(ERROR)
        names.append(_selector(item["selector"]))
    if len(set(names)) != len(names):
        raise ValueError(ERROR)
    return {
        "state": "selector",
        "stage": "selector",
        "stages": list(STAGES[:1]),
        "domain": domain,
        "names": names,
        "source": raw,
        "keys": [],
        "used": [],
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def check_keys(state):
    """Check each published key record and mark revoked selectors."""
    if state.get("state") != "selector":
        return state
    entries = []
    for item in state["source"]["keys"]:
        if item["v"] != VERSION:
            raise ValueError(ERROR)
        key_type = _text(item["k"], 12)
        if key_type not in KEY_TYPES:
            raise ValueError(ERROR)
        hashes = item["h"]
        if not isinstance(hashes, list) or not 1 <= len(hashes) <= 2:
            raise ValueError(ERROR)
        for name in hashes:
            if name not in HASHES:
                raise ValueError(ERROR)
        if len(set(hashes)) != len(hashes) or hashes != sorted(hashes):
            raise ValueError(ERROR)
        flags = item["t"]
        if not isinstance(flags, list) or len(flags) > 2:
            raise ValueError(ERROR)
        for flag in flags:
            if flag not in FLAGS:
                raise ValueError(ERROR)
        if flags != sorted(flags) or len(set(flags)) != len(flags):
            raise ValueError(ERROR)
        material = _text(item["p"], MAX_KEY_TEXT, allow_empty=True)
        if material and not MIN_KEY_TEXT <= len(material) <= MAX_KEY_TEXT:
            raise ValueError(ERROR)
        entries.append(
            {
                "selector": _selector(item["selector"]),
                "k": key_type,
                "h": list(hashes),
                "t": list(flags),
                "p": material,
                "revoked": material == "",
            }
        )
    out = dict(state)
    out["keys"] = sorted(entries, key=lambda item: item["selector"])
    out["state"] = "key"
    out["stage"] = "key"
    out["stages"] = list(STAGES[:2])
    return out


def check_signatures(state):
    """Check each signature against its selector record and identity."""
    if state.get("state") != "key":
        return state
    published = {item["selector"]: item for item in state["keys"]}
    entries = []
    for item in state["source"]["signatures"]:
        if not isinstance(item, dict) or set(item) != {
            "selector",
            "algo",
            "d",
            "i",
            "bh",
            "b",
            "timestamp",
            "expires",
        }:
            raise ValueError(ERROR)
        selector = _selector(item["selector"])
        if selector not in published:
            raise ValueError(ERROR)
        record = published[selector]
        algo = _text(item["algo"], 24)
        if algo not in ALGOS:
            raise ValueError(ERROR)
        key_type, hash_name = ALGOS[algo]
        if key_type != record["k"]:
            raise ValueError(ERROR)
        if hash_name not in record["h"]:
            raise ValueError(ERROR)
        if record["revoked"]:
            raise ValueError(ERROR)
        signing_domain = _text(item["d"], 64)
        if signing_domain != state["domain"] and not signing_domain.endswith("." + state["domain"]):
            raise ValueError(ERROR)
        identity = _text(item["i"], 96)
        if identity.count("@") != 1:
            raise ValueError(ERROR)
        local, host = identity.split("@")
        if not local or (host != signing_domain and not host.endswith("." + signing_domain)):
            raise ValueError(ERROR)
        if "s" in record["t"] and host != signing_domain:
            raise ValueError(ERROR)
        body_hash = _hex(item["bh"], 64)
        signature = _text(item["b"], 1024)
        if len(signature) % 2 or any(char not in "0123456789abcdef" for char in signature):
            raise ValueError(ERROR)
        timestamp = _int(item["timestamp"], 0, 10**10)
        expires = _int(item["expires"], 0, 10**10)
        if expires and expires <= timestamp:
            raise ValueError(ERROR)
        entries.append(
            {
                "selector": selector,
                "algo": algo,
                "d": signing_domain,
                "i": identity,
                "bh": body_hash,
                "timestamp": timestamp,
                "expires": expires,
                "hash": hash_name,
            }
        )
    out = dict(state)
    out["signatures"] = sorted(entries, key=lambda item: item["selector"])
    out["state"] = "signature"
    out["stage"] = "signature"
    out["stages"] = list(STAGES[:3])
    return out


def judge_policy(state, policy=DEFAULT_POLICY, now=0):
    """Judge freshness, signature lifetime and hash strength."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "signature":
        return state
    now = _int(now, 0, 10**11)
    used = []
    weak = False
    for item in state["signatures"]:
        if item["timestamp"] > now or now - item["timestamp"] > MAX_AGE:
            raise ValueError(ERROR)
        if item["expires"] and now >= item["expires"]:
            raise ValueError(ERROR)
        if item["selector"] not in used:
            used.append(item["selector"])
        if item["hash"] not in STRICT_HASHES:
            weak = True
        if policy == "strict" and item["hash"] not in STRICT_HASHES:
            raise ValueError(ERROR)
    out = dict(state)
    out["used"] = sorted(used)
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "domain": "",
        "used": [],
        "weak": False,
    }


def run_selector(raw, policy=DEFAULT_POLICY, now=0):
    """Walk selector, key, signature, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_selector(raw)
    except ValueError:
        return _refuse("selector", "selector_malformed")
    try:
        keyed = check_keys(parsed)
    except ValueError:
        return _refuse("key", "key_refused")
    try:
        signed = check_signatures(keyed)
    except ValueError:
        return _refuse("signature", "signature_refused")
    try:
        judged = judge_policy(signed, policy, now)
    except ValueError:
        return _refuse("policy", "policy_denied")
    return {
        "state": "accepted",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "domain": judged["domain"],
        "used": list(judged["used"]),
        "weak": judged["weak"],
        "policy": policy,
    }