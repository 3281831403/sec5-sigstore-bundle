"""Public smoke tests for Sigstore bundle verification."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from sigbundle import MEDIA_TYPE, check_tlog, parse_bundle, verify_bundle, verify_cert

ISSUER = "https://accounts.example.com"
IDENTITY = "ci@example.com"
SIGNER = "signer-1"
SIGNER_KEY = "signer-key-1"
LOG_ID = "log-2026-11"
NOT_BEFORE = 1700000000
NOT_AFTER = 1700086400
NOW = 1700000300
DIGEST = "a" * 64
LEAVES = ["alpha", "beta", "gamma", "delta"]


def _leaf(text):
    return hashlib.sha256(b"\x00" + text.encode("utf-8")).digest()


def _node(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _levels(leaves):
    level = [_leaf(item) for item in leaves]
    levels = [level]
    while len(level) > 1:
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def _proof(leaves, index):
    levels = _levels(leaves)
    position = index
    path = []
    for depth in range(len(levels) - 1):
        path.append(levels[depth][position ^ 1].hex())
        position //= 2
    return path


def _root(leaves):
    return _levels(leaves)[-1][0].hex()


def _signature(keyid, secret, identity=IDENTITY, issuer=ISSUER, digest=DIGEST):
    payload = "\n".join(
        [
            "sigstore=bundle",
            "media=" + MEDIA_TYPE,
            "issuer=" + issuer,
            "identity=" + identity,
            "digest=" + digest,
            "keyid=" + keyid,
        ]
    )
    return hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _raw_cert(**overrides):
    cert = {
        "issuer": ISSUER,
        "identity": IDENTITY,
        "notBefore": NOT_BEFORE,
        "notAfter": NOT_AFTER,
        "extensions": [],
        "chain": [{"subject": "intermediate", "issuer": "prod-root"}],
    }
    cert.update(overrides)
    return cert


def _read_cert(**overrides):
    cert = {
        "issuer": ISSUER,
        "identity": IDENTITY,
        "not_before": NOT_BEFORE,
        "not_after": NOT_AFTER,
        "extensions": [],
        "chain": [{"subject": "intermediate", "issuer": "prod-root"}],
    }
    cert.update(overrides)
    return cert


def _entry(**overrides):
    entry = {
        "logIndex": 0,
        "treeSize": len(LEAVES),
        "leaf": LEAVES[0],
        "integratedTime": NOT_BEFORE + 60,
        "logId": LOG_ID,
        "inclusionProof": {"rootHash": _root(LEAVES), "hashes": _proof(LEAVES, 0)},
    }
    entry.update(overrides)
    return entry


def _bundle(entries=None, cert=None, sigs=None):
    cert = _raw_cert() if cert is None else cert
    entries = [_entry()] if entries is None else entries
    if sigs is None:
        sigs = [(SIGNER, SIGNER_KEY)]
    return {
        "mediaType": MEDIA_TYPE,
        "verificationMaterial": {"certificate": cert, "tlogEntries": entries},
        "messageSignature": {
            "digest": DIGEST,
            "signatures": [
                {"keyid": keyid, "sig": _signature(keyid, secret, cert["identity"], cert["issuer"])}
                for keyid, secret in sigs
            ],
        },
    }


def _policy(**overrides):
    policy = {
        "issuer": ISSUER,
        "sans": [IDENTITY],
        "now": NOW,
        "extensions": [],
        "trusted_roots": ["prod-root"],
        "log_ids": [LOG_ID],
        "clock_skew": 0,
        "keys": {SIGNER: SIGNER_KEY},
    }
    policy.update(overrides)
    return policy


def test_identity_must_match_an_allowed_entry_exactly():
    cert = _read_cert(identity="evil-example.com")
    assert verify_cert(cert, _policy(sans=["example.com"])) == {
        "ok": False,
        "reason": "identity-mismatch",
    }


def test_certificate_issuer_must_be_the_expected_one():
    cert = _read_cert(issuer="https://accounts.evil.example")
    assert verify_cert(cert, _policy()) == {"ok": False, "reason": "issuer-mismatch"}


def test_log_entry_index_must_be_inside_the_tree():
    entry = {
        "index": 4,
        "tree_size": 4,
        "leaf": "omega",
        "root_hash": _leaf("omega").hex(),
        "hashes": [],
        "integrated_time": NOT_BEFORE + 60,
        "log_id": LOG_ID,
    }
    assert check_tlog(entry) == {"ok": False, "reason": "index-out-of-range"}


def test_signature_set_must_not_repeat_a_signer():
    bundle = _bundle(sigs=[(SIGNER, SIGNER_KEY), (SIGNER, SIGNER_KEY)])
    result = verify_bundle(bundle, _policy())
    assert result["ok"] is False
    assert result["reason"] == "duplicate-signature"


def test_failure_output_does_not_echo_the_identity_token():
    token = "eyJhbGciOiJSUzI1NiJ9.leaky-token-value"
    bundle = _bundle(cert=_raw_cert(identity="mallory@evil.example"))
    result = verify_bundle(bundle, _policy(oidc_token=token))
    assert result["ok"] is False
    assert token not in json.dumps(result)
    unsupported = {"mediaType": "application/octet-stream", "identityToken": token}
    with pytest.raises(ValueError) as excinfo:
        parse_bundle(unsupported)
    assert token not in str(excinfo.value)
