"""In-memory verification of Sigstore style bundles.

A bundle is plain data: a media type, verification material (an issuing
certificate with its authority chain plus transparency log entries) and a
message section carrying a digest and a signature set.  Signatures are
HMAC-SHA256 over a canonical string and log inclusion proofs are folded with
SHA-256 the way RFC 6962 describes, so nothing here needs a crypto package.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

MEDIA_TYPE = "application/vnd.dev.sigstore.bundle+json;version=0.3"

KNOWN_EXTENSIONS = ("signed-commit", "transparency-log")

_HEX_DIGITS = frozenset("0123456789abcdef")


class BundleError(ValueError):
    """Raised when bundle data is malformed or structurally unsupported."""


def _hex(value: Any, length: int, what: str) -> str:
    if not isinstance(value, str):
        raise BundleError("expected a hexadecimal string for " + what)
    text = value.strip().lower()
    if len(text) != length or any(character not in _HEX_DIGITS for character in text):
        raise BundleError("expected a hexadecimal string for " + what)
    return text


def _int(value: Any, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BundleError("expected an integer for " + what)
    return value


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise BundleError("expected text for " + what)
    return value


def _leaf_hash(leaf: str) -> bytes:
    return hashlib.sha256(b"\x00" + leaf.encode("utf-8")).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _parse_cert(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise BundleError("bundle certificate must be a mapping")
    not_before = _int(raw.get("notBefore"), "notBefore")
    not_after = _int(raw.get("notAfter"), "notAfter")
    extensions_raw = raw.get("extensions", [])
    if extensions_raw is None:
        extensions_raw = []
    if not isinstance(extensions_raw, list):
        raise BundleError("certificate extensions must be a list of names")
    extensions = [_text(item, "extension name") for item in extensions_raw]
    chain_raw = raw.get("chain", [])
    if chain_raw is None:
        chain_raw = []
    if not isinstance(chain_raw, list):
        raise BundleError("certificate chain must be a list")
    chain: List[Dict[str, Any]] = []
    for link in chain_raw:
        if not isinstance(link, Mapping):
            raise BundleError("certificate chain link must be a mapping")
        # Structural validity is judged by the chain checks so an empty or
        # broken chain can surface ``broken-chain`` instead of a parse error.
        chain.append({"subject": link.get("subject"), "issuer": link.get("issuer")})
    return {
        "issuer": raw.get("issuer"),
        "identity": raw.get("identity"),
        "not_before": not_before,
        "not_after": not_after,
        "extensions": extensions,
        "chain": chain,
    }


def _parse_entry(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise BundleError("transparency log entry must be a mapping")
    proof = raw.get("inclusionProof")
    if not isinstance(proof, Mapping):
        proof = {}
    return {
        "index": raw.get("logIndex"),
        "tree_size": raw.get("treeSize"),
        "leaf": raw.get("leaf"),
        "root_hash": proof.get("rootHash"),
        "hashes": proof.get("hashes"),
        "integrated_time": raw.get("integratedTime"),
        "log_id": raw.get("logId"),
    }


def _parse_signatures(raw: Any) -> List[Dict[str, str]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise BundleError("bundle signature set must be a list")
    signatures: List[Dict[str, str]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise BundleError("signature entry must be a mapping")
        sig = item.get("sig")
        if not isinstance(sig, str):
            raise BundleError("signature must be a hexadecimal string")
        # A malformed value is judged as a bad signature rather than a parse
        # failure; only the presence of a string is structural.
        signatures.append(
            {
                "keyid": _text(item.get("keyid"), "signature key id"),
                "sig": sig.strip().lower(),
            }
        )
    return signatures


def parse_bundle(bundle: Any) -> Dict[str, Any]:
    """Parse a bundle given as a mapping, JSON text or UTF-8 bytes."""
    if isinstance(bundle, (bytes, bytearray)):
        try:
            text = bytes(bundle).decode("utf-8")
        except UnicodeDecodeError:
            raise BundleError("bundle is not valid UTF-8")
        return parse_bundle(text)
    if isinstance(bundle, str):
        try:
            decoded = json.loads(bundle)
        except ValueError:
            raise BundleError("bundle is not valid JSON")
        return parse_bundle(decoded)
    if not isinstance(bundle, Mapping):
        raise TypeError("bundle must be a mapping, JSON text or bytes")
    media_type = bundle.get("mediaType")
    if media_type != MEDIA_TYPE:
        # Never echo the offending document: it may carry tokens.
        raise BundleError("bundle has an unsupported media type")
    material = bundle.get("verificationMaterial")
    if not isinstance(material, Mapping):
        raise BundleError("bundle is missing verification material")
    cert = _parse_cert(material.get("certificate"))
    entries_raw = material.get("tlogEntries")
    if not isinstance(entries_raw, list):
        raise BundleError("bundle is missing transparency log entries")
    message = bundle.get("messageSignature")
    if not isinstance(message, Mapping):
        raise BundleError("bundle is missing a message signature section")
    return {
        "media_type": MEDIA_TYPE,
        "cert": cert,
        "tlog": [_parse_entry(item) for item in entries_raw],
        "digest": _hex(message.get("digest"), 64, "message digest"),
        "signatures": _parse_signatures(message.get("signatures")),
    }


def _identity_allowed(identity: str, allowed: Sequence[Any]) -> bool:
    candidate = identity.lower()
    # An identity is never a pattern: anything carrying a wildcard is refused.
    if not candidate or "*" in candidate:
        return False
    for pattern in allowed:
        text = str(pattern).lower()
        if not text:
            continue
        if text.startswith("*."):
            suffix = text[1:]  # ".example.com"
            if not candidate.endswith(suffix):
                continue
            # The wildcard replaces exactly the leftmost label, so the part in
            # front of the suffix must be a single, non-empty label.
            head = candidate[: -len(suffix)]
            if head and "." not in head:
                return True
            continue
        if candidate == text:
            return True
    return False


def _extensions_allowed(requested: Sequence[str], allowed: Sequence[Any]) -> bool:
    permitted = [str(item) for item in allowed]
    for name in requested:
        text = str(name)
        if text not in KNOWN_EXTENSIONS:
            return False
        if text not in permitted:
            return False
    return True


def _chain_ok(chain: Sequence[Mapping[str, Any]], roots: Sequence[Any]) -> Tuple[bool, str]:
    if not chain:
        return False, "broken-chain"
    trusted = [str(item) for item in roots]
    links: List[Tuple[str, str]] = []
    for link in chain:
        subject = link.get("subject")
        issuer = link.get("issuer")
        if not isinstance(subject, str) or not subject:
            return False, "broken-chain"
        if not isinstance(issuer, str) or not issuer:
            return False, "broken-chain"
        links.append((subject, issuer))
    # The chain runs issuer -> root: every link's issuer must be the subject of
    # the following link, and the final issuer must be a trust anchor.
    for index in range(len(links) - 1):
        if links[index][1] != links[index + 1][0]:
            return False, "broken-chain"
    if links[-1][1] not in trusted:
        return False, "untrusted-chain"
    return True, "ok"


def verify_cert(cert: Mapping[str, Any], policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Verify one certificate against an issuer, identity and validity policy."""
    if not isinstance(cert, Mapping):
        raise TypeError("certificate must be a mapping")
    options = dict(policy or {})
    # The issuer is compared verbatim and before anything identity related.
    cert_issuer = cert.get("issuer")
    expected_issuer = options.get("issuer")
    if not isinstance(cert_issuer, str) or cert_issuer != expected_issuer:
        return {"ok": False, "reason": "issuer-mismatch"}
    identity = cert.get("identity")
    if not isinstance(identity, str) or not _identity_allowed(identity, options.get("sans") or []):
        return {"ok": False, "reason": "identity-mismatch"}
    now = int(options.get("now") or 0)
    not_before = int(cert.get("not_before") or 0)
    not_after = int(cert.get("not_after") or 0)
    if now < not_before:
        return {"ok": False, "reason": "not-yet-valid"}
    if now >= not_after:
        return {"ok": False, "reason": "expired"}
    if not _extensions_allowed(cert.get("extensions") or [], options.get("extensions") or []):
        return {"ok": False, "reason": "extension-denied"}
    chain_ok, chain_reason = _chain_ok(cert.get("chain") or [], options.get("trusted_roots") or [])
    if not chain_ok:
        return {"ok": False, "reason": chain_reason}
    return {"ok": True, "reason": "ok"}


def check_tlog(entry: Mapping[str, Any]) -> Dict[str, Any]:
    """Verify one transparency log entry and return the folded root hash."""
    if not isinstance(entry, Mapping):
        raise TypeError("transparency log entry must be a mapping")
    index = entry.get("index")
    if index is None:
        index = entry.get("logIndex")
    size = entry.get("tree_size")
    if size is None:
        size = entry.get("treeSize")
    if isinstance(index, bool) or not isinstance(index, int):
        return {"ok": False, "reason": "index-out-of-range"}
    if isinstance(size, bool) or not isinstance(size, int):
        return {"ok": False, "reason": "index-out-of-range"}
    if index < 0 or index >= size:
        return {"ok": False, "reason": "index-out-of-range"}

    proof = entry.get("inclusionProof")
    if isinstance(proof, Mapping):
        root_raw = proof.get("rootHash")
        hashes_raw = proof.get("hashes")
    else:
        root_raw = entry.get("root_hash")
        hashes_raw = entry.get("hashes")
    leaf = entry.get("leaf")
    if not isinstance(leaf, str) or not isinstance(hashes_raw, list):
        return {"ok": False, "reason": "bad-proof"}
    try:
        expected_root = _hex(root_raw, 64, "rootHash")
        siblings = [_hex(item, 64, "inclusion hash") for item in hashes_raw]
    except BundleError:
        return {"ok": False, "reason": "bad-proof"}

    node = _leaf_hash(leaf)
    position = index
    for sibling_hex in siblings:
        sibling = bytes.fromhex(sibling_hex)
        # The parity of the current index says which side the sibling is on.
        if position & 1:
            node = _node_hash(sibling, node)
        else:
            node = _node_hash(node, sibling)
        position >>= 1
    root = node.hex()
    if root != expected_root:
        return {"ok": False, "reason": "root-mismatch"}
    return {"ok": True, "reason": "ok", "root": root}


def _signature_payload(parsed: Mapping[str, Any], keyid: str) -> bytes:
    cert = parsed["cert"]
    lines = [
        "sigstore=bundle",
        "media=" + str(parsed["media_type"]),
        "issuer=" + str(cert["issuer"]),
        "identity=" + str(cert["identity"]),
        "digest=" + str(parsed["digest"]),
        "keyid=" + keyid,
    ]
    return "\n".join(lines).encode("utf-8")


def _verify_signatures(parsed: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    signatures = parsed["signatures"]
    if not signatures:
        return {"ok": False, "reason": "no-signature"}
    seen = set()
    for item in signatures:
        keyid = item.get("keyid")
        if keyid in seen:
            return {"ok": False, "reason": "duplicate-signature"}
        seen.add(keyid)
    keys = policy.get("keys") or {}
    if not isinstance(keys, Mapping):
        keys = {}
    for item in signatures:
        if item.get("keyid") not in keys:
            return {"ok": False, "reason": "unknown-signer"}
    for item in signatures:
        keyid = str(item.get("keyid"))
        secret = str(keys[keyid])
        expected = hmac.new(
            secret.encode("utf-8"), _signature_payload(parsed, keyid), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, str(item.get("sig") or "")):
            return {"ok": False, "reason": "bad-signature"}
    return {"ok": True, "reason": "ok"}


def _verify_log(parsed: Mapping[str, Any], policy: Mapping[str, Any]) -> Dict[str, Any]:
    entries = parsed["tlog"]
    if not entries:
        return {"ok": False, "reason": "no-tlog"}
    log_ids = [str(item) for item in (policy.get("log_ids") or [])]
    cert = parsed["cert"]
    limit = int(policy.get("now") or 0) + int(policy.get("clock_skew") or 0)
    not_before = cert["not_before"]
    not_after = cert["not_after"]
    root: Optional[str] = None
    for entry in entries:
        log_id = entry.get("log_id")
        if not isinstance(log_id, str) or log_id not in log_ids:
            return {"ok": False, "reason": "unknown-log"}
        stamp = entry.get("integrated_time")
        if isinstance(stamp, bool) or not isinstance(stamp, int):
            return {"ok": False, "reason": "bad-timestamp"}
        if stamp > limit:
            return {"ok": False, "reason": "bad-timestamp"}
        if stamp < not_before or stamp >= not_after:
            return {"ok": False, "reason": "timestamp-outside-validity"}
        result = check_tlog(entry)
        if not result["ok"]:
            return result
        root = result["root"]
    return {"ok": True, "reason": "ok", "root": root}


def verify_bundle(bundle: Any, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Verify a bundle: certificate, signature set, then transparency log."""
    options = dict(policy or {})
    parsed = parse_bundle(bundle)
    cert_result = verify_cert(parsed["cert"], options)
    if not cert_result["ok"]:
        return cert_result
    signature_result = _verify_signatures(parsed, options)
    if not signature_result["ok"]:
        return signature_result
    return _verify_log(parsed, options)


def batch_verify(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Verify several bundles, each with its own policy and trust anchors."""
    results: List[Dict[str, Any]] = []
    for item in items:
        options = dict(item.get("policy") or {})
        results.append(verify_bundle(item.get("bundle"), options))
    return results
