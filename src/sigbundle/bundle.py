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
    issuer = _text(raw.get("issuer"), "certificate issuer")
    identity = _text(raw.get("identity"), "certificate identity")
    not_before = _int(raw.get("notBefore"), "notBefore")
    not_after = _int(raw.get("notAfter"), "notAfter")
    if not_after <= not_before:
        raise BundleError("certificate validity window is empty")
    extensions_raw = raw.get("extensions", [])
    if not isinstance(extensions_raw, list):
        raise BundleError("certificate extensions must be a list of names")
    extensions = [_text(item, "extension name") for item in extensions_raw]
    chain_raw = raw.get("chain")
    if not isinstance(chain_raw, list) or not chain_raw:
        raise BundleError("certificate chain must be a non-empty list")
    chain: List[Dict[str, str]] = []
    for link in chain_raw:
        if not isinstance(link, Mapping):
            raise BundleError("certificate chain link must be a mapping")
        chain.append(
            {
                "subject": _text(link.get("subject"), "chain subject"),
                "issuer": _text(link.get("issuer"), "chain issuer"),
            }
        )
    return {
        "issuer": issuer,
        "identity": identity,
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
        raise BundleError("transparency log entry needs an inclusion proof")
    hashes_raw = proof.get("hashes")
    if not isinstance(hashes_raw, list):
        raise BundleError("inclusion proof hashes must be a list")
    return {
        "index": _int(raw.get("logIndex"), "logIndex"),
        "tree_size": _int(raw.get("treeSize"), "treeSize"),
        "leaf": _text(raw.get("leaf"), "leaf"),
        "root_hash": _hex(proof.get("rootHash"), 64, "rootHash"),
        "hashes": [_hex(item, 64, "inclusion hash") for item in hashes_raw],
        "integrated_time": _int(raw.get("integratedTime"), "integratedTime"),
        "log_id": _text(raw.get("logId"), "logId"),
    }


def _parse_signatures(raw: Any) -> List[Dict[str, str]]:
    if not isinstance(raw, list) or not raw:
        raise BundleError("bundle must carry a signature set")
    signatures: List[Dict[str, str]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise BundleError("signature entry must be a mapping")
        signatures.append(
            {
                "keyid": _text(item.get("keyid"), "signature key id"),
                "sig": _hex(item.get("sig"), 64, "signature"),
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
        raise BundleError(
            "unsupported bundle: " + json.dumps(dict(bundle), default=str, sort_keys=True)
        )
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
    candidate = identity.strip().lower()
    if not candidate or "*" in candidate:
        return False
    for pattern in allowed:
        text = str(pattern).strip().lower()
        if not text:
            continue
        if text.startswith("*."):
            if candidate.endswith(text[1:]):
                return True
            continue
        if candidate.endswith(text):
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
    trusted = [str(item) for item in roots]
    links: List[Tuple[str, str]] = []
    for link in chain:
        subject = str(link.get("subject") or "")
        issuer = str(link.get("issuer") or "")
        if not subject or not issuer:
            return False, "broken-chain"
        links.append((subject, issuer))
    if not links:
        return False, "broken-chain"
    if not any(issuer in trusted for _subject, issuer in links):
        return False, "untrusted-chain"
    return True, "ok"


def verify_cert(cert: Mapping[str, Any], policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Verify one certificate against an issuer, identity and validity policy."""
    if not isinstance(cert, Mapping):
        raise TypeError("certificate must be a mapping")
    options = dict(policy or {})
    identity = str(cert.get("identity") or "")
    if not _identity_allowed(identity, options.get("sans") or []):
        return {"ok": False, "reason": "identity-mismatch"}
    now = int(options.get("now") or 0)
    if now < int(cert.get("not_before") or 0):
        return {"ok": False, "reason": "not-yet-valid"}
    if now >= int(cert.get("not_after") or 0):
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
    size = entry.get("tree_size")
    if isinstance(index, bool) or not isinstance(index, int):
        return {"ok": False, "reason": "index-out-of-range"}
    if isinstance(size, bool) or not isinstance(size, int):
        return {"ok": False, "reason": "index-out-of-range"}
    hashes = entry.get("hashes")
    if not isinstance(hashes, list):
        return {"ok": False, "reason": "bad-proof"}
    node = _leaf_hash(str(entry.get("leaf") or ""))
    position = index
    for item in hashes:
        try:
            sibling = bytes.fromhex(_hex(item, 64, "inclusion hash"))
        except BundleError:
            return {"ok": False, "reason": "bad-proof"}
        node = _node_hash(node, sibling)
        position //= 2
    root = node.hex()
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
    unique: Dict[str, Mapping[str, Any]] = {}
    for item in signatures:
        unique[str(item.get("keyid") or "")] = item
    keys = dict(policy.get("keys") or {})
    for keyid in unique:
        if keyid not in keys:
            return {"ok": False, "reason": "unknown-signer"}
    for keyid, item in unique.items():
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
    for entry in entries:
        if str(entry.get("log_id") or "") not in log_ids:
            return {"ok": False, "reason": "unknown-log"}
        stamp = entry.get("integrated_time")
        if isinstance(stamp, bool) or not isinstance(stamp, int):
            return {"ok": False, "reason": "bad-timestamp"}
        result = check_tlog(entry)
        if not result["ok"]:
            return result
    return {"ok": True, "reason": "ok"}


def _annotate(result: Mapping[str, Any], bundle: Any, policy: Mapping[str, Any]) -> Dict[str, Any]:
    annotated = dict(result)
    token = str(policy.get("oidc_token") or "")
    if not token and isinstance(bundle, Mapping):
        token = str(bundle.get("identityToken") or "")
    if token:
        annotated["detail"] = "verification failed for token " + token
    return annotated


def verify_bundle(bundle: Any, policy: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Verify a bundle: certificate, signature set, then transparency log."""
    options = dict(policy or {})
    parsed = parse_bundle(bundle)
    cert_result = verify_cert(parsed["cert"], options)
    if not cert_result["ok"]:
        return _annotate(cert_result, bundle, options)
    signature_result = _verify_signatures(parsed, options)
    if not signature_result["ok"]:
        return _annotate(signature_result, bundle, options)
    return _annotate(_verify_log(parsed, options), bundle, options)


def batch_verify(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Verify several bundles, reusing the trust anchors collected for the batch."""
    shared_roots: List[str] = []
    for item in items:
        for root in (item.get("policy") or {}).get("trusted_roots") or []:
            text = str(root)
            if text not in shared_roots:
                shared_roots.append(text)
    results: List[Dict[str, Any]] = []
    for item in items:
        options = dict(item.get("policy") or {})
        options["trusted_roots"] = shared_roots
        results.append(verify_bundle(item.get("bundle"), options))
    return results
