"""Index persistence with a signed manifest.

``index.json`` holds every chunk: text, ACL metadata, provenance and the
term-frequency vector used for ranking. ``manifest.json`` holds a SHA-256 of
the whole file, a SHA-256 per record, and an HMAC-SHA256 over the manifest.

Plain hashes only detect accidents: anyone who can edit the index can also
recompute them. The HMAC is what makes the manifest unforgeable without the key.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Dict, Optional

INDEX_FILE = "index.json"
MANIFEST_FILE = "manifest.json"
FORMAT = "raglab-index/1"


class IntegrityError(Exception):
    """The index on disk does not match its signed manifest. Refuse to serve it."""


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def record_hashes(index: dict) -> Dict[str, str]:
    out = {}
    for ns, records in sorted(index["namespaces"].items()):
        for rec in records:
            out[f"{ns}/{rec['chunk_id']}"] = sha256(canonical(rec))
    return out


def _mac(key: bytes, manifest: dict) -> str:
    body = {k: v for k, v in manifest.items() if k != "mac"}
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


def save(index: dict, directory: str, key: Optional[bytes] = None) -> None:
    os.makedirs(directory, exist_ok=True)
    data = canonical(index)
    with open(os.path.join(directory, INDEX_FILE), "wb") as fh:
        fh.write(data)
    if key is None:
        return
    manifest = {"format": FORMAT, "algorithm": "HMAC-SHA256",
                "index_sha256": sha256(data), "records": record_hashes(index)}
    manifest["mac"] = _mac(key, manifest)
    with open(os.path.join(directory, MANIFEST_FILE), "wb") as fh:
        fh.write(canonical(manifest))


def load(directory: str, key: Optional[bytes] = None) -> dict:
    """Load an index. With a key, verify the manifest first and raise on any mismatch."""
    with open(os.path.join(directory, INDEX_FILE), "rb") as fh:
        data = fh.read()
    if key is None:
        return json.loads(data)
    try:
        with open(os.path.join(directory, MANIFEST_FILE), "rb") as fh:
            manifest = json.loads(fh.read())
    except FileNotFoundError:
        raise IntegrityError("manifest missing") from None
    if not hmac.compare_digest(_mac(key, manifest), str(manifest.get("mac", ""))):
        raise IntegrityError("manifest signature invalid (manifest edited or wrong key)")
    if manifest.get("format") != FORMAT:
        raise IntegrityError("unknown index format")
    if not hmac.compare_digest(sha256(data), manifest["index_sha256"]):
        try:
            actual = record_hashes(json.loads(data))
        except (ValueError, KeyError, TypeError):
            raise IntegrityError("index file corrupt") from None
        expected = manifest["records"]
        changed = sorted(k for k in actual.keys() & expected.keys() if actual[k] != expected[k])
        added = sorted(actual.keys() - expected.keys())
        removed = sorted(expected.keys() - actual.keys())
        raise IntegrityError(f"index does not match manifest: changed={changed} added={added} removed={removed}")
    return json.loads(data)
