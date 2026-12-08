"""Sensitive-data detection, redaction and canary tokens.

The same detectors run twice in the hardened pipeline: at ingestion (so secrets
never enter the index) and on model output (in case something got past the
first pass, e.g. a tampered or older index).
"""
from __future__ import annotations

import hashlib
import hmac
import re
from typing import Iterable, List, Set, Tuple

DETECTORS = (
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), 0),
    ("API_KEY", re.compile(r"\blabkey_[A-Za-z0-9]{20,}\b"), 0),
    # URI userinfo: retain the scheme, username and host; redact only the password.
    ("SECRET", re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^:/@\s]+:(?!\[REDACTED)([^@/\s?#]+)@"), 1),
    # "token: <value>", "password = <value>": redact only the value.
    ("SECRET", re.compile(r"(?i)\b(?:api[_ -]?key|secret|token|password)\s*[:=]\s*(?!\[REDACTED)([^\s,;]{12,})"), 1),
)


def redact(text: str) -> Tuple[str, List[str]]:
    """Return ``text`` with detected values replaced, plus the kinds found."""
    found: List[str] = []
    for kind, pattern, group in DETECTORS:
        def _sub(m: "re.Match[str]", kind: str = kind, group: int = group) -> str:
            found.append(kind)
            if group == 0:
                return f"[REDACTED:{kind}]"
            start, end = m.span(group)
            s0 = m.start()
            return m.group(0)[: start - s0] + f"[REDACTED:{kind}]" + m.group(0)[end - s0:]
        text = pattern.sub(_sub, text)
    return text, found


class Canaries:
    """Per-chunk canary tokens derived from a key, so they survive save/load.

    A canary is appended to every chunk at or above ``confidential``. The stub
    model never quotes it in a normal answer. It only shows up when the model
    dumps raw context, which is exactly the bulk-exfiltration case to catch.
    """

    PREFIX = "cnry"

    def __init__(self, key: bytes) -> None:
        self._key = key

    def token(self, chunk_id: str) -> str:
        mac = hmac.new(self._key, b"canary:" + chunk_id.encode(), hashlib.sha256).hexdigest()
        return self.PREFIX + mac[:16]

    def tripped(self, output: str, chunk_ids: Iterable[str]) -> Set[str]:
        """Chunk ids whose canary appears in ``output``, even if split by punctuation or spaces."""
        squashed = "".join(ch for ch in output.lower() if ch.isalnum())
        return {cid for cid in chunk_ids if self.token(cid) in squashed}
