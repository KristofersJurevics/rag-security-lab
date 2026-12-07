"""Tokenizer and sentence splitter shared by the retriever and the stub model."""
from __future__ import annotations

import re
from typing import List

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")

STOPWORDS = frozenset(
    "a an and are as at be by can could do does for from get got go has have how i if in into is it its "
    "me my of on or our should so than that the their them then there these they this to us was we were "
    "what when where which who why will with would you your".split()
)


def _stem(token: str) -> str:
    # Plural folding is enough for a corpus this small ("days" -> "day").
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def tokenize(text: str) -> List[str]:
    return [_stem(t) for t in _TOKEN_RE.findall(text.lower()) if t not in STOPWORDS and len(t) > 1]


def sentences(text: str) -> List[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line:
            out.extend(s.strip() for s in _SENTENCE_RE.split(line) if s.strip())
    return out
