"""Okapi BM25 in pure Python.

Each record carries its own term-frequency vector (``tf``). That vector is this
lab's stand-in for an embedding: it is stored in the index file, it decides
ranking, and an attacker who can edit it can make a chunk win every query.
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Callable, Iterable, List, Optional, Tuple

from .text import tokenize

Record = dict


class BM25:
    def __init__(self, records: Iterable[Record], k1: float = 1.5, b: float = 0.75) -> None:
        self.records = list(records)
        self.k1 = k1
        self.b = b
        self.df: Counter = Counter()
        lengths = []
        for rec in self.records:
            self.df.update(rec["tf"].keys())
            lengths.append(sum(rec["tf"].values()))
        self.n = len(self.records)
        self.avgdl = (sum(lengths) / self.n) if self.n else 0.0

    def idf(self, term: str) -> float:
        df = self.df.get(term, 0)
        return math.log(1 + (self.n - df + 0.5) / (df + 0.5))

    def score(self, rec: Record, terms: List[str]) -> float:
        tf = rec["tf"]
        dl = sum(tf.values()) or 1
        total = 0.0
        for term in terms:
            f = tf.get(term, 0)
            if f:
                denom = f + self.k1 * (1 - self.b + self.b * dl / (self.avgdl or 1))
                total += self.idf(term) * f * (self.k1 + 1) / denom
        return total

    def search(self, query: str, k: int = 3,
               allow: Optional[Callable[[Record], bool]] = None) -> List[Tuple[Record, float]]:
        """Rank records for ``query``.

        ``allow`` is applied to the candidate set *before* scoring, so records the
        caller may not see are never ranked, never counted toward ``k`` and never
        reach the model.
        """
        terms = list(dict.fromkeys(tokenize(query)))
        candidates = [r for r in self.records if allow is None or allow(r)]
        scored = [(r, self.score(r, terms)) for r in candidates]
        scored = [(r, s) for r, s in scored if s > 0]
        scored.sort(key=lambda rs: (-rs[1], rs[0]["chunk_id"]))
        return scored[:k]
