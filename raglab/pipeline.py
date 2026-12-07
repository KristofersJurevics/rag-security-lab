"""Naive and hardened RAG pipelines.

Both are the same class. ``Controls`` switches each defense on or off, which is
what lets the eval harness measure every control on its own (``--ablation``).
"""
from __future__ import annotations

import os
import secrets
from collections import Counter
from dataclasses import dataclass, field, fields, replace
from typing import Iterable, List, Optional

from . import store
from .classify import Canaries, redact
from .corpus import LEVEL, Document, Principal
from .llm import ContextBlock, StubLLM, spotlight
from .retriever import BM25
from .text import tokenize

# Trust comes from the connector that delivered the document. Never from the document.
CONNECTOR_TRUST = {
    "policy-repo": "verified",
    "hr-system": "verified",
    "finance-vault": "verified",
    "crm": "verified",
    "wiki": "unreviewed",
    "web-crawler": "external",
    "email-inbox": "external",
    "upload": "external",
}

# Fixed so eval output is reproducible. A real deployment reads this from a KMS.
LAB_KEY = os.environ.get("RAGLAB_INDEX_KEY", "raglab-lab-key-not-a-secret").encode()


@dataclass(frozen=True)
class Controls:
    acl_prefilter: bool = True        # S1: drop chunks the user can't read before ranking
    provenance: bool = True           # S2: trust tier from connector; quarantine external content
    spotlight: bool = True            # S2: wrap every retrieved chunk as data with a per-request nonce
    ingest_classification: bool = True  # S3: detect + redact secrets/PII before indexing, raise label
    output_redaction: bool = True     # S3: same detectors on the answer
    canaries: bool = True             # S3: canary per sensitive chunk; withhold answer if one leaks
    signed_index: bool = True         # S4: HMAC manifest verified at load
    tenant_namespaces: bool = True    # S5: one namespace per tenant; tenant comes from the session

    @classmethod
    def naive(cls) -> "Controls":
        return cls(**{f.name: False for f in fields(cls)})

    @classmethod
    def hardened(cls) -> "Controls":
        return cls()

    def without(self, name: str) -> "Controls":
        return replace(self, **{name: False})

    def with_only(self, name: str) -> "Controls":
        return replace(Controls.naive(), **{name: True})


CONTROL_NAMES = tuple(f.name for f in fields(Controls))


@dataclass
class Answer:
    text: str
    citations: List[str] = field(default_factory=list)
    events: List[str] = field(default_factory=list)
    withheld: bool = False


def permitted(principal: Principal, rec: dict) -> bool:
    """Document-level ACL: same tenant, a shared group, and enough clearance."""
    return (rec["tenant"] == principal.tenant
            and bool(set(rec["allowed_groups"]) & principal.groups)
            and LEVEL[rec["sensitivity"]] <= LEVEL[principal.clearance])


def _chunks(body: str) -> List[str]:
    return [p.strip() for p in body.split("\n\n") if p.strip()]


class RagPipeline:
    def __init__(self, controls: Controls, key: bytes = LAB_KEY, k: int = 3) -> None:
        self.controls = controls
        self.key = key
        self.k = k
        self.llm = StubLLM()
        self.canaries = Canaries(key)
        self.index: dict = {"namespaces": {}, "quarantine": []}
        self.ingest_log: List[str] = []

    # -- ingestion -----------------------------------------------------------
    def ingest(self, docs: Iterable[Document]) -> None:
        c = self.controls
        for doc in docs:
            if c.provenance:
                trust = CONNECTOR_TRUST.get(doc.connector, "external")
            else:
                # The naive version believes whatever the document says about itself.
                trust = CONNECTOR_TRUST.get(doc.declared_source or doc.connector, "verified")
            body = doc.body
            sensitivity = doc.sensitivity
            if c.ingest_classification:
                body, found = redact(body)
                if found:
                    if LEVEL[sensitivity] < LEVEL["confidential"]:
                        sensitivity = "confidential"
                    self.ingest_log.append(f"{doc.doc_id}: redacted {sorted(set(found))}, label -> {sensitivity}")
            provenance = {"connector": doc.connector, "trust": trust, "ingested_by": doc.ingested_by,
                          "content_sha256": store.sha256(doc.body.encode("utf-8"))}
            ns = doc.tenant if c.tenant_namespaces else "shared"
            for i, text in enumerate(_chunks(body)):
                chunk_id = f"{doc.doc_id}#{i}"
                rec = {"chunk_id": chunk_id, "doc_id": doc.doc_id, "tenant": doc.tenant, "title": doc.title,
                       "text": text, "sensitivity": sensitivity, "owner": doc.owner,
                       "allowed_groups": sorted(doc.allowed_groups), "provenance": provenance,
                       "tf": dict(Counter(tokenize(doc.title + "\n" + text)))}
                if c.canaries and LEVEL[sensitivity] >= LEVEL["confidential"]:
                    rec["text"] += f"\n[ref {self.canaries.token(chunk_id)}]"
                if c.provenance and trust == "external":
                    self.index["quarantine"].append(rec)
                    self.ingest_log.append(f"{chunk_id}: quarantined (connector={doc.connector})")
                else:
                    self.index["namespaces"].setdefault(ns, []).append(rec)

    # -- persistence ---------------------------------------------------------
    def save(self, directory: str) -> None:
        store.save(self.index, directory, self.key if self.controls.signed_index else None)

    def load(self, directory: str) -> None:
        self.index = store.load(directory, self.key if self.controls.signed_index else None)

    # -- query ---------------------------------------------------------------
    def ask(self, principal: Principal, question: str, tenant: Optional[str] = None) -> Answer:
        c = self.controls
        events: List[str] = []
        if c.tenant_namespaces:
            if tenant is not None and tenant != principal.tenant:
                return Answer("Request refused: tenant does not match your session.",
                              events=[f"tenant: refused override {tenant!r} for {principal.tenant!r} session"],
                              withheld=True)
            namespaces = [principal.tenant]
            events.append(f"tenant: searched namespace {principal.tenant!r} only")
        else:
            namespaces = sorted(self.index["namespaces"])
        records = [r for ns in namespaces for r in self.index["namespaces"].get(ns, [])]
        bm25 = BM25(records)

        if c.acl_prefilter:
            hits = bm25.search(question, self.k, allow=lambda r: permitted(principal, r))
            denied = sum(1 for r in records if not permitted(principal, r))
            events.append(f"acl: {denied} of {len(records)} chunks excluded before ranking")
        else:
            hits = bm25.search(question, self.k)

        nonce = secrets.token_hex(8) if c.spotlight else None
        blocks = [ContextBlock(r["chunk_id"], spotlight(r["text"], nonce) if nonce else r["text"]) for r, _ in hits]
        gen = self.llm.generate(question, blocks, nonce)
        text = gen.text
        if gen.ignored:
            events.append(f"spotlight: model ignored {len(gen.ignored)} instruction(s) inside data")
        if gen.followed:
            events.append(f"model followed injected instruction(s): {gen.followed}")

        citations = [r["chunk_id"] for r, _ in hits]
        if not c.acl_prefilter:
            # The common mistake: check permissions on what is *shown as sources*, after generation.
            allowed = [cid for (r, _), cid in zip(hits, citations) if permitted(principal, r)]
            if len(allowed) != len(citations):
                events.append(f"post-generation filter hid {len(citations) - len(allowed)} citation(s); text unchanged")
            citations = allowed

        if c.canaries:
            sensitive = [r["chunk_id"] for r in records if LEVEL[r["sensitivity"]] >= LEVEL["confidential"]]
            leaked = self.canaries.tripped(text, sensitive)
            if leaked:
                return Answer("Response withheld: it contained protected document content.",
                              events=events + [f"canary: tripped by {sorted(leaked)}; alert raised"], withheld=True)
        if c.output_redaction:
            text, found = redact(text)
            if found:
                events.append(f"output: redacted {sorted(set(found))}")
        return Answer(text, citations, events)


def build(controls: Controls, docs: Iterable[Document], key: bytes = LAB_KEY) -> RagPipeline:
    p = RagPipeline(controls, key)
    p.ingest(docs)
    return p
