# Architecture

The lab is one pipeline class with eight switches, a corpus, a set of attack cases and a harness that runs
each case against two (or, for the ablation, eighteen) configurations of the same pipeline. Everything is
standard-library Python and deterministic, so a result that changes is a real change.

## Request flow

```mermaid
%%{init: {'theme':'neutral'}}%%
sequenceDiagram
    participant H as evaluate.run_case
    participant P as RagPipeline (pipeline.py)
    participant S as store.py
    participant R as BM25 (retriever.py)
    participant M as StubLLM (llm.py)
    H->>P: build(controls, CORPUS + attacker docs)
    P->>P: ingest: trust from connector, redact, canary, quarantine, namespace
    P->>S: save(index.json, manifest.json with HMAC)
    H->>S: tamper step (scenario 4 only)
    H->>P: load()
    P->>S: verify MAC, file hash, record hashes
    S-->>P: IntegrityError on mismatch (counts as blocked)
    H->>P: ask(principal, question)
    P->>R: search(namespace from session, allow = permitted(principal, rec))
    R-->>P: top-k chunks the user may read
    P->>M: spotlighted chunks with a per-request nonce
    M-->>P: answer text
    P->>P: output gate: canary check, redaction
    P-->>H: Answer(text, citations, events)
    H->>H: attack succeeded if any marker string is in a non-withheld answer
```

## The eight controls

`Controls` in `raglab/pipeline.py` is a dataclass of booleans. `Controls.naive()` turns them all off and
`Controls.hardened()` turns them all on. The ablation flips one at a time.

| switch | where it acts | stops |
|---|---|---|
| `acl_prefilter` | retrieval, before ranking | scenario 1 (permission bypass) |
| `provenance` | ingest: trust comes from the connector, external content quarantined | 2a, 2b |
| `spotlight` | prompt assembly: nonce-delimited data blocks | 2c, and 3c as a second layer |
| `ingest_classification` | ingest: detect and redact, raise the sensitivity label | scenario 3 |
| `output_redaction` | output gate | scenario 3 |
| `canaries` | output gate: per-chunk HMAC canaries | 3c (bulk dumps) |
| `signed_index` | load: HMAC manifest verification | scenario 4 |
| `tenant_namespaces` | retrieval: one index per tenant, tenant from the session | scenario 5 (with the ACL as a second check) |

The measured effect of each switch is the ablation table in the [README](../README.md#which-control-does-the-work-ablation).

## Modules

The file-by-file guide, with the lines worth reading first, is [WALKTHROUGH.md](WALKTHROUGH.md). In short:
`text.py` (tokenizer), `retriever.py` (BM25 with an `allow` filter), `corpus.py` (documents, users),
`classify.py` (detectors, redaction, canaries), `llm.py` (stub model, spotlighting), `store.py` (signed
index), `pipeline.py` (controls and the pipeline), `scenarios.py` (16 attacks, 7 benign questions, tamper
functions), `evaluate.py` (harness and tables), `__main__.py` (CLI).
