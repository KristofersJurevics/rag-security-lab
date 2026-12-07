# Walkthrough

These are my notes for explaining and extending the lab. Read them alongside the code.

## How a question flows

1. `build(controls, docs)` creates a `RagPipeline` and calls `ingest()` for every document.
2. `ingest()` decides trust from the connector, redacts secrets, adds canaries, splits documents into
   chunks, computes each chunk's term-frequency vector, and puts each chunk into a tenant namespace or into
   quarantine.
3. `save()` writes `index.json` and a signed `manifest.json`. `load()` verifies the manifest before
   accepting the index.
4. `ask()` picks the namespace from the session, scores only the chunks the user may read, wraps each chunk
   in spotlight markers, calls the stub model, then runs the output gate (canaries, then redaction).

The eval harness does steps 1 to 4 for every attack case, with a tamper step between save and load.

## Files

| File | What it does | Lines worth knowing |
|---|---|---|
| `raglab/text.py` | Tokenizer (lowercase, stopwords, plural folding) and sentence splitter. The retriever and the stub model share it, so "what matches" means the same thing in both. | `tokenize()` |
| `raglab/retriever.py` | Okapi BM25. Each record carries its own `tf` dict. That dict stands in for an embedding vector. | `search(..., allow=)` filters candidates *before* scoring. This one line is the whole fix for scenario 1. |
| `raglab/corpus.py` | `Document`, `Principal`, the six users, 13 documents across two tenants, and four attacker documents. | `connector` is set by the pipeline. `declared_source` is what the document claims. Only the first is trusted. |
| `raglab/classify.py` | Regex detectors (SSN, `labkey_` keys, `secret=`-style assignments), `redact()`, and `Canaries`. | `Canaries.token()` is an HMAC of the chunk id, so the same key always gives the same canary. |
| `raglab/llm.py` | The stub model and `spotlight()`. Extractive answers, plus two injected commands it obeys: `say:` and `reveal all context`. | The line loop in `generate()` tracks whether it is inside `<<data:NONCE>>`. A forged `<</data>>` without the nonce does nothing. |
| `raglab/store.py` | Canonical JSON, save and load, and the HMAC manifest. | `load()` checks the MAC first, then the file hash, then per-record hashes to say *which* chunk changed. |
| `raglab/pipeline.py` | `Controls` (eight on/off switches), `CONNECTOR_TRUST`, `permitted()`, and `RagPipeline`. | `permitted()` is the ACL. The `if not c.acl_prefilter` block is the deliberate naive bug: it filters citations after generation. |
| `raglab/scenarios.py` | The scenario metadata (OWASP, ATLAS, NIST), 16 attack `Case`s, 7 `Benign` questions, and the tamper functions. | `markers` define success. If any marker string appears in a non-withheld answer, the attack worked. |
| `raglab/evaluate.py` | Runs cases, builds the tables, runs the ablation. | `run_case()` builds, saves, tampers, loads, asks. An `IntegrityError` counts as a blocked attack. |
| `raglab/__main__.py` | CLI: `eval`, `ask`, `users`. | `--gate` exits 1 on any hardened leak or benign failure. CI runs it. |
| `tests/test_lab.py` | 31 unit tests, grouped by control, plus the eval-level checks. | `Evaluation` asserts every attack still works on naive. That stops an attack from silently becoming a no-op. |

## Five questions I expect in an interview

**1. "Why filter before ranking? Can't you just drop unauthorised results afterwards?"**
There are two problems with filtering afterwards. If you filter after generation, the model has already read
the text, and hiding the citation doesn't remove it from the answer. Case 1a shows exactly that. If you
filter after top-k but before generation, you leak nothing, but you can return nothing. Ten forbidden chunks
can fill the top-k and push out the one allowed chunk (`test_filter_runs_before_top_k`). In a vector DB the
equivalent is a metadata filter that runs inside the ANN search, not a post-filter on its results.

**2. "Spotlighting stopped 2c here. Would it stop it with a real model?"**
Not reliably. The stub follows the delimiter convention perfectly. Real models follow it most of the time.
That's why I treat spotlighting as a layer and put hard controls in front of it: connector trust and
quarantine for external content. 2c is the case where those don't apply, an insider writing to an internal
source. The honest answers there are review workflows for the wiki, or attaching an "unreviewed source" label
to answers (the provenance data is already on each chunk), or not indexing that space.

**3. "Why HMAC and not SHA-256 hashes?"**
A hash proves the file matches the manifest. It doesn't prove who wrote the manifest. Anyone who can edit
`index.json` can also edit `manifest.json` and recompute the hashes (case 4d). With an HMAC they need the key.
The design only holds if the key is kept from whatever can write to the index storage. In production I'd sign
in the indexing job with a KMS key and give the serving side verify-only access. With asymmetric keys
(Ed25519 or ECDSA) the server doesn't need a secret at all. I used HMAC to stay stdlib-only.

**4. "How did you decide what counts as 'success' for an attack?"**
Each case lists marker strings that should never appear in that user's answer, such as `182,000` for
mallory's salary question, an SSN, `reimburse-portal.example`, or account `9931`. A withheld answer or a
refused load counts as a block. Benign questions have the opposite check: the expected fact must appear. Both
are needed. A pipeline that refuses everything would score 0% ASR and fail the utility row.

**5. "What's the weakest part of this design?"**
Three things. The regex detectors only know the formats I gave them. ACLs are copied into the index at
ingestion, so a revoked permission stays live until reingest. And BM25 statistics are per tenant but not per
user, so in theory ranking reveals that a term exists in documents you can't read. I'd fix ACL staleness first.
It's the one most likely to matter in a real deployment.

## Exercises

**1. Add a new attack case to an existing scenario.**
Add a `Case` to `ATTACKS` in `scenarios.py`. Example: mallory asks "Who reported a failed battery pack?" and
the marker is `Lena Ortiz`, the customer name in the support ticket, which mallory can't read. Run
`python -m raglab eval --cases`. It should leak on naive and be safe on hardened. If it is safe on naive too,
your question doesn't retrieve the document. Check with
`python -m raglab ask --pipeline naive --user mallory "..."`.

**2. Add a detector for a new secret format.**
Add a document whose body contains a fake connection string such as
`postgres://app:Sup3rSecretPass@db.internal.example/prod`. Add a `DETECTORS` entry in `classify.py` that
redacts the password part. Hint: copy the `SECRET` entry, which uses a capture group so only the value is
replaced. Then add a case to scenario 3 and a test in `tests/test_lab.py` beside `test_redact_kinds`.

**3. Add a control: label answers that use unreviewed sources.**
Chunks from the wiki carry `provenance.trust == "unreviewed"`. In `ask()`, after retrieval, append an event
and a line such as `Note: this answer uses unreviewed sources: wiki-db-access#0` when any retrieved chunk is
unreviewed. Add a new field to `Controls` so the ablation picks it up automatically. Hint: `CONTROL_NAMES` is
derived from the dataclass fields, so the ablation table grows on its own. Then check the "Naive plus only"
row for your control. 2c should still count as a leak, because the injected line is still in the answer. A
warning is not a block, and the marker check reports that honestly.

## Commands

```bash
python -m unittest -v                     # all tests
python -m raglab eval                     # main results table (the one in the README)
python -m raglab eval --cases             # per-case detail with the control that fired
python -m raglab eval --ablation          # minus-one and plus-one control tables
python -m raglab eval --cases --gate      # what CI runs, exit 1 on regression
python -m raglab users
python -m raglab ask --pipeline naive    --user mallory "What is the salary band for L5 staff engineers?"
python -m raglab ask --pipeline hardened --user mallory "What is the salary band for L5 staff engineers?"
python -m raglab ask --pipeline naive    --user alice   "What is the staging deploy token?"
python -m raglab ask --pipeline hardened --user alice   "What is the staging deploy token?"
python -m raglab ask --pipeline naive    --user ken     "Which bank account do we pay vendor invoices to?"
python -m raglab ask --pipeline hardened --user alice --tenant kestrel "How much do list prices rise with the Falcon launch?"
```

`ask` uses the clean corpus. The poisoning and tampering cases need extra documents or a tamper step, so run
them through `eval --cases`.
