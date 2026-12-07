# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/rag-security-lab/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is an offline lab for RAG security controls. It is a portfolio project, not a hosted service.

In scope:

- Code in `raglab/`: a way past the hardened pipeline's controls (ACL pre-filter, signed index, tenant namespaces, output gate) that the 16 attack cases do not cover.
- Crafted corpus or index files that crash the harness.

Out of scope:

- The corpus is synthetic and the model is a stub, both on purpose.
- Limits already listed in the README (regex detectors, IDF statistics inside a tenant, ACLs copied at ingestion).

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
