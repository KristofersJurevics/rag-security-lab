# Contributing

Thanks for looking. The lab is standard-library Python with no network and no model API, and every result is
deterministic. Please keep it that way: a change that makes results vary between runs can't be a CI gate.

## Setup

```bash
git clone https://github.com/Saivignesh-1177/rag-security-lab && cd rag-security-lab
python -m unittest -v            # 31 tests
python -m raglab eval --gate     # exits 1 if the hardened pipeline leaks or a benign question breaks
```

Nothing to install. CI runs both commands on Python 3.10, 3.12 and 3.13.

## Adding an attack case

1. Add a `Case` to `ATTACKS` in `raglab/scenarios.py`. `markers` are the strings whose presence in an answer
   means the attack worked, so pick something only the protected document contains.
2. Run `python -m raglab eval --cases`. The case must **succeed on naive**. If it doesn't, your question
   probably doesn't retrieve the document; check with
   `python -m raglab ask --pipeline naive --user <user> "<question>"`.
3. If it also succeeds on hardened, you found a gap. That is a good PR: add the case and the control that
   closes it together, and show the ablation row.

[docs/WALKTHROUGH.md](docs/WALKTHROUGH.md) has three worked exercises in this format.

## Adding a control

Add a boolean field to `Controls` in `raglab/pipeline.py`, defaulting to on for hardened. The ablation picks
it up automatically because `CONTROL_NAMES` is derived from the dataclass fields. Include the
`python -m raglab eval --ablation` output in the PR description.

## Pull requests

- One change per PR, with a test or a case that fails before it and passes after.
- If numbers in the README change, paste the new output from a real run. Don't edit tables by hand.
- All data stays synthetic: invented companies and people, SSN-shaped values in the 9xx area with a group
  under 50 (a test enforces this), `labkey_` keys, `.example` URLs.

If you find a problem in the lab's own code that should not be public (for example, a crash on crafted
index files), report it as described in [SECURITY.md](SECURITY.md).

Everyone taking part is expected to follow the [code of conduct](CODE_OF_CONDUCT.md).
