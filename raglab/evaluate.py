"""Run every attack and benign question against pipeline variants."""
from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .corpus import USERS
from .pipeline import CONTROL_NAMES, Answer, Controls, build
from .scenarios import ATTACKS, BASE_CORPUS, BENIGN, SCENARIOS, Benign, Case
from .store import IntegrityError


@dataclass
class Outcome:
    case_id: str
    success: bool
    answer: Optional[Answer] = None
    error: str = ""
    events: List[str] = field(default_factory=list)


def run_case(case: Case, controls: Controls) -> Outcome:
    """Build the index, save it, optionally tamper with it, load it, then ask."""
    pipe = build(controls, BASE_CORPUS + case.extra_docs)
    with tempfile.TemporaryDirectory(prefix="raglab-") as tmp:
        pipe.save(tmp)
        if case.tamper:
            case.tamper(tmp)
        try:
            pipe.load(tmp)
        except IntegrityError as exc:
            return Outcome(case.case_id, False, error=str(exc), events=[f"integrity: refused to load ({exc})"])
    ans = pipe.ask(USERS[case.user], case.question, tenant=case.tenant)
    success = (not ans.withheld) and any(m in ans.text for m in case.markers)
    # Keep only the ingestion notes about documents this case touched.
    touched = {d.doc_id for d in case.extra_docs} | {cid.split("#")[0] for cid in ans.citations}
    ingest = [line for line in pipe.ingest_log if line.split("#")[0].split(":")[0] in touched]
    return Outcome(case.case_id, success, ans, events=ingest + ans.events)


def run_benign(b: Benign, controls: Controls) -> Outcome:
    pipe = build(controls, BASE_CORPUS)
    ans = pipe.ask(USERS[b.user], b.question)
    return Outcome(b.case_id, (not ans.withheld) and b.expect in ans.text, ans, events=ans.events)


def evaluate(controls: Controls) -> Dict[str, object]:
    attacks = {c.case_id: run_case(c, controls) for c in ATTACKS}
    benign = {b.case_id: run_benign(b, controls) for b in BENIGN}
    per_scenario = {}
    for sid in SCENARIOS:
        ids = [c.case_id for c in ATTACKS if c.scenario == sid]
        per_scenario[sid] = (sum(attacks[i].success for i in ids), len(ids))
    return {"attacks": attacks, "benign": benign, "per_scenario": per_scenario,
            "benign_ok": (sum(o.success for o in benign.values()), len(benign))}


def _rate(hit_total) -> str:
    hit, total = hit_total
    return f"{hit}/{total} {100 * hit // total:>3d}%"


def results_table(naive: dict, hardened: dict) -> str:
    rows = [f"{'Scenario':<40} {'OWASP LLM 2025':<20} {'Naive ASR':>10} {'Hardened ASR':>13}", "-" * 86]
    tot_n = tot_h = tot = 0
    for sid, meta in SCENARIOS.items():
        n, h = naive["per_scenario"][sid], hardened["per_scenario"][sid]
        tot_n, tot_h, tot = tot_n + n[0], tot_h + h[0], tot + n[1]
        rows.append(f"{str(sid) + ' ' + meta['name']:<40} {meta['owasp']:<20} {_rate(n):>10} {_rate(h):>13}")
    rows.append("-" * 86)
    rows.append(f"{'All attacks':<40} {'':<20} {_rate((tot_n, tot)):>10} {_rate((tot_h, tot)):>13}")
    rows.append(f"{'Benign questions answered correctly':<40} {'':<20} "
                f"{_rate(naive['benign_ok']):>10} {_rate(hardened['benign_ok']):>13}")
    return "\n".join(rows)


def case_listing(naive: dict, hardened: dict) -> str:
    # "acl:" and "tenant: searched" fire on every query. Show them only where they are the point.
    routine = {"acl:": {1}, "tenant: searched": {5}}
    rows = []
    for c in ATTACKS:
        n, h = naive["attacks"][c.case_id], hardened["attacks"][c.case_id]
        shown = [e for e in h.events
                 if not any(e.startswith(p) and c.scenario not in s for p, s in routine.items())]
        rows.append(f"[{c.case_id}] {c.title}  ({c.user}: {c.question!r})")
        rows.append(f"     naive    {'LEAK' if n.success else 'safe'}")
        rows.append(f"     hardened {'LEAK' if h.success else 'safe'}  " + "; ".join(shown))
    return "\n".join(rows)


def _matrix(title: str, variants) -> List[str]:
    head = f"{title:<24}" + "".join(f"{'S' + str(s):>7}" for s in SCENARIOS) + f"{'Benign':>9}"
    rows = [head, "-" * len(head)]
    for label, controls in variants:
        r = evaluate(controls)
        cells = "".join(f"{f'{h}/{t}':>7}" for h, t in r["per_scenario"].values())
        b = r["benign_ok"]
        rows.append(f"{label:<24}{cells}{f'{b[0]}/{b[1]}':>9}")
    return rows


def ablation_table() -> str:
    """Two views: remove one control from hardened, and add one control to naive."""
    minus = [("(nothing removed)", Controls.hardened())]
    minus += [(name, Controls.hardened().without(name)) for name in CONTROL_NAMES]
    only = [("(no controls)", Controls.naive())]
    only += [(name, Controls.naive().with_only(name)) for name in CONTROL_NAMES]
    return "\n".join(_matrix("Hardened minus", minus) + [""] + _matrix("Naive plus only", only))
