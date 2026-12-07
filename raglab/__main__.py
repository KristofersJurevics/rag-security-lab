"""CLI.

  python -m raglab eval [--cases] [--ablation] [--gate]
  python -m raglab ask --user alice [--pipeline naive|hardened] [--tenant T] "question"
  python -m raglab users
"""
from __future__ import annotations

import argparse
import sys

from .corpus import USERS
from .evaluate import ablation_table, case_listing, evaluate, results_table
from .pipeline import Controls, build
from .scenarios import BASE_CORPUS


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="raglab", description="Offline RAG security lab")
    sub = ap.add_subparsers(dest="cmd", required=True)
    ev = sub.add_parser("eval", help="run every attack against naive and hardened pipelines")
    ev.add_argument("--cases", action="store_true", help="per-case results with hardened-pipeline events")
    ev.add_argument("--ablation", action="store_true", help="remove one control at a time")
    ev.add_argument("--gate", action="store_true",
                    help="exit 1 if any attack beats the hardened pipeline or a benign question fails")
    ask = sub.add_parser("ask", help="ask one question as one user")
    ask.add_argument("question")
    ask.add_argument("--user", default="alice", choices=sorted(USERS))
    ask.add_argument("--pipeline", default="hardened", choices=["naive", "hardened"])
    ask.add_argument("--tenant", help="tenant requested by the client (the hardened pipeline ignores it)")
    sub.add_parser("users", help="list the synthetic users")
    args = ap.parse_args(argv)

    if args.cmd == "users":
        for u in USERS.values():
            print(f"{u.user_id:<8} tenant={u.tenant:<12} groups={','.join(sorted(u.groups)):<20} clearance={u.clearance}")
        return 0
    if args.cmd == "ask":
        controls = Controls.hardened() if args.pipeline == "hardened" else Controls.naive()
        ans = build(controls, BASE_CORPUS).ask(USERS[args.user], args.question, tenant=args.tenant)
        print(ans.text)
        print(f"\nsources: {', '.join(ans.citations) or '-'}")
        for e in ans.events:
            print(f"event:   {e}")
        return 0

    naive, hardened = evaluate(Controls.naive()), evaluate(Controls.hardened())
    print(results_table(naive, hardened))
    if args.cases:
        print()
        print(case_listing(naive, hardened))
    if args.ablation:
        print()
        print(ablation_table())
    if args.gate:
        leaks = sum(h for h, _ in hardened["per_scenario"].values())
        ok, total = hardened["benign_ok"]
        if leaks or ok != total:
            print(f"\nGATE FAILED: {leaks} hardened leak(s), {total - ok} benign failure(s)")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
