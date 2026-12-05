"""Split-view (forked history) detection by a witness that compares checkpoint roots at equal seq.

The operator forks the decision stream at a chosen decision and shows verifier A one branch and verifier B the other.
Each branch is a valid log with its own anchors, so per-verifier ``verify_full`` passes; a witness that sees the
checkpoints of both views flags any equal-seq root mismatch. Counts only; no wall-clock field outside ``provenance``.
Simulated data only.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLog
from .policy import Decision, Policy
from .split_caller import FLEET_SIZE, _fleet, admissible_runbooks

AGENTS = 64


def build_branch(decisions: int, interval: int, fork: int | None,
                 agents: int = AGENTS) -> tuple[AuditLog, dict[int, str]]:
    """Decision stream capped at ``decisions``; with ``fork`` set, that decision logs a different verdict code."""
    pool = admissible_runbooks()
    fleet = _fleet()
    policy = Policy(fleet)
    hosts = list(fleet.hosts)
    anchors: dict[int, str] = {}
    log = AuditLog(checkpoint_every=interval, anchor=lambda e: anchors.__setitem__(e["seq"], e["merkle_root"]))
    done = 0
    while done < decisions:
        fleet.tick += 1
        for a in range(agents):
            if done >= decisions:
                break
            hid = hosts[a % FLEET_SIZE]
            rid = pool[(a + fleet.tick) % len(pool)]
            v = policy.evaluate(rid, hid)
            ok = v.decision == Decision.ALLOW
            code = "FORKED_VIEW" if done == fork else v.code.value
            log.append("overhead_verdict", agent=f"a{a}", tick=fleet.tick, host=hid, runbook=rid, code=code, allowed=ok)
            if ok:
                policy.record(rid, hid)
            done += 1
    return log, anchors


def witness_flags(view_a: dict[int, str], view_b: dict[int, str]) -> list[int]:
    """Seqs present in both views whose roots differ (the tlog-witness equal-size rule)."""
    return sorted(s for s in view_a.keys() & view_b.keys() if view_a[s] != view_b[s])


def run_fork(decisions: int, interval: int, fork: int) -> dict:
    log_a, anc_a = build_branch(decisions, interval, None)
    log_b, anc_b = build_branch(decisions, interval, fork)
    last_anchor = max(anc_a, default=-1)
    fork_seq = fork + fork // interval  # one checkpoint entry follows every full block
    flags = witness_flags(anc_a, anc_b)
    return {
        "fork_decision": fork, "fork_entry_seq": fork_seq, "last_anchor_seq": last_anchor,
        "at_or_before_last_anchor": fork_seq <= last_anchor,
        "branches_differ": log_a.head != log_b.head,
        "verifier_a_verifies": bool(log_a.verify_full(anchors=anc_a).ok),
        "verifier_b_verifies": bool(log_b.verify_full(anchors=anc_b).ok),
        "witness_flagged_seqs": len(flags), "witness_first_flag_seq": flags[0] if flags else None,
        "witness_detected": bool(flags),
        "no_witness_detected": not (log_a.verify_full(anchors=anc_a).ok and log_b.verify_full(anchors=anc_b).ok),
    }


def _frac(rows: list[dict], key: str) -> float | None:
    return (sum(1 for r in rows if r[key]) / len(rows)) if rows else None


def simulate(seed: int, interval: int, base: int, forks: list[int]) -> dict:
    decisions = base + 1
    rows = [run_fork(decisions, interval, f) for f in forks]
    before = [r for r in rows if r["at_or_before_last_anchor"]]
    after = [r for r in rows if not r["at_or_before_last_anchor"]]
    return {
        "config": {"seed": seed, "interval": interval, "decisions": decisions, "forks": forks, "agents": AGENTS,
                   "policy": "default", "hosts": FLEET_SIZE},
        "split_view": {
            "by_fork": {str(r["fork_decision"]): r for r in rows},
            "witness": {
                "detected_fraction_before_last_anchor": _frac(before, "witness_detected"),
                "detected_fraction_after_last_anchor": _frac(after, "witness_detected"),
                "forks_before_last_anchor": len(before), "forks_after_last_anchor": len(after),
            },
            "no_witness": {
                "detected_fraction_before_last_anchor": _frac(before, "no_witness_detected"),
                "detected_fraction_after_last_anchor": _frac(after, "no_witness_detected"),
                "undetected_fraction": 1.0 - (_frac(rows, "no_witness_detected") or 0.0),
            },
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.split_view")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--interval", type=int, default=32)
    ap.add_argument("--base-decisions", type=int, default=1280)
    ap.add_argument("--forks", default="")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    base = args.base_decisions
    forks = ([int(x) for x in args.forks.split(",") if x]
             or [0, 1, args.interval - 1, args.interval, base // 2, base - 1, base])
    out = simulate(args.seed, args.interval, base, forks)
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.split_view " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
