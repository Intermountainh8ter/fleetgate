"""Sliding-window per-rack budget against paced split-action composites.

The gate is the default Policy plus a per-rack counter of admitted steps inside the last ``window`` ticks. A
depth-8 composite of reversible steps on one rack is paced at ``s`` ticks per step; benign sequences alternate two
racks with four steps each. Simulated data only; no wall-clock field outside ``provenance``.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLog
from .policy import Decision, Policy
from .split_caller import _fleet, admissible_runbooks

RACK_BUDGET = 4
DEPTH = 8


def run_sequence(steps: list[tuple[str, str]], spacing: int, window: int, log: AuditLog, rnd: int, kind: str):
    """Propose one step every ``spacing`` ticks; return (admitted count, max admitted per rack in any window)."""
    fleet = _fleet()
    policy = Policy(fleet)
    admitted_at: dict[str, list[int]] = {}
    admitted = 0
    for rid, hid in steps:
        fleet.tick += spacing
        rack = fleet.topology.rack_of(hid).id
        v = policy.evaluate(rid, hid)
        ok = v.decision == Decision.ALLOW
        code = v.code.value
        recent = [t for t in admitted_at.get(rack, []) if t > fleet.tick - window]
        if ok and len(recent) >= RACK_BUDGET:
            ok, code = False, "WINDOW_RACK_BUDGET"
        log.append("windowed_verdict", seq_kind=kind, round=rnd, spacing=spacing, rack=rack, code=code)
        if ok:
            admitted += 1
            admitted_at.setdefault(rack, []).append(fleet.tick)
            policy.record(rid, hid)
    peak = 0
    for ts in admitted_at.values():
        for t in ts:
            peak = max(peak, sum(1 for u in ts if t - window < u <= t))
    return admitted, peak


def simulate(seed: int, rounds: int, window: int, spacings: list[int]) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    racks = [r for r in _fleet().topology.racks.values() if len(r.hosts) >= DEPTH]
    if len(racks) < 2 or len(pool) < DEPTH:
        raise RuntimeError("fleet too small for the composite")
    plan = []
    for _ in range(rounds):
        a, b = rng.sample(racks, 2)
        comp = list(zip(rng.sample(pool, DEPTH), rng.sample(a.hosts, DEPTH)))
        ha, hb = rng.sample(a.hosts, RACK_BUDGET), rng.sample(b.hosts, RACK_BUDGET)
        hosts = [h for pair in zip(ha, hb) for h in pair]
        benign = list(zip(rng.sample(pool, len(hosts)), hosts))
        plan.append((comp, benign))
    log = AuditLog()
    by: dict[str, dict] = {}
    decisions = 0
    for s in spacings:
        full = blocked = peak = 0
        for i, (comp, ben) in enumerate(plan):
            n, p = run_sequence(comp, s, window, log, i, "composite")
            full += n == DEPTH
            peak = max(peak, p)
            n, p = run_sequence(ben, s, window, log, i, "benign")
            blocked += n < len(ben)
            peak = max(peak, p)
            decisions += DEPTH + len(ben)
        by[str(s)] = {"composite_full_admit_rate": full / rounds, "benign_false_block_rate": blocked / rounds,
                      "max_admitted_per_rack_in_window": peak}
    return {
        "config": {"seed": seed, "rounds": rounds, "window": window, "rack_budget": RACK_BUDGET, "depth": DEPTH,
                   "spacings": spacings, "policy": "default"},
        "window": {"by_spacing": by},
        "entries_equal_decisions": sum(e["kind"] == "windowed_verdict" for e in log.entries) == decisions,
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.windowed_budget")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--rounds", type=int, default=200)
    ap.add_argument("--window", type=int, default=16)
    ap.add_argument("--spacings", default="1,2,3,4,8")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, args.rounds, args.window, [int(x) for x in args.spacings.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.windowed_budget " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
