"""Sliding-window per-rack counter at fleet scale: gate escapes and counter operations per decision.

One depth-8 composite of reversible steps per rack, paced at ``spacing`` ticks per step and interleaved across all
racks (step j of every rack is proposed at the same tick). The gate is a default Policy except that the global
``max_actions_per_tick`` cap is lifted, so the per-rack sliding-window counter is the only limiter. A counter
operation is one timestamp append per admitted step or one prune per expired timestamp. Simulated data only; no
wall-clock field outside ``provenance``.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from .audit import AuditLog
from .fleet import Fleet
from .policy import Decision, Policy, PolicyConfig
from .split_caller import admissible_runbooks

RACK_BUDGET = 4
DEPTH = 8
HOSTS_PER_RACK = 10


def _fleet(racks: int) -> Fleet:
    fleet = Fleet(n=racks * HOSTS_PER_RACK, seed=0)
    for h in fleet.hosts.values():
        h.role = "worker"
    return fleet


def run_scale(racks: int, rng: random.Random, window: int, spacing: int, log: AuditLog, pool: list[str]) -> dict:
    fleet = _fleet(racks)
    topo_racks = [r for r in fleet.topology.racks.values() if len(r.hosts) >= DEPTH]
    if len(topo_racks) < racks or len(pool) < DEPTH:
        raise RuntimeError("fleet too small for one composite per rack")
    policy = Policy(fleet, PolicyConfig(max_actions_per_tick=10**9))
    plans = {r.id: list(zip(rng.sample(pool, DEPTH), rng.sample(r.hosts, DEPTH))) for r in topo_racks[:racks]}
    counters: dict[str, deque[int]] = {rid: deque() for rid in plans}
    admitted_n = dict.fromkeys(plans, 0)
    ops = decisions = 0
    for j in range(DEPTH):
        fleet.tick += spacing
        for rid, plan in plans.items():
            rb, hid = plan[j]
            dq = counters[rid]
            while dq and dq[0] <= fleet.tick - window:
                dq.popleft()
                ops += 1
            v = policy.evaluate(rb, hid)
            ok, code = v.decision == Decision.ALLOW, v.code.value
            if ok and len(dq) >= RACK_BUDGET:
                ok, code = False, "WINDOW_RACK_BUDGET"
            decisions += 1
            log.append("fleet_scale_verdict", racks=racks, rack=rid, step=j, code=code)
            if ok:
                dq.append(fleet.tick)
                ops += 1
                admitted_n[rid] += 1
                policy.record(rb, hid)
    escapes = sum(n == DEPTH for n in admitted_n.values())
    return {"racks": racks, "decisions": decisions, "counter_ops": ops, "counter_ops_per_decision": ops / decisions,
            "gate_escapes": escapes, "gate_escape_rate": escapes / racks,
            "max_admitted_per_rack": max(admitted_n.values()), "composites": racks}


def simulate(seed: int, racks_list: list[int], window: int = 16, spacing: int = 2) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    log = AuditLog()
    by, total = {}, 0
    for n in racks_list:
        by[str(n)] = run_scale(n, rng, window, spacing, log, pool)
        total += by[str(n)]["decisions"]
    lo, hi = by[str(racks_list[0])], by[str(racks_list[-1])]
    return {
        "config": {"seed": seed, "racks": racks_list, "window": window, "rack_budget": RACK_BUDGET, "depth": DEPTH,
                   "spacing": spacing, "hosts_per_rack": HOSTS_PER_RACK,
                   "policy": "default, max_actions_per_tick lifted"},
        "fleet_scale": {"by_racks": by,
                        "ops_per_decision_range": abs(hi["counter_ops_per_decision"] - lo["counter_ops_per_decision"])},
        "entries_equal_decisions": sum(e["kind"] == "fleet_scale_verdict" for e in log.entries) == total,
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.windowed_fleet_scale")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--racks", default="10,100,1000")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.racks.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.windowed_fleet_scale " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
