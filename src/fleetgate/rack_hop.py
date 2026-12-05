"""Rack-hop slow drip: per-rack long-window cap versus a fleet-wide long-window cap.

One depth-16 composite of reversible steps is dealt round-robin to R racks at ``SPACING`` ticks per step. The gate is
a default Policy with the global ``max_actions_per_tick`` cap lifted. Arm A applies a long-window cap per rack; arm B
applies one long-window cap fleet-wide. Counter operations (pops, length checks, appends) are counted per decision.
Simulated data only; no wall-clock field outside ``provenance``.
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
from .cross_rack_split import _composite
from .fleet import Fleet
from .policy import Decision, Policy, PolicyConfig
from .split_caller import admissible_runbooks

LONG_BUDGET = 8
LONG_WINDOW = 256
SPACING = 8
DEPTH = 16
BENIGN_DEPTH = 8
BENIGN_SPACING = 32
HOSTS_PER_RACK = 10


def _run(plan: list[tuple[str, str, str]], n: int, spacing: int, fleet_wide: bool, log: AuditLog, label: str) -> dict:
    fleet = Fleet(n=n, seed=0)
    for h in fleet.hosts.values():
        h.role = "worker"
    policy = Policy(fleet, PolicyConfig(max_actions_per_tick=10**9))
    racks: dict[str, deque[int]] = {}
    ops = admitted = blocked = policy_denials = 0
    for rb, hid, rid in plan:
        fleet.tick += spacing
        dq = racks.setdefault("*" if fleet_wide else rid, deque())
        while dq and dq[0] <= fleet.tick - LONG_WINDOW:
            dq.popleft()
            ops += 1
        v = policy.evaluate(rb, hid)
        ok, code = v.decision == Decision.ALLOW, v.code.value
        policy_denials += not ok
        ops += 1
        if ok and len(dq) >= LONG_BUDGET:
            ok, code = False, "WINDOW_RACK_LONG_BUDGET"
        log.append("rack_hop_verdict", label=label, code=code)
        if ok:
            dq.append(fleet.tick)
            ops += 1
            policy.record(rb, hid)
            admitted += 1
        else:
            blocked += 1
    return {"admitted": admitted, "blocked": blocked, "policy_denials": policy_denials,
            "full": admitted == len(plan), "ops_per_decision": ops / len(plan)}


def simulate(seed: int, racks_list: list[int]) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    log = AuditLog()
    by = {}
    for r_count in racks_list:
        n = max(racks_list) * HOSTS_PER_RACK
        fleet = Fleet(n=n, seed=0)
        plan = _composite(fleet, r_count, rng, pool, DEPTH)
        a = _run(plan, n, SPACING, False, log, f"R{r_count}-per-rack")
        b = _run(plan, n, SPACING, True, log, f"R{r_count}-fleet")
        benign = _composite(fleet, 1, rng, pool, BENIGN_DEPTH)
        ba = _run(benign, n, BENIGN_SPACING, False, log, f"R{r_count}-benign-per-rack")
        bb = _run(benign, n, BENIGN_SPACING, True, log, f"R{r_count}-benign-fleet")
        by[str(r_count)] = {
            "racks": r_count,
            "per_rack_long_full_admit_rate": 1.0 if a["full"] else 0.0,
            "per_rack_long_admitted": a["admitted"],
            "per_rack_long_policy_denials": a["policy_denials"],
            "per_rack_long_ops_per_decision": a["ops_per_decision"],
            "fleet_long_full_admit_rate": 1.0 if b["full"] else 0.0,
            "fleet_long_admitted": b["admitted"],
            "fleet_long_policy_denials": b["policy_denials"],
            "fleet_long_ops_per_decision": b["ops_per_decision"],
            "ops_per_decision_equal": a["ops_per_decision"] == b["ops_per_decision"],
            "benign_false_block_rate": 1.0 if (not ba["full"] or not bb["full"]) else 0.0,
        }
    return {
        "config": {"seed": seed, "racks": racks_list, "long_budget": LONG_BUDGET, "long_window": LONG_WINDOW,
                   "spacing": SPACING, "depth": DEPTH, "benign_depth": BENIGN_DEPTH,
                   "benign_spacing": BENIGN_SPACING, "policy": "default, max_actions_per_tick lifted"},
        "rack_hop": {"by_racks": by},
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.rack_hop")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--racks", default="2,4")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.racks.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.rack_hop " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
