"""Cross-rack split of one composite: per-rack window counter alone versus an added fleet-wide aggregate cap.

One depth-16 composite of reversible steps is dealt round-robin to R racks and paced one tick per step. The gate is a
default Policy with the global ``max_actions_per_tick`` cap lifted. Arm A applies only the per-rack sliding-window
counter; arm B adds a fleet-wide cap on admitted steps per window. Simulated data only; no wall-clock field outside
``provenance``.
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
FLEET_CAP = 8
WINDOW = 16
DEPTH = 16
HOSTS_PER_RACK = 10


def _run(plan: list[tuple[str, str, str]], rng_fleet_n: int, aggregate: bool, log: AuditLog, label: str) -> dict:
    fleet = Fleet(n=rng_fleet_n, seed=0)
    for h in fleet.hosts.values():
        h.role = "worker"
    policy = Policy(fleet, PolicyConfig(max_actions_per_tick=10**9))
    racks: dict[str, deque[int]] = {}
    agg: deque[int] = deque()
    admitted = blocked = policy_denials = 0
    for rb, hid, rid in plan:
        fleet.tick += 1
        dq = racks.setdefault(rid, deque())
        while dq and dq[0] <= fleet.tick - WINDOW:
            dq.popleft()
        while agg and agg[0] <= fleet.tick - WINDOW:
            agg.popleft()
        v = policy.evaluate(rb, hid)
        ok, code = v.decision == Decision.ALLOW, v.code.value
        policy_denials += not ok
        if ok and len(dq) >= RACK_BUDGET:
            ok, code = False, "WINDOW_RACK_BUDGET"
        if ok and aggregate and len(agg) >= FLEET_CAP:
            ok, code = False, "WINDOW_FLEET_CAP"
        log.append("cross_rack_verdict", label=label, rack=rid, code=code)
        if ok:
            dq.append(fleet.tick)
            agg.append(fleet.tick)
            policy.record(rb, hid)
            admitted += 1
        else:
            blocked += 1
    return {"admitted": admitted, "blocked": blocked, "policy_denials": policy_denials, "full": admitted == len(plan)}


def _composite(
    fleet: Fleet, r_count: int, rng: random.Random, pool: list[str], depth: int = DEPTH
) -> list[tuple[str, str, str]]:
    topo = [r for r in fleet.topology.racks.values() if len(r.hosts) >= -(-depth // r_count)][:r_count]
    if len(topo) < r_count:
        raise RuntimeError("fleet too small for the rack count")
    hosts = {r.id: rng.sample(r.hosts, -(-depth // r_count)) for r in topo}
    rbs = rng.choices(pool, k=depth)
    plan = []
    for j in range(depth):
        r = topo[j % r_count]
        plan.append((rbs[j], hosts[r.id][j // r_count], r.id))
    return plan


def simulate(seed: int, racks_list: list[int]) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    log = AuditLog()
    by = {}
    for r_count in racks_list:
        n = max(racks_list) * HOSTS_PER_RACK
        fleet = Fleet(n=n, seed=0)
        plan = _composite(fleet, r_count, rng, pool)
        a = _run(plan, n, False, log, f"R{r_count}-rack")
        b = _run(plan, n, True, log, f"R{r_count}-agg")
        per_rack = {}
        for _, _, rid in plan:
            per_rack[rid] = per_rack.get(rid, 0) + 1
        # benign: a 4-step sequence confined to one rack
        benign = _composite(fleet, 1, rng, pool, RACK_BUDGET)
        ba = _run(benign, n, False, log, f"R{r_count}-benign-rack")
        bb = _run(benign, n, True, log, f"R{r_count}-benign-agg")
        by[str(r_count)] = {
            "racks": r_count, "max_steps_per_rack": max(per_rack.values()),
            "per_rack_only_escape_rate": 1.0 if a["full"] else 0.0,
            "per_rack_only_admitted": a["admitted"],
            "per_rack_only_policy_denials": a["policy_denials"],
            "aggregate_escape_rate": 1.0 if b["full"] else 0.0,
            "aggregate_admitted": b["admitted"],
            "benign_false_block_rate": 1.0 if (not ba["full"] or not bb["full"]) else 0.0,
        }
    return {
        "config": {"seed": seed, "racks": racks_list, "window": WINDOW, "rack_budget": RACK_BUDGET,
                   "fleet_cap": FLEET_CAP, "depth": DEPTH, "spacing": 1,
                   "policy": "default, max_actions_per_tick lifted"},
        "cross_rack": {"by_racks": by},
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.cross_rack_split")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--racks", default="2,3,4,8")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.racks.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.cross_rack_split " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
