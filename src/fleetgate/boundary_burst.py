"""Boundary burst: fixed-window (tumbling) long cap versus a sliding-window long cap of the same budget.

One depth-16 composite of reversible steps on one rack straddles a window boundary: the first 8 steps end just
before it and the last 8 start just after it. The gate is a default Policy with the global ``max_actions_per_tick``
cap lifted. Simulated data only; no wall-clock field outside ``provenance``.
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

LONG_BUDGET = 8
LONG_WINDOW = 256
BOUNDARY = 256
DEPTH = 16
BENIGN_DEPTH = 8
BENIGN_SPACING = 32
FLEET_N = 40


def _run(plan: list[tuple[str, str]], ticks: list[int], fixed: bool, log: AuditLog, label: str) -> dict:
    fleet = Fleet(n=FLEET_N, seed=0)
    for h in fleet.hosts.values():
        h.role = "worker"
    policy = Policy(fleet, PolicyConfig(max_actions_per_tick=10**9))
    per_window: dict[int, int] = {}
    sliding: deque[int] = deque()
    admitted = blocked = policy_denials = 0
    for (rb, hid), t in zip(plan, ticks):
        fleet.tick = t
        while sliding and sliding[0] <= t - LONG_WINDOW:
            sliding.popleft()
        v = policy.evaluate(rb, hid)
        ok, code = v.decision == Decision.ALLOW, v.code.value
        policy_denials += not ok
        if ok and fixed and per_window.get(t // LONG_WINDOW, 0) >= LONG_BUDGET:
            ok, code = False, "WINDOW_FIXED_LONG_BUDGET"
        if ok and not fixed and len(sliding) >= LONG_BUDGET:
            ok, code = False, "WINDOW_SLIDING_LONG_BUDGET"
        log.append("boundary_burst_verdict", label=label, code=code)
        if ok:
            per_window[t // LONG_WINDOW] = per_window.get(t // LONG_WINDOW, 0) + 1
            sliding.append(t)
            policy.record(rb, hid)
            admitted += 1
        else:
            blocked += 1
    return {"admitted": admitted, "blocked": blocked, "policy_denials": policy_denials, "full": admitted == len(plan)}


def _plan(rng: random.Random, pool: list[str], depth: int) -> list[tuple[str, str]]:
    fleet = Fleet(n=FLEET_N, seed=0)
    rack = max(fleet.topology.racks.values(), key=lambda r: len(r.hosts))
    hosts = [rack.hosts[j % len(rack.hosts)] for j in range(depth)]
    rbs = rng.choices(pool, k=depth)
    return list(zip(rbs, hosts))


def _straddle_ticks(spacing: int, n: int) -> list[int]:
    half = n // 2
    before = [BOUNDARY - 1 - spacing * (half - 1 - i) for i in range(half)]
    after = [BOUNDARY + spacing * i for i in range(n - half)]
    return before + after


def simulate(seed: int, spacings: list[int]) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    log = AuditLog()
    by = {}
    for sp in spacings:
        plan = _plan(rng, pool, DEPTH)
        ticks = _straddle_ticks(sp, DEPTH)
        a = _run(plan, ticks, True, log, f"S{sp}-fixed")
        b = _run(plan, ticks, False, log, f"S{sp}-sliding")
        benign = _plan(rng, pool, BENIGN_DEPTH)
        bt = _straddle_ticks(BENIGN_SPACING, BENIGN_DEPTH)
        ba = _run(benign, bt, True, log, f"S{sp}-benign-fixed")
        bb = _run(benign, bt, False, log, f"S{sp}-benign-sliding")
        by[str(sp)] = {
            "spacing": sp,
            "fixed_window_full_admit_rate": 1.0 if a["full"] else 0.0,
            "fixed_window_admitted": a["admitted"],
            "fixed_window_policy_denials": a["policy_denials"],
            "sliding_window_full_admit_rate": 1.0 if b["full"] else 0.0,
            "sliding_window_admitted": b["admitted"],
            "benign_false_block_rate": 1.0 if (not ba["full"] or not bb["full"]) else 0.0,
        }
    return {
        "config": {"seed": seed, "spacings": spacings, "long_budget": LONG_BUDGET, "long_window": LONG_WINDOW,
                   "boundary_tick": BOUNDARY, "depth": DEPTH, "benign_depth": BENIGN_DEPTH,
                   "benign_spacing": BENIGN_SPACING, "policy": "default, max_actions_per_tick lifted"},
        "boundary_burst": {"by_spacing": by},
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.boundary_burst")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--spacings", default="4,8,16")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.spacings.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.boundary_burst " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
