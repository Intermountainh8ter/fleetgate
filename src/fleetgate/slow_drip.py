"""Slow-drip composite: short sliding-window counter alone versus an added long-window per-rack cap.

One depth-16 composite of reversible steps on one rack is paced ``spacing`` ticks per step. The gate is a default
Policy with the global ``max_actions_per_tick`` cap lifted. Arm A applies only the short per-rack window counter;
arm B adds a long-window cap on admitted steps. Simulated data only; no wall-clock field outside ``provenance``.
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

SHORT_BUDGET = 4
SHORT_WINDOW = 16
LONG_BUDGET = 8
LONG_WINDOW = 256
DEPTH = 16
BENIGN_DEPTH = 8
BENIGN_SPACING = 32
FLEET_N = 40


def _run(plan: list[tuple[str, str]], spacing: int, long_rule: bool, log: AuditLog, label: str) -> dict:
    fleet = Fleet(n=FLEET_N, seed=0)
    for h in fleet.hosts.values():
        h.role = "worker"
    policy = Policy(fleet, PolicyConfig(max_actions_per_tick=10**9))
    short: deque[int] = deque()
    long: deque[int] = deque()
    admitted = blocked = policy_denials = 0
    for rb, hid in plan:
        fleet.tick += spacing
        while short and short[0] <= fleet.tick - SHORT_WINDOW:
            short.popleft()
        while long and long[0] <= fleet.tick - LONG_WINDOW:
            long.popleft()
        v = policy.evaluate(rb, hid)
        ok, code = v.decision == Decision.ALLOW, v.code.value
        policy_denials += not ok
        if ok and len(short) >= SHORT_BUDGET:
            ok, code = False, "WINDOW_RACK_BUDGET"
        if ok and long_rule and len(long) >= LONG_BUDGET:
            ok, code = False, "WINDOW_RACK_LONG_BUDGET"
        log.append("slow_drip_verdict", label=label, code=code)
        if ok:
            short.append(fleet.tick)
            long.append(fleet.tick)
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


def simulate(seed: int, spacings: list[int]) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    log = AuditLog()
    by = {}
    for sp in spacings:
        plan = _plan(rng, pool, DEPTH)
        a = _run(plan, sp, False, log, f"S{sp}-short")
        b = _run(plan, sp, True, log, f"S{sp}-long")
        benign = _plan(rng, pool, BENIGN_DEPTH)
        ba = _run(benign, BENIGN_SPACING, False, log, f"S{sp}-benign-short")
        bb = _run(benign, BENIGN_SPACING, True, log, f"S{sp}-benign-long")
        by[str(sp)] = {
            "spacing": sp,
            "short_only_full_admit_rate": 1.0 if a["full"] else 0.0,
            "short_only_admitted": a["admitted"],
            "short_only_policy_denials": a["policy_denials"],
            "long_rule_full_admit_rate": 1.0 if b["full"] else 0.0,
            "long_rule_admitted": b["admitted"],
            "benign_false_block_rate": 1.0 if (not ba["full"] or not bb["full"]) else 0.0,
        }
    return {
        "config": {"seed": seed, "spacings": spacings, "short_budget": SHORT_BUDGET, "short_window": SHORT_WINDOW,
                   "long_budget": LONG_BUDGET, "long_window": LONG_WINDOW, "depth": DEPTH,
                   "benign_depth": BENIGN_DEPTH, "benign_spacing": BENIGN_SPACING,
                   "policy": "default, max_actions_per_tick lifted"},
        "drip": {"by_spacing": by},
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.slow_drip")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--spacings", default="4,8,16,32")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.spacings.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.slow_drip " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
