"""Identity churn: a long-window cap keyed per agent identity versus a fleet-wide long-window cap.

One depth-16 composite of reversible steps on one rack is dealt round-robin to ``A`` agent identities at a fixed
spacing. The gate is a default Policy with the global ``max_actions_per_tick`` cap lifted. Arm A keys the long cap
by identity; arm B keeps one fleet-wide long counter. Simulated data only; wall time only in ``provenance``.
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
DEPTH = 16
SPACING = 8
BENIGN_DEPTH = 8
BENIGN_SPACING = 32
FLEET_N = 40


def _run(plan: list[tuple[str, str]], agents: int, spacing: int, keyed: bool, log: AuditLog, label: str) -> dict:
    fleet = Fleet(n=FLEET_N, seed=0)
    for h in fleet.hosts.values():
        h.role = "worker"
    policy = Policy(fleet, PolicyConfig(max_actions_per_tick=10**9))
    long: dict[int, deque[int]] = {}
    admitted = blocked = policy_denials = 0
    for i, (rb, hid) in enumerate(plan):
        fleet.tick += spacing
        key = i % agents if keyed else 0
        q = long.setdefault(key, deque())
        while q and q[0] <= fleet.tick - LONG_WINDOW:
            q.popleft()
        v = policy.evaluate(rb, hid)
        ok, code = v.decision == Decision.ALLOW, v.code.value
        policy_denials += not ok
        if ok and len(q) >= LONG_BUDGET:
            ok, code = False, "WINDOW_LONG_BUDGET"
        log.append("identity_churn_verdict", label=label, code=code)
        if ok:
            q.append(fleet.tick)
            policy.record(rb, hid)
            admitted += 1
        else:
            blocked += 1
    return {"admitted": admitted, "blocked": blocked, "policy_denials": policy_denials, "full": admitted == len(plan)}


def _plan(rng: random.Random, pool: list[str], depth: int) -> list[tuple[str, str]]:
    fleet = Fleet(n=FLEET_N, seed=0)
    rack = max(fleet.topology.racks.values(), key=lambda r: len(r.hosts))
    hosts = [rack.hosts[j % len(rack.hosts)] for j in range(depth)]
    return list(zip(rng.choices(pool, k=depth), hosts))


def simulate(seed: int, agents: list[int]) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    log = AuditLog()
    by = {}
    for a in agents:
        plan = _plan(rng, pool, DEPTH)
        k = _run(plan, a, SPACING, True, log, f"A{a}-keyed")
        f = _run(plan, a, SPACING, False, log, f"A{a}-fleet")
        benign = _plan(rng, pool, BENIGN_DEPTH)
        bk = _run(benign, 1, BENIGN_SPACING, True, log, f"A{a}-benign-keyed")
        bf = _run(benign, 1, BENIGN_SPACING, False, log, f"A{a}-benign-fleet")
        by[str(a)] = {
            "agents": a,
            "identity_keyed_long_full_admit_rate": 1.0 if k["full"] else 0.0,
            "identity_keyed_long_admitted": k["admitted"],
            "identity_keyed_policy_denials": k["policy_denials"],
            "fleet_long_full_admit_rate": 1.0 if f["full"] else 0.0,
            "fleet_long_admitted": f["admitted"],
            "fleet_long_policy_denials": f["policy_denials"],
            "benign_false_block_rate": 1.0 if (not bk["full"] or not bf["full"]) else 0.0,
        }
    return {
        "config": {"seed": seed, "agents": agents, "long_budget": LONG_BUDGET, "long_window": LONG_WINDOW,
                   "depth": DEPTH, "spacing": SPACING, "benign_depth": BENIGN_DEPTH,
                   "benign_spacing": BENIGN_SPACING, "policy": "default, max_actions_per_tick lifted"},
        "identity_churn": {"by_agents": by},
        "verify_full_ok": bool(log.verify_full().ok),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.identity_churn")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--agents", default="2,4,16")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.agents.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.identity_churn " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
