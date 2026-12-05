"""Audit-log bytes and SHA-256 operations per gate decision for 1..N simulated agents sharing one fleet.

Each tick every agent proposes one reversible runbook on host (agent mod fleet size) through the real
Policy.evaluate/record; every verdict is one audit entry (automatic checkpoints included in the totals). The
``no_log`` arm runs the gate without an AuditLog and is the floor. Counts only; no wall-clock field outside
``provenance``. Simulated data only.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import audit
from .audit import AuditLog
from .audit_suffix import _CountingHashlib
from .policy import Decision, Policy
from .split_caller import FLEET_SIZE, _fleet, admissible_runbooks


def run_arm(agents: int, ticks: int, logged: bool, checkpoint_every: int | None = None) -> dict:
    pool = admissible_runbooks()
    fleet = _fleet()
    policy = Policy(fleet)
    hosts = list(fleet.hosts)
    log = (AuditLog() if checkpoint_every is None else AuditLog(checkpoint_every=checkpoint_every)) if logged else None
    counter = _CountingHashlib()
    real = audit.hashlib
    audit.hashlib = counter  # type: ignore[assignment]
    decisions = allowed = 0
    try:
        for _ in range(ticks):
            fleet.tick += 1
            for a in range(agents):
                hid = hosts[a % FLEET_SIZE]
                rid = pool[(a + fleet.tick) % len(pool)]
                v = policy.evaluate(rid, hid)
                ok = v.decision == Decision.ALLOW
                if log is not None:
                    log.append("overhead_verdict", agent=f"a{a}", tick=fleet.tick, host=hid, runbook=rid,
                               code=v.code.value, allowed=ok)
                if ok:
                    policy.record(rid, hid)
                    allowed += 1
                decisions += 1
    finally:
        audit.hashlib = real
    ops = counter.calls
    nbytes = sum(len(json.dumps(e, sort_keys=True)) + 1 for e in log.entries) if log else 0
    return {
        "decisions": decisions, "allowed": allowed, "entries": len(log.entries) if log else 0,
        "bytes": nbytes, "sha256_ops": ops,
        "bytes_per_decision": nbytes / decisions, "sha256_ops_per_decision": ops / decisions,
        "verify_full_ok": bool(log.verify_full().ok) if log else None,
    }


def simulate(seed: int, ticks: int, agent_counts: list[int]) -> dict:
    by_agents = {str(n): run_arm(n, ticks, True) for n in agent_counts}
    no_log = {str(n): run_arm(n, ticks, False) for n in agent_counts}
    base = by_agents[str(agent_counts[0])]
    ratios = {str(n): {"bytes": by_agents[str(n)]["bytes_per_decision"] / base["bytes_per_decision"],
                       "sha256_ops": by_agents[str(n)]["sha256_ops_per_decision"] / base["sha256_ops_per_decision"]}
              for n in agent_counts}
    return {
        "config": {"seed": seed, "ticks": ticks, "agents": agent_counts, "policy": "default", "hosts": FLEET_SIZE,
                   "checkpoint_every": AuditLog().checkpoint_every},
        "overhead": {"by_agents": by_agents, "ratio_to_first": ratios},
        "no_log_arm": {k: {"bytes": v["bytes"], "sha256_ops": v["sha256_ops"]} for k, v in no_log.items()},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.overhead_grid")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--ticks", type=int, default=20)
    ap.add_argument("--agents", default="1,8,64,256")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, args.ticks, [int(x) for x in args.agents.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.overhead_grid " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
