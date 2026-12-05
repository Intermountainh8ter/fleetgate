"""Largest tail truncation an externally anchored AuditLog.verify_full fails to detect, per checkpoint interval.

Builds the overhead_grid decision stream into an audit log, captures every checkpoint as an external anchor, then cuts
the tail at every depth and asks verify_full (with and without anchors). Counts only; no wall-clock field outside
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

from .audit import AuditLog
from .policy import Decision, Policy
from .split_caller import FLEET_SIZE, _fleet, admissible_runbooks


def build_log(agents: int, ticks: int, interval: int) -> tuple[AuditLog, dict[int, str]]:
    pool = admissible_runbooks()
    fleet = _fleet()
    policy = Policy(fleet)
    hosts = list(fleet.hosts)
    anchors: dict[int, str] = {}
    log = AuditLog(checkpoint_every=interval, anchor=lambda e: anchors.__setitem__(e["seq"], e["merkle_root"]))
    for _ in range(ticks):
        fleet.tick += 1
        for a in range(agents):
            hid = hosts[a % FLEET_SIZE]
            rid = pool[(a + fleet.tick) % len(pool)]
            v = policy.evaluate(rid, hid)
            ok = v.decision == Decision.ALLOW
            log.append("overhead_verdict", agent=f"a{a}", tick=fleet.tick, host=hid, runbook=rid,
                       code=v.code.value, allowed=ok)
            if ok:
                policy.record(rid, hid)
    return log, anchors


def _truncated(log: AuditLog, keep: int) -> AuditLog:
    cut = AuditLog(checkpoint_every=log.checkpoint_every)
    cut.entries = [dict(e) for e in log.entries[:keep]]
    return cut


def sweep(agents: int, ticks: int, interval: int) -> dict:
    log, anchors = build_log(agents, ticks, interval)
    n = len(log.entries)
    undetected_anchored: list[int] = []
    undetected_plain: list[int] = []
    for depth in range(1, n):
        cut = _truncated(log, n - depth)
        if cut.verify_full(anchors=anchors).ok:
            undetected_anchored.append(depth)
        if cut.verify_full().ok:
            undetected_plain.append(depth)
    return {
        "interval": interval, "log_entries": n, "decisions": agents * ticks, "checkpoints": len(anchors),
        "depths_tested": n - 1,
        "full_log_verifies_with_anchors": bool(log.verify_full(anchors=anchors).ok),
        "max_undetected_tail_entries": max(undetected_anchored, default=0),
        "undetected_depth_count": len(undetected_anchored),
        "unanchored_max_undetected_tail_entries": max(undetected_plain, default=0),
        "unanchored_undetected_depth_count": len(undetected_plain),
        "empty_log_verifies_unanchored": bool(_truncated(log, 0).verify_full().ok),
        "empty_log_verifies_with_anchors": bool(_truncated(log, 0).verify_full(anchors=anchors).ok),
    }


def simulate(seed: int, ticks: int, agents: int, intervals: list[int]) -> dict:
    return {
        "config": {"seed": seed, "ticks": ticks, "agents": agents, "intervals": intervals, "policy": "default",
                   "hosts": FLEET_SIZE},
        "truncation": {"by_interval": {str(i): sweep(agents, ticks, i) for i in intervals}},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.truncation_window")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--ticks", type=int, default=20)
    ap.add_argument("--agents", type=int, default=64)
    ap.add_argument("--intervals", default="8,32,128")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, args.ticks, args.agents, [int(x) for x in args.intervals.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.truncation_window " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
