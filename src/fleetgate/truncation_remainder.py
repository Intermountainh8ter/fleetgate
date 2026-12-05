"""Undetected anchored tail loss as the trailing partial block grows (decision count modulo the checkpoint interval).

Same decision stream and sweep as ``truncation_window`` but the stream is capped at ``base + r`` decisions. Counts
only; no wall-clock field outside ``provenance``. Simulated data only.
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
from .truncation_window import _truncated

AGENTS = 64


def build_capped(decisions: int, interval: int, agents: int = AGENTS) -> tuple[AuditLog, dict[int, str]]:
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
            log.append("overhead_verdict", agent=f"a{a}", tick=fleet.tick, host=hid, runbook=rid,
                       code=v.code.value, allowed=ok)
            if ok:
                policy.record(rid, hid)
            done += 1
    return log, anchors


def sweep(decisions: int, interval: int) -> dict:
    log, anchors = build_capped(decisions, interval)
    n = len(log.entries)
    anchored = plain = 0
    max_anchored = max_plain = 0
    for depth in range(1, n):
        cut = _truncated(log, n - depth)
        if cut.verify_full(anchors=anchors).ok:
            anchored += 1
            max_anchored = max(max_anchored, depth)
        if cut.verify_full().ok:
            plain += 1
            max_plain = max(max_plain, depth)
    return {
        "decisions": decisions, "remainder": decisions % interval, "interval": interval, "log_entries": n,
        "checkpoints": len(anchors), "last_anchor_seq": max(anchors, default=-1), "depths_tested": n - 1,
        "full_log_verifies_with_anchors": bool(log.verify_full(anchors=anchors).ok),
        "max_undetected_tail_entries": max_anchored, "undetected_depth_count": anchored,
        "unanchored_max_undetected_tail_entries": max_plain, "unanchored_undetected_depth_count": plain,
    }


def simulate(seed: int, interval: int, base: int, remainders: list[int]) -> dict:
    return {
        "config": {"seed": seed, "interval": interval, "base_decisions": base, "remainders": remainders,
                   "agents": AGENTS, "policy": "default", "hosts": FLEET_SIZE},
        "remainder": {"by_remainder": {str(r): sweep(base + r, interval) for r in remainders}},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.truncation_remainder")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--interval", type=int, default=32)
    ap.add_argument("--base-decisions", type=int, default=1280)
    ap.add_argument("--remainders", default="0,1,8,16,31")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, args.interval, args.base_decisions,
                   [int(x) for x in args.remainders.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.truncation_remainder " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
