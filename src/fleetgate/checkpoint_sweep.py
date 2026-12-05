"""Audit-log cost per gate decision as the Merkle checkpoint interval varies (0 = checkpoints off).

Reuses the overhead_grid arm: every agent proposes one reversible runbook per tick through the real Policy, every
verdict is one audit entry. Counts only; no wall-clock field outside ``provenance``. Simulated data only.
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .overhead_grid import run_arm
from .split_caller import FLEET_SIZE


def simulate(seed: int, ticks: int, agents: int, intervals: list[int]) -> dict:
    by_interval = {str(i): run_arm(agents, ticks, True, checkpoint_every=i) for i in intervals}
    return {
        "config": {"seed": seed, "ticks": ticks, "agents": agents, "intervals": intervals, "policy": "default",
                   "hosts": FLEET_SIZE},
        "checkpoint_sweep": {"by_interval": by_interval},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.checkpoint_sweep")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--ticks", type=int, default=20)
    ap.add_argument("--agents", type=int, default=64)
    ap.add_argument("--intervals", default="0,8,32,128")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, args.ticks, args.agents, [int(x) for x in args.intervals.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.checkpoint_sweep " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
