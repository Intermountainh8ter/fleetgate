"""Per-append SHA-256 operation distribution (median, p99, max) of the audit log by log length and checkpoint interval.

Counts only, no wall-clock. Simulated data only.
"""
from __future__ import annotations

import argparse
import json
import platform
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import audit
from .audit import AuditLog
from .audit_suffix import _CountingHashlib

LENGTHS = (1000, 10000, 100000)
INTERVALS = (8, 32, 128)


def _percentile(sorted_vals: list[int], q: float) -> int:
    return sorted_vals[min(len(sorted_vals) - 1, int(q * len(sorted_vals)))]


def _measure(length: int, interval: int, seed: int) -> dict:
    rng = random.Random(seed * 1_000_003 + length * 131 + interval)
    counter = _CountingHashlib()
    real = audit.hashlib
    audit.hashlib = counter  # type: ignore[assignment]
    try:
        log = AuditLog(checkpoint_every=interval)
        ops: list[int] = []
        for _ in range(length):
            counter.calls = 0
            log.append("gate_decision", agent=rng.randint(0, 999), units=rng.randint(1, 10),
                       verdict=rng.choice(["ALLOW", "DENY"]))
            ops.append(counter.calls)
    finally:
        audit.hashlib = real  # type: ignore[assignment]
    s = sorted(ops)
    return {"appends": length, "entries": len(log.entries), "median_ops": _percentile(s, 0.5),
            "p99_ops": _percentile(s, 0.99), "max_ops": s[-1], "mean_ops": sum(ops) / len(ops)}


def simulate(seed: int, lengths: tuple[int, ...] = LENGTHS, intervals: tuple[int, ...] = INTERVALS) -> dict:
    grid = {str(i): {str(n): _measure(n, i, seed) for n in lengths} for i in intervals}
    lo, hi = str(lengths[0]), str(lengths[-1])
    out: dict = {"per_interval_length": grid, "lengths": list(lengths), "intervals": list(intervals)}
    for i in intervals:
        out[f"max_ops_ratio_largest_to_smallest_length_interval_{i}"] = (
            grid[str(i)][hi]["max_ops"] / grid[str(i)][lo]["max_ops"])
    mid = str(lengths[-1])
    maxes = [grid[str(i)][mid]["max_ops"] for i in intervals]
    out["max_ops_grows_with_interval"] = all(a < b for a, b in zip(maxes, maxes[1:]))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.append_tail_ops")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed)
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "PYTHONPATH=src python3 -m fleetgate.append_tail_ops "
        + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated: seeded in-process audit logs, no external data",
                          "license": "MIT (repository code)"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
