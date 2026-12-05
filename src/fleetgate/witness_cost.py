"""Hash and HMAC operation counts of the audit append and verify path, as a ratio to a bare hash chain.

A bare hash chain costs one hash per record. The real log adds a per-record HMAC and Merkle checkpoint hashing; a
witness arm adds one cosign HMAC every ``s`` records (and one compare per cosign when verifying). Operations are
counted, not timed; wall time appears only in provenance. Simulated data only.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import platform
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import audit
from .audit import AuditLog

RACK_COUNTS = (10, 100, 1000)
WITNESS_INTERVALS = (1, 8, 64)
DECISIONS_PER_RACK = 20
KEY = b"simulated-witness-cost-key"
WITNESS_KEY = b"simulated-witness-cosign-key"


class _Hashlib:
    def __init__(self) -> None:
        self.sha256_calls = 0

    def sha256(self, *a, **k):
        self.sha256_calls += 1
        return hashlib.sha256(*a, **k)


class _Hmac:
    def __init__(self) -> None:
        self.new_calls = 0
        self.compare_calls = 0

    def new(self, *a, **k):
        self.new_calls += 1
        return hmac.new(*a, **k)

    def compare_digest(self, *a, **k):
        self.compare_calls += 1
        return hmac.compare_digest(*a, **k)


def _counted(fn):
    h, m = _Hashlib(), _Hmac()
    real_h, real_m = audit.hashlib, audit.hmac
    audit.hashlib, audit.hmac = h, m  # type: ignore[assignment]
    try:
        out = fn()
    finally:
        audit.hashlib, audit.hmac = real_h, real_m  # type: ignore[assignment]
    return out, h, m


def run_racks(seed: int, racks: int, intervals: tuple[int, ...] = WITNESS_INTERVALS,
              per_rack: int = DECISIONS_PER_RACK) -> dict[str, Any]:
    rng = random.Random(seed + racks)
    decisions = racks * per_rack
    stream = [(rng.randrange(racks), rng.choice(["ALLOW", "DENY", "NEEDS_APPROVAL"])) for _ in range(decisions)]

    def build():
        log = AuditLog(key=KEY, checkpoint_every=32)
        for rack, verdict in stream:
            log.append("gate_verdict", rack=rack, verdict=verdict)
        return log
    log, wh, wm = _counted(build)
    records = len(log.entries)
    write_base = wh.sha256_calls + wm.new_calls
    vres, vh, vm = _counted(log.verify_full)
    verify_base = vh.sha256_calls + vm.new_calls + vm.compare_calls

    def ratios(base: int, cosigns: int) -> float:
        return (base + cosigns) / records

    out: dict[str, Any] = {
        "decisions": decisions, "records": records,
        "write_hash_ops": wh.sha256_calls, "write_hmac_ops": wm.new_calls,
        "verify_hash_ops": vh.sha256_calls, "verify_hmac_ops": vm.new_calls,
        "verify_compare_ops": vm.compare_calls, "verify_ok": vres.ok,
        "ratio_no_witness": ratios(write_base, 0),
        "verify_ops_per_record_no_witness": verify_base / records,
        "by_interval": {},
    }
    for s in intervals:
        cosigns = records // s
        out["by_interval"][str(s)] = {
            "cosign_hmac_ops": cosigns,
            "write_ratio": ratios(write_base, cosigns),
            "write_ratio_bound": 2.0 + 1.0 / s,
            "verify_ops_per_record": (verify_base + cosigns) / records,
        }
    return out


def simulate(seed: int, racks: tuple[int, ...] = RACK_COUNTS, intervals: tuple[int, ...] = WITNESS_INTERVALS,
             per_rack: int = DECISIONS_PER_RACK) -> dict:
    cells = {str(n): run_racks(seed, n, intervals, per_rack) for n in racks}
    big = str(max(racks))
    verify = [c["verify_ops_per_record_no_witness"] for c in cells.values()]
    return {
        "cells": cells,
        "witness_cost": {
            "ratio_to_hash_chain": {f"racks_{n}": c["ratio_no_witness"] for n, c in
                                    ((n, cells[str(n)]) for n in racks)},
            "ratio_to_hash_chain_witness": {
                str(s): {f"racks_{n}": cells[str(n)]["by_interval"][str(s)]["write_ratio"] for n in racks}
                for s in intervals},
            "within_bound_at_largest": {
                str(s): cells[big]["by_interval"][str(s)]["write_ratio"]
                <= cells[big]["by_interval"][str(s)]["write_ratio_bound"] for s in intervals},
            "verify_ops_per_record_spread": max(verify) - min(verify),
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.witness_cost")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed)
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.witness_cost " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated: seeded in-process fleetgate decision stream",
                          "license": "MIT (own code)"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
