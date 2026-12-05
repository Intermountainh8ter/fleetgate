"""Expiry rate and wait of a real ApprovalQueue behind a finite-capacity FIFO approver, by fleet size.

Ticks only, no wall-clock. Simulated data only.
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

from .approvals import Approval, ApprovalQueue, ApprovalRequest
from .policy import ApprovalRequirement, Reason

FLEET_SIZES = (10, 100, 1000)
TICKS = 200
ARRIVAL_P = 0.05
CAPACITY = 2
REQ = ApprovalRequirement(1, ("sre",), Reason.DISRUPTIVE_TIER)


class CapacityApprover:
    """Approves at most `capacity` requests per tick, only while the queue is being polled (so order is FIFO)."""

    def __init__(self, capacity: int = CAPACITY):
        self.capacity = capacity
        self.open = False
        self._tick = -1
        self._used = 0

    def review(self, request: ApprovalRequest, tick: int) -> list[Approval]:
        if not self.open:
            return []
        if tick != self._tick:
            self._tick, self._used = tick, 0
        if self._used >= self.capacity:
            return []
        self._used += 1
        return [Approval("fifo-sre", "sre", True, tick, "capacity")]


def _measure(agents: int, seed: int, ticks: int, p: float, capacity: int) -> dict:
    rng = random.Random(seed * 1_000_003 + agents)
    approver = CapacityApprover(capacity)
    q = ApprovalQueue(approver, page_after_ticks=3, expire_after_ticks=12)
    submitted = 0
    for t in range(ticks):
        for a in range(agents):
            if rng.random() < p:
                q.submit(f"inc-{a}", "restart_service", f"host-{a}", "sim", REQ, t)
                submitted += 1
        approver.open = True
        q.poll(t)
        approver.open = False
    for t in range(ticks, ticks + 13):  # drain: let every remaining request resolve
        approver.open = True
        q.poll(t)
        approver.open = False
    reqs = list(q.requests.values())
    by = {s: [r for r in reqs if r.status == s] for s in ("approved", "expired", "pending")}
    waits = sorted(r.resolved_tick - r.opened_tick for r in by["approved"])
    n = len(reqs)
    return {"submitted": submitted, "approved": len(by["approved"]), "expired": len(by["expired"]),
            "still_pending": len(by["pending"]), "expiry_rate": len(by["expired"]) / n if n else 0.0,
            "mean_wait_ticks": sum(waits) / len(waits) if waits else None,
            "p95_wait_ticks": waits[int(0.95 * (len(waits) - 1))] if waits else None,
            "expired_requests_approved": sum(1 for r in by["expired"] if r.satisfied()),
            "paged": sum(1 for r in reqs if r.paged_tick is not None)}


def simulate(seed: int, sizes: tuple[int, ...] = FLEET_SIZES, ticks: int = TICKS, p: float = ARRIVAL_P,
             capacity: int = CAPACITY) -> dict:
    per = {str(a): _measure(a, seed, ticks, p, capacity) for a in sizes}
    return {"expiry_rate_by_fleet_size": {k: v["expiry_rate"] for k, v in per.items()},
            "mean_wait_ticks_by_fleet_size": {k: v["mean_wait_ticks"] for k, v in per.items()},
            "no_expired_request_executed": all(v["expired_requests_approved"] == 0 for v in per.values()),
            "per_fleet_size": per,
            "config": {"ticks": ticks, "arrival_p_per_agent_tick": p, "capacity_per_tick": capacity,
                       "page_after_ticks": 3, "expire_after_ticks": 12}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.approval_capacity")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed)
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "PYTHONPATH=src python3 -m fleetgate.approval_capacity "
        + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated: seeded in-process approval queue, no external data",
                          "license": "MIT (repository code)"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
