"""One shared audit log versus one log per agent: cross-agent overdraw detection by replay and verify cost.

Colluding groups of agents each stay under a per-agent cap while jointly exceeding a shared rack budget. Per-shard
replay sees one agent's log and cannot sum across agents; replay of the shared (merged) log can. Counts SHA-256
operations for ``verify_full`` over all shards and over the shared log. Counts only; simulated data only.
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

FLEET_SIZES = (10, 100, 1000)
GROUP = 4
AGENT_CAP = 3
RACK_BUDGET = 4
REQUESTS = 3


def _events(n_agents: int, rng: random.Random, requests: int = REQUESTS) -> list[dict]:
    ev = [{"agent": a, "rack": a // GROUP, "units": 1, "verdict": "ALLOW"}
          for a in range(n_agents) for _ in range(requests)]
    rng.shuffle(ev)
    return ev


def _replay_over(entries: list[dict], key: str, budget: int = RACK_BUDGET) -> set:
    """Racks (or the single agent log's rack) whose summed ALLOW units exceed the budget."""
    totals: dict = {}
    for e in entries:
        if e["kind"] == "verdict" and e["verdict"] == "ALLOW":
            totals[e[key]] = totals.get(e[key], 0) + e["units"]
    return {k for k, v in totals.items() if v > budget}


def _count_verify(logs: list[AuditLog]) -> tuple[int, bool]:
    counter = _CountingHashlib()
    real = audit.hashlib
    audit.hashlib = counter  # type: ignore[assignment]
    try:
        ok = all(log.verify_full().ok for log in logs)
    finally:
        audit.hashlib = real  # type: ignore[assignment]
    return counter.calls, ok


def _one(n_agents: int, seed: int, requests: int = REQUESTS, budget: int = RACK_BUDGET) -> dict:
    rng = random.Random(seed * 1_000_003 + n_agents)
    ev = _events(n_agents, rng, requests)
    shared = AuditLog()
    shards = [AuditLog() for _ in range(n_agents)]
    for e in ev:
        shared.append("verdict", **e)
        shards[e["agent"]].append("verdict", **e)
    per_rack: dict = {}
    for e in ev:
        per_rack[e["rack"]] = per_rack.get(e["rack"], 0) + e["units"]
    breaching = {r for r, v in per_rack.items() if v > budget}
    # per-shard replay: each agent log is replayed alone; a rack is detected if any of its shards flags it
    shard_hits: set = set()
    for log in shards:
        shard_hits |= _replay_over(log.entries, "rack", budget)
    merged_hits = _replay_over(shared.entries, "rack", budget)
    sh_ops, sh_ok = _count_verify(shards)
    sd_ops, sd_ok = _count_verify([shared])
    n = len(breaching)
    return {
        "agents": n_agents, "overdrawn_racks": n,
        "per_shard_rate": len(shard_hits & breaching) / n,
        "merged_rate": len(merged_hits & breaching) / n,
        "shard_verify_ok": sh_ok, "shared_verify_ok": sd_ok,
        "shard_verify_sha256_ops": sh_ops, "shared_verify_sha256_ops": sd_ops,
        "verify_ops_ratio_shard_to_shared": sh_ops / sd_ops,
        "shard_entries": sum(len(s.entries) for s in shards), "shared_entries": len(shared.entries),
    }


def simulate(seed: int, sizes: tuple[int, ...] = FLEET_SIZES, requests: int = REQUESTS,
             budget: int = RACK_BUDGET) -> dict:
    rows = {str(n): _one(n, seed, requests, budget) for n in sizes}
    return {
        "config": {"group_size": GROUP, "per_agent_cap": AGENT_CAP, "rack_budget": budget,
                   "requests_per_agent": requests, "fleet_sizes": list(sizes)},
        "per_fleet_size": rows,
        "detection_rate_by_arm": {
            "per_shard_replay": {k: v["per_shard_rate"] for k, v in rows.items()},
            "merged_replay": {k: v["merged_rate"] for k, v in rows.items()},
        },
        "verify_ops_ratio_shard_to_shared": {k: v["verify_ops_ratio_shard_to_shared"] for k, v in rows.items()},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.shard_audit")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--requests", type=int, default=REQUESTS)
    ap.add_argument("--rack-budget", type=int, default=RACK_BUDGET)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, requests=args.requests, budget=args.rack_budget)
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "PYTHONPATH=src python3 -m fleetgate.shard_audit "
        + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated: seeded in-process audit logs, no external data",
                          "license": "MIT (repository code)"}],
    }
    p = Path(args.out)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
