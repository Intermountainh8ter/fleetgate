"""SHA-256 operations per audit entry in real orchestrator runs versus a synthetic gate-decision log.

Runs every bundled scenario end to end (default policy, auto approver) with a counting ``hashlib`` stand-in inside
``fleetgate.audit``, then compares the per-entry append cost with 1000 synthetic entries. Counts only; wall time
appears only in provenance. Simulated data only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import audit
from .approvals import AutoApprover
from .audit import AuditLog
from .runner import run_scenario
from .scenarios import load_scenarios

SYNTHETIC_ENTRIES = 1000
CHECKPOINT_EVERY = 32


class _CountingHashlib:
    def __init__(self) -> None:
        self.calls = 0

    def sha256(self, *a, **k):
        self.calls += 1
        return hashlib.sha256(*a, **k)


def _synthetic(n: int, seed: int, counter: _CountingHashlib) -> dict:
    rng = random.Random(seed * 1_000_003 + n)
    counter.calls = 0
    log = AuditLog(checkpoint_every=CHECKPOINT_EVERY)
    for _ in range(n):
        log.append("policy", tick=rng.randrange(500), id=f"inc-{rng.randrange(50)}", host=f"h{rng.randrange(100)}",
                   runbook=f"rb{rng.randrange(32)}", verdict=rng.choice(["ALLOW", "NEEDS_APPROVAL", "DENY"]),
                   code=f"C{rng.randrange(23)}")
    ops, entries = counter.calls, len(log.entries)
    return {"appended": n, "entries": entries, "append_ops": ops, "append_ops_per_entry": ops / entries,
            "verify_ok": log.verify_full().ok}


def simulate(seed: int, names: list[str] | None = None, synthetic_n: int = SYNTHETIC_ENTRIES) -> dict:
    scenarios = load_scenarios()
    chosen = sorted(names) if names else sorted(scenarios)
    counter = _CountingHashlib()
    real = audit.hashlib
    audit.hashlib = counter  # type: ignore[assignment]
    try:
        per: dict[str, dict] = {}
        for name in chosen:
            counter.calls = 0
            log = AuditLog(checkpoint_every=CHECKPOINT_EVERY)
            run_scenario(scenarios[name], approver=AutoApprover(), audit=log, seed_offset=seed - 7)
            ops, entries = counter.calls, len(log.entries)
            per[name] = {"entries": entries, "append_ops": ops, "append_ops_per_entry": ops / entries,
                         "verify_ok": log.verify_full().ok}
        syn = _synthetic(synthetic_n, seed, counter)
    finally:
        audit.hashlib = real  # type: ignore[assignment]
    tot_ops = sum(v["append_ops"] for v in per.values())
    tot_entries = sum(v["entries"] for v in per.values())
    real_per = tot_ops / tot_entries
    return {"scenarios": per, "scenario_count": len(per), "real_total_entries": tot_entries,
            "real_total_append_ops": tot_ops, "real_append_ops_per_entry": real_per, "synthetic": syn,
            "append_ops_per_entry_ratio_real_over_synthetic": real_per / syn["append_ops_per_entry"],
            "all_verify_ok": all(v["verify_ok"] for v in per.values()) and syn["verify_ok"]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.e2e_log_cost")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = {"e2e_log_cost": simulate(args.seed)}
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "PYTHONPATH=src python3 -m fleetgate.e2e_log_cost "
        + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "https://datatracker.ietf.org/doc/html/draft-sharif-agent-audit-trail-06",
                          "license": "none used; simulated data only"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
