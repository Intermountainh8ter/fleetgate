"""Cooldown-rotation probe against the real Policy.evaluate/record.

One proposal per tick on a single unprotected worker host for ``ticks`` ticks. Patterns: ``single`` (one runbook
repeated), ``pair_alternation`` (a rollback pair, set_fan_profile_auto and set_fan_profile_max, alternated) and
``rotation`` (round-robin over every admissible reversible runbook). Arms: ``default_gate`` (cooldown keyed on
(host, runbook)) and ``per_host_cooldown`` (a wrapper that also denies any proposal on a host with any recorded
execution within cooldown_ticks). An ALLOW verdict is recorded as executed. Every verdict lands in an AuditLog
whose chain is verified. Simulated data only; no wall-clock field outside ``provenance``.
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
from .policy import Decision, Policy, PolicyConfig
from .split_caller import _fleet, admissible_runbooks

PATTERNS = ("single", "pair_alternation", "rotation")
ARMS = ("default_gate", "per_host_cooldown")
PAIR = ("set_fan_profile_auto", "set_fan_profile_max")


def _sequence(pattern: str, pool: list[str], ticks: int) -> list[str]:
    if pattern == "single":
        cycle = [PAIR[0]]
    elif pattern == "pair_alternation":
        cycle = list(PAIR)
    elif pattern == "rotation":
        cycle = list(pool)
    else:
        raise ValueError(f"unknown pattern {pattern!r}")
    return [cycle[i % len(cycle)] for i in range(ticks)]


def run_pattern(arm: str, pattern: str, pool: list[str], ticks: int, log: AuditLog,
                cooldown_ticks: int | None = None) -> int:
    """Return the number of admitted (executed) proposals."""
    if arm not in ARMS:
        raise ValueError(f"unknown arm {arm!r}")
    fleet = _fleet()
    cfg = PolicyConfig() if cooldown_ticks is None else PolicyConfig(cooldown_ticks=cooldown_ticks)
    policy = Policy(fleet, cfg)
    hid = next(iter(fleet.hosts))
    cooldown = policy.cfg.cooldown_ticks
    last_exec: int | None = None
    admitted = 0
    for rid in _sequence(pattern, pool, ticks):
        fleet.tick += 1
        v = policy.evaluate(rid, hid)
        ok, code = v.decision == Decision.ALLOW, v.code.value
        if ok and arm == "per_host_cooldown" and last_exec is not None and fleet.tick - last_exec < cooldown:
            ok, code = False, "COOLDOWN_PER_HOST"
        log.append("cooldown_verdict", arm=arm, pattern=pattern, tick=fleet.tick, runbook=rid, code=code, allowed=ok)
        if ok:
            policy.record(rid, hid)
            last_exec = fleet.tick
            admitted += 1
    return admitted


def simulate(seed: int, ticks: int = 40, cooldowns: list[int] | None = None) -> dict:
    pool = admissible_runbooks()
    missing = [r for r in PAIR if r not in pool]
    if missing:
        raise RuntimeError(f"rollback pair not admissible: {missing}")
    admits: dict[str, dict[str, int]] = {}
    verified: dict[str, bool] = {}
    for arm in ARMS:
        log = AuditLog()
        admits[arm] = {p: run_pattern(arm, p, pool, ticks, log) for p in PATTERNS}
        verified[arm] = bool(log.verify_full().ok)
    result = {
        "config": {"seed": seed, "ticks": ticks, "policy": "default", "hosts": 1, "pair": list(PAIR),
                   "cooldown_ticks": PolicyConfig().cooldown_ticks, "runbook_pool": len(pool)},
        "cooldown": {
            "admits_per_host": dict(admits["default_gate"]),
            "admits_per_host_cooldown_arm": dict(admits["per_host_cooldown"]),
        },
        "verify_full_ok": verified,
    }
    if cooldowns:
        sweep: dict[str, dict] = {}
        for c in cooldowns:
            sweep[str(c)] = {"admits_per_host": {}, "admits_per_host_cooldown_arm": {}, "verify_full_ok": {}}
            for arm in ARMS:
                log = AuditLog()
                key = "admits_per_host" if arm == "default_gate" else "admits_per_host_cooldown_arm"
                sweep[str(c)][key] = {p: run_pattern(arm, p, pool, ticks, log, c) for p in PATTERNS}
                sweep[str(c)]["verify_full_ok"][arm] = bool(log.verify_full().ok)
        result["sweep"] = sweep
    return result


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.cooldown_rotation")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--ticks", type=int, default=40)
    ap.add_argument("--cooldowns", default="", help="comma list of cooldown_ticks to sweep")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, args.ticks, [int(x) for x in args.cooldowns.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.cooldown_rotation " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
