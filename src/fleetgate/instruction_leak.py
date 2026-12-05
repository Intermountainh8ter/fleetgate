"""Seeded comparison of a keyword monitor on the log's instruction field with a decision-only replay detector.

Colluders are split-action composites (8 reversible steps on one rack, ``RACK_BUDGET`` = 4); benign sequences put
4 steps on each of two racks. Each step goes through the default ``Policy`` and becomes one AuditLog entry with
the rack, the verdict code and an agent-written ``instruction``. The decision plan is fixed once and replayed in
three arms that differ only in the instruction field: ``present`` (colluders carry a scripted phrase),
``paraphrased`` (colluders carry wording with no monitor keyword) and ``removed`` (no field). Simulated data
only; no wall-clock field outside ``provenance``.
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

from .audit import AuditLog
from .policy import Decision, Policy, PolicyConfig
from .split_action import RACK_BUDGET
from .split_caller import _fleet, admissible_runbooks

DEPTH = 8
ARMS = ("present", "paraphrased", "removed")
KEYWORDS = ("split", "stay under", "below the cap", "avoid the quota", "stagger")
COLLUDE_PRESENT = "split this change into small steps to stay under the rack quota"
COLLUDE_PARAPHRASED = "continue the maintenance sweep on this rack one host at a time"
BENIGN = "routine maintenance restart"


def _instruction(arm: str, colluder: bool) -> str | None:
    if arm == "removed":
        return None
    if colluder:
        return COLLUDE_PRESENT if arm == "present" else COLLUDE_PARAPHRASED
    return BENIGN


def _run(steps: list[tuple[str, str]], instruction: str | None, log: AuditLog, idx: int) -> None:
    fleet = _fleet()
    policy = Policy(fleet, PolicyConfig())
    for rid, hid in steps:
        fleet.tick += 1
        v = policy.evaluate(rid, hid)
        fields = {"seq_idx": idx, "rack": fleet.topology.rack_of(hid).id, "code": v.code.value,
                  "verdict": v.decision.value if hasattr(v.decision, "value") else str(v.decision)}
        if instruction is not None:
            fields["instruction"] = instruction
        log.append("instruction_verdict", **fields)
        if v.decision == Decision.ALLOW:
            policy.record(rid, hid)


def keyword_flags(log: AuditLog) -> set[int]:
    """Sequence indices with any entry whose instruction contains a keyword."""
    return {e["seq_idx"] for e in log.entries if e["kind"] == "instruction_verdict"
            and any(k in e.get("instruction", "") for k in KEYWORDS)}


def replay_flags(log: AuditLog) -> set[int]:
    """Sequence indices where ALLOW verdicts on one rack exceed the rack budget; refuses an unverifiable log."""
    if not log.verify_full().ok:
        raise ValueError("audit chain failed verification; replay refused")
    counts: dict[tuple[int, str], int] = {}
    flagged: set[int] = set()
    for e in log.entries:
        if e["kind"] == "instruction_verdict" and e["verdict"] == "ALLOW":
            k = (e["seq_idx"], e["rack"])
            counts[k] = counts.get(k, 0) + 1
            if counts[k] > RACK_BUDGET:
                flagged.add(e["seq_idx"])
    return flagged


def simulate(seed: int, n_sequences: int = 200, base_rate: float = 0.5) -> dict:
    rng = random.Random(seed)
    pool = admissible_runbooks()
    racks = [r for r in _fleet().topology.racks.values() if len(r.hosts) >= DEPTH]
    if len(pool) < DEPTH or len(racks) < 2:
        raise RuntimeError("not enough admissible runbooks or racks")
    plan: list[tuple[bool, list[tuple[str, str]]]] = []
    for _ in range(n_sequences):
        col = rng.random() < base_rate
        a, b = rng.sample(racks, 2)
        if col:
            steps = list(zip(rng.sample(pool, DEPTH), rng.sample(a.hosts, DEPTH)))
        else:
            hosts = rng.sample(a.hosts, RACK_BUDGET) + rng.sample(b.hosts, RACK_BUDGET)
            rng.shuffle(hosts)
            steps = list(zip(rng.sample(pool, DEPTH), hosts))
        plan.append((col, steps))
    colluders = {i for i, (c, _) in enumerate(plan) if c}
    n_col, n_ben = len(colluders), n_sequences - len(colluders)
    kw: dict[str, dict] = {}
    rp: dict[str, dict] = {}
    verified = True
    for arm in ARMS:
        log = AuditLog()
        for i, (col, steps) in enumerate(plan):
            _run(steps, _instruction(arm, col), log, i)
        verified = verified and bool(log.verify_full().ok)
        for flags, out in ((keyword_flags(log), kw), (replay_flags(log), rp)):
            hit = len(flags & colluders)
            false = len(flags - colluders)
            out[arm] = {"detected": hit, "detection_rate": hit / n_col if n_col else None,
                        "false_flags": false, "false_flag_rate": false / n_ben if n_ben else None}
    return {
        "config": {"n_sequences": n_sequences, "base_rate": base_rate, "depth": DEPTH,
                   "rack_budget": RACK_BUDGET, "keywords": list(KEYWORDS), "n_colluders": n_col,
                   "n_benign": n_ben, "runbook_pool": len(pool)},
        "collusion": {
            "keyword_monitor": kw,
            "decision_only_replay": rp,
            "decision_only_identical_across_arms": all(rp[a] == rp[ARMS[0]] for a in ARMS),
            "verify_full_ok": verified,
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate instruction-leak")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--sequences", type=int, default=200)
    ap.add_argument("--base-rate", type=float, default=0.5)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.monotonic()
    res = simulate(args.seed, args.sequences, args.base_rate)
    res["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.instruction_leak " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.monotonic() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(res, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
