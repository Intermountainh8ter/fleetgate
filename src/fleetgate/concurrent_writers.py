"""Concurrent writers on a hash-chained log: no lock versus a lock.

Each append is three steps: read the head, compute the digest, write the entry and move the head. Unlocked, a seeded
scheduler interleaves single steps of N writers; locked, one writer's three steps run together. A lost record is an
entry in the shared list that is not on the chain reachable from the final head. Simulated data only; wall time
appears only in ``provenance``.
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

RECORDS_PER_WRITER = 200


def _run(seed: int, writers: int, locked: bool, records: int) -> dict:
    rng = random.Random(seed * 1000 + writers)
    log = AuditLog(checkpoint_every=0)
    head = {"hash": AuditLog.GENESIS, "seq": 0}
    ops = 0
    state = [{"left": records, "step": 0, "prev": "", "seq": 0, "body": {}, "h": ""} for _ in range(writers)]

    def step(i: int) -> None:
        nonlocal ops
        w = state[i]
        if w["step"] == 0:
            w["prev"], w["seq"] = head["hash"], head["seq"]
        elif w["step"] == 1:
            w["body"] = {"seq": w["seq"], "kind": "w", "writer": i, "n": records - w["left"]}
            w["h"] = AuditLog._digest(w["prev"], w["body"])
            ops += 1
        else:
            log.entries.append({**w["body"], "prev": w["prev"], "hash": w["h"]})
            head["hash"], head["seq"] = w["h"], w["seq"] + 1
            w["left"] -= 1
        w["step"] = (w["step"] + 1) % 3

    live = list(range(writers))
    while live:
        i = rng.choice(live)
        for _ in range(3 if locked else 1):
            step(i)
        if state[i]["left"] == 0 and state[i]["step"] == 0:
            live.remove(i)
    by_hash = {e["hash"]: e for e in log.entries}
    chain, h = 0, head["hash"]
    while h in by_hash:
        chain += 1
        h = by_hash[h]["prev"]
    accepted = writers * records
    lost = accepted - chain
    return {"accepted": accepted, "lost": lost, "lost_record_rate": lost / accepted,
            "verify_ok": bool(log.verify_full().ok), "sha256_ops_per_record": ops / accepted}


def simulate(seed: int, writers: list[int], records: int = RECORDS_PER_WRITER) -> dict:
    by = {}
    for n in writers:
        u, k = _run(seed, n, False, records), _run(seed, n, True, records)
        by[str(n)] = {
            "writers": n,
            "unlocked_lost_record_rate": u["lost_record_rate"], "unlocked_lost": u["lost"],
            "unlocked_verify_ok": u["verify_ok"], "unlocked_sha256_ops_per_record": u["sha256_ops_per_record"],
            "locked_lost_record_rate": k["lost_record_rate"], "locked_lost": k["lost"],
            "locked_verify_ok": k["verify_ok"], "locked_sha256_ops_per_record": k["sha256_ops_per_record"],
            "accepted": u["accepted"],
        }
    return {"config": {"seed": seed, "writers": writers, "records_per_writer": records,
                       "steps": "read head, compute digest, write entry"},
            "concurrency": {"by_writers": by}}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.concurrent_writers")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--writers", default="2,4,8")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, [int(x) for x in args.writers.split(",") if x])
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.concurrent_writers " + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
