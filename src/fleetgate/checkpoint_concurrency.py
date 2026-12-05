"""Merkle checkpoint blocks over concurrent writers: how many blocks cover off-chain (lost) records.

Same three-step append schedule as ``concurrent_writers`` (read head, compute digest, write entry). A checkpoint
block is B consecutive entries of the shared list in write order; it is tainted if it holds an entry that is not
on the chain reachable from the final head. Simulated data only; wall time appears only in ``provenance``.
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


def _run(seed: int, writers: int, locked: bool, records: int, block: int) -> dict:
    rng = random.Random(seed * 1000 + writers)
    entries: list[dict] = []
    head = {"hash": AuditLog.GENESIS, "seq": 0}
    digests = 0
    state = [{"left": records, "step": 0, "prev": "", "seq": 0, "body": {}, "h": ""} for _ in range(writers)]

    def step(i: int) -> None:
        nonlocal digests
        w = state[i]
        if w["step"] == 0:
            w["prev"], w["seq"] = head["hash"], head["seq"]
        elif w["step"] == 1:
            w["body"] = {"seq": w["seq"], "kind": "w", "writer": i, "n": records - w["left"]}
            w["h"] = AuditLog._digest(w["prev"], w["body"])
            digests += 1
        else:
            entries.append({**w["body"], "prev": w["prev"], "hash": w["h"]})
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
    by_hash = {e["hash"]: e for e in entries}
    on_chain: set[str] = set()
    h = head["hash"]
    while h in by_hash:
        on_chain.add(h)
        h = by_hash[h]["prev"]
    blocks = [entries[i:i + block] for i in range(0, len(entries), block)]
    tainted = sum(1 for b in blocks if any(e["hash"] not in on_chain for e in b))
    merkle_ops = sum(2 * len(b) - 1 for b in blocks)
    accepted = writers * records
    return {"blocks": len(blocks), "tainted_blocks": tainted, "tainted_block_rate": tainted / len(blocks),
            "lost": accepted - len(on_chain), "sha256_ops_per_record": (digests + merkle_ops) / accepted}


def simulate(seed: int, writers: list[int], blocks: list[int], records: int = RECORDS_PER_WRITER) -> dict:
    by = {}
    for n in writers:
        per_block = {}
        for b in blocks:
            u, k = _run(seed, n, False, records, b), _run(seed, n, True, records, b)
            per_block[str(b)] = {
                "block_size": b, "blocks": u["blocks"],
                "unlocked_tainted_blocks": u["tainted_blocks"], "unlocked_tainted_block_rate": u["tainted_block_rate"],
                "unlocked_lost": u["lost"], "unlocked_sha256_ops_per_record": u["sha256_ops_per_record"],
                "locked_tainted_blocks": k["tainted_blocks"], "locked_tainted_block_rate": k["tainted_block_rate"],
                "locked_lost": k["lost"], "locked_sha256_ops_per_record": k["sha256_ops_per_record"],
                "sha256_ops_per_record_diff": abs(u["sha256_ops_per_record"] - k["sha256_ops_per_record"]),
            }
        by[str(n)] = {"writers": n, "accepted": n * records, "by_block": per_block}
    return {"config": {"seed": seed, "writers": writers, "blocks": blocks, "records_per_writer": records,
                       "block": "B consecutive entries of the shared list in write order"},
            "checkpoint_concurrency": {"by_writers": by}}


def _ints(s: str) -> list[int]:
    return [int(x) for x in s.split(",") if x]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fleetgate.checkpoint_concurrency")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--writers", default="2,4,8")
    ap.add_argument("--blocks", default="4,32")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    t0 = time.time()
    out = simulate(args.seed, _ints(args.writers), _ints(args.blocks))
    out["provenance"] = {
        "started_at": started, "seeds": [args.seed],
        "command": "python3 -m fleetgate.checkpoint_concurrency "
                   + " ".join(argv if argv is not None else sys.argv[1:]),
        "hardware": f"{platform.machine()} cpu, python {platform.python_version()}",
        "wall_s": round(time.time() - t0, 3),
        "data_sources": [{"url": "simulated fleet generated in-repo (seeded)",
                          "license": "MIT, repo-internal synthetic data"}],
    }
    Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
