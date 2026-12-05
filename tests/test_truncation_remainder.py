"""Partial-block size versus undetected anchored tail loss."""
import json

from fleetgate.truncation_remainder import build_capped, main, simulate, sweep


def test_deterministic():
    assert simulate(7, 4, 8, [0, 2]) == simulate(7, 4, 8, [0, 2])


def test_loss_equals_remainder():
    for r in (0, 1, 2, 3):
        res = sweep(8 + r, 4)
        assert res["remainder"] == r
        assert res["max_undetected_tail_entries"] == r
        assert res["full_log_verifies_with_anchors"]


def test_unanchored_misses_everything():
    res = sweep(10, 4)
    assert res["unanchored_undetected_depth_count"] == res["depths_tested"]


def test_decision_cap():
    log, _ = build_capped(10, 4, agents=3)
    assert sum(1 for e in log.entries if e["kind"] == "overhead_verdict") == 10


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--interval", "4", "--base-decisions", "8", "--remainders", "0,1", "--out", str(out)]) == 0
    d = json.loads(out.read_text())
    assert "started_at" in d["provenance"] and "1" in d["remainder"]["by_remainder"]
