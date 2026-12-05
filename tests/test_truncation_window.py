"""Tail-truncation window of an anchored audit log."""
import json

from fleetgate.truncation_window import build_log, main, simulate, sweep


def test_deterministic():
    assert simulate(7, 3, 4, [4]) == simulate(7, 3, 4, [4])


def test_anchored_detects_loss_of_last_checkpoint():
    log, anchors = build_log(4, 3, 4)
    last = max(anchors)
    n = len(log.entries)
    r = sweep(4, 3, 4)
    assert r["max_undetected_tail_entries"] == n - 1 - last
    assert r["max_undetected_tail_entries"] <= 4 + 1


def test_unanchored_detects_nothing():
    r = sweep(4, 3, 4)
    assert r["unanchored_max_undetected_tail_entries"] == r["log_entries"] - 1
    assert r["unanchored_undetected_depth_count"] == r["depths_tested"]
    assert r["full_log_verifies_with_anchors"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--ticks", "3", "--agents", "2", "--intervals", "4", "--out", str(out)]) == 0
    d = json.loads(out.read_text())
    assert "started_at" in d["provenance"] and "4" in d["truncation"]["by_interval"]


def test_partial_tail_window_is_undetected():
    log, anchors = build_log(5, 3, 4)  # 15 entries, last checkpoint leaves a partial block
    n = len(log.entries)
    assert n % 4 != 0
    r = sweep(5, 3, 4)
    assert r["max_undetected_tail_entries"] == n - 1 - max(anchors) > 0
    assert r["max_undetected_tail_entries"] <= 4
