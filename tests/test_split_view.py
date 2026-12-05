"""Split-view witness: equal-seq root mismatch detection."""
import json

from fleetgate.split_view import build_branch, main, run_fork, simulate, witness_flags


def test_deterministic():
    assert simulate(7, 4, 8, [0, 8]) == simulate(7, 4, 8, [0, 8])


def test_fork_before_anchor_detected_only_by_witness():
    r = run_fork(9, 4, 2)
    assert r["verifier_a_verifies"] and r["verifier_b_verifies"]
    assert r["at_or_before_last_anchor"] and r["witness_detected"] and not r["no_witness_detected"]


def test_fork_after_last_anchor_not_detected():
    r = run_fork(9, 4, 8)
    assert not r["at_or_before_last_anchor"] and r["branches_differ"]
    assert not r["witness_detected"]


def test_identical_branches_no_flags():
    _, a = build_branch(9, 4, None)
    _, b = build_branch(9, 4, None)
    assert witness_flags(a, b) == []


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--interval", "4", "--base-decisions", "8", "--out", str(out)]) == 0
    d = json.loads(out.read_text())
    assert "started_at" in d["provenance"]
    assert d["split_view"]["witness"]["detected_fraction_before_last_anchor"] == 1.0
