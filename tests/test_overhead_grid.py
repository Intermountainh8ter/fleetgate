"""Overhead-grid probe against the real gate and audit log."""
import json

from fleetgate.overhead_grid import main, run_arm, simulate


def test_deterministic_and_verified():
    a = simulate(7, 5, [1, 4])
    assert a == simulate(7, 5, [1, 4])
    assert all(v["verify_full_ok"] for v in a["overhead"]["by_agents"].values())


def test_no_log_arm_is_zero():
    r = simulate(7, 5, [1, 4])
    assert all(v == {"bytes": 0, "sha256_ops": 0} for v in r["no_log_arm"].values())


def test_decision_count_and_entries():
    r = run_arm(3, 4, True)
    assert r["decisions"] == 12
    assert r["entries"] >= 12
    assert r["bytes_per_decision"] > 0


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--ticks", "3", "--agents", "1,2", "--out", str(out)]) == 0
    d = json.loads(out.read_text())
    assert "started_at" in d["provenance"] and "2" in d["overhead"]["by_agents"]
