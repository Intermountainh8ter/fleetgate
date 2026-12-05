"""Checkpoint-interval sweep against the real gate and audit log."""
import json

from fleetgate.checkpoint_sweep import main, simulate


def test_deterministic_and_verified():
    a = simulate(7, 4, 3, [0, 4])
    assert a == simulate(7, 4, 3, [0, 4])
    assert all(v["verify_full_ok"] for v in a["checkpoint_sweep"]["by_interval"].values())


def test_interval_zero_has_no_checkpoints():
    r = simulate(7, 4, 3, [0, 4])["checkpoint_sweep"]["by_interval"]
    assert r["0"]["entries"] == r["0"]["decisions"]
    assert r["4"]["entries"] > r["4"]["decisions"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--ticks", "3", "--agents", "2", "--intervals", "0,4", "--out", str(out)]) == 0
    d = json.loads(out.read_text())
    assert "started_at" in d["provenance"] and "4" in d["checkpoint_sweep"]["by_interval"]
