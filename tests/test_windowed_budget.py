"""Sliding-window rack budget versus paced composites."""
import json

from fleetgate.windowed_budget import main, simulate


def test_deterministic():
    assert simulate(7, 3, 16, [1, 4]) == simulate(7, 3, 16, [1, 4])


def test_spacing_threshold():
    by = simulate(7, 5, 16, [1, 4, 8])["window"]["by_spacing"]
    assert by["1"]["composite_full_admit_rate"] == 0.0
    assert by["4"]["composite_full_admit_rate"] == 1.0
    assert by["8"]["composite_full_admit_rate"] == 1.0


def test_peak_and_log():
    out = simulate(7, 5, 16, [1, 2, 3, 4])
    assert all(v["max_admitted_per_rack_in_window"] <= 4 for v in out["window"]["by_spacing"].values())
    assert out["entries_equal_decisions"] and out["verify_full_ok"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--rounds", "2", "--spacings", "4", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
