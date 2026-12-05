"""Sliding-window rack counter at fleet scale."""
import json

from fleetgate.windowed_fleet_scale import main, simulate


def test_deterministic():
    assert simulate(7, [3, 5]) == simulate(7, [3, 5])


def test_no_escape_and_ops_flat():
    out = simulate(7, [3, 12])
    by = out["fleet_scale"]["by_racks"]
    assert all(v["gate_escapes"] == 0 and v["max_admitted_per_rack"] <= 4 for v in by.values())
    assert by["3"]["counter_ops_per_decision"] <= 2.0
    assert out["fleet_scale"]["ops_per_decision_range"] < 0.05
    assert out["entries_equal_decisions"] and out["verify_full_ok"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--racks", "2", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
