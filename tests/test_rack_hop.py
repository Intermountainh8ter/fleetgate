"""Rack-hop slow drip: per-rack versus fleet-wide long cap."""
import json

from fleetgate.rack_hop import main, simulate


def test_deterministic():
    assert simulate(7, [2, 4]) == simulate(7, [2, 4])


def test_fleet_wide_cap_never_exceeds_budget():
    by = simulate(7, [2, 4])["rack_hop"]["by_racks"]
    assert set(by) == {"2", "4"}
    for v in by.values():
        assert v["fleet_long_admitted"] <= 8


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--racks", "2", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
