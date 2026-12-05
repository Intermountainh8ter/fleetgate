"""Boundary burst against fixed-window and sliding-window long caps."""
import json

from fleetgate.boundary_burst import _straddle_ticks, main, simulate


def test_deterministic():
    assert simulate(7, [4, 8]) == simulate(7, [4, 8])


def test_straddle_ticks():
    t = _straddle_ticks(8, 16)
    assert t[7] == 255 and t[8] == 256 and t == sorted(t)


def test_arms_structure():
    by = simulate(7, [4, 8, 16])["boundary_burst"]["by_spacing"]
    assert set(by) == {"4", "8", "16"}
    for v in by.values():
        assert v["sliding_window_admitted"] <= 8
        assert v["fixed_window_admitted"] >= v["sliding_window_admitted"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--spacings", "4", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
