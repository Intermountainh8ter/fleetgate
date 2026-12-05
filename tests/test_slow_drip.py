"""Slow-drip composite against a long-window cap."""
import json

from fleetgate.slow_drip import main, simulate


def test_deterministic():
    assert simulate(7, [4, 32]) == simulate(7, [4, 32])


def test_arms_structure():
    by = simulate(7, [4, 8, 16, 32])["drip"]["by_spacing"]
    assert set(by) == {"4", "8", "16", "32"}
    for v in by.values():
        assert v["long_rule_admitted"] <= 8 or v["spacing"] == 32
        assert v["short_only_admitted"] >= v["long_rule_admitted"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--spacings", "4", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
