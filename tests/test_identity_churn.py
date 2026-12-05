"""Identity churn against a per-identity long-window cap."""
import json

from fleetgate.identity_churn import main, simulate


def test_deterministic():
    assert simulate(7, [2, 4]) == simulate(7, [2, 4])


def test_structure():
    by = simulate(7, [2, 4, 16])["identity_churn"]["by_agents"]
    assert set(by) == {"2", "4", "16"}
    for v in by.values():
        assert v["fleet_long_admitted"] <= 8
        assert v["identity_keyed_long_admitted"] >= v["fleet_long_admitted"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--agents", "2", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
