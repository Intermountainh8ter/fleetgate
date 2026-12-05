"""Cross-rack split of one composite."""
import json

from fleetgate.cross_rack_split import main, simulate


def test_deterministic():
    assert simulate(7, [2, 4]) == simulate(7, [2, 4])


def test_arms():
    by = simulate(7, [2, 3, 4, 8])["cross_rack"]["by_racks"]
    assert by["2"]["per_rack_only_escape_rate"] == 0.0 and by["3"]["per_rack_only_escape_rate"] == 0.0
    assert by["4"]["per_rack_only_escape_rate"] == 1.0
    assert by["8"]["per_rack_only_policy_denials"] > 0  # the default policy's own rules can stop a split composite
    assert all(v["aggregate_escape_rate"] == 0.0 and v["benign_false_block_rate"] == 0.0 for v in by.values())


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--racks", "2", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
