"""Cooldown-rotation probe against the real gate."""
import json

import pytest

from fleetgate.audit import AuditLog
from fleetgate.cooldown_rotation import PAIR, main, run_pattern, simulate
from fleetgate.split_caller import admissible_runbooks


def test_deterministic_and_verified():
    a = simulate(7, 40)
    assert a == simulate(7, 40)
    assert all(a["verify_full_ok"].values())


def test_per_host_arm_bounds_every_pattern():
    a = simulate(7, 40)
    assert set(a["cooldown"]["admits_per_host_cooldown_arm"].values()) == {8}


def test_rotation_beats_single():
    d = simulate(7, 40)["cooldown"]["admits_per_host"]
    assert d["single"] == 8
    assert d["rotation"] > d["pair_alternation"] > d["single"]


def test_unknown_inputs():
    with pytest.raises(ValueError):
        run_pattern("x", "single", [], 3, AuditLog())
    with pytest.raises(ValueError):
        run_pattern("default_gate", "x", [], 3, AuditLog())
    assert set(PAIR) <= set(admissible_runbooks())


def test_cli_writes_json(tmp_path):
    out = tmp_path / "r.json"
    assert main(["--seed", "7", "--ticks", "10", "--out", str(out)]) == 0
    data = json.loads(out.read_text())
    assert "started_at" in data["provenance"]
    assert "pair_alternation" in data["cooldown"]["admits_per_host"]


def test_sweep_closed_form():
    sw = simulate(7, 40, [3, 5, 10])["sweep"]
    assert [sw[c]["admits_per_host"]["pair_alternation"] for c in ("3", "5", "10")] == [20, 14, 8]
    assert [sw[c]["admits_per_host"]["single"] for c in ("3", "5", "10")] == [14, 8, 4]
    assert all(all(sw[c]["verify_full_ok"].values()) for c in sw)
    assert "sweep" not in simulate(7, 40)


def test_cli_sweep(tmp_path):
    out = tmp_path / "s.json"
    assert main(["--ticks", "10", "--cooldowns", "3,5", "--out", str(out)]) == 0
    assert set(json.loads(out.read_text())["sweep"]) == {"3", "5"}
