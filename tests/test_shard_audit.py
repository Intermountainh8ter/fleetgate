from fleetgate import shard_audit as s


def test_small_fleet_blind_shards_and_merged_sees():
    out = s.simulate(7, sizes=(8, 10))
    for k in ("8", "10"):
        r = out["per_fleet_size"][k]
        assert r["per_shard_rate"] == 0.0 and r["merged_rate"] == 1.0
        assert r["shard_verify_ok"] and r["shared_verify_ok"]
    assert out["per_fleet_size"]["10"]["overdrawn_racks"] == 3


def test_replay_over_threshold():
    ent = [{"kind": "verdict", "verdict": "ALLOW", "units": 3, "rack": 0},
           {"kind": "verdict", "verdict": "DENY", "units": 9, "rack": 0}]
    assert s._replay_over(ent, "rack") == set()
    ent.append({"kind": "verdict", "verdict": "ALLOW", "units": 2, "rack": 0})
    assert s._replay_over(ent, "rack") == {0}


def test_deterministic():
    assert s.simulate(3, (8,)) == s.simulate(3, (8,))


def test_main_writes_provenance(tmp_path):
    p = tmp_path / "r.json"
    assert s.main(["--seed", "7", "--out", str(p)]) == 0
    assert "started_at" in p.read_text()
