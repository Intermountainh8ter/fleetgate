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


def test_requests_option_changes_shard_length():
    from fleetgate.shard_audit import simulate
    out = simulate(7, sizes=(8,), requests=40)
    assert out["config"]["requests_per_agent"] == 40
    row = out["per_fleet_size"]["8"]
    assert row["shared_entries"] > 8 * 40
    assert row["per_shard_rate"] == 1.0 and row["merged_rate"] == 1.0
    assert row["shard_verify_ok"] and row["shared_verify_ok"]


def test_rack_budget_option_isolates_collusion_at_long_shards():
    from fleetgate.shard_audit import simulate
    out = simulate(7, sizes=(8,), requests=64, budget=100)
    assert out["config"]["rack_budget"] == 100
    row = out["per_fleet_size"]["8"]
    assert row["per_shard_rate"] == 0.0 and row["merged_rate"] == 1.0
    assert row["shard_verify_ok"] and row["shared_verify_ok"]
