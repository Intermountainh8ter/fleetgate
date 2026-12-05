from fleetgate import approval_capacity as ac


def test_light_load_no_expiry():
    out = ac.simulate(7, sizes=(10,), ticks=60)
    assert out["expiry_rate_by_fleet_size"]["10"] == 0
    assert out["per_fleet_size"]["10"]["submitted"] > 0


def test_overload_expires_and_never_executes_expired():
    out = ac.simulate(7, sizes=(200,), ticks=40)
    assert out["expiry_rate_by_fleet_size"]["200"] > 0.5
    assert out["no_expired_request_executed"]
    assert out["per_fleet_size"]["200"]["still_pending"] == 0


def test_capacity_respected():
    out = ac.simulate(7, sizes=(50,), ticks=20, capacity=2)
    assert out["per_fleet_size"]["50"]["approved"] <= 2 * (20 + 13)


def test_deterministic():
    assert ac.simulate(3, (20,), 20) == ac.simulate(3, (20,), 20)


def test_main_writes_provenance(tmp_path):
    p = tmp_path / "r.json"
    assert ac.main(["--seed", "7", "--out", str(p)]) == 0
    assert "started_at" in p.read_text()
