from fleetgate import append_tail_ops as a


def test_small_counts():
    out = a.simulate(7, lengths=(100, 400), intervals=(8, 16))
    g = out["per_interval_length"]["8"]["400"]
    assert g["median_ops"] == 1 and g["max_ops"] > 1
    assert out["max_ops_grows_with_interval"]
    assert out["max_ops_ratio_largest_to_smallest_length_interval_8"] == 1.0


def test_deterministic():
    assert a.simulate(3, (50, 100), (4, 8)) == a.simulate(3, (50, 100), (4, 8))


def test_main_writes_provenance(tmp_path):
    p = tmp_path / "r.json"
    assert a.main(["--seed", "7", "--out", str(p)]) == 0
    assert "started_at" in p.read_text()
