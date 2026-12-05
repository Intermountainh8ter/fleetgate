"""Witness-cost driver: deterministic, op counts consistent, witness adds one cosign per s records."""
from fleetgate.witness_cost import run_racks, simulate


def test_deterministic():
    assert simulate(3, (5, 10), (1, 8), 4) == simulate(3, (5, 10), (1, 8), 4)


def test_ops_consistent():
    r = run_racks(7, 10, (1, 8), 20)
    assert r["verify_ok"]
    assert r["write_hmac_ops"] == r["records"]
    assert r["verify_compare_ops"] == r["records"]
    assert r["ratio_no_witness"] == (r["write_hash_ops"] + r["write_hmac_ops"]) / r["records"]
    assert r["ratio_no_witness"] > 2.0  # Merkle checkpoint hashing is on top of digest + HMAC


def test_witness_adds_cosigns():
    r = run_racks(7, 10, (1, 8), 20)
    assert r["by_interval"]["1"]["cosign_hmac_ops"] == r["records"]
    assert r["by_interval"]["8"]["cosign_hmac_ops"] == r["records"] // 8
    a, b = r["by_interval"]["1"]["write_ratio"], r["ratio_no_witness"]
    assert abs(a - b - 1.0) < 1e-9
