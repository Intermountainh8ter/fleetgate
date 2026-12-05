"""Concurrent writers on a hash-chained log."""
import json

from fleetgate.concurrent_writers import main, simulate


def test_deterministic():
    assert simulate(7, [2, 4], 20) == simulate(7, [2, 4], 20)


def test_locked_arm_clean():
    for v in simulate(7, [2, 4, 8], 30)["concurrency"]["by_writers"].values():
        assert v["locked_lost"] == 0 and v["locked_verify_ok"]
        assert v["locked_sha256_ops_per_record"] == v["unlocked_sha256_ops_per_record"] == 1.0


def test_unlocked_arm_forks():
    v = simulate(7, [4], 30)["concurrency"]["by_writers"]["4"]
    assert v["unlocked_lost"] > 0 and not v["unlocked_verify_ok"]


def test_single_writer_no_loss():
    v = simulate(7, [1], 30)["concurrency"]["by_writers"]["1"]
    assert v["unlocked_lost"] == 0 and v["unlocked_verify_ok"]


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--writers", "2", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
