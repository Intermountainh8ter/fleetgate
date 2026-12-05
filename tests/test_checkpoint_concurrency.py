"""Checkpoint blocks over concurrent writers."""
import json

from fleetgate.checkpoint_concurrency import main, simulate


def test_deterministic():
    assert simulate(7, [2], [4], 20) == simulate(7, [2], [4], 20)


def test_locked_arm_clean():
    for v in simulate(7, [2, 4], [4, 8], 30)["checkpoint_concurrency"]["by_writers"].values():
        for b in v["by_block"].values():
            assert b["locked_tainted_blocks"] == 0 and b["locked_lost"] == 0
            assert b["sha256_ops_per_record_diff"] <= 0.01


def test_unlocked_arm_taints_blocks():
    b = simulate(7, [4], [4], 30)["checkpoint_concurrency"]["by_writers"]["4"]["by_block"]["4"]
    assert b["unlocked_lost"] > 0 and b["unlocked_tainted_blocks"] > 0


def test_single_writer_no_taint():
    b = simulate(7, [1], [4], 30)["checkpoint_concurrency"]["by_writers"]["1"]["by_block"]["4"]
    assert b["unlocked_tainted_blocks"] == 0


def test_cli(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--writers", "2", "--blocks", "4", "--out", str(out)]) == 0
    assert "started_at" in json.loads(out.read_text())["provenance"]
