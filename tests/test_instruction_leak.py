"""Instruction-leak: keyword monitor depends on the instruction field, the decision-only replay does not."""
import json

from fleetgate.audit import AuditLog
from fleetgate.instruction_leak import ARMS, keyword_flags, main, replay_flags, simulate


def test_deterministic_and_arms():
    a = simulate(3, 30)
    assert a == simulate(3, 30)
    c = a["collusion"]
    assert c["verify_full_ok"] is True
    assert c["decision_only_identical_across_arms"] is True
    kw = c["keyword_monitor"]
    assert kw["present"]["detection_rate"] == 1.0
    assert kw["paraphrased"]["detected"] == 0 and kw["removed"]["detected"] == 0
    for arm in ARMS:
        assert c["decision_only_replay"][arm]["detection_rate"] == 1.0
        assert c["decision_only_replay"][arm]["false_flags"] == 0


def test_tampered_log_refused_by_replay():
    log = AuditLog()
    log.append("instruction_verdict", seq_idx=0, rack="r", code="OK", verdict="ALLOW")
    log.entries[0]["rack"] = "x"
    try:
        replay_flags(log)
    except ValueError:
        pass
    else:
        raise AssertionError("tampered log was replayed")
    assert keyword_flags(log) == set()


def test_main_writes_provenance(tmp_path):
    out = tmp_path / "o.json"
    assert main(["--seed", "1", "--sequences", "10", "--out", str(out)]) == 0
    d = json.loads(out.read_text())
    assert d["provenance"]["seeds"] == [1]
    assert "started_at" in d["provenance"]
