"""End-to-end log cost: counters are deterministic, chains verify, hashlib is restored."""
import hashlib

from fleetgate import audit
from fleetgate.e2e_log_cost import simulate
from fleetgate.scenarios import load_scenarios


def test_small_run_deterministic_and_verified():
    names = sorted(load_scenarios())[:2]
    a = simulate(7, names, synthetic_n=100)
    assert a == simulate(7, names, synthetic_n=100)
    assert a["scenario_count"] == 2
    assert a["all_verify_ok"]
    assert a["real_append_ops_per_entry"] >= 1.0


def test_hashlib_restored():
    simulate(7, sorted(load_scenarios())[:1], synthetic_n=50)
    assert audit.hashlib is hashlib
