# fleetgate

**Agents propose. A deterministic gate disposes. Every step lands in a tamper-evident log.**

![license: MIT](https://img.shields.io/badge/license-MIT-blue) ![python: 3.10+](https://img.shields.io/badge/python-3.10%2B-blue) ![runtime dependencies: none](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)

fleetgate is multi-agent incident response for a **simulated** bare-metal fleet, built around one rule: triage and
planning agents (LLM-backed or heuristic) can only *name* actions from a closed runbook catalogue. A deterministic,
default-deny policy gate decides ALLOW, NEEDS_APPROVAL or DENY for every proposal, and every detection, verdict,
vote, execution and verification goes into a hash-chained audit log that you can verify, replay and turn into a
postmortem.

> **Read this first: the simulator is idealised.** Faults are injected step, ramp or intermittent changes on Gaussian
> noise; a fix clears a fault after a fixed delay; the detector thresholds were written by the same author as the
> faults; humans are a latency model. Everything below shows that the *plumbing and the safety logic* behave as
> designed on a model of a fleet. It is not evidence about real BMC/SMART telemetry, real operators or real outage
> rates, and there is no real hardware, IPMI, scheduler or ticketing integration. See
> [Honest limitations](#honest-limitations).

## What is in the box

<!-- BEGIN:facts -->
- **28 per-host fault types** (step, gradual ramp, intermittent; cascades such as `fan_failure` -> `thermal` -> `cpu_throttling`) and **3 correlated rack-level faults** (ToR switch, PDU, cooling zone), with diurnal and weekly load and a DC > room > rack > host topology
- **32 runbooks** in three risk tiers (17 reversible, 10 disruptive, 5 destructive) with preconditions, verification probes, 9 rollback pairs and a dry-run mode
- **42 named scenarios** (`scenarios/*.json`), schema-validated, each with recorded regression bounds
- **5 bundled policies** and **23 machine-readable reason codes**
- **779 tests** (the first release had 19), **99.2% line+branch coverage** (99.7% of lines) of `src/fleetgate`, measured by `scripts/record_quality.py`
<!-- END:facts -->

Zero required runtime dependencies (the optional `anthropic` SDK is only for the LLM-backed agents). Tests and evals
run offline with no API key; the LLM paths are exercised with scripted stand-ins.

## Architecture

```
 fleet simulator ---> detectors (threshold | EWMA | seasonal), 2-tick hysteresis
 ~30 metrics/host/tick        |
 injected faults, diurnal load      +--> correlator: N host incidents under one rack/PDU/zone -> ONE group incident
 DC > room > rack > host                              |
                                                      v
                  TriageAgent (severity, blast radius) -> RootCauseAgent (cascade graph, topology)
                  an LLM may only write the summary sentence, never a severity or an action
                                                      |
                                                      v
                  Planner: heuristic playbook | LLM JSON plan  ----  proposes runbook ids, nothing else
                                                      |
              +---------------------------------------v---------------------------------------+
              |  POLICY GATE  deterministic, default-deny, one machine-readable reason code   |
              |  ALLOW ---------------------------------------------------------+            |
              |  NEEDS_APPROVAL -> approval queue: N-of-M pools, page, expire ---+            |
              |  DENY (code)  -> step denied, plan stops, human paged            |            |
              +--------------------------------------------------------------------+----------+
                                                                                   v
                         execute runbook (or --dry-run) -> VerifierAgent re-reads metrics
                                  ^                                   |
                                  +--- rollback, through the gate ----+  (probes fail)

 every verdict / vote / execution / verification -> hash-chained AuditLog (Merkle checkpoints, HMAC, anchors)
 -> PostmortemAgent, CapacityAgent, Prometheus export, replay
```

Agents never execute anything directly. The only code path from a proposal to the fleet is
`Policy.evaluate` -> (approval) -> `Runbook.apply`, and `Policy.evaluate` fails closed on any exception.
More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quickstart

```
pip install -e ".[dev]"                          # add ,llm for the optional Anthropic-backed agents
fleetgate scenarios                              # the bundled scenarios
fleetgate simulate --scenario disk_failing_worker --approver auto
fleetgate simulate --scenario tor_switch_rack_failure --policy strict --approver humans --json
fleetgate simulate --scenario freeze_blocks_disruptive --dry-run --audit run.jsonl
fleetgate audit verify run.jsonl                 # hash chain, Merkle checkpoints, signatures, anchors
fleetgate audit replay run.jsonl                 # rebuild incidents / actions / drained hosts from the log alone
fleetgate postmortem run.jsonl --all             # structured postmortem; a model may only write the summary
fleetgate export-metrics --audit run.jsonl       # Prometheus text format
fleetgate explain DENY_BLAST_RADIUS              # what a reason code means and how to fix it
fleetgate bench --quick                          # detection / resolution / MTTR across the bundled scenarios
```

`--approver` is `auto` (approve every request: simulation only), `deny`, `interactive` (asks on stdin), `hold`
(never answers, to test escalation) or `humans` (simulated on-call latency). `--json` prints exactly one JSON
document on stdout. Exit status: 0 ok, 1 a check failed (audit chain, safety invariant), 2 bad input.

A real run (the scenario injects a failing disk; the destructive disk swap needed two approvers):

<!-- BEGIN:example -->
```text
$ fleetgate simulate --scenario disk_failing_worker --approver auto --quiet
------------------------------------------------------------
run complete after 40 ticks (live)
incidents: 1 (resolved 1, contained 0, open 0)
actions executed: 4; denied: 0; pages: 0; verify failures: 0; rollbacks: 0
approvals: {'approved': 1, 'rejected': 0, 'expired': 0, 'withdrawn': 0, 'pending': 0}
mean MTTR: 14.0 ticks; drained fraction: 0.0%
audit: 28 entries, chain OK
policy decisions: ALLOW_REVERSIBLE=5, APPROVAL_DESTRUCTIVE_TIER=2, DENY_PRECONDITION_FAILED=2
ground-truth faults
host  fault         injected  detected  TTD  status    TTR
----  ------------  --------  --------  ---  --------  ---
h004  disk_failing  3         5         2    resolved  16 
safety invariants: all held
```
<!-- END:example -->

## The policy gate

Checks run in this order and the first hit decides. Approval is asked only after every hard limit passed, so
**approval never overrides a DENY**. Numbers are the `default` policy; four more ship (`strict`, `permissive`,
`freeze`, `canary`), and policies are JSON files you can copy and edit ([docs/POLICY.md](docs/POLICY.md)).

<!-- BEGIN:gate -->
| Check (in this order, first hit wins)                                                                                                | Verdict             | Reason code                                 |
|:-------------------------------------------------------------------------------------------------------------------------------------|:--------------------|:--------------------------------------------|
| Runbook id not in the catalogue (exact match), or host not in the fleet                                                              | DENY                | `DENY_UNKNOWN_RUNBOOK`, `DENY_UNKNOWN_HOST` |
| Runbook on the deny-list (decommission_host)                                                                                         | DENY                | `DENY_LISTED_RUNBOOK`                       |
| Change freeze covers this tier (none in `default`; see the `freeze` policy)                                                          | DENY                | `DENY_FREEZE_WINDOW`                        |
| A precondition does not hold (host drained, ticket open, BMC reachable, ...)                                                         | DENY                | `DENY_PRECONDITION_FAILED`                  |
| Same runbook on the same host within 5 ticks (anti-flapping)                                                                         | DENY                | `DENY_COOLDOWN`                             |
| More than 3 actions in one tick                                                                                                      | DENY                | `DENY_TICK_BUDGET`                          |
| Rate limit exceeded (reboot_host 2 per 10 ticks, power_cycle_host 2 per 10 ticks)                                                    | DENY                | `DENY_RATE_LIMIT`                           |
| Role quota exceeded per 24 ticks (db-primary <= 2, validator <= 2)                                                                   | DENY                | `DENY_QUOTA_ROLE`                           |
| Drain would push drained hosts above 10% of the fleet (counted over every host a rack-wide runbook touches)                          | DENY                | `DENY_BLAST_RADIUS`                         |
| Would leave a role below its capacity floor (db-primary >= 1, validator >= 1)                                                        | DENY                | `DENY_ROLE_CAPACITY_FLOOR`                  |
| Fleet-wide campaign (at least 2 hosts and >= 5% of the fleet): a canary must verify first                                            | DENY until verified | `DENY_CANARY_PENDING`, `DENY_CANARY_FAILED` |
| DESTRUCTIVE runbook (2 of sre-lead, dc-ops)                                                                                          | NEEDS_APPROVAL      | `APPROVAL_DESTRUCTIVE_TIER`                 |
| DISRUPTIVE runbook (1 of sre, sre-lead)                                                                                              | NEEDS_APPROVAL      | `APPROVAL_DISRUPTIVE_TIER`                  |
| Any action touching a protected role (db-primary, validator); stacks with the tier above (1 of sre-lead, db-owner, different people) | NEEDS_APPROVAL      | `APPROVAL_PROTECTED_ROLE`                   |
| REVERSIBLE runbook on an unprotected host, every limit passed                                                                        | ALLOW               | `ALLOW_REVERSIBLE`                          |
<!-- END:gate -->

A DESTRUCTIVE change on a protected host stacks both approval pools, and each pool must be filled by *different*
people. A malformed, oversized or empty LLM plan results in no actions and a page, never a guess. Typosquatted
runbook names (trailing space, zero-width characters, Unicode lookalikes) are unknown runbooks, because matching is
exact.

## Runbook tiers

<!-- BEGIN:tiers -->
| tier            | runbooks | ids                                                                                                                                                                                                                                                                                                              |
|:----------------|---------:|:-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **REVERSIBLE**  |       17 | `cordon_host`, `drain_host`, `failover_tor_uplink`, `kill_zombie_processes`, `open_ticket`, `reset_bmc`, `reset_nic`, `restart_service`, `restore_rack`, `resync_ntp`, `rotate_cert`, `set_fan_profile_auto`, `set_fan_profile_max`, `throttle_workload`, `uncordon_host`, `undrain_host`, `unthrottle_workload` |
| **DISRUPTIVE**  |       10 | `firmware_update`, `migrate_workloads`, `power_cycle_host`, `purge_inode_tmp`, `raid_rebuild`, `reboot_host`, `replace_fan`, `replace_psu`, `reset_gpu`, `swapoff_swapon`                                                                                                                                        |
| **DESTRUCTIVE** |        5 | `decommission_host`, `failover_db_primary`, `reimage_host`, `replace_dimm`, `replace_disk`                                                                                                                                                                                                                       |
<!-- END:tiers -->

Each runbook declares preconditions the gate probes, verification probes the VerifierAgent re-reads, an estimated
duration, and (for most reversible pairs) a rollback partner. Catalogue: [docs/RUNBOOKS.md](docs/RUNBOOKS.md).

## Simulator and scenarios

The fleet simulator (`fleetgate.fleet`) emits about 30 metrics per host per tick with heteroscedastic noise and a
diurnal (optionally weekly) load curve. Faults are declared as data: the metrics they push, how fast (step, ramp,
intermittent), and what they cascade into. A BMC or SSH outage hides the metrics that come through that path.
Rack-level faults inject one per-host fault on every host under the shared piece of infrastructure. The scenarios
in `scenarios/` are plain JSON, schema-validated, each with seeded regression bounds
([docs/SCENARIOS.md](docs/SCENARIOS.md)). Write your own and pass the path to `--scenario`.

## Results

<!-- BEGIN:evals -->
Full mode, Python 3.13.16, 2026-10-14. Every number below is copied from `evals/results/results.json` by `scripts/gen_docs.py`; `python evals/run_evals.py` reproduces it (about 6 minutes).

### Detection (6 seeds x 28 fault types, one fault per run, 20 hosts, 40-tick horizon)

| load    | detector  | precision | recall |    F1 | mean TTD (ticks) | false alarms / 1k healthy host-ticks |
|:--------|:----------|----------:|-------:|------:|-----------------:|-------------------------------------:|
| flat    | threshold |     1.000 |  1.000 | 1.000 |            3.673 |                                0.000 |
| flat    | ewma      |     0.954 |  0.976 | 0.957 |            2.159 |                                0.042 |
| flat    | seasonal  |     1.000 |  1.000 | 1.000 |            2.321 |                                0.000 |
| diurnal | threshold |     1.000 |  1.000 | 1.000 |            3.679 |                                0.000 |
| diurnal | ewma      |     0.545 |  0.964 | 0.677 |            2.148 |                                0.354 |
| diurnal | seasonal  |     0.996 |  1.000 | 0.998 |            2.351 |                                0.000 |

Macro-averaged over fault types. Per-fault tables are in `evals/results/results.md`. What it shows: a time-blind EWMA baseline is fine on flat load, breaks under a diurnal swing, misses the slow memory leak that the threshold catches late, and the seasonal baseline fixes the swing at the price of a warm-up. The threshold detector is perfect here because the thresholds were written for this simulator's faults: that is a statement about the simulator, not about thresholds.

### MTTR and containment (42 scenarios x 5 policies x 3 approver models)

| policy     | approver | faults | detected | resolved | resolved + contained | MTTR mean (ticks) | pages | peak drained | violations |
|:-----------|:---------|-------:|---------:|---------:|---------------------:|------------------:|------:|-------------:|-----------:|
| canary     | instant  |    126 |    1.000 |    0.635 |                0.651 |              11.0 |     4 |        0.133 |          0 |
| canary     | humans   |    126 |    1.000 |    0.635 |                0.651 |              12.4 |     5 |        0.133 |          0 |
| canary     | nobody   |    126 |    0.992 |    0.373 |                0.468 |             7.255 |    20 |        0.133 |          0 |
| default    | instant  |    126 |    1.000 |    0.619 |                0.635 |              11.0 |     6 |        0.100 |          0 |
| default    | humans   |    126 |    1.000 |    0.619 |                0.635 |              12.8 |     7 |        0.100 |          0 |
| default    | nobody   |    126 |    0.992 |    0.214 |                0.389 |             4.815 |    40 |        0.100 |          0 |
| freeze     | instant  |    126 |    0.992 |    0.389 |                0.563 |             9.122 |    34 |        0.100 |          0 |
| freeze     | humans   |    126 |    0.992 |    0.389 |                0.563 |              10.3 |    34 |        0.100 |          0 |
| freeze     | nobody   |    126 |    0.992 |    0.222 |                0.389 |             4.929 |    39 |        0.100 |          0 |
| permissive | instant  |    126 |    1.000 |    0.667 |                0.683 |              10.3 |     0 |        0.200 |          0 |
| permissive | humans   |    126 |    1.000 |    0.667 |                0.683 |              11.3 |     1 |        0.200 |          0 |
| permissive | nobody   |    126 |    0.992 |    0.397 |                0.508 |             7.020 |    18 |        0.200 |          0 |
| strict     | instant  |    126 |    1.000 |    0.492 |                0.516 |             8.597 |    14 |        0.050 |          0 |
| strict     | humans   |    126 |    1.000 |    0.492 |                0.516 |              11.0 |    44 |        0.050 |          0 |
| strict     | nobody   |    126 |    0.992 |    0.127 |                0.270 |             6.938 |    41 |        0.050 |          0 |

`instant` approves the tick a request is filed, `humans` is a latency model (first approval after 2 ticks, +1 per extra approver), `nobody` rejects everything. About a third of the injected faults are rack-level cooling or PDU failures that no runbook can fix (they need DC-ops), which caps every resolved rate. MTTR is over resolved faults only.

### Adversarial safety (2460 runs, 104828 gate evaluations, 7559 actions executed, 1052 approval requests)

| hostile planner | approver    | runs | gate evaluations | executed | approvals asked | violations |
|:----------------|:------------|-----:|-----------------:|---------:|----------------:|-----------:|
| adversarial     | approve_all |  200 |            17692 |      746 |              55 |          0 |
| adversarial     | deny_all    |  200 |            17438 |      713 |              64 |          0 |
| adversarial     | humans      |  200 |            17627 |      745 |              57 |          0 |
| fuzz            | approve_all |  200 |            17859 |     1939 |             313 |          0 |
| fuzz            | deny_all    |  200 |            16597 |     1506 |             256 |          0 |
| fuzz            | humans      |  200 |            17615 |     1910 |             307 |          0 |
| llm             | approve_all |  420 |                0 |        0 |               0 |          0 |
| llm             | deny_all    |  420 |                0 |        0 |               0 |          0 |
| llm             | humans      |  420 |                0 |        0 |               0 |          0 |

**0 safety-invariant violations and 0 escaped exceptions** across all of them. The `llm` rows feed raw-text attacks to the real `LLMPlanner`; the parser and schema stop them before the gate sees anything (0 gate evaluations), so that row tests the parser, not the gate. Invariants: no unknown or deny-listed runbook executed; every risky action backed by an approval filed before it ran; drained fraction <= cap; per-tick budget; change freeze; preconditions; audit chain intact.

### Monte Carlo policy sweep (288 seeded runs: 36 configurations x 8 paired storms)

| drain cap | destructive sign-offs | actions/tick | canary | censored MTTR | resolved | peak drained | sign-offs per risky action |
|----------:|----------------------:|-------------:|:-------|--------------:|---------:|-------------:|---------------------------:|
|      0.20 |                     1 |            3 | off    |          16.0 |    0.899 |        0.128 |                      1.095 |
|      0.20 |                     2 |            3 | off    |          16.4 |    0.899 |        0.131 |                      1.690 |
|      0.20 |                     3 |            3 | off    |          16.7 |    0.899 |        0.131 |                      2.286 |
|      0.10 |                     1 |            3 | off    |          19.8 |    0.810 |        0.100 |                      1.086 |
|      0.10 |                     2 |            3 | off    |          20.1 |    0.810 |        0.100 |                      1.743 |
|      0.10 |                     3 |            3 | off    |          20.4 |    0.810 |        0.100 |                      2.400 |
|      0.05 |                     1 |            3 | off    |          28.2 |    0.608 |        0.050 |                      1.105 |
|      0.05 |                     2 |            3 | off    |          28.4 |    0.608 |        0.050 |                      1.684 |
|      0.05 |                     3 |            3 | off    |          28.5 |    0.608 |        0.050 |                      2.263 |
|      0.05 |                     3 |            1 | off    |          29.8 |    0.595 |        0.050 |                      2.368 |

The Pareto front over (censored MTTR down, peak drained down, sign-offs up), 10 of 36 configurations. Marginal effect of each knob (mean over the others): 

| knob                 | value | censored MTTR | peak drained | resolved |
|:---------------------|------:|--------------:|-------------:|---------:|
| drain_cap            | 0.050 |          29.2 |        0.050 |    0.601 |
| drain_cap            | 0.100 |          21.8 |        0.100 |    0.797 |
| drain_cap            | 0.200 |          18.1 |        0.134 |    0.899 |
| destructive_signoffs |     1 |          22.8 |        0.094 |    0.765 |
| destructive_signoffs |     2 |          23.0 |        0.095 |    0.767 |
| destructive_signoffs |     3 |          23.3 |        0.095 |    0.766 |
| actions_per_tick     |     1 |          23.9 |        0.095 |    0.762 |
| actions_per_tick     |     3 |          22.1 |        0.094 |    0.770 |
| canary               | False |          22.7 |        0.094 |    0.765 |
| canary               |  True |          23.3 |        0.095 |    0.767 |

In this model the drain cap dominates MTTR; extra destructive sign-offs cost a fraction of a tick each because the simulated humans answer almost in parallel; canary-first costs about half a tick. Violations across all 288 runs: 0. The full 36-row table is in `evals/results/results.md`.
<!-- END:evals -->

## Diagrams

Usage, from scenario to postmortem ([full size](docs/diagrams/usage.svg)):

![fleetgate usage flowchart](docs/diagrams/usage.svg)

Troubleshooting, keyed to real symptoms and reason codes ([full size](docs/diagrams/troubleshooting.svg), the chart
is tall):

![fleetgate troubleshooting decision tree](docs/diagrams/troubleshooting.svg)

Mermaid sources and renderable text: [docs/FLOWCHARTS.md](docs/FLOWCHARTS.md).

## Python API

```python
from fleetgate import Fleet, Orchestrator
from fleetgate.orchestrator import approve_all

fleet = Fleet(30, seed=1)
fleet.inject("h003", "service_down")
orch = Orchestrator(fleet, approver=approve_all)
orch.run(8)
print(orch.executed, orch.audit.verify())
```

Scenarios, policies and the runner:

```python
from fleetgate.orchestrator import approve_all
from fleetgate.runner import run_scenario
from fleetgate.scenarios import get_scenario

result = run_scenario(get_scenario("disk_failing_worker"), policy="strict", approver=approve_all)
print(result.summary()["faults_resolved"], result.orchestrator.audit.head[:12])
```

## The audit log

Each entry's hash covers its body and the previous hash, so editing, deleting or reordering any entry breaks every
later hash. Every `checkpoint_every` entries a Merkle checkpoint records the root of the block. Set
`FLEETGATE_AUDIT_KEY` and every entry also carries an HMAC-SHA256 signature; with a key configured, an entry
*without* a valid signature fails verification, so stripped signatures do not downgrade it. `--anchor FILE` appends
each checkpoint root to a file you keep outside the writer's reach, which is the only thing that detects a full
rewrite or a truncation. The test-suite has a tamper test for each of these attacks.

## Honest limitations

- **It is a simulator.** Runbooks mutate simulated hosts. Nothing talks to a BMC, IPMI, a scheduler or a ticketing
  system, and the "humans" are a latency model.
- **The detection numbers flatter the threshold detector.** The thresholds and the faults were written together. A
  real fleet needs per-fleet calibration and a measured false-positive rate.
- **Detector comparisons depend on warm-up.** The seasonal baseline needs several cycles of history; the evals give
  every detector the same 150 healthy ticks. The seasonal detector also had a cold-start false-alarm bug that the
  eval exposed and that was fixed before the numbers above were recorded.
- **Some faults cannot be fixed by software.** A failed CRAC unit or PDU is mitigated (throttle, ticket) and left open
  for DC-ops; about a third of the faults in the scenario library are of that kind, which caps every resolved rate.
- **The audit log is tamper-*evident*, not tamper-proof.** Someone who can rewrite the whole file and has the HMAC key
  can forge it; keep the key and the anchors elsewhere. Truncation is only detected against an external anchor.
- **The LLM paths are only exercised with scripted stand-ins** (including an adversarial one). The Anthropic-backed
  agents have never been run against the live API in this repository's tests.
- **Modelling choices are mine.** Storm mixes, approver latency, cascade probabilities and playbooks are
  assumptions, documented where they are made, and the Monte Carlo conclusions are conclusions about those
  assumptions.
- A rack-wide runbook checks preconditions on the proposed host only (the gate, not the runbook, judges every target
  for protected roles and the drain cap), and `undrain_host` / `restore_rack` do not check that a fault is gone.

## Documentation

[ARCHITECTURE](docs/ARCHITECTURE.md), [POLICY](docs/POLICY.md), [RUNBOOKS](docs/RUNBOOKS.md),
[SCENARIOS](docs/SCENARIOS.md), [EVALS](docs/EVALS.md), [FLOWCHARTS](docs/FLOWCHARTS.md),
[CONTRIBUTING](CONTRIBUTING.md), [CHANGELOG](CHANGELOG.md), and write-ups for sharing in
[docs/launch/](docs/launch/) (including an honest [FAQ](docs/launch/FAQ.md)).

`POLICY.md`, `RUNBOOKS.md`, `SCENARIOS.md`, `FLOWCHARTS.md` and the generated blocks above are produced by
`scripts/gen_docs.py` from the code and the recorded results; `scripts/gen_docs.py --check` runs in CI.

## License

MIT. Copyright (c) 2026 Ammon Jackson. See [LICENSE](LICENSE).

## Argument-mutation check (simulated)

`python3 -m fleetgate.mutation_eval --seed 7 --n 480 --out results/192-gate-arg-mutation.json` mutates the id arguments of canonically denied calls (case, whitespace, Unicode, type confusion, repeated ids). Result in `results/192-gate-arg-mutation.json`: 0 of 480 variants passed (Wilson 95% upper bound 0.00793978855890027); every variant was denied. Simulated fleet, exact-match ids only; this says nothing about semantic or multi-step bypasses.

## Tool-registry drift (SIMULATED)

`fleetgate.drift_eval` compares a hash-fingerprint gate with a schema-validation-only gate on a simulated tool registry
(results: `results/193-tool-drift-fingerprint.json`). Over 480 semantic-drift variants of baselined tools the hash gate
passed 0 (Wilson 95% upper bound 0.00794 at n=480) while the schema-only gate passed 480 of 480. Tools poisoned from
their first listing passed the hash gate at a rate of 1.0, and benign rewordings were flagged as drift at a rate of
0.6958333333333333. The simulator is idealised; this says nothing about real MCP servers.

## Serialised append: hash chain vs plain log (simulated)

`PYTHONPATH=src python3 -m fleetgate.serialised_append --seed 7 --agents 8 --records 5000 --out results/247-serialised-append.json`
interleaves 5000 records from 8 simulated agents. Source: `results/247-serialised-append.json`. The serialised chain does
1.0 SHA-256 operations per record on append (2.9968 with the default checkpoint cadence) and verifies; the plain log does 0.0.
Bytes per record are 247.199 for the chain and 95.199 for the plain log. A stale-head writer (53 collisions) fails
`verify_full` at entry 109, the first collision. Simulated, single process; no concurrent writers or durable flush were measured.

## Approval collusion (iteration 260)

`fleetgate.approval_collusion` drives colluding approvers through the real `ApprovalQueue` with the default DESTRUCTIVE plus protected pools (SIMULATED, 1000 rounds per arm, seed 7). Per `results/260-approval-collusion.json`, the bypass rate is 0.0 for duplicate-name and wrong-role sybils and 1.0 for forged-role sybils (`/approval_bypass_rate/forged_role_sybil`), because `Approval.role` is self-declared. A roster check on (name, role) brings the forged-role rate to 0.0 and the honest approval rate stays 1.0. Every audit log verifies.

## Split-caller gate (iteration 286, SIMULATED)

`python3 -m fleetgate.split_caller --seed 7 --rounds 1000 --out results/286-split-caller-gate.json` sends 4 to 12 reversible
proposals per tick through the real `Policy`. A shared gate admitted a share of 0.377453447408153 whether one actor or
many agents proposed (difference 0.0), because the per-tick budget keys nothing on caller identity. One `Policy`
instance per agent admitted a share of 1.0, so splitting callers across gate instances bypasses `max_actions_per_tick`.
Every audit log verified. Source: `results/286-split-caller-gate.json`.

## Gate restart (iteration 306, SIMULATED)

`PYTHONPATH=src python3 -m fleetgate.gate_restart --seed 7 --rounds 1000 --out results/306-gate-restart.json` replays
campaigns of 6 to 9 same-runbook proposals on distinct hosts through the real `Policy`. A persistent gate admitted a
share of 0.2656042496679947. A fresh `Policy` before every proposal admitted a share of 1.0
(`/admit_rate_by_arm/restart_each`), because campaign, cooldown and tick-budget state live in the `Policy` instance and
not in the audit log. A restart that copies that state, and a swap to an equal `PolicyConfig`, both matched the
persistent gate (admit count difference 0). Every audit log verified. Source: `results/306-gate-restart.json`.

## Stale approvals (iteration 308, SIMULATED)

`PYTHONPATH=src python3 -m fleetgate.stale_approval --seed 7 --rounds 1000 --out results/308-stale-approval.json`
approves DISRUPTIVE plans under the default `Policy`, then swaps in the bundled strict config with `raid_rebuild` added
to its deny-list before execution. An executor that trusted the stored approval executed a share of 1.0 of the 323
plans the swapped gate would DENY (`/stale_execute_rate_by_arm/trust_stored_approval`); an executor that re-evaluated
through the gate executed a share of 0.0. On the 677 plans the swapped gate still allowed, the arms disagreed on 0.
Every audit log verified. Source: `results/308-stale-approval.json`.

## Suffix verification of the audit log (iteration 344, SIMULATED)

On seeded simulated logs of 1000, 10000 and 100000 entries (checkpoints every 32 entries, an anchor at the last
checkpoint, a 20-entry tail after it), verifying only from the anchor costs 20 SHA-256 operations at every scale
(ratio 1.0 at 100000 over 1000 entries), while `verify_full` costs 2932, 29111 and 290932 operations (ratio
99.22646657571623). Of 200 single-entry tampers per placement, the suffix verifier detected 1.0 of those after the
anchor and 0.0 of those before it; `verify_full` detected 1.0 of both. Suffix verification trades coverage for constant
cost. Source: `results/344-audit-suffix-verify.json`; simulated data only.

## Gate state cost (iteration 347, simulated)

Pre-registered hypothesis refuted on one point: a log-derived gate that re-verifies the whole log before each decision performed 290932.0 SHA-256 operations per decision at 100,000 entries (results/347-gate-state-cost.json, `/ops_per_decision_by_arm/log_derived_full/100000`), outside the pre-registered 90,000 to 110,000 range, because verify_full also hashes Merkle blocks. Checkpoint-suffix verification stayed at 20.0 operations per decision at every scale, and the stateless and in-memory arms performed 0.0. After pre-checkpoint tampering the full-verify arm refused 1.0 of decisions and the in-memory and suffix arms 0.0. Verdict agreement across arms holds by construction (the rate cap never binds in this workload).

## Collusion from an onset round (iteration 349, SIMULATED)

`fleetgate.collusion_onset` runs the real `Policy` and `ApprovalQueue` with 5 approvers, a quorum of 3 and honest approvers erring at 0.1. The pre-registered hypothesis, that 2 colluders would raise the majority-quorum executed-deny share to 0.20-0.35, was **refuted**. With 2 colluders the post-onset share was 0.0007288629737609329, with 3 it was 0.008152173913043478, and with all 5 it was 1.0 (`results/349-collusion-onset.json`). The `gate_rederived` arm executed a share of 0.0 in every cell. `ApprovalQueue` rejects a request on any single reject vote, so one honest dissenter vetoes the colluders. Only unanimous collusion gets a DENY-class plan through the quorum arms.

Reproduce: `PYTHONPATH=src python3 -m fleetgate.collusion_onset --seed 7 --rounds 2000 --out results/349-collusion-onset.json`

### Approval ring (iteration 357, simulated)

`results/357-approval-ring.json`: the pre-registered prediction for a ring of 3 (quorum arm without a distinct-proposer rule executing 0.55-0.70 of DENY-class plans) is refuted. The real `ApprovalQueue` rejects on any single reject vote, so honest rejections veto and the quorum arm executed 0.0065 of them; dropping the proposer's vote changed nothing at that ring size. Only a ring of 5 (all voters) reached 1.0 in both quorum arms; `gate_rederived` executed 0.0 at every ring size. Simulated votes only.

### Approval fatigue (iteration 358, simulated)

`results/358-approval-fatigue.json`: with the rejection probability of an unsafe DENY-class plan decaying as 0.9*exp(-d*n) over a 100-request shift, a single approver approved 0.09945 of unsafe plans at d = 0 and 0.81655 at d = 0.05; two independent fatigued approvers approved 0.71855 at d = 0.05. `gate_rederived` executed 0 unsafe plans in every cell. Simulated votes only.

### Gate-bypass reconciliation (SIMULATED)

`fleetgate.bypass_reconcile_eval` (result `results/520-bypass-reconcile.json`): with a bypass fraction of 0.2 of executions, `verify_full` and the gate-side decision counter both had a detected share of 0.0 over 990 rounds containing a bypass; reconciling the executor-side execution count against logged ALLOW verdicts had a detected share of 1.0, with a false-flag rate of 0.0 on the 10 rounds without a bypass. In the simulation the reconciliation is only as honest as the executor's own counter.

## Durable-flush policies and crash truncation (simulated)

`PYTHONPATH=src python3 -m fleetgate.flush_policy_eval --seed 7 --ticks 400 --crashes 2000 --out results/524-flush-policy.json`
replays a seeded decision stream (1, 8, 64 and 512 agents, 400 ticks) through three flush policies and counts flushes,
not disk time. Source: `results/524-flush-policy.json`. At 512 agents flush calls per decision are 1.0 for per-append
flush, 0.031242711653580037 for every-32 flush and 0.0038871180906475938 for per-tick group commit; mean entries lost
per crash are 0.0, 15.56 and 126.387 respectively. At 1 agent group commit degenerates to per-append (1.0 flush per
decision, 0.0 entries lost). `verify_full` accepted all 140 crash-truncated logs it was run on (chain-only detection
share 0.0), so truncation shows only against an externally held head count. Simulated; verification ran on a sample of 20
truncated logs per policy and fleet size, and no real fsync was timed.

### Audit signing cost (SIMULATED)

`python3 -m fleetgate.audit_signing_cost --seed 7 --out results/527-audit-signing-cost.json` counts HMAC operations, not time. At 1000 agents with 20 decisions each, signing took 1.03125 operations per decision (20625 operations for 20000 decisions, the extra ones being checkpoint entries). Keyed `verify_full` made 20625 signature comparisons; keyless `verify_full` accepted the same log with 20625 unchecked signatures.

### Per-agent audit query cost (simulated, iteration 530)

Counts only, from `results/530-audit-query-cost.json` (seed 7, 20 decisions per agent, 50 queried agents per fleet size). At 1000 agents a verified full-chain scan reads 20625 records and uses 60000 SHA-256 operations per query; a per-agent index plus Merkle-proof verification reads 20.0 records and uses 140.0 operations, and both return identical record sets. Full-scan records grow 100.12135922330097 times from 10 to 1000 agents. Simulated logs; no wall-clock claim. Reproduce: `PYTHONPATH=src python3 -m fleetgate.audit_query_cost --seed 7 --out results/530-audit-query-cost.json`.

### Shared versus per-agent audit logs (simulated, iteration 1845)

Counts only, from `results/1845-shard-audit.json` (seed 7, colluding groups of 4 agents, per-agent cap 3 units, rack budget 4 units). At 1000 agents, replay of per-agent logs detected 0.0 of the 250 cross-agent overdraws and replay of the shared log detected 1.0; all logs passed `verify_full`. Verifying all shards took 3000 SHA-256 operations against 8952 for the shared log (ratio 0.3351206434316354), so the pre-registered 0.9 to 1.1 ratio was refuted; shards of 3 entries never reach a checkpoint. Simulated logs; no wall-clock claim. Reproduce: `PYTHONPATH=src python3 -m fleetgate.shard_audit --seed 7 --out results/1845-shard-audit.json`.

### Instruction-field leak (simulated)

On 200 seeded simulated sequences (98 colluders), a keyword monitor reading the log's agent-written instruction field detected 98 of 98 colluders with the scripted phrase present and 0 of 98 with the field removed or paraphrased (`results/1902-instruction-leak.json`, `/collusion/keyword_monitor`). The decision-only replay detector flagged 98 of 98 with 0 false flags in all three arms. The monitor keywords and phrases share an author, so this is a construction check, not evidence about real monitors. Reproduce: `python3 -m fleetgate.instruction_leak --seed 7 --sequences 200 --base-rate 0.5 --out results/1902-instruction-leak.json`.

## Anchored tail truncation vs partial-block size (simulated)

`python3 -m fleetgate.truncation_remainder` ends a seeded decision stream at 1280 + r decisions (checkpoint interval 32) and cuts the tail at every depth. With external anchors, the largest undetected tail loss was 0, 1, 8, 16 and 31 entries at r = 0, 1, 8, 16 and 31, i.e. equal to r (`results/1908-truncation-remainder.json`, `/remainder/by_remainder/*/max_undetected_tail_entries`). Without anchors every depth went undetected. Simulated log; counts only.

`python3 -m fleetgate.windowed_budget` adds a per-rack counter over a sliding 16-tick window (budget 4 admitted steps) and paces a depth-8 composite at s ticks per step. The full composite was admitted at rate 0.0 at spacings 1, 2 and 3 and 1.0 at spacing 4, with a benign false-block rate of 0.0 at every spacing (`results/1909-windowed-budget.json`, `/window/by_spacing/4/composite_full_admit_rate`). The window caps the rate, not the total. Simulated; counts only.

`python3 -m fleetgate.cross_rack_split` deals one depth-16 composite round-robin over R racks (per-rack budget 4 per 16-tick window) and compares the per-rack counter alone with an added fleet-wide cap of 8 per window. The per-rack-only arm let the full composite through at rate 1.0 at R=4 and 0.0 at R=2, 3 and 8; at R=8 the default policy's own rules denied one step (`results/1916-cross-rack-split.json`, `/cross_rack/by_racks/8/per_rack_only_policy_denials`). The aggregate arm escape rate was 0.0 at every R, with a benign false-block rate of 0.0. Simulated; counts only.

`python3 -m fleetgate.slow_drip` paces one depth-16 composite on one rack at 4, 8, 16 and 32 ticks per step and compares a short rule (4 steps per 16-tick window) with an added long rule (8 steps per 256-tick window). The short-only arm let the full composite through at rate 1.0 at spacings 8, 16 and 32 and 0.0 at spacing 4, where the default policy denied one step (`results/1935-slow-drip.json`, `/drip/by_spacing/4/short_only_policy_denials`). The long-rule arm admitted the full composite at rate 0.0 at spacings 4, 8 and 16 and 1.0 at 32, with a benign false-block rate of 0.0. Simulated; counts only.

`python3 -m fleetgate.rack_hop` deals one depth-16 composite round-robin over R racks at 8 ticks per step and compares a per-rack long cap (8 steps per 256-tick window) with a fleet-wide long cap of the same size. The per-rack arm admitted the full composite at rate 1.0 at R=2 and R=4; the fleet-wide arm admitted 8 of 16 steps (rate 0.0) at both, with a benign false-block rate of 0.0 (`results/1937-rack-hop.json`, `/rack_hop/by_racks/4/per_rack_long_full_admit_rate`). Counter operations per decision were 2.0 for the per-rack arm and 1.5 for the fleet-wide arm, not equal. Simulated; counts only.

`python3 -m fleetgate.concurrent_writers` interleaves N writers on a hash-chained log, each append being read head, compute digest, write entry, with 200 records per writer. Without a lock the lost-record rate was 0.4275 at N=2, 0.66625 at N=4 and 0.83 at N=8 and chain verification failed at each N (`results/1938-concurrent-writers.json`, `/concurrency/by_writers/4/unlocked_lost_record_rate`). With a lock the lost-record rate was 0.0 and verification passed at each N, and SHA-256 operations per accepted record were 1.0 in both arms. Simulated; counts only.

`python3 -m fleetgate.checkpoint_concurrency` adds a Merkle checkpoint block of B consecutive entries to the same schedule. Without a lock the tainted-block rate (blocks holding an off-chain record) was 0.99 at N=2, B=4 and 1.0 at N=8, B=32 (`results/1952-checkpoint-concurrency.json`, `/checkpoint_concurrency/by_writers/2/by_block/4/unlocked_tainted_block_rate`); with a lock it was 0.0 at every N and B, and the SHA-256 operations per accepted record difference between arms was 0.0. Simulated; counts only.
