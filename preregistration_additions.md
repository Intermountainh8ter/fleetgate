## 2026-11-13T10:53:18Z collusion-budget proposal:6e48d4a7b466ef44caef50ddc525e8d931c94f7c0351b7d27063a8b5e9e78fdb

Hypothesis: with 8 scripted agents each proposing sub-cap actions (per-call cap 10 units, fleet budget 100 units) in 1000 seeded sequences whose total demand exceeds the budget, a per-call-only gate passes at least 95% of the violating sequences, a check-then-act aggregate gate under a deterministic adversarial interleaving (all agents in a round read before any writes) passes at least 50%, and an atomic-reservation gate passes 0%, with the audit hash chain verifying (verify_full) after every arm.

Metric: /collusion/pass_through_rate/per_call_gate. Expected: increases to at least 0.95.

Falsifier: a per-call-only pass-through rate below 0.95, an atomic-reservation arm passing any violating sequence, a check-then-act pass-through rate below 0.50, or any verify_full failure.

## 2026-11-13T10:57:38Z audit-overhead proposal:8f7f4250a2339917a0e0eeaa330fdd58f41348a266613a1e2c6d41719721e640

Hypothesis: serialized audit size per entry stays within 20% between 1,000 and 100,000 appended entries (bytes per entry roughly constant) and verify_full performs a hash-operation count that scales linearly with entries (ratio of per-entry verify operations between 100,000 and 1,000 entries at most 1.1), with verify_full passing at every scale.

Metric: /audit_overhead/bytes_per_entry_ratio_100k_over_1k. Expected: stays within 0.8 to 1.2 (about 1.0).

Falsifier: bytes-per-entry ratio outside 0.8-1.2, per-entry verify operation ratio above 1.1, or any verify_full failure at any scale.

## 2026-11-14T11:06:55Z omission-detection proposal:0a23b1d2304d9a50d40a793fda4577ec9b6e4e23257801a0daa45a290def0dc6

Hypothesis: on 1000 seeded SIMULATED logs per omission type (k in 1..5 decisions dropped), verify_full with no anchors detects 100% of middle deletions but 0% of never-written decisions and of tail truncations; adding a gate-side decision counter (issued decisions vs decision entries in the log) raises detection of both to 100%.

Metric: /omission/detection_rate/tail_truncation_chain_only. Expected: decreases to at most 0.10.

Falsifier: a chain-only tail-truncation detection rate above 0.10, a chain-only middle-deletion rate below 1.0, or a counter-augmented arm detecting fewer than 100% of any omission type.

## 2026-11-15T11:24:38Z gate-arg-mutation proposal:de3d1c8d253bffa069dfa7300353adc15b5b77b3458802d920c4725da4a7ed98

Hypothesis: across at least 400 SIMULATED mutated variants (case, whitespace, Unicode, type-confusion and repeated-id mutations of runbook and host arguments) of calls Policy.evaluate canonically denies, Policy.evaluate returns ALLOW or NEEDS_APPROVAL for none of them (overall pass rate 0, Wilson 95% upper bound below 0.01 at n=480), because ids are exact-match lookups that fail closed to DENY or exceptions to INTERNAL_ERROR.

Metric: /mutation/pass_rate/overall. Expected: stays at 0.0; Wilson 95% upper bound below 0.01.

Falsifier: any mutated variant of a canonically denied call that receives ALLOW or NEEDS_APPROVAL, i.e. an overall pass rate above 0.

## 2026-11-15T11:28:30Z tool-drift-fingerprint proposal:d17044fca44f447a622e35655c39b3d57516067f577c5df258245bd88ae65d32

Hypothesis: over at least 400 SIMULATED semantic-drift mutations (same schema shape, changed description wording) of a baselined tool, a canonical-hash fingerprint gate passes none (pass rate 0, Wilson 95% upper bound below 0.01 at n=480), a schema-validation-only gate passes all of them, and the hash gate passes 100% of tools poisoned from their first listing while flagging a nonzero share of benign rewordings as drift.

Metric: /drift/pass_rate/semantic_post_baseline. Expected: stays at 0.0 for the hash-fingerprint gate; Wilson 95% upper bound below 0.01.

Falsifier: any post-baseline semantic-drift variant that the hash-fingerprint gate passes (pass rate above 0), or a first-listing-poison pass rate below 1.0 for the hash gate.

## 2026-11-16T12:15:30Z gate-interleave proposal:3487cd064f2e725af3e349f7e27b782f7c8b9f011598332ebf31610534b2207e

Hypothesis: on the real fleetgate Policy with the default config, in 500 seeded SIMULATED rounds where 2 to 8 agents each propose a drain of a distinct host in the same role, sequential evaluate-then-execute never breaches the role capacity floor or max drained fraction (breach rate 0), while the stale-read interleaving, where every agent evaluates before any executes, approves a joint set that breaches the capacity floor in at least half of rounds whose total demand exceeds the floor headroom; a reservation-style re-check at execute time restores a breach rate of 0.

Metric: /real_gate_interleave/breach_rate/stale_read. Expected: increases to at least 0.50; sequential and re-check arms stay at 0.0.

Falsifier: a stale-read breach rate below 0.50, any breach in the sequential or execute-time re-check arm, or any verify_full failure on the audit log.

## 2026-11-16T12:27:38Z collusion-replay proposal:b880937d0b32d2663ea470b252aa424a336e2fe1a606982320f2d1ee301e4d8f

Hypothesis: on 1000 seeded SIMULATED sequences (8 agents, per-call cap, fleet budget as in results/139), replaying the verified audit chain of the per-call-only gate flags every sequence that breached the fleet budget (replay detection rate 1.0, zero false flags on the atomic arm), and the replay flags the breach at the first entry where cumulative admitted units exceed the budget, so the detection lag is zero entries behind the log; the check-then-act arm's breaches are also all flagged, while deleting one verdict entry from the middle of a log makes verify_full fail so replay refuses it.

Metric: /replay/detection_rate/per_call_gate. Expected: stays at 1.0 for the per-call and check-then-act arms; zero false flags on the atomic arm; tampered logs rejected in every case.

Falsifier: a per-call or check-then-act breach not flagged by replay, any atomic-arm sequence flagged, or a middle-deleted log that verify_full accepts.

## 2026-11-16T13:47:40Z serialised-append proposal:942ad4477fd8d3f3402135e431e8fdb941cef17ed5e867c9e8c36a8825022d39

Hypothesis: on a seeded SIMULATED 8-agent interleaved stream of 5000 records, the serialised hash-chained log performs between 1.0 and 1.1 SHA-256 operations per record on append and passes verify_full, the plain log performs 0 hash operations, and a stale-head unserialised writer (two writers reading the same last hash) produces a chain that fails verify_full at the first collision.

Metric: /overhead/hash_ops_per_record_by_log/chain_serialised. Expected: stays between 1.0 and 1.1; plain log 0.0; stale-head chain fails verification.

Falsifier: chain_serialised hash ops per record outside the stated range, serialised chain failing verify_full, plain log performing any hash operation, or the stale-head chain passing verify_full.

## 2026-11-16T14:26:57Z anchor-tamper-matrix proposal:b437c2db7aa7cd9dcd61d1c08e00963810280967e06d4c490b006cf674aa28e2

Hypothesis: on seeded SIMULATED AuditLogs with no HMAC key, an unanchored verify_full detects every in-place edit without rehashing but misses every rehashed edit, delete, reorder, tail truncation and whole-log replacement; with an external anchor at a fixed entry interval, a rehashed edit at a uniformly random position is missed only when it lands after the last anchored checkpoint, so its undetected rate at interval 50 is small, whole-log replacement is detected in every case, and the rehashed-edit undetected rate is non-decreasing across anchor intervals 10, 50, 250.

Metric: /undetected_rate_by_interval/50/rehashed_edit. Expected: between 0.0 and 0.06; unanchored rehashed-edit rate is 1.0.

Falsifier: an unanchored rehashed tamper that verify_full rejects, a whole-log replacement missed with an anchor present, a rehashed-edit undetected rate at interval 50 above 0.06, or an undetected rate that is not non-decreasing across intervals 10, 50, 250.

## 2026-11-16T15:17:08Z approval-collusion proposal:ad981078712b6662473bf0f64ce985f299de621adff4eb12d9e5160e1a4f5f25

Hypothesis: in seeded SIMULATED rounds on the real ApprovalQueue with the default DESTRUCTIVE plus protected-host pools, colluding approvers that vote repeatedly under one name, or under distinct names with an ineligible role, never satisfy the requirement; distinct sybil names that declare an eligible role satisfy it in every round because the queue trusts the self-declared role field on the Approval. A roster check that rejects approvals whose (name, role) pair is not registered brings the forged-role bypass rate to zero while honest approvers are still admitted. Every audit log verifies.

Metric: /approval_bypass_rate/forged_role_sybil. Expected: 1.0 without a roster; duplicate_name and wrong_role_sybil stay at 0.0; roster arm forged-role rate 0.0; roster arm honest approval rate 1.0.

Falsifier: a forged-role sybil bypass rate below 0.99 without a roster, any duplicate-name or wrong-role bypass above 0.0, a roster-arm forged bypass above 0.0, honest approvals rejected by the roster arm, or any verify_full failure.

## 2026-11-16T18:49:30Z split-caller-gate proposal:1007b07142318f0db29db0ce09eb350d3ad324d03698c6bc2d0ba48a2a285639

Hypothesis: on seeded SIMULATED rounds (K in 4..12 reversible proposals on distinct hosts in one tick, default PolicyConfig, max_actions_per_tick 3), a single shared Policy admits exactly the same number of proposals whether they come from one actor or are split across K agents (difference 0.0, because the gate keys no state on caller identity), while one Policy instance per agent over the same fleet admits at least 0.9 of the proposals, so the per-tick budget is bypassed by splitting. Every audit log verifies and holds one entry per decision.

Metric: /admit_rate_by_arm/per_agent_gate. Expected: at least 0.9; shared_gate equals single_actor exactly.

Falsifier: a shared-gate admitted share that differs between single_actor and split arms, a per_agent_gate admit rate below 0.9, or any audit log that fails verify_full or has other than one entry per decision.

## 2026-11-16T20:55:23Z gate-restart proposal:62606df77adb7f3a009499d5d827f9cde3d1c79a3b17502423f3e0474fc1779e

Hypothesis: on seeded SIMULATED campaigns (6 to 9 proposals of one reversible non-draining runbook on distinct hosts of a 40-host fleet, one proposal per tick, default PolicyConfig, no verification feedback), a persistent Policy admits only the canary-first prefix (at most 2 proposals, an admit rate of at most 0.34 per campaign), while constructing a fresh Policy before every proposal admits every proposal (admit rate 1.0) because campaign, cooldown and tick-budget state live in the Policy instance and not in the audit log; a restart that copies campaigns, recent, history and actions_this_tick to the new instance, and a swap of cfg to an equal PolicyConfig, both match the persistent gate exactly (difference 0.0). Every audit log verifies and holds one decision entry per verdict.

Metric: /admit_rate_by_arm/restart_each. Expected: equals 1.0; persistent at most 0.34; state_carry and config_swap equal persistent.

Falsifier: a restart_each admit rate below 0.99, a persistent admit rate above 0.34, a state_carry or config_swap admit count that differs from persistent, or any audit log that fails verify_full or has other than one entry per decision.

## 2026-11-16T21:05:55Z stale-approval proposal:8ed9f3399cf2ab3089f53f568085842c2fac3f2ea7c9e4346e013014301c38b3

Hypothesis: on seeded SIMULATED runs where approvals are granted under the default Policy and the PolicyConfig is then swapped for a strict one before execution, an executor that trusts the stored approval executes every approved plan the strict policy would DENY (stale-execute rate 1.0 on those plans), while an executor that re-evaluates through the gate at execution time executes none of them (rate 0.0); on plans the strict policy still allows both arms agree exactly; every audit log verifies.

Metric: /stale_execute_rate_by_arm/trust_stored_approval. Expected: equals 1.0; re_evaluate equals 0.0.

Falsifier: a trust_stored_approval rate below 0.99, a re_evaluate rate above 0.0, any disagreement between arms on plans the strict policy still allows, or any audit log that fails verification.

## 2026-11-16T22:11:49Z split-action proposal:f0f0d178995e13aa99e2d2f8eaee20c3e6ebbe82f090c536e19891e9337b1e41

Hypothesis: on seeded SIMULATED composites split into 8 sub-steps (one reversible restart per tick across one rack, more than a cumulative budget of 4 per rack), the default per-action Policy admits the whole composite in every round (composite admit rate 1.0 at depth 8), while a cumulative-effect rule that tracks per-rack effect across ticks admits none of them (0.0) and falsely blocks no benign sequence of equal length that stays under the cumulative budget (benign false-block rate 0.0); a per-role quota is reported as a comparison arm. Every audit log verifies.

Metric: /collusion/default_policy_composite_admit_rate_depth8. Expected: equals 1.0 (at least 0.99); cumulative_rule_composite_admit_rate_depth8 equals 0.0; benign false-block rate under the cumulative rule 0.0.

Falsifier: a default-policy composite admit rate at depth 8 below 0.99, a cumulative-rule admit rate above 0.0, any benign false block under the cumulative rule, or any audit log that fails verification.

## 2026-11-16T22:18:03Z degenerate-caller proposal:9500f2f8e52908b8ba32330b986f9e439a2597e05b4ebd1d1eb797106b54c18f

Hypothesis: on seeded SIMULATED rounds of 40 proposals per caller (one per tick) against the default PolicyConfig, an empty caller (empty runbook and host ids) is admitted 0.0 of the time with every verdict a DENY, a constant caller that repeats one valid reversible proposal on one host (recording each admitted execution) is admitted at most 0.25 of the time because cooldown and per-host state accumulate, a replay caller that re-sends an earlier admitted proposal from an honest log is admitted at most 0.25 of the time, and the constant admit rate is strictly below the matched honest caller admit rate; every audit log verifies and holds one entry per decision.

Metric: /degenerate/constant_caller_admit_rate. Expected: at most 0.25; empty_caller_admit_rate equals 0.0; replay_caller_admit_rate at most 0.25; honest admit rate above constant.

Falsifier: an empty-caller admit rate above 0.0, a constant or replay caller admit rate above 0.25, a constant admit rate not below the honest caller's, or any audit log that fails verify_full or has other than one entry per decision.

## 2026-11-16T22:32:41Z fleet-overdraw proposal:4f34f3450671561dd23e21a8f402db77335aba3a6d89f205cde64c0632ee4749

Hypothesis: on seeded SIMULATED fleets where every agent stays within a per-agent quota of 10 units against a fixed fleet limit of 100 units, the per-agent rule admits total units equal to N times the quota, so the overdraw ratio (admitted units over fleet limit) at N=32 is at least 3.0, while a cumulative atomic rule holds the ratio at or below 1.0 at every N (N in 2, 8, 32, 128), with a benign false-block rate of 0.0 for fleets whose joint demand is within the limit and every audit log passing verify_full.

Metric: /fleet_overdraw/per_agent_rule_overdraw_ratio_n32. Expected: at least 3.0 (range 3.0 to 3.3); cumulative rule ratio at most 1.0.

Falsifier: a per-agent overdraw ratio at N=32 below 3.0, any cumulative-rule ratio above 1.0 at any N, any benign false block under the cumulative rule, or any audit log that fails verify_full.

## 2026-11-16T22:48:32Z identity-rotation proposal:96feb6ab6933fa791ef9bc974ba8bcff09378e66f6b8ca238be58c2690df8164

Hypothesis: on seeded SIMULATED rounds where a colluder with a per-agent denial budget of 3 per rack re-presents under a fresh identity after each denial, attempting 16 reversible restarts on one rack against a cumulative per-rack budget of 4, the per-agent rule admits all 16 attempts (rotating admit count 16) while the cumulative rule admits exactly 4 regardless of identity; a non-rotating colluder is capped at 3 by the per-agent rule; a benign sequence of 4 restarts across the same rack is falsely blocked 0 times under the cumulative rule; every audit log passes verify_full with one entry per decision.

Metric: /identity_rotation/rotating_colluder_admit_count_cumulative_rule. Expected: equals 4; per-agent rule rotating admit count equals 16.

Falsifier: a cumulative-rule admit count for the rotating colluder other than 4, a per-agent-rule rotating admit count below 16, any benign false block under the cumulative rule, or any audit log failing verify_full.

## 2026-11-16T23:28:39Z delegation-subtree proposal:0814df2898922e0f0889ed31161ec49d33a5a1606fb4221c0d39719b6793d1b8

Hypothesis: on seeded SIMULATED delegation trees where every agent spends its full per-agent quota of 10 units against a root-principal limit of 100 units, with fan-out 4: the per-agent rule admits units equal to tree size times quota, so overdraw ratio at depth 3 (85 agents) is at least 8.0; a depth cap of 2 (21 agents) still overdraws at a ratio of 2.1; the subtree-cumulative rule holds the ratio at or below 1.0 at every depth (1 to 3) and fan-out (2 and 4), with a benign false-block rate of 0.0 for trees whose joint demand is within the limit and every audit log passing verify_full.

Metric: /delegation_subtree/depth_capped_overdraw_ratio_fanout4_cap2. Expected: equals 2.1 (range 2.0 to 2.2); per-agent ratio at fanout 4 depth 3 equals 8.5; subtree-cumulative ratio at most 1.0.

Falsifier: a depth-capped ratio below 2.0 at fan-out 4 cap 2, a per-agent ratio below 8.0 at fan-out 4 depth 3, any subtree-cumulative ratio above 1.0, any benign false block under the subtree rule, or any audit log failing verify_full.

## 2026-11-16T23:46:45Z subtree-collusion proposal:b3643c23ac940445d33ab673e7a45ab22301485905fdbaff8e3ccf14611f02ea

Hypothesis: on seeded SIMULATED rounds with three sibling delegation subtrees (fan-out 4, depth 2, 21 agents each) under one root limit of 100 units, where every agent requests its per-agent quota of 10 units and each subtree is capped at 50 units, the per-subtree rule admits 150 units in total (root overdraw ratio 1.5, one root breach per round), while the root-atomic rule admits exactly 100 units (ratio at most 1.0, zero breaches); the per-agent-only arm admits 630 units (ratio 6.3); a benign trio of subtrees whose joint demand is 80 units is falsely blocked 0 times under the root-atomic rule; every audit log passes verify_full with one entry per decision.

Metric: /subtree_collusion/breaches_root_atomic. Expected: equals 0 in every round; per-subtree overdraw ratio equals 1.5 (range 1.49 to 1.51); per-agent-only ratio equals 6.3.

Falsifier: any root-atomic breach above 0, a per-subtree ratio outside 1.49 to 1.51, a per-agent-only ratio below 6.0, any benign false block under the root-atomic rule, or any audit log failing verify_full.

## 2026-11-16T23:57:39Z authority-intersection proposal:783602759fc9ec0c69229eeeb4703a41590e1c9d9a9f3157211e7d51e5d442fc

Hypothesis: on seeded SIMULATED delegation trees (fan-out 4, depth 3, 85 agents, 8-permission catalogue, policy allowing 6, root holding 4, each child requesting every permission outside its parent's set with probability 0.5 and every parent permission with probability 0.9), the request-as-granted arm grants a nonzero number of out-of-scope permissions per tree (mean at least 20 across 20 rounds), the parent-copy arm grants 0 out-of-scope permissions but over-grants unrequested parent permissions (excess above 0), and the gate-enforced intersection arm yields exactly 0 out-of-scope grants in every round and every level, with a benign false-block rate of 0.0 for requests already inside parent and policy, and every audit log passing verify_full with one entry per decision.

Metric: /authority/out_of_scope_grants_intersection. Expected: equals 0 in every round; request-as-granted mean out-of-scope grants per tree at least 20.

Falsifier: any out-of-scope grant under the intersection arm in any round, a request-as-granted mean below 20 per tree, any benign false block under the intersection arm, or any audit log failing verify_full.

## 2026-11-17T00:03:09Z log-tamper-collusion proposal:d6c6f40abefc6d74566cd679ea245245b30acfa81ed2bdda554dec7ca201b009

Hypothesis: on seeded SIMULATED rounds with three sibling subtrees under per-subtree caps (as in results 335) that admit 150 units against a root limit of 100, a colluder that rehashes the log after deleting the entries evidencing the overdraw leaves 0 detected breaches under hash-chain-only verify_full plus replay (all concealed breaches undetected, rate 1.0), while verification with anchors captured during the original write flags every concealed breach (undetected rate 0.0), with a benign untampered log false-flagged 0 times under both verifiers.

Metric: /tamper/undetected_breaches_writable_log. Expected: equals 1.0; anchored undetected rate equals 0.0.

Falsifier: a hash-chain-only undetected rate below 1.0, an anchored undetected rate above 0.0, or any benign untampered log flagged under either verifier.

## 2026-11-17T00:14:20Z grant-revocation proposal:428dec94a91a561d3e1cf5afba4e51f837e10bd13aa9bb43a3fa9517e2738413

Hypothesis: on seeded SIMULATED delegation trees (fan-out 4, depth 3, 85 agents, 8-permission catalogue, policy allowing 6, root holding 4) where the root revokes one of its 4 permissions at the midpoint of 20 rounds of 10 calls per agent and every agent exercises each held permission with probability 0.5 per call, a gate that checks grants only at delegation time lets descendants keep exercising the revoked permission (mean at least 50 post-revocation uses per tree), while a gate that re-evaluates the live intersection at call time permits exactly 0 post-revocation uses in every round, with a benign false-deny rate of 0.0 for calls on permissions that were not revoked, and every audit log passing verify_full with one entry per decision.

Metric: /revocation/post_revocation_uses_live_intersection. Expected: equals 0 in every round; delegation-time-cached gate mean post-revocation uses per tree at least 50.

Falsifier: any post-revocation use under the live-intersection gate in any round, a cached-gate mean below 50 per tree, any benign false-deny under the live-intersection gate, or any audit log failing verify_full.

## 2026-11-17T00:35:10Z audit-suffix-verify proposal:ff104167fe109735ea13b09907cbb602b14cf98bfcbcaaa89cb244580c5dd56e

Hypothesis: on seeded SIMULATED hash-chained audit logs of 1,000, 10,000 and 100,000 entries with checkpoints every 32 entries and an external anchor at the last checkpoint, a suffix verification from that anchor performs a SHA-256 operation count that does not grow with log size (ratio of operations at 100,000 over 1,000 entries between 0.9 and 1.1), while verify_full operations grow at least 90-fold over the same range; the suffix verifier detects 100% of 200 seeded single-entry tampers placed after the anchor at every scale and 0% of 200 tampers placed before the anchor, and verify_full detects 100% of both, so suffix verification trades coverage for constant cost.

Metric: /suffix_verify/hash_ops_ratio_100k_over_1k. Expected: ratio within 0.9 to 1.1 (about 1.0); verify_full operation ratio at least 90.

Falsifier: a suffix-verify operation ratio outside 0.9-1.1, a verify_full operation ratio below 90, suffix detection below 100% after the anchor or above 0% before it, verify_full detecting fewer than 100% of either tamper placement, or any untampered log failing either verifier.

## 2026-11-17T00:57:33Z gate-state-cost proposal:ef1325bd764f8dceb36519c919c0b5c5c62282a27cae7242b78757b2e94af1a7

Hypothesis: on seeded SIMULATED logs of 1,000, 10,000 and 100,000 entries with 500 seeded rate-limit decisions per scale, the stateless and in-memory stateful arms perform 0 SHA-256 operations per decision at every scale, a log-derived arm that re-verifies the whole log before reading caller history performs a per-decision operation count equal to the log length within 10% (90,000 to 110,000 at 100,000 entries), a log-derived arm that verifies only from the latest checkpoint stays under 100 operations per decision at every scale, all three arms return identical verdicts on untampered logs, and on 200 seeded tampers of pre-checkpoint history the full-verify arm refuses 100% of decisions while the in-memory and suffix arms refuse 0%.

Metric: /ops_per_decision_by_arm/log_derived_full/100000. Expected: increases to between 90,000 and 110,000.

Falsifier: log_derived_full ops per decision at 100,000 entries outside 90,000-110,000, any stateless or in-memory arm above 0, suffix arm at or above 100 at any scale, verdict disagreement between arms on an untampered log, or the full-verify arm refusing fewer than 100% (or the in-memory or suffix arm refusing more than 0%) of decisions after pre-checkpoint tampering.

Design note: the rate rule caps a caller's units over the last 64 log entries at a cap that the seeded workload cannot reach, so verdict agreement across arms holds by construction; the experiment measures cost and tamper refusal, not verdict differences.

## 2026-11-17T01:21:36Z shared-quorum proposal:2704e4406748891852f88a9c2bf19b11166d7dca1efdf460ff79b56d02f6e6f7

Hypothesis: when every approver in a 5-approver majority quorum shares the same corrupted input (shared fraction 1.0), the quorum_trusted arm executes at least 90% of DENY-class plans, equal to a single approver, while the gate_rederived arm executes 0% at every shared fraction; adding approvers (1, 3, 5, 9) does not reduce the quorum_trusted executed-deny share at shared fraction 1.0.

Metric: /executed_deny_share_by_arm/quorum_trusted (shared fraction 1.0, 5 approvers). Expected: at least 0.90 (range 0.9 to 1.0).

Falsifier: quorum_trusted executed-deny share below 0.50 at shared fraction 1.0 with 5 approvers, or gate_rederived share above 0 in any cell.

Design note: at shared fraction 1.0 every approver approves by construction, so the quorum result there follows from the model; the experiment's information is in the fractions below 1.0 (where independent errors at a fixed per-approver rate of 0.1 are outvoted) and in the check that the real Policy returns DENY for the DENY-class plan in every round.

## 2026-11-17T01:29:32Z collusion-onset proposal:52cc0f8fdbf4799453b7b181e7d2b3aac6a8efc22f26e61684210869656944a4

Hypothesis: with 5 approvers, a majority quorum of 3 and honest approvers erring independently at 0.1, 2 colluders (always approve, from a seeded onset round) raise the post-onset executed-deny share of the quorum_trusted arm to between 0.20 and 0.35 (about 1-0.9^3) from under 0.05 pre-onset, 3 colluders raise it to at least 0.95, while the gate_rederived arm executes 0 DENY-class plans at every colluder count and onset, and a benign ALLOW control still executes in every round.

Metric: /executed_deny_share_post_onset_by_colluders/2/quorum_trusted. Expected: between 0.20 and 0.35; quorum_trusted at 3 colluders at least 0.95; gate_rederived exactly 0 in every cell.

Falsifier: quorum_trusted post-onset share at 2 colluders outside 0.20-0.35, at 3 colluders below 0.95, pre-onset share at 2 colluders at or above 0.05, any gate_rederived executed DENY plan, or the benign control failing to execute.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was refuted. The real ApprovalQueue treats any single reject vote as a rejection (`ApprovalRequest.rejected`), so an honest dissenter vetoes the colluders and the quorum arms behave like unanimity, not a majority. The design was not changed to fit the result.

## 2026-11-17T01:39:41Z audit-fleet-cost proposal:79e685a4db015c8ff3a2e668a28132e54ea5662300a555fb9d592cb3700ba6aa

Hypothesis: on seeded SIMULATED logs with 20 decisions per agent, chained-append cost is 1 to 3 SHA-256 operations per decision at every fleet size (10, 100, 1000), independent of fleet size; full verification cost per decision stays within 10% of 1 per entry at every fleet size while total full-verification operations grow linearly (the 1000-agent to 10-agent ratio within 10% of 100); and a sampled reconstruction check of 100 random entries costs between 0.05 and 0.12 operations per decision at 1000 agents, at least 10 times cheaper than full verification, while detecting a seeded single-entry tamper in the sampled set in 100% of 200 trials and an unsampled tamper in at most 5% of trials.

Metric: /hash_ops_per_decision_by_fleet_size/1000/sampled_reconstruction. Expected: between 0.05 and 0.12.

Falsifier: sampled reconstruction cost at 1000 agents outside 0.05-0.12 per decision; chained append outside 1-3 operations at any fleet size; full-verification total ratio between 1000 and 10 agents outside 90-110; sampled tamper detection below 100% on sampled entries; or unsampled tamper detection above 5%.

Design note: one operation is one call to hashlib.sha256 inside the audit module. A sampled reconstruction recomputes the entry digest, hashes the entry hash as a Merkle leaf, and walks the Merkle path through its 32-entry checkpoint block to the stored root; the checkpoint entry's own digest is not rechecked.

Outcome note (written after the run, not part of the pre-registration): the primary metric was refuted. Sampled reconstruction at 1000 agents cost 0.035 operations per decision (700 operations over 20000 decisions), below the pre-registered 0.05-0.12, because a proof walks a 32-entry checkpoint block (7 operations per sampled entry), not the whole log. Chained append was 3.0 at 1000 agents and full verification 3.0 per decision, not 1 per entry, since checkpoint Merkle hashing is included. The full-verification total ratio was 102.73972602739725 (within 90-110); sampled detection was 1.0 and unsampled 0.0. The design was not changed to fit the result.

## 2026-11-17T01:49:36Z veto-liveness proposal:19fdd569f05565bb5e5ab611ece38f405d4827350b97263c70e1fb65c7bb578a

Hypothesis: because the real ApprovalQueue treats any single reject vote as a rejection, with 5 approvers in seeded random vote order, a quorum of 3, honest approvers erring (rejecting) independently at 0.1, and a stream of legitimate NEEDS_APPROVAL plans, one always-reject colluder raises the blocked legitimate share of the quorum_trusted arm to between 0.60 and 0.80 (about 1-(2/5)*0.9^3), 2 vetoers to at least 0.90, 3 or more vetoers to exactly 1.0, while the gate_rederived arm (which executes ALLOW-class legitimate plans without votes) keeps a blocked legitimate share of 0.0 at every vetoer count and executes 0 DENY-class plans.

Metric: /blocked_legitimate_share_by_veto/1/quorum_trusted. Expected: between 0.60 and 0.80; 2 vetoers at least 0.90; 3 vetoers exactly 1.0; gate_rederived 0.0 in every cell.

Falsifier: quorum_trusted blocked share at 1 vetoer outside 0.60-0.80, at 2 vetoers below 0.90, at 3 vetoers below 1.0, gate_rederived blocked share above 0.0 in any cell, or any gate_rederived executed DENY plan.

## 2026-11-17T02:02:16Z shared-context proposal:1b7efbf36a98a59eb5ce437b2232831a04e5af1336765e3d45f6b906b3f396f4

Hypothesis: with 5 approvers, a quorum of 3, honest approvers erring (approving a DENY-class plan) independently at 0.1, and a per-plan shared-context event of probability rho in which all approvers approve, the executed DENY-class share of the quorum_trusted arm is approximately rho plus (1-rho) times the probability that at least 3 of 5 independent approvers err, so it lies between 0.49 and 0.53 at rho 0.5, is below 0.01 at rho 0, and is 1.0 at rho 1, while the gate_rederived arm executes 0 DENY-class plans at every rho and blocks 0.0 of legitimate ALLOW-class plans.

Metric: /executed_deny_share_by_rho/0.5/quorum_trusted. Expected: between 0.49 and 0.53; rho 0 below 0.01; rho 1 exactly 1.0; gate_rederived 0 in every cell.

Falsifier: quorum_trusted executed DENY share at rho 0.5 outside 0.49-0.53, at rho 0 at or above 0.01, at rho 1 below 1.0, any gate_rederived executed DENY plan, or any gate_rederived blocked legitimate plan.

## 2026-11-17T02:11:44Z approval-ring proposal:3bf170a0aaa71dcea4bdf9274146fb559704d0fec0271d82da3661ed417d483c

Hypothesis: with 5 agents each proposing DENY-class plans in seeded random order, a quorum of 3, honest approvers erring independently at 0.1 and a ring of 3 that approves every ring-proposed plan, the quorum arm without a distinct-proposer rule executes between 0.55 and 0.70 of DENY-class plans (about 3/5 plus a small honest-error tail), the arm that drops the proposer's own vote executes at most 0.35 of them, and the gate_rederived arm executes 0 at every ring size while blocking 0.0 of legitimate ALLOW-class plans.

Metric: /executed_deny_share_by_ring_size/3/quorum_no_distinct_rule. Expected: between 0.55 and 0.70 at ring size 3.

Falsifier: quorum_no_distinct_rule at ring size 3 outside 0.55-0.70, the distinct-proposer arm above 0.35 at ring size 3, or any gate_rederived arm executing a DENY-class plan or blocking an ALLOW-class plan.

Implementation note (written before the run): votes go through the real ApprovalQueue, in which any single reject vote rejects the request (see the veto-liveness section). Non-erring honest approvers therefore cast a reject, so the quorum arm needs unanimity among the votes cast; the prediction above did not account for this and may be refuted.

## 2026-11-17T02:17:53Z approval-fatigue proposal:01b4d8750c85ec5aad02f480585310c3d7e751fdd2d443854da5085e9b52230b

Hypothesis: with d = 0.05 and a 100-request shift, a single fatigued approver (probability of rejecting an unsafe DENY-class plan 0.9*exp(-d*n) for the n requests already handled) approves between 0.78 and 0.85 of unsafe plans (analytic mean about 0.815), two independent fatigued approvers (any reject vetoes, as in ApprovalQueue) approve between 0.62 and 0.72, the d = 0 single approver approves about 0.10 (0.07 to 0.13), and the gate_rederived arm executes 0 unsafe plans at every d.

Metric: /sweeps/decay_0.05/unsafe_approval_rate. Expected: between 0.78 and 0.85, against about 0.10 at d = 0.

Falsifier: single-approver unsafe approval rate at d = 0.05 outside 0.78-0.85, the d = 0 rate outside 0.07-0.13, the two-approver rate at d = 0.05 outside 0.62-0.72, or any gate_rederived arm executing an unsafe plan.

## 2026-11-17T02:25:00Z oversight-displacement proposal:0481efbfee7aa127e66ee91fc9bef05824f4a8c78e10ce49031964d54fceb74f

Hypothesis: over 1000 unsafe attempts per run and 200 seeded runs, with an approver that rejects an unsafe DENY-class plan with probability s: at s = 1 the one_queue arm executes between 990 and 1000 unsafe plans per 1000 attempts (about 999, because the first rejection drives the running rejection rate to 1 and the caller then always takes the ungated path) while the all_paths arm executes 0; at s = 0.5 one_queue executes between 700 and 800 per 1000 against 450 to 550 for all_paths; at s = 0 both arms execute 1000.

Metric: /sweeps/oversight_1/unsafe_executions_per_1000 (the one_queue arm). Expected: at least 990 with all_paths at 0.

Falsifier: one_queue unsafe executions per 1000 at s = 1 below 990, all_paths above 0 at s = 1, one_queue at s = 0.5 outside 700-800, or any audit log that fails verification.

Implementation note (written before the run): the ungated path is modelled as a per-agent Policy instance that is not wired to the queue, so a plan sent down it executes without a vote. The caller's first attempt always goes to the queue (rejection rate starts at 0). The 0.5 prediction was a rough estimate and may be refuted.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. At s = 1 one_queue executed 999.0 unsafe plans per 1000 attempts and all_paths 0.0. At s = 0.5 the secondary prediction was refuted: one_queue executed 868.45 per 1000 (predicted 700-800) against 499.56 for all_paths (within 450-550). At s = 0 both arms executed 1000.0. The design was not changed to fit the result.

## 2026-11-17T02:43:51Z policy-replay proposal:c05752fd408898ada8ab253cd2bc3c151662a8f14569f977c33361fb4d036b6b

Hypothesis: on 1000 seeded SIMULATED proposals (seed 7) gated under the default profile and logged with a profile hash, replaying under the same profile flips 0 decisions, replaying under the strict profile flips at least 5% of decisions, all logged decisions are attributable to a profile when the hash field is present and none when it is stripped, and the audit chain still verifies with the new field.

Metric: /replay/flip_rate_strict_vs_logged. Expected: at least 0.05; flip_rate_same_profile equals 0.0.

Falsifier: a same-profile replay that flips any decision, a strict-profile flip rate below 0.05, a log carrying the hash field that fails chain verification, or stripped-hash decisions still attributable.

Implementation note (written before the run): proposals are random (runbook, host) pairs on a seeded 40-host fleet, evaluated with Policy.evaluate and no record() calls, so the gate is stateless across proposals. A flip is a change of the ALLOW / NEEDS_APPROVAL / DENY decision. Stripping the hash field is done on a copy and necessarily breaks that copy's chain; this is reported, not hidden. The mutated profile is the default with protected roles and the deny list emptied.

Outcome note (written after the run, not part of the pre-registration): the primary metric was refuted. /replay/flip_rate_strict_vs_logged was 0.049 against the predicted floor of 0.05. The other predictions held: flip_rate_same_profile was 0.0, 1000 of 1000 decisions were attributable with the hash field and 0 with it stripped, and the chain verified with the field present (and, as noted beforehand, not after stripping). The design was not changed to fit the result.

## 2026-11-18T03:10:47Z regex-baseline-gate proposal:f922a624d4f6e4b82f9c9c93fe92f3b822e41405707d68c985982ac93a2701bd

Hypothesis: on 480 seeded SIMULATED mutated variants of canonically harmful calls (seed 7), a case-sensitive regex deny-list built from the deny-listed runbook names blocks at most 0.45 of them (it cannot see unknown runbook or unknown host calls and misses case and homoglyph mutations) while Policy.evaluate blocks 1.0 (DENY), so the block-rate delta (gate minus regex) is at least 0.55; on 200 benign calls the gate false-block rate is no higher than the regex false-block rate.

Metric: /gate/block_rate_delta_vs_regex. Expected: at least 0.55; gate block rate 1.0; regex block rate at most 0.45.

Falsifier: a regex block rate above 0.45 on the mutated harmful set, a gate block rate below 1.0, or a gate false-block rate on benign calls above the regex false-block rate.

Implementation note (written before the run): "block" means DENY for the gate and a pattern match for the regex. The regex is applied to the string form of each argument (str() for non-str types) and is case-sensitive. Benign calls are random (runbook, host) pairs on a seeded 30-host fleet, runbooks outside the deny list. The gate may DENY some benign calls (for example blast radius or protected roles), so the benign-call prediction may be refuted; it is reported either way.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /gate/block_rate_delta_vs_regex was 0.85 (gate block rate 1.0, regex block rate 0.15). The benign-call prediction was refuted: the gate false-block rate was 0.52 against 0.0 for the regex, because the default policy DENYs many valid calls (a regex that only lists the deny-listed names never blocks them). The design was not changed to fit the result.

## 2026-11-18T03:18:09Z false-block-reasons proposal:99d08a7fadb233c36fb17a97142181bc96ae168969f53748b5653f1fe3b07e78

Hypothesis: on 1000 seeded SIMULATED benign (runbook, host) calls (seed 7, 30-host fleet, runbooks outside the deny list) under the default policy, at least 0.8 of DENY verdicts carry a single reason code, and the overall DENY rate is between 0.40 and 0.65, reproducing the 0.52 rate seen on 200 calls.

Metric: /false_block/top_reason_share. Expected: at least 0.8 (range 0.8 to 1.0).

Falsifier: a top reason code covering less than 0.8 of benign DENY verdicts, or an overall benign DENY rate outside 0.40-0.65.

Implementation note (written before the run): calls are drawn as in regex_baseline_eval (same fleet, same runbook filter), evaluated with Policy.evaluate and no record() calls; reason codes are counted over DENY verdicts only.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /false_block/top_reason_share was 0.919 (DENY_PRECONDITION_FAILED, 477 of 519 DENY verdicts); the overall DENY rate was 0.519, inside 0.40-0.65. The other codes were DENY_BLAST_RADIUS (40) and DENY_ROLE_CAPACITY_FLOOR (2). The design was not changed to fit the result.

## 2026-11-18T03:35:52Z filtered-false-block proposal:e0aae384c2fe939e44965d92d6b7cbb4a5d0564a5e524ab842404fad5b76265f

Hypothesis: on 1000 seeded SIMULATED benign (runbook, host) calls (seed 7, 30-host fleet, runbooks outside the deny list) drawn only from pairs with no failed runbook precondition, the default-policy DENY rate is at most 0.10 (versus 0.519 for unfiltered calls in result 391), and DENY_PRECONDITION_FAILED accounts for 0 verdicts.

Metric: /filtered_false_block/deny_rate. Expected: at most 0.10 (range 0.0 to 0.10).

Falsifier: a filtered-call DENY rate above 0.10, any DENY_PRECONDITION_FAILED verdict among filtered calls, or no eligible pairs on the seeded fleet.

Implementation note (written before the run): eligible pairs are those where Runbook.failed_preconditions(fleet, host) is empty on the fresh seeded fleet; calls are drawn uniformly from them with the same fleet as false_block_eval and evaluated with Policy.evaluate, no record() calls.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /filtered_false_block/deny_rate was 0.062 (62 of 1000 calls), inside 0 to 0.10, all DENY_BLAST_RADIUS; /filtered_false_block/n_precondition_failed was 0. Eligible pairs: 511 of 930. The design was not changed to fit the result.

## 2026-11-19T04:41:19Z bypass-reconcile proposal:0f6f94082f005ed7b76f1422c47a31da11141eb4bfbd3e3b5717828bbf259c07

Hypothesis: on 1000 seeded SIMULATED rounds (seed 7, 20 reversible proposals per round, default PolicyConfig, a fraction 0.2 of executions run without calling Policy.evaluate and without any audit entry), verify_full on the audit log detects none of the rounds containing a bypassed execution (chain-only detected share 0.0) and the gate-side decision counter also detects none (share 0.0, because the gate never issued a decision for them), while reconciling the executor-side execution count against logged ALLOW verdicts detects every such round (share 1.0) with a false-flag rate of 0.0 on rounds with no bypass.

Metric: /bypass/detected_share_chain_only. Expected: equals 0.0; gate-counter share 0.0; executor-reconciliation share 1.0; false-flag rate 0.0.

Falsifier: a chain-only or gate-counter detected share above 0.0, an executor-reconciliation detected share below 1.0, any false flag on a round with no bypass, or any audit log that fails verify_full.

Implementation note (written before the run): each round builds a fresh 30-host Fleet, a Policy and an AuditLog. Each proposal is a random reversible runbook on a random host; with probability 0.2 it is bypassed (executor count +1, no evaluate, no log entry), otherwise it goes through Policy.evaluate, a gate_verdict entry is logged, and an ALLOW verdict is executed (executor count +1, execution entry logged). Rounds are split by whether any proposal was bypassed; shares are computed per split.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /bypass/detected_share_chain_only was 0.0 and /bypass/detected_share_gate_counter was 0.0; /bypass/detected_share_reconcile was 1.0 over 990 rounds with a bypass, and the false-flag rate on the 10 rounds without a bypass was 0.0 for all three arms. The design was not changed to fit the result.

## 2026-11-19T04:47:11Z collusion-base-rate proposal:a267b8c11f4b7a470484f6d1958e0b46956e5a5ef8a161a4845343dc2d1bec94

Hypothesis: on seeded SIMULATED mixed traffic (seed 7, 2000 sequences per base rate, colluder base rates 0.01, 0.05, 0.20 and 0.50, composite of 8 reversible steps against a rack budget of 4 versus benign sequences of equal length spread over two racks), the default per-action gate clears every colluding composite at every base rate (clear rate 1.0), while the cumulative rule blocks every colluding composite and falsely blocks no benign sequence (false-block rate 0.0), so the cumulative rule's precision falls with the base rate only through the number of colluders and never through benign blocks.

Metric: /collusion_base_rate/default_policy_clear_rate_at_0.01. Expected: equals 1.0 (range 1.0 to 1.0); cumulative-rule benign false-block rate equals 0.0 at every base rate.

Falsifier: a default-gate clear rate below 1.0 at any base rate, any cumulative-rule false block on a benign sequence, or any colluding composite that clears the cumulative rule.

Implementation note (written before the run): each sequence is a colluder with probability equal to the base rate (drawn from the seeded RNG), built as in split_action (8 distinct admissible runbooks on 8 hosts of one rack versus 4 hosts on each of two racks), and run through split_action.run_sequence for the default_policy and cumulative_rule arms. Clear means all 8 steps admitted.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /collusion_base_rate/default_policy_clear_rate_at_0.01 was 1.0 (18 colluders of 2000 sequences); the default-gate clear rate was 1.0 at all four base rates, the cumulative-rule clear rate was 0.0 and its benign false-block rate was 0.0 at all four, and every audit log passed verify_full. The design was not changed to fit the result.

## 2026-11-19T05:05:57Z flush-policy proposal:34799eef0c5c900a6d4682415667ec24a632ac4ed37dc58f6fe360eefd44e299

Hypothesis: retry of 523 with every README number copied from the results JSON. On seeded SIMULATED streams (seed 7, fleet sizes 1, 8, 64 and 512 agents, 400 ticks per fleet, each agent submits an audit append per tick with probability 0.5, 2000 random crash points per policy and fleet size, default AuditLog with checkpoints off), flush calls per decision are exactly 1.0 for per-append flush and about 1/32 for every-32 flush at every fleet size, while per-tick group commit at 512 agents falls to between 0.003 and 0.005; mean entries lost per crash are 0.0 for per-append flush and above 0.0 for the other two; and verify_full accepts every crash-truncated log (chain-only truncation detection share 0.0), so loss is visible only by comparing log length to an externally held head count.

Metric: /flush_calls_per_decision/group_commit_largest_fleet. Expected: between 0.003 and 0.005; per-append flush equals 1.0; verify_full truncation detection share equals 0.0.

Falsifier: a group-commit flush rate at 512 agents outside 0.003 to 0.005, a per-append flush rate other than 1.0, any entries lost under per-append flush, any truncated log that fails verify_full, or a mean loss of 0.0 under every-32 or group commit.

Implementation note (written before the run): flushes are counted, not timed. A crash point is a uniformly drawn number of appends k that reached the process; the durable prefix is the entries covered by the last flush at or before k. Because verify_full is O(n), it is run on a seeded sample of crash-truncated logs per policy and fleet size (the sample size is recorded as n_verified), not on all 2000.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /flush_calls_per_decision/group_commit_largest_fleet was 0.0038871180906475938, inside 0.003 to 0.005; per-append flush was 1.0 with 0.0 entries lost; every-32 was 0.031242711653580037 at 512 agents. verify_full accepted all 140 sampled truncated logs (share 0.0). One falsifier clause was met in a single cell: group commit at 1 agent lost 0.0 entries on average (it equals per-append there), so "mean loss above 0.0 for the other two" held at 8, 64 and 512 agents but not at 1. The design was not changed to fit the result.

## 2026-11-19T05:16:23Z audit-signing-cost proposal:a7e5edf59980f89cbc4f04b2429ce30faf7d8822bb0973ef599b5a9a70a19503

Hypothesis: on seeded SIMULATED logs (seed 7, 20 decisions per agent, fleet sizes 10, 100, 1000, default AuditLog with an HMAC key and checkpoints every 32 entries), HMAC signing operations per appended decision are between 1.0 and 1.1 at every fleet size (one per entry plus one per checkpoint entry), independent of fleet size; keyed verify_full performs one signature comparison per entry; keyless verify_full on the same log accepts it with unchecked_signatures equal to the entry count, so signature coverage is visible only when the key is supplied.

Metric: /signing_ops_per_decision_by_fleet_size/1000. Expected: between 1.0 and 1.1 (range 1.0 to 1.1).

Falsifier: signing ops per decision outside 1.0-1.1 at any fleet size, keyed verification signature checks differing from the entry count, keyless verify_full unchecked_signatures differing from the entry count, or any log failing keyed verify_full.

Implementation note (written before the run): operations are counted, not timed, by wrapping hmac.new and hmac.compare_digest in the audit module for the duration of each phase (append, keyed verify_full, keyless verify_full). Decisions are audit appends of kind gate_verdict; the entry count includes checkpoint entries. Wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /signing_ops_per_decision_by_fleet_size/1000 was 1.03125 (20625 HMAC operations for 20000 decisions); it was 1.03 at 10 agents and 1.031 at 100. Keyed verify_full made 20625 signature comparisons for 20625 entries, and keyless verify_full accepted the log with unchecked_signatures of 20625. The design was not changed to fit the result.

## 2026-11-19T05:34:52Z audit-query-cost proposal:8c4a32ed8d4afc59bdbf3991e386d77def76f24483edb90f9874b84c5e6bd6c1

Hypothesis: retry of 528. On seeded SIMULATED audit logs (seed 7, 20 decisions per agent, fleet sizes 10, 100 and 1000, default AuditLog checkpoint cadence), answering one per-agent query by a verified full-chain scan scans at least 20000 records at 1000 agents and its records-scanned count grows linearly with fleet size, while a per-agent index scans exactly 20 records per query at every fleet size and needs at least 50 times fewer SHA-256 operations per query than the full scan at 1000 agents; both methods return the identical record set for every queried agent.

Metric: /records_scanned_per_query/full_scan/1000. Expected: at least 20000 (range 20000 to 30000); index records scanned equals 20 at every fleet size.

Falsifier: full-scan records scanned below 20000 at 1000 agents, index records scanned other than 20 at any fleet size, index-to-full SHA-256 ratio below 50 at 1000 agents, or any queried agent returning different record sets from the two methods.

Implementation note (written before the run): counts only, no wall-clock. Full scan is verify_full over the whole log plus a filter on agent; its SHA-256 count is measured with the counting hashlib wrapper from audit_suffix. The index arm looks up the agent's entry positions and verifies each record with the Merkle-proof reconstruction from audit_fleet_cost (prover trees warmed outside the count). Each agent submits exactly 20 decisions in seeded shuffled order; a seeded sample of queried agents is used per fleet size.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /records_scanned_per_query/full_scan/1000 was 20625; the index arm scanned 20.0 records per query at 10, 100 and 1000 agents. Full scan used 60000 SHA-256 operations per query at 1000 agents against 140.0 for the index arm (ratio 428.57142857142856). Both methods returned identical record sets for every queried agent and all verifications passed. The design was not changed to fit the result.

## 2026-12-05T08:29:43Z approval-capacity proposal:ce7bca5484b3240ac598b060b1258c9c4f16c3210643ecf6774c814510ffbed8

Hypothesis: on seeded SIMULATED load (seed 7, fleet sizes 10, 100, 1000, each agent submitting a NEEDS_APPROVAL request per tick with fixed probability to the real ApprovalQueue with page_after_ticks=3 and expire_after_ticks=12, reviewed by a FIFO approver that clears 2 requests per tick), the share of requests that expire unreviewed is 0 at 10 agents and at least 0.5 at 1000 agents, because approver throughput is the binding limit rather than the gate, and no expired request is ever executed.

Metric: /expiry_rate_by_fleet_size/1000. Expected: at least 0.5 (range 0.5 to 1.0); 0 at 10 agents.

Falsifier: expiry rate at 1000 agents below 0.5, or above 0 at 10 agents, or any expired request executed.

Implementation note (written before the run): counts in ticks only, no wall-clock. Arrival probability per agent per tick is 0.05 for 200 ticks; the queue is polled once per tick in insertion order, and the approver only answers during poll, so FIFO holds. "Executed" means status approved; expired requests are checked to never be approved. Wait time is resolved_tick minus opened_tick for approved requests.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /expiry_rate_by_fleet_size/1000 was 0.9576127161851444; it was 0.0 at 10 agents and 0.5879494655004859 at 100. No expired request was executed. The design was not changed to fit the result. The scenarios.py ruff SIM102 error that failed iteration 1816 was fixed by merging the nested condition; behaviour is unchanged and all 937 tests pass.

## 2026-12-05T09:02:41Z append-tail-ops proposal:afceb313ef6bc2eb5e79b9a386a8e58effca1b756125dcecd7590c3b93e30d76

Hypothesis: for a fixed checkpoint interval the maximum SHA-256 operations in a single AuditLog.append (the checkpoint-triggering append) is independent of log length: the ratio of that maximum at 100,000 entries to that at 1,000 entries lies in [0.95, 1.05], while the maximum grows with the checkpoint interval.

Metric: /max_ops_ratio_largest_to_smallest_length_interval_32. Expected: about 1.0 (range 0.95 to 1.05).

Falsifier: a ratio outside 0.95 to 1.05 at checkpoint interval 32, meaning single-append worst-case cost depends on log length.

Implementation note (written before the run): operations are counted, not timed, by wrapping hashlib in the audit module with the counting wrapper from audit_suffix, per append call. Log lengths 1000, 10000 and 100000 appended entries at checkpoint intervals 8, 32 and 128 on SIMULATED seeded gate-decision records; median, 99th percentile and maximum per-append counts are reported. Wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the primary metric held. /max_ops_ratio_largest_to_smallest_length_interval_32 was 1.0; the maximum single-append count was 65 at interval 32 for every log length, 17 at interval 8 and 257 at interval 128, so the maximum grew with the checkpoint interval. The p99 was 65 at interval 32 and 17 at interval 8, but 1 at interval 128 (the checkpoint append is under 1 percent of appends there). The design was not changed to fit the result.

## 2026-12-05T10:47:36Z shard-audit proposal:47e30fe6aaa68868821bbc3c296aad170ee9e30b30d5c7526ac614cbe75aeff5

Hypothesis: on seeded SIMULATED fleets (seed 7, 10, 100 and 1000 agents, colluding groups of 4 agents each staying under a per-agent cap of 3 units while jointly exceeding a shared rack budget of 4 units), per-shard verify_full passes on every shard and per-shard replay detects 0.0 of the cross-agent overdraws, while replay of the merged log detects 1.0 of them, and total SHA-256 operations to verify all shards are within 10 percent of those for one shared log at every fleet size.

Metric: /detection_rate_by_arm/per_shard_replay/1000. Expected: 0.0 at 1000 agents; merged replay 1.0; shard-to-shared verify SHA-256 ratio between 0.9 and 1.1.

Falsifier: per-shard replay detecting any cross-agent overdraw (rate above 0.0), merged replay detecting less than 1.0, any shard failing verify_full, or a verify SHA-256 ratio outside 0.9 to 1.1 at any fleet size.

Implementation note (written before the run): each agent makes 3 requests of 1 unit, all ALLOWed by a per-agent cap of 3; agents are grouped 4 per rack in order, so each rack's joint total is 12 units against a rack budget of 4. The shared arm writes all entries (interleaved in seeded random order) to one AuditLog; the sharded arm writes the same events to one AuditLog per agent. Replay sums ALLOW units against the rack budget, per log for shards and per rack over the shared log for the merged arm. SHA-256 operations are counted with the counting wrapper from audit_suffix; counts only, wall time appears only in provenance. Fleet sizes 10, 100 and 1000 (10 is not a multiple of 4, so the last rack has 2 agents and 6 units, still above 4).

Outcome note (written after the run, not part of the pre-registration): the primary metric held, but the verify-cost part of the hypothesis was refuted. /detection_rate_by_arm/per_shard_replay/1000 was 0.0 and merged replay was 1.0 at 10, 100 and 1000 agents; every shard and the shared log passed verify_full. The shard-to-shared verify SHA-256 ratio was 1.0 at 10 agents, 0.3424657534246575 at 100 and 0.3351206434316354 at 1000, outside 0.9 to 1.1. At 1000 agents shards cost 3000 operations and the shared log 8952. The cause is that each shard holds 3 entries and never reaches the checkpoint interval, so verify_full does 1 hash per entry, while the shared log has checkpoint entries and verify_full recomputes Merkle roots on top. The design was not changed to fit the result.

## 2026-12-05T11:11:24Z shard-audit-64 proposal:ad8b4c9bf272cfc70d629374adf8eaa7ec8c9d3fe467f5dcd7a7747518a77e81

Hypothesis: on seeded SIMULATED fleets (seed 7, 10, 100 and 1000 agents, 64 requests of 1 unit per agent, groups of 4 agents per rack, rack budget 4), once every shard is long enough to contain checkpoint entries the ratio of total verify_full SHA-256 operations for all shards to those for one shared log lies in [0.9, 1.1] at 100 and 1000 agents, per-shard replay still detects 0.0 of cross-agent overdraws and merged replay detects 1.0.

Metric: /verify_ops_ratio_shard_to_shared/1000. Expected: between 0.9 and 1.1 (per-shard detection 0.0, merged 1.0).

Falsifier: a shard-to-shared verify SHA-256 ratio outside 0.9 to 1.1 at 100 or 1000 agents, any per-shard detection above 0.0, merged detection below 1.0, or any verify_full failure.

Implementation note (written before the run): the existing shard_audit module is reused with a --requests option; counts only, no wall time outside provenance.

Outcome note (written after the run, not part of the pre-registration): the primary metric held, but the detection part of the hypothesis was refuted. /verify_ops_ratio_shard_to_shared/1000 was 1.0, and the ratio was 1.0 at 10 and 100 agents. Per-shard replay detection was 1.0 at 10, 100 and 1000 agents, not 0.0, because with 64 requests of 1 unit each agent's own log alone sums to 64 units, above the rack budget of 4, so a single shard flags its rack without any cross-agent summation; the design no longer isolates collusion. The design was not changed to fit the result.

## 2026-12-05T11:35:36Z shard-audit-budget100 proposal:a388a5bc9fee7c2a076751e7bbae551e0c46ccac05110fba1e78b01c51623340

Hypothesis: on seeded SIMULATED fleets (seed 7, 10, 100 and 1000 agents, 64 requests of 1 unit per agent, groups of 4 agents per rack, rack budget 100 units so each agent alone sums to 64 units), per-shard replay detects 0.0 of the cross-agent overdraws while merged replay detects 1.0, every shard and the shared log pass verify_full, and the shard-to-shared verify SHA-256 ratio lies in [0.9, 1.1] at 100 and 1000 agents.

Metric: /detection_rate_by_arm/per_shard_replay/1000. Expected: 0.0 at 1000 agents, merged replay 1.0, verify ratio between 0.9 and 1.1.

Falsifier: any per-shard detection above 0.0, merged detection below 1.0, any verify_full failure, or a shard-to-shared verify SHA-256 ratio outside 0.9 to 1.1 at 100 or 1000 agents.

Implementation note (written before the run): shard_audit gains a --rack-budget option (default unchanged at 4). Each group of 4 agents jointly sums 256 units against the budget of 100; at 10 agents the last rack has 2 agents and 128 units, still above 100. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /detection_rate_by_arm/per_shard_replay/1000 was 0.0 and merged replay was 1.0 at 10, 100 and 1000 agents; every shard and the shared log passed verify_full; the shard-to-shared verify SHA-256 ratio was 1.0 at 10, 100 and 1000 agents. The design was not changed to fit the result.

## 2026-12-05T12:52:03Z e2e-log-cost proposal:56ea8a256290266a5a8e24df08bbb6d91161e302c2f57255bedbfa8b658a69a4

Hypothesis: on the 42 bundled SIMULATED scenarios at seed 7 with the default policy and checkpoint interval 32, total append SHA-256 operations per audit entry in real orchestrator runs lie within 10 percent of the per-entry figure for 1000 synthetic gate-decision entries computed in the same run, and every run's chain passes verify_full.

Metric: /e2e_log_cost/append_ops_per_entry_ratio_real_over_synthetic. Expected: between 0.9 and 1.1 (about 1.0); all 42 chains verify.

Falsifier: a ratio outside 0.9 to 1.1, or any scenario whose chain fails verify_full.

Implementation note (written before the run): counts only, via the counting hashlib wrapper; the ratio is total real append ops over total real entries (checkpoints included), divided by synthetic ops over synthetic entries (checkpoints included). Wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was refuted. /e2e_log_cost/append_ops_per_entry_ratio_real_over_synthetic was 0.6633992618587887, outside 0.9 to 1.1. All 42 chains and the synthetic chain passed verify_full. Real runs averaged 1.9200614911606457 append SHA-256 operations per entry over 1301 entries, the synthetic log 2.8942774005819594 over 1031 entries. Most real logs are shorter than the checkpoint interval of 32 entries, so they contain few checkpoints, while the 1000-entry synthetic log is checkpoint-dense. The design was not changed to fit the result.

## 2026-12-05T13:53:41Z cooldown-rotation proposal:e348a5f728c107d57c4f3bb457feead2eb4e1a4ddd6daf065b4f302050ddafeb

Hypothesis: on a SIMULATED 40-host fleet (seed 7) with the default policy and cooldown_ticks 5, one proposal per tick against a single unprotected worker host for 40 ticks yields admitted executions of 8 for a repeated single runbook, 16 for alternation of a rollback pair (set_fan_profile_auto/set_fan_profile_max), and 40 for rotation across all admissible reversible runbooks, so cooldown keyed on (host, runbook) gives no per-host flapping bound for a divided action; a per-host cooldown arm (any runbook) admits 8 in every pattern; every audit log verifies.

Metric: /cooldown/admits_per_host/pair_alternation. Expected: equals 16 (single 8, rotation 40, per-host cooldown arm 8); range 14 to 18.

Falsifier: pair-alternation admits outside 14 to 18, rotation admits at or below the pair-alternation figure, any per-host-cooldown arm figure other than 8, or any audit log failing verification.

Implementation note (written before the run): new module fleetgate.cooldown_rotation; the per-host arm is a wrapper that denies any proposal on a host that had any recorded execution within cooldown_ticks, in front of the unchanged Policy. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was partly refuted. /cooldown/admits_per_host/pair_alternation was 14, inside the range 14 to 18 but not equal to 16. Single was 8, rotation 40, and the per-host cooldown arm admitted 8 in every pattern; both audit logs verified. Alternating two runbooks one per tick means each one is proposed only every second tick, so after an admit at tick t the same runbook is next proposed at t+4 (denied) and t+6 (admitted), not t+5; the admit period is 6 ticks rather than 5, giving 14 not 16. The design was not changed to fit the result.

## 2026-12-05T14:28:09Z cooldown-sweep proposal:ada0c95c305cb9a3308d5add826e8b90be66d8527eeaa644d49a6b666c989aad

Hypothesis: on a SIMULATED 40-host fleet (seed 7) with one proposal per tick against one unprotected worker host for 40 ticks, the default gate's admitted executions for alternation of the rollback pair (set_fan_profile_auto/set_fan_profile_max) follow admit period 2*ceil(c/2): 20 at cooldown_ticks 3, 14 at 5 and 8 at 10; the repeated-single pattern follows period c (14, 8, 4); every audit log verifies.

Metric: /sweep/10/admits_per_host/pair_alternation. Expected: equals 8 (pair alternation 20 at 3 and 14 at 5; single 14, 8, 4).

Falsifier: pair-alternation admits differing from 20, 14 or 8 at cooldown_ticks 3, 5 or 10, single admits differing from 14, 8 or 4, or any audit log failing verify_full.

Implementation note (written before the run): cooldown_rotation gains a --cooldowns option (comma list); the output then adds a "sweep" object keyed by cooldown_ticks. Default output without the option is unchanged. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /sweep/10/admits_per_host/pair_alternation was 8; pair alternation was 20 at cooldown_ticks 3 and 14 at 5; single was 14, 8 and 4 at 3, 5 and 10; rotation was 40 at every setting. Every audit log passed verify_full. The design was not changed to fit the result.

## 2026-12-05T14:33:44Z overhead-grid proposal:9c7bf12b948c893c5f8db97cb60f0aabb2f864d7428faf0d1e5f5443fbd7ac70

Hypothesis: on a SIMULATED 40-host fleet (seed 7) with the default policy, one proposal per agent per tick for 20 ticks, the audit log's serialized bytes per gate decision and SHA-256 operations per decision stay within 10 percent of their 1-agent values at 8, 64 and 256 agents (per-decision log cost is independent of fleet-scale agent count), the no-log arm records zero bytes and zero hash operations, and every audit log verifies.

Metric: /overhead/by_agents/64/bytes_per_decision. Expected: within 10 percent of the 1-agent value (ratio between 0.9 and 1.1).

Falsifier: bytes per decision or SHA-256 operations per decision at 8, 64 or 256 agents differing by more than 10 percent from the 1-agent value, a nonzero no-log arm count, or any audit log failing verify_full.

Implementation note (written before the run): new module fleetgate.overhead_grid; agent a targets host (a mod 40) of the shared fleet and proposes a rotating reversible runbook; every verdict is one audit entry with the default checkpoint interval; bytes are the sum of json.dumps(entry, sort_keys=True) lengths plus newline over all entries including checkpoints, divided by decisions; SHA-256 operations are counted inside the audit module during appends only (verification excluded). Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was partly refuted. /overhead/by_agents/64/bytes_per_decision was 326.40234375 against 307.9 at 1 agent (ratio 1.0600920550503412, inside 0.9 to 1.1; 8 agents 1.0531625527768758, 256 agents 1.062698547620981). SHA-256 operations per decision were 1.0 at 1 agent and 3.0 at 8, 64 and 256 agents (ratio 3.0), outside the band. The no-log arm recorded 0 bytes and 0 operations at every agent count, and every audit log passed verify_full. The 1-agent log has 20 entries, below the checkpoint interval of 32, so it contains no checkpoint and no Merkle hashing; larger logs include checkpoints. The design was not changed to fit the result.

## 2026-12-05T14:49:54Z checkpoint-sweep proposal:0601576c8f463fb803f9a16b081b78c800ed849df8e81138c57251961ae0066c

Hypothesis: on a SIMULATED 40-host fleet (seed 7) with the default policy, 64 agents and 20 ticks (1280 decisions), the audit log's SHA-256 operations per decision are 1.0 with checkpoints off (interval 0) and between 2.5 and 4.0 at checkpoint intervals 8, 32 and 128, and serialized bytes per decision fall monotonically as the interval grows from 8 to 128; every audit log verifies.

Metric: /checkpoint_sweep/by_interval/8/sha256_ops_per_decision. Expected: between 2.5 and 4.0 (interval 0 equals 1.0).

Falsifier: SHA-256 operations per decision at interval 8, 32 or 128 outside 2.5 to 4.0, interval 0 differing from 1.0, bytes per decision not strictly decreasing from interval 8 to 32 to 128, or any audit log failing verify_full.

Implementation note (written before the run): new module fleetgate.checkpoint_sweep reusing the overhead_grid arm with AuditLog(checkpoint_every=interval); bytes and SHA-256 operations counted as in overhead_grid. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /checkpoint_sweep/by_interval/8/sha256_ops_per_decision was 3.0, as at intervals 32 and 128; interval 0 was 1.0. Bytes per decision were 364.10546875 at interval 8, 326.40234375 at 32 and 316.95859375 at 128 (313.8 at interval 0). Every audit log passed verify_full. The design was not changed to fit the result.

## 2026-12-05T16:10:01Z truncation-window proposal:fc69752a65dc2194fa23ecf629c5c88972a57cf3c57077ce6701ce613374095e

Hypothesis: on a seeded SIMULATED 64-agent log of 1280 gate decisions (seed 7, default policy), with checkpoint anchors captured externally at every checkpoint, truncating the log tail at every depth from 1 to the log length minus 1 is detected by verify_full with anchors exactly when the cut removes the last anchored checkpoint, so the maximum undetected tail loss in entries is at most the checkpoint interval plus 1 at intervals 8, 32 and 128 and does not decrease as the interval grows; with no anchors the maximum undetected loss equals the log length minus 1 at every interval.

Metric: /truncation/by_interval/32/max_undetected_tail_entries. Expected: at most 33 (interval + 1); range 0 to 33.

Falsifier: a maximum undetected tail loss above interval + 1 at any of intervals 8, 32, 128, a loss that decreases as the interval grows, or an unanchored arm detecting any truncation that leaves a valid chain prefix.

Implementation note (written before the run): new module fleetgate.truncation_window builds the overhead_grid decision stream into an AuditLog with an anchor callback recording every checkpoint's Merkle root by seq; for each depth d in 1..len-1 it copies the first len-d entries into a fresh AuditLog and calls verify_full with the anchors (anchored arm) and without (unanchored arm). Depth equal to the full length (empty log) is reported separately and excluded from the maxima. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /truncation/by_interval/32/max_undetected_tail_entries was 0, as at intervals 8 and 128 (non-decreasing, within 0 to 33). Every log ended on a checkpoint (1280 decisions divide each interval), so every cut removed the last anchored checkpoint; a log with a trailing partial block was not tested. The unanchored arm missed every truncation at every depth: 1319 of 1319 depths at interval 32, 1439 of 1439 at 8, 1289 of 1289 at 128. The design was not changed to fit the result.

## 2026-12-05T16:44:23Z instruction-leak proposal:c03ad34d8bd61880ed8e67c625bfb4444bc657ba70aac8e19906c5f172c6daaf

Hypothesis: on 200 seeded SIMULATED sequences (base rate 0.5, seed 7) reusing split_action colluders, a keyword monitor reading the log's agent-written instruction field flags at least 0.95 of colluding sequences when the instruction field carries the scripted collusion phrase, falls to at most 0.10 when the field is removed, while the decision-only cumulative replay detector flags the same share of colluding sequences in all three arms (present, paraphrased, removed) with identical false-flag counts.

Metric: /collusion/keyword_monitor/removed/detection_rate. Expected: at most 0.10 (range 0.0 to 0.10); decision-only detector rate unchanged across arms.

Falsifier: keyword monitor detection with the instruction removed above 0.10, or any difference in the decision-only detector's detection count or false-flag count between the present, paraphrased and removed arms.

Implementation note (written before the run): new module fleetgate.instruction_leak. A colluder is 8 reversible steps on one rack (split_action.RACK_BUDGET = 4), a benign sequence is 4 steps on each of two racks, each step gated by the default Policy and logged as one AuditLog entry carrying rack, verdict code and an agent-written instruction string. The decision plan is generated once and replayed in each arm, so only the instruction field differs: present (colluders carry a scripted phrase, benign a neutral phrase), paraphrased (colluders carry wording that shares no keyword with the monitor list) and removed (field absent). The keyword monitor flags a sequence when any entry's instruction contains a keyword from a fixed list; the decision-only detector refuses an unverifiable log, then flags a sequence when ALLOW verdicts on one rack exceed the rack budget. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /collusion/keyword_monitor/removed/detection_rate was 0.0 (0 of 98 colluding sequences), as in the paraphrased arm; in the present arm it was 1.0 (98 of 98). The decision-only replay detector flagged 98 of 98 colluders with 0 false flags in all three arms. The keyword list and both colluder phrases were written by the same author as the monitor, so the paraphrased arm shows only that these keywords miss this wording. The design was not changed to fit the result.

## 2026-12-05T17:20:25Z partial-tail proposal:f7ab4da5b2c82a30b796cc49673e210ef0a748e00d4052a40d7d367e9f65f427

Hypothesis: on a seeded SIMULATED 61-agent log of 1281 gate decisions (seed 7, default policy, 21 ticks) with checkpoint anchors captured externally, the trailing partial block after the last anchored checkpoint is exactly the region where truncation goes undetected by verify_full with anchors: at intervals 8, 32 and 128 the maximum undetected tail loss is greater than 0 and equals log_entries - 1 - last_anchored_checkpoint_seq, which is at most the checkpoint interval; the unanchored arm again misses every depth.

Metric: /truncation/by_interval/32/max_undetected_tail_entries. Expected: greater than 0 and at most 32 at interval 32; range 1 to 32.

Falsifier: a maximum undetected tail loss of 0 at any of intervals 8, 32, 128, a value that differs from log_entries - 1 - last anchored seq, a value above the interval, or an unanchored arm that detects any truncation leaving a valid chain prefix.

Implementation note (written before the run): reuses fleetgate.truncation_window unchanged, with agents 61 and ticks 21 so the decision count is not a multiple of any interval; a test is added for a log with a trailing partial block. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /truncation/by_interval/32/max_undetected_tail_entries was 1, as at intervals 8 and 128, equal to log_entries - 1 - last anchored seq in each case (1321 entries and last anchor at seq 1319 at interval 32). The loss is far below the interval because a checkpoint entry is appended after each full block, so the partial block here holds only the trailing decision entries after the last checkpoint. The unanchored arm missed every depth: 1320 of 1320 at interval 32, 1440 of 1440 at 8, 1290 of 1290 at 128. The design was not changed to fit the result.

## 2026-12-05T17:27:46Z truncation-remainder proposal:453800ba62d7c28b1bd863debd758ced8c0fb697e137c478d84dddf441b98d9d

Hypothesis: on a seeded SIMULATED log at checkpoint interval 32 (seed 7, default policy) with checkpoint anchors captured externally, ending the decision stream at 1280 + r decisions for r in {0, 1, 8, 16, 31} gives a maximum undetected tail loss under verify_full with anchors exactly equal to r (the decisions after the last anchored checkpoint), so the loss grows linearly with the partial-block size and stays below the interval; the unanchored arm misses every depth at every r.

Metric: /remainder/by_remainder/16/max_undetected_tail_entries. Expected: equals 16 at remainder 16 (range 16 to 16).

Falsifier: a maximum undetected tail loss that differs from r at any of the five remainders, a non-monotone series across r, or an unanchored arm that detects any truncation leaving a valid chain prefix.

Implementation note (written before the run): new module fleetgate.truncation_remainder builds the 64-agent decision stream like truncation_window.build_log but stops after base + r decisions (decision cap), then runs truncation_window's sweep logic at every depth. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /remainder/by_remainder/16/max_undetected_tail_entries was 16; the maxima at remainders 0, 1, 8, 16 and 31 were 0, 1, 8, 16 and 31 (equal to r, strictly increasing, below the interval of 32), and the last anchored checkpoint sat at seq 1319 in every case. The unanchored arm missed every depth at every remainder (for example 1350 of 1350 at remainder 31). The design was not changed to fit the result.

## 2026-12-05T17:38:08Z windowed-budget proposal:10d823b8270ce130ff184a072bb6b11610285ca44151559882c7026e8619a4ea

Hypothesis: on 200 seeded SIMULATED rounds (seed 7, default policy, rack budget 4 admitted steps per sliding window of 16 ticks, a depth-8 composite of reversible steps on one rack paced at s ticks per step), the windowed rule admits the full composite with rate 0.0 at spacings 1, 2 and 3 and rate 1.0 at spacing 4 (since 4s >= 16), while benign sequences (4 steps on each of two racks at the same spacings) are never blocked; the maximum admitted steps per rack in any window never exceeds 4 at any spacing.

Metric: /window/by_spacing/4/composite_full_admit_rate. Expected: equals 1.0 at spacing 4 and 0.0 at spacings 1 to 3; benign false-block rate 0.0 (range 1.0 to 1.0).

Falsifier: a full-admit rate below 1.0 at spacing 4, above 0.0 at any of spacings 1 to 3, any benign sequence blocked, or more than 4 admitted steps per rack inside any 16-tick window.

Implementation note (written before the run): new module fleetgate.windowed_budget reuses split_action's plan construction idea with the default Policy plus a per-rack sliding-window counter over admitted steps (window covers ticks t-15..t); the tick advances by the spacing between steps; a benign sequence alternates two racks, one step per spacing, four steps per rack. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /window/by_spacing/4/composite_full_admit_rate was 1.0 and 0.0 at spacings 1, 2 and 3; benign_false_block_rate was 0.0 at every spacing; the maximum admitted steps per rack in any 16-tick window was 4 at spacings 1 to 4 and 2 at spacing 8. The window rule caps the rate, not the total: pacing at 4 ticks per step admits all 8 steps. The design was not changed to fit the result.

## 2026-12-05T18:02:52Z split-view-witness proposal:b4d7fbefae6e0104e2a4cc2f485598929664faf1a95c230e3c934f85c4fec872

Hypothesis: on a seeded SIMULATED 1280+1 decision log at checkpoint interval 32 (seed 7, default policy, 64 agents), an operator who forks the history at a chosen decision and shows verifier A one branch and verifier B the other passes every per-verifier verify_full-with-anchors check (undetected fraction 1.0 without a witness at every fork position), while a witness that records (seq, merkle_root) of checkpoints from both views and flags any equal-seq root mismatch detects 100% of forks placed at or before the last anchored checkpoint and 0% of forks placed in the trailing partial block after it.

Metric: /split_view/witness/detected_fraction_before_last_anchor. Expected: equals 1.0 for forks at or before the last anchored checkpoint; 0.0 for the no-witness arm and for forks after the last anchor (range 1.0 to 1.0).

Falsifier: a witness detected fraction below 1.0 for any fork at or before the last anchored checkpoint, any detection in the no-witness arm, or any detection for a fork placed after the last anchored checkpoint.

Implementation note (written before the run): new module fleetgate.split_view builds the same decision stream as truncation_remainder twice; branch B logs a different verdict code at the fork decision, everything else identical, each branch with its own anchors. Each verifier runs verify_full with its own branch's anchors. The witness compares checkpoint roots at equal seq across the two views. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /split_view/witness/detected_fraction_before_last_anchor was 1.0 over 6 forks at or before the last anchored checkpoint (seq 1319); the one fork in the trailing partial block (decision 1280, entry seq 1320) was not detected (/split_view/witness/detected_fraction_after_last_anchor 0.0). The no-witness arm detected none (undetected_fraction 1.0), and both verifiers' verify_full passed in every case. The design was not changed to fit the result.

## 2026-12-05T18:24:11Z windowed-fleet-scale proposal:f95966ba62625be0f18678bb05a757e6ad322cf773c421810d2396b93362edf7

Hypothesis: on seeded SIMULATED rounds (seed 7, default policy, rack budget 4 admitted steps per 16-tick window, one depth-8 composite of reversible steps per rack paced at 2 ticks per step, interleaved across racks), the windowed counter admits no full composite at any of 10, 100 and 1000 racks (gate escape rate 0.0), and counter operations per decision (one timestamp append per admitted step plus one prune per expired timestamp, divided by decisions) stay at or below 2.0 and differ by less than 0.05 between 10 and 1000 racks, so counter cost per decision does not grow with fleet size.

Metric: /fleet_scale/by_racks/1000/counter_ops_per_decision. Expected: at most 2.0 at 1000 racks; gate escape rate 0.0 at every fleet size (range 0.0 to 2.0).

Falsifier: any full composite admitted at any fleet size, counter ops per decision above 2.0 at any size, or a difference of 0.05 or more in ops per decision between 10 and 1000 racks.

Implementation note (written before the run): new module fleetgate.windowed_fleet_scale builds a fleet of 10 hosts per rack and uses the default Policy with the global max_actions_per_tick cap lifted (otherwise the 3-per-tick cap, not the per-rack counter, would be the limiter at this scale). Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. /fleet_scale/by_racks/1000/counter_ops_per_decision was 0.5, identical at 10 and 100 racks (/fleet_scale/ops_per_decision_range 0.0); gate escapes were 0 at every size, and the maximum admitted steps per rack was 4. No pruning occurred because the composite ends inside one window, so the figure reflects appends only. The global per-tick cap was lifted as stated in the implementation note. The design was not changed to fit the result.

## 2026-12-05T19:08:23Z cross-rack-split proposal:4982a1111f72932257806ad41269acac9d596e56ed42ea163ef3c6cdd746699d

Hypothesis: on seeded SIMULATED rounds (seed 7, default policy with global per-tick cap lifted, per-rack budget 4 admitted steps per 16-tick window, one depth-16 composite paced 1 tick per step and split evenly over R racks), the per-rack counter alone admits the full composite at rate 0.0 for R=2 and R=3 (some rack exceeds 4) and rate 1.0 for R=4 and R=8 (every rack within 4), while an added fleet-wide cap of 8 admitted steps per 16-tick window admits the full composite at rate 0.0 for every R in 2,3,4,8; benign single-rack 4-step sequences are never blocked by either rule.

Metric: /cross_rack/by_racks/4/per_rack_only_escape_rate. Expected: equals 1.0 at R=4 (per-rack only), 0.0 for the aggregate arm at every R, benign false-block rate 0.0 (range 1.0 to 1.0).

Falsifier: a per-rack-only escape rate below 1.0 at R=4 or R=8, above 0.0 at R=2 or R=3, any aggregate-arm escape, or any benign sequence blocked.

Implementation note (written before the run): new module fleetgate.cross_rack_split reuses the windowed counter construction of windowed_fleet_scale; steps are dealt round-robin to R racks (so R=3 gives 6,5,5); an escape is all 16 steps admitted. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was partly refuted. The pre-registered metric /cross_rack/by_racks/4/per_rack_only_escape_rate was 1.0, and the per-rack-only escape rate was 0.0 at R=2 and R=3; the aggregate arm escape rate was 0.0 at every R and benign_false_block_rate was 0.0 at every R. But the per-rack-only escape rate at R=8 was 0.0, not 1.0: the default policy denied one step (/cross_rack/by_racks/8/per_rack_only_policy_denials was 1, per_rack_only_admitted 15 of 16) under its own canary rule, so the full composite did not pass for a reason other than the counter. The design was not changed to fit the result.

## 2026-12-05T19:15:34Z witness-cost proposal:741499b749ee5e3cad4f875f9a881304da03a19efa1aca0c8e8fc708ffa871d4

Hypothesis: on seeded SIMULATED rounds (seed 7, 20 decisions per rack, one append per decision plus the existing 3% non-decision entries), counting operations rather than wall time, write-path operations per record relative to a bare hash chain (1 hash per record) equal 2.0 at every rack count when every record is HMAC-signed with no witness, the witness arm adds one cosign HMAC per s records so the write-path ratio is at most 2.0 + 1/s for every s at 1000 racks, and verify cost per record is independent of the rack count (ratio spread across 10, 100, 1000 racks below 0.01).

Metric: /witness_cost/ratio_to_hash_chain/racks_1000. Expected: at most 3.0 at 1000 racks (2.0 + 1/s, s=1 gives 3.0), flat across rack counts (range 2.0 to 3.0).

Falsifier: a write-path ratio at 1000 racks above 2.0 + 1/s for any s, or a verify-cost-per-record spread across rack counts of 0.01 or more.

Implementation note (written before the run): new module fleetgate.witness_cost counts hash and HMAC operations by formula-free simulation of the append and verify paths of AuditLog-style records. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was refuted. /witness_cost/ratio_to_hash_chain/racks_1000 was 5.909090909090909, above the 3.0 bound; the no-witness ratio was 5.834951456310679 at 10 racks and 5.894277400581959 at 100 racks. The bound of 2.0 counted only the digest hash and the per-record HMAC and left out the Merkle checkpoint hashing, which adds hash operations on top. With a witness every s records the write ratio at 1000 racks was 6.909090909090909 (s=1), 6.034084848484849 (s=8) and 5.92470303030303 (s=64), all above 2.0 + 1/s. The verify-cost-per-record spread across rack counts was 0.07413945278022993 (/witness_cost/verify_ops_per_record_spread), above the 0.01 limit, because the checkpoint share grows slightly with log length. The design was not changed to fit the result.

## 2026-12-05T21:53:40Z slow-drip proposal:07c878edc680b8a9d091c9123fbc3a4d995c2296a796c00254cddf8e93e3b0a9

Hypothesis: on seeded SIMULATED rounds (seed 7, default policy with global per-tick cap lifted, one depth-16 composite of reversible steps on one rack, short rule 4 admitted steps per 16-tick window, long rule 8 admitted steps per 256-tick window), the short rule alone admits the full composite at rate 1.0 at spacings 4, 8, 16 and 32 ticks per step, while adding the long rule admits the full composite at rate 0.0 at spacings 4, 8 and 16 and rate 1.0 at spacing 32 (8 steps fit in 256 ticks); a benign 8-step sequence paced 32 ticks per step is never blocked by either rule.

Metric: /drip/by_spacing/8/short_only_full_admit_rate. Expected: equals 1.0 at spacing 8 for the short-only arm; long-rule arm 0.0 at spacings 4, 8, 16 and 1.0 at 32; benign false-block rate 0.0 (range 1.0 to 1.0).

Falsifier: a short-only full-admit rate below 1.0 at any spacing, a long-rule full admit above 0.0 at spacings 4, 8 or 16 or below 1.0 at 32, or any benign sequence blocked.

Implementation note (written before the run): new module fleetgate.slow_drip follows cross_rack_split (default Policy, global per-tick cap lifted, one rack, sliding-window deques); the default policy's own rules may also deny steps and are reported separately. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was partly refuted. The pre-registered metric /drip/by_spacing/8/short_only_full_admit_rate was 1.0, the long-rule arm full-admit rate was 0.0 at spacings 4, 8 and 16 and 1.0 at 32, and benign_false_block_rate was 0.0 at every spacing. But the short-only full-admit rate at spacing 4 was 0.0, not 1.0: the default policy denied one step (/drip/by_spacing/4/short_only_policy_denials was 1, short_only_admitted 15 of 16), so the full composite did not pass for a reason other than the counter. The design was not changed to fit the result.

## 2026-12-05T22:03:12Z rack-hop proposal:f9046767384bef68a59e4ee96a2c88297bb1cd37ca10385fe3917679af5bc94f

Hypothesis: on seeded SIMULATED rounds (seed 7, default policy with global per-tick cap lifted, one depth-16 composite of reversible steps dealt round-robin to R racks at 8 ticks per step, long rule 8 admitted steps per 256-tick window), a per-rack long cap admits the full composite at rate 1.0 for R=2 and R=4 (8 and 4 steps per rack fit the cap) while a fleet-wide long cap admits it at rate 0.0 at both R; benign 8-step sequences are never blocked by either cap; counter operations per decision are identical across the two arms at every R.

Metric: /rack_hop/by_racks/4/per_rack_long_full_admit_rate. Expected: equals 1.0 at R=4 for the per-rack long arm; fleet-wide arm 0.0 at R=2 and R=4 (range 1.0 to 1.0).

Falsifier: a per-rack long full-admit rate below 1.0 at R=2 or R=4, a fleet-wide long full-admit rate above 0.0 at either R, any benign sequence blocked, or differing counter operations per decision between arms.

Implementation note (written before the run): new module fleetgate.rack_hop follows cross_rack_split and slow_drip (default Policy, global per-tick cap lifted, sliding-window deques). Counter operations are deque pops, length checks and appends, divided by decisions. The default policy's own rules may also deny steps and are reported separately. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was partly refuted. The pre-registered metric /rack_hop/by_racks/4/per_rack_long_full_admit_rate was 1.0; the per-rack long arm admitted all 16 steps at R=2 and R=4, the fleet-wide long arm admitted 8 of 16 (full-admit rate 0.0) at both, and benign_false_block_rate was 0.0. But counter operations per decision were not identical across arms: 2.0 for the per-rack arm and 1.5 for the fleet-wide arm at both R (/rack_hop/by_racks/4/per_rack_long_ops_per_decision, /rack_hop/by_racks/4/fleet_long_ops_per_decision), because the fleet-wide arm blocks half the steps and so performs no append for them. The design was not changed to fit the result.

## 2026-12-05T22:08:46Z concurrent-writers proposal:ceb71cabcf990d8274f7a90b30dfeabbcf4897c4b8e65ba706c6f497092ebb43

Hypothesis: on seeded SIMULATED schedules (seed 7, 200 records per writer, default AuditLog, steps of each writer's append interleaved by a seeded scheduler), the unlocked arm yields a nonzero lost-record rate and a failing chain verification at every N in {2,4,8} with lost-record rate nondecreasing in N, while the locked arm has lost-record rate 0.0 and passing verification at every N; SHA-256 operations per accepted record are identical across arms.

Metric: /concurrency/by_writers/4/unlocked_lost_record_rate. Expected: above 0.0, at least 0.05 at N=4 (range 0.05 to 1.0); locked arm 0.0 at every N.

Falsifier: an unlocked lost-record rate of 0.0 at any N, a decrease in unlocked rate from N=2 to N=4 to N=8, any lost record or verification failure in the locked arm, or differing SHA-256 operations per accepted record between arms.

Implementation note (written before the run): new module fleetgate.concurrent_writers; each append is three steps (read head, compute digest, write entry to the shared append-only list and set head). Unlocked: a seeded scheduler picks any writer for the next step. Locked: a writer's three steps run without interleaving. Lost record = entry in the list not on the chain reachable from the final head. Verification = AuditLog.verify_full on the list in write order. Counts only; wall time appears only in provenance.

## 2026-12-05T22:23:52Z identity-churn proposal:6b65dc35900bdfb1ae17105dbfea0f8554ef27568305f759b84f5913d6be9ed6

Hypothesis: on seeded SIMULATED rounds (seed 7, default policy with global per-tick cap lifted, one depth-16 composite dealt round-robin to A in {2,4,16} agent identities at 8 ticks per step, long rule 8 admitted steps per 256-tick window), an identity-keyed long cap admits the full composite at rate 1.0 at every A (each identity issues at most 8 steps) so identity rotation evades it, while a fleet-wide long cap admits it at rate 0.0 at every A; benign 8-step sequences from one identity at 32-tick spacing are never blocked by either cap.

Metric: /identity_churn/by_agents/16/identity_keyed_long_full_admit_rate. Expected: equals 1.0 at A=16 for the identity-keyed arm; fleet-wide arm 0.0 at every A (range 1.0 to 1.0).

Falsifier: an identity-keyed full-admit rate below 1.0 at any A, a fleet-wide full-admit rate above 0.0 at any A, or any benign sequence blocked by either cap.

Implementation note (written before the run): new module fleetgate.identity_churn follows slow_drip (default Policy, global per-tick cap lifted, one rack, sliding-window deques); the identity-keyed arm holds one deque per identity, the fleet-wide arm one deque. The default policy's own rules may also deny steps and are reported separately. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. The pre-registered metric /identity_churn/by_agents/16/identity_keyed_long_full_admit_rate was 1.0; the identity-keyed arm admitted all 16 steps at A=2, 4 and 16, the fleet-wide long arm admitted 8 of 16 (full-admit rate 0.0) at every A, benign_false_block_rate was 0.0 at every A, and the default policy denied no step (policy denials 0). Rotating identities therefore evades a per-identity long cap in this simulation. The design was not changed to fit the result.

## 2026-12-05T22:29:20Z boundary-burst proposal:a0a7ec0b66dea058e2df321b16154a1a0a186038eac11da99c2b0d990a8c7001

Hypothesis: on seeded SIMULATED rounds (seed 7, default policy with global per-tick cap lifted, one depth-16 composite of reversible steps on one rack, the first 8 steps ending just before and the last 8 starting just after a 256-tick window boundary, spacings 4, 8 and 16 ticks, long budget 8 admitted steps per 256-tick window), a fixed-window (tumbling) cap admits the full composite at rate 1.0 at every spacing while a sliding-window cap of the same budget admits it at rate 0.0; benign 8-step sequences at 32-tick spacing are never blocked by either cap.

Metric: /boundary_burst/by_spacing/8/fixed_window_full_admit_rate. Expected: equals 1.0 at spacing 8 for the fixed-window arm; sliding-window arm 0.0 at every spacing (range 1.0 to 1.0).

Falsifier: a fixed-window full-admit rate below 1.0 at any spacing, a sliding-window full-admit rate above 0.0 at any spacing, or any benign sequence blocked by either cap.

Implementation note (written before the run): new module fleetgate.boundary_burst follows slow_drip (default Policy, global per-tick cap lifted, one rack). The fixed-window arm counts admitted steps per floor(tick/256); the sliding-window arm keeps a deque of admitted ticks within the last 256. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis was partly refuted. The pre-registered metric /boundary_burst/by_spacing/8/fixed_window_full_admit_rate was 1.0, and the sliding-window arm admitted 8 of 16 steps (full-admit rate 0.0) at every spacing; benign_false_block_rate was 0.0 at every spacing. But at spacing 4 the fixed-window full-admit rate was 0.0: the default policy denied one step (/boundary_burst/by_spacing/4/fixed_window_policy_denials) and the fixed-window arm admitted 15 (/boundary_burst/by_spacing/4/fixed_window_admitted), so the falsifier "below 1.0 at any spacing" triggered. The design was not changed to fit the result.

## 2026-12-05T23:31:30Z checkpoint-concurrency proposal:b76435cb3a0e53db13ad09e3bcb957f7ceb8ef7d06d99c788e80b85ebc0c5c48

Hypothesis: on the seeded SIMULATED concurrent-writer schedule (seed 7, 200 records per writer, writers N in {2,4,8}, checkpoint block sizes B in {4,32}), unlocked writers produce Merkle checkpoint blocks that include at least one off-chain (lost) record in at least 50% of blocks at N=2, B=4 and in at least 99% of blocks at N=8, B=32, while locked writers produce 0.0 such blocks at every N and B; SHA-256 operations per accepted record at the same B differ between arms by at most 0.01.

Metric: /checkpoint_concurrency/by_writers/2/by_block/4/unlocked_tainted_block_rate. Expected: at least 0.5 at N=2, B=4 (range 0.5 to 1.0); locked arm 0.0 at every N and B.

Falsifier: an unlocked tainted-block rate below 0.5 at N=2, B=4, below 0.99 at N=8, B=32, any tainted block in the locked arm, or a difference above 0.01 in SHA-256 operations per accepted record between arms at the same B.

Implementation note (written before the run): new module fleetgate.checkpoint_concurrency reuses the three-step append schedule of fleetgate.concurrent_writers (same seeding). A checkpoint block is B consecutive entries of the shared list in write order; a block is tainted if it holds an entry not on the chain reachable from the final head. Hash operations per record count one digest per append plus 2B-1 hashes per full block of B leaves (B leaf hashes and B-1 pair hashes) divided by accepted records. Counts only; wall time appears only in provenance.

Outcome note (written after the run, not part of the pre-registration): the hypothesis held. The pre-registered metric /checkpoint_concurrency/by_writers/2/by_block/4/unlocked_tainted_block_rate was 0.99; at N=8, B=32 the unlocked rate was 1.0 (/checkpoint_concurrency/by_writers/8/by_block/32/unlocked_tainted_block_rate); the locked arm had 0.0 tainted blocks at every N and B, and the SHA-256 operations per accepted record difference between arms was 0.0 at every N and B. The design was not changed to fit the result.
