# Inventory — PFTL Transaction-Admission and Queue DoS

Pinned source: postfiatl1v2 @ `bdf79d75`.

All 184 harness checks PASSED (0 failed, 0 skipped); all 52 audit self-tests PASSED; all 8 mutation tests DETECTED.

Admission caps are 1,024 pending total and 64 per sender; a typical transfer costs 22 atoms (32 to a new account); filling the whole queue costs 22,528 atoms (0.022528 PFT). 0 fee-escalation hits, 0 eviction hits, 3 mempool_full hits, 1 queue_full hit, 1 malleability hit. Batch caps are 1 MiB payload and 1,024 transactions; the byte cap binds first at 90 transfers per block, so a full queue takes 12 blocks to drain.

## Admission

- Caps: 1,024 pending total, 64 per sender (`lifecycle_queries.rs:12-13`).
- Refusals, in order: `mempool_full` (:2422),
  `mempool_sender_in_pending_atomic_swap` (:2432),
  `mempool_sender_pending_limit` (:2440); 9
  `enforce_mempool_admission_limits` call sites.
- Per-sender count spans all eight families
  (`mempool_proposals.rs:1250-1306`); cross-family quota unit tests exist.
- Admission path: `.validate()` → destination-address check →
  chain-domain check → limits → dup tx_id → dup sequence → dry-run
  execution (`admit_signed_transfer_to_mempool`, :205-365).
- JSON size cap: 128 KiB at all eight submit sites.

## Fee

- Formula: `max(1, ceil(weight/512))` atoms + 10 on account creation.
- Typical transfer: 22 atoms (32 to a new account); key+signature hex adds
  10,522 bytes to the weight.
- Queue fill cost: 22,528 atoms (0.022528 PFT) at minimum fees.
- Fee escalation mechanisms in the tree: 0.
- Rejected-fee claim: code exists; activation height set on the devnet:
  UNVERIFIED.

## Queue behaviour

- Eviction in the mempool files: 0. `mempool_full` hits: 3.
  `queue_full` hits: 1 (private-action queue, not the tx mempool).
- Batch caps: 1 MiB payload, 1,024 transactions; 16 cap checks; 8 builder
  functions. The byte cap binds first (~90 transfers per block, range
  90-91).
- tx_id preimage includes the signature; malleability checks in the tree: 1
  (a test name).
- Retention (#434): retaining batch, `is_tx_committed`, prune, reconcile,
  leader carryover refresh. Prune runs on every height change and at
  finalization, and the height event carries the pruned count.

## Simulation (harness, mirroring the pinned Rust logic)

- Burst: 16 senders × 64 fill the queue; the 1,025th admission is refused
  `mempool_full` at 100× the minimum fee.
- Drain: first block batch selects 90; a full queue takes 12 blocks to
  drain, freeing ~90 slots per block. Refilling the freed slots (90
  transfers, 1,980 atoms) returns the queue to 1,024 and the next
  admission is refused again. No eviction event ever fires.
- Replay: 6 negative cases (exact duplicate, re-signed copy, old sequence,
  wrong chain, fee below minimum, below reserve).
- Rate limit: 16/peer-IP, 64 total per 60 s sliding window,
  attempt-counting; 17th from one peer refused; 65th overall refused;
  window rollover resets once timestamps age past 60 s.
- Atomic swap: one pending swap blocks both leg owners entirely.

## Open questions — resolved

- (1) A victim cannot be placed in a swap leg without its signature.
- (2) `enforce_mempool_state_limits` covers all eight families.
- (3) No per-sender reservation or fair-share in batch creation.

## Live leg (re-probed at build time)

The public read edge answered at build time; mempool_status returned an empty pending list; submit is gated with 403 method_not_served_by_profile. Full transcript: `reports/live-probe.md`, `outputs/live_probe.json`.

## Structure of this pack — 8 gaps, 8 failure modes (F1–F8), 8 severity-ranked remediations (R1–R8), 3 UNTESTABLE claims (C54, C55, C56)

- 56 claims in `reports/claim-index.md`.
- Research: `reports/research-report.md` (merged research notes + addendum,
  harness-corrected line numbers).
- Live leg: `reports/live-probe.md`.
- Harness: `audit/run_audit.py` (stdlib only), `audit/selftest.py`,
  `audit/parameters.py`.
- Gates: `scripts/run_all.sh`, `scripts/check_claims.py`,
  `scripts/check_narrative.py`, `scripts/sync_narrative.py`,
  `scripts/verify_digests.sh`, `scripts/mutation_tests.py`,
  `scripts/clean_reproduce.sh`, `scripts/make_manifests.sh`.
- Outputs: `outputs/results.json`, `outputs/inventory.txt`,
  `outputs/provenance.json`, `outputs/live_probe.json`,
  `outputs/selftest.log`, `outputs/audit.log`.
