# PFTL Transaction-Admission and Queue DoS Evidence Pack

Evidence, from static inspection of the pinned source, that the PFTL
transaction mempool admits at most 1,024 pending transactions (64 per
sender) with a flat weight-based fee, no fee priority, no eviction, and a
1 MiB batch byte cap that binds before the transaction cap — and that a
low-cost burst can therefore deterministically lock honest senders out.
Method: a stdlib-only Python harness that locates and counts every cited
value in the pinned checkout and simulates the admission, burst, replay,
queue-full, and rate-limit behaviour mirroring the pinned Rust logic. The
chain code itself was never run; absence results are measured greps over
the pinned tree, not deployed-behavior claims.

Pinned source: postfiatl1v2 @ `bdf79d75` ("Add the 4 December handoff on the
slowdown, 35 validators and the merged compact vote (#508)").

All 184 harness checks PASSED (0 failed, 0 skipped); all 52 audit
self-tests PASSED; all 8 mutation tests DETECTED.

## Headline findings

- Admission caps are 1,024 pending total and 64 per sender; a typical
  transfer costs 22 atoms (32 to a new account); filling the whole queue
  costs 22,528 atoms (0.022528 PFT).
- 0 fee-escalation hits, 0 eviction hits, 3 mempool_full hits, 1 queue_full
  hit, 1 malleability hit.
- Batch caps are 1 MiB payload and 1,024 transactions; the byte cap binds
  first at 90 transfers per block, so a full queue takes 12 blocks to
  drain.
- The burst simulation fills the queue with 16 senders × 64 at the minimum
  fee; the 1,025th admission is refused `mempool_full` at 100× the minimum
  fee. That is R1 (HIGH): add fee-prioritised admission or a per-sender
  queue reservation.
- The tx_id preimage includes the signature, so a re-signed copy gets a new
  tx_id and the duplicate-tx_id check does not catch it; the backstop is
  the duplicate-sender-sequence check + strict sequence at execution.
- The three open questions are resolved from the tree: a third party cannot
  place a victim into a pending atomic-swap leg without the victim's
  signature; `enforce_mempool_state_limits` covers all eight families; no
  per-sender reservation or fair-share exists in batch creation.
- The live leg is read-only probes only — the burst / replay / queue-full
  legs are harness simulation. Current probe record:
  `outputs/live_probe.json` (`reports/live-probe.md`).

## Contents

- `reports/research-report.md` — the research-first report, with every
  drifted line number corrected and the three open questions resolved.
  (56 claims, 8 gaps, 8 failure modes, 8 severity-ranked remediations.)
- `reports/claim-index.md` — 56 claims (C01–C56), 3 UNTESTABLE claims
  (C54, C55, C56).
- `reports/inventory.md` — the pack inventory.
- `reports/failure-modes.md` — 8 failure modes (F1–F8).
- `reports/gap-analysis.md` — 8 gaps.
- `reports/remediation-guide.md` — 8 severity-ranked remediations
  (R1–R8), R1 cited as a commit-anchored permalink.
- `reports/live-probe.md` — the read-only edge probe transcript.
- `audit/` — the stdlib-only harness (`run_audit.py`,
  `parameters.py`, `selftest.py`).
- `outputs/` — the deterministic outputs (`results.json`,
  `inventory.txt`, `provenance.json`, `selftest.log`, `audit.log`) and
  the live-probe record (`live_probe.json`).
- `scripts/` — the pipeline (`run_all.sh`, `clean_reproduce.sh`,
  `make_manifests.sh`, `verify_digests.sh`, `check_claims.py`,
  `check_narrative.py`, `sync_narrative.py`, `mutation_tests.py`).

## Reproduce

```sh
bash scripts/run_all.sh          # full pipeline (needs the pinned checkout)
bash scripts/clean_reproduce.sh  # fresh-temp-copy proof (REPRODUCIBLE)
sh scripts/verify_digests.sh     # verify the three SHA-256 manifests
```

The harness reads the pinned checkout as text only (never runs git,
never builds or imports chain code). Resolve it via `TXQ_SOURCE_DIR`,
`.source/postfiatl1v2`, or `/tmp/pftl1v2-txq` at pin `bdf79d75`. If `/tmp`
is full, set `TXQ_TMPDIR` to a scratch directory with room before
running `clean_reproduce.sh` (the mutation fixture is ~45 MB).
