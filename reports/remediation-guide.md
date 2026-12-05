# Remediation Guide — PFTL Transaction-Admission and Queue DoS

Pinned source: postfiatl1v2 @ `bdf79d75`. There are 8 severity-ranked
remediations (R1–R8).

All 184 harness checks PASSED (0 failed, 0 skipped); all 52 audit
self-tests PASSED; all 8 mutation tests DETECTED.

Severity is the pack's judgement from the harness evidence: HIGH means a
low-cost, deterministic lockout with a concrete simulation path; MEDIUM
means a missing defence whose absence is bounded by a compensating control;
LOW means a process fix with no live exposure. Each remediation names the
failure mode(s) it fixes and the claim(s) that justify it. R1 was chosen
from the simulation output, not pre-committed: the burst simulation proves
a low-cost fill deterministically locks honest senders out, with no
eviction and no fee priority to recover.

## R1 HIGH — Add fee-prioritised admission or a per-sender queue reservation

- **Fixes:** F1, F2
- **Justification:** no fee-based queue priority exists and the 1,025th
  admission is refused `mempool_full` no matter what fee it declares
  (claims C06, C20, C46): 16 senders × 64 at the minimum fee fill the
  queue for 22,528 atoms (0.022528 PFT, claims C18, C19), and the 1,025th
  tx is refused at 100× the minimum fee. There is no eviction (claim
  C21), and the only burst throttle is the operator-configurable 16/peer-IP
  + 64 total per 60 s sliding-window RPC submit limit (claim C39). The byte cap binds
  first (~90 transfers per block, range 90-91, claim C28), so a full queue
  drains progressively over ~12 blocks, freeing ~90 slots per block —
  admissions resume as the queue drains (claim C47). The lockout is
  nevertheless cheaply sustainable: refilling the freed slots costs
  ~90 × 22 = 1,980 atoms per block, and the refill simulation proves the
  queue returns to 1,024 and the next admission is refused again (claim
  C47). Severity re-decided from the corrected evidence (see the build
  report): HIGH stands — the fill-moment lockout is deterministic and
  fee-independent, the fill is cheap, and holding it costs ~1,980 atoms
  per block, with no eviction and no fee priority to recover.
  Commit-anchored justification:
  https://github.com/postfiatorg/postfiatl1v2/blob/bdf79d75df66c4943afe5bf71d52dcb8e1557914/crates/node/src/mempool_proposals.rs#L2415-L2447
- **Fix:** either admit by fee priority when the queue is near full (a
  minimum-fee floor that rises with utilisation, or replace-by-fee for
  the same sender sequence), or reserve a per-sender share of the queue
  so one burst cannot take all 1,024 slots. At minimum, publish a
  documented operator runbook for a full mempool (see R8) and surface
  mempool utilisation on a public read method so the lockout is visible
  before it matters.

## R2 HIGH — Add an eviction / expiry policy for the pending queue

- **Fixes:** F2, F7
- **Justification:** the transaction mempool has no eviction, no
  priority queue, no drop-lowest-fee path, and no TTL (claims C21, C23).
  When full, every further admission is refused and the queue only
  drains by block inclusion, prune, or terminal reconciliation. Prune
  runs on every height change and at finalization (claim C37), but it
  drops only unexecutable entries — an executable entry stuck behind a
  deferred sender in batch creation has no removal path.
- **Fix:** add a bounded eviction policy — e.g. drop the lowest-fee
  pending entries when the queue is full, or expire entries that have
  been pending longer than N blocks — with the eviction recorded in the
  mempool events so operators can see it. Any eviction must preserve the
  per-sender sequence chain (never evict sequence N while keeping N+1
  from the same sender, or the later entry becomes unexecutable).

## R3 MEDIUM — Dedup on the unsigned-payload hash in addition to tx_id

- **Fixes:** F3
- **Justification:** the tx_id preimage includes the signature (claim
  C32), so a re-signed copy of the same unsigned payload gets a new
  tx_id and the duplicate-tx_id check does not catch it. The backstop
  is the duplicate-sender-sequence check + strict sequence at execution
  (claims C30, C34) — which works, but only because sequence uniqueness
  is load-bearing. The replay simulation confirms the sequence check
  refuses the re-signed copy (claim C48).
- **Fix:** check duplicates on the unsigned-payload hash (signing bytes
  + chain domain) in addition to tx_id at admission, so a re-signed
  copy is refused at the first check instead of relying on the sequence
  backstop. Keep the sequence check — defence in depth, not a
  replacement.

## R4 MEDIUM — Scope the atomic-swap sender block to the swap, or warn the signer

- **Fixes:** F4
- **Justification:** a sender with ONE pending atomic swap is refused
  ALL further admissions (claim C06). The build resolved the open
  question: a third party cannot place a victim into a swap leg without
  the victim's signature (claim C43) — admission dry-runs the swap and
  execution verifies each leg signature — so this is a self-inflicted
  lockout, not a third-party DoS vector. It still strands a signer who
  submitted a swap and then needs to transact.
- **Fix:** either scope the block to the swap's own sequences (refuse
  only admissions that conflict with the pending swap's legs), or show
  the signer a clear warning at submission time that a pending swap
  blocks all further admissions until it settles. Do not weaken the
  leg-signature verification that makes the third-party vector
  impossible.

## R5 MEDIUM — Harden the RPC submit throttle with queue-utilisation awareness

- **Fixes:** F5
- **Justification:** the 16/peer + 64 total per 60 s limit is the only
  burst throttle before the 1,024 cap, and it is operator-overridable
  (claim C39). The peer buckets are keyed by IP, not by connection
  (`rpc_serve_runtime.rs:284`), and the shared global limit is checked
  first — so spreading a burst across many connections from one IP does
  NOT bypass it, and a burst spread across many IPs is still capped at
  64 attempts per 60 s by the global limit. The throttle is attempt-rate
  only: it counts attempts in a sliding 60 s window and has no
  queue-utilisation awareness, so it never tightens as the queue fills;
  at the default 64/60 s an attacker who persists can still fill the
  queue in ~16 minutes (1,024 ÷ 64 windows). The rate-limit simulation
  confirms the throttle works as specified (claim C49) — the gap is what
  it does not cover.
- **Fix:** add a queue-utilisation-aware admission brake (e.g. refuse
  new admissions from a sender whose pending share exceeds a threshold
  while utilisation is above 90%), so the throttle tightens as the queue
  fills instead of admitting at a flat 64/60 s until the cap is hit. At
  minimum, document the throttle's limits in the operator guide so
  raising it is a conscious choice.

## R6 MEDIUM — Publish whether the rejected-fee activation height is set

- **Fixes:** F6
- **Justification:** the rejected-fee claim code exists with a
  5-condition gate and 6 excluded codes (claims C35, C36), but whether
  the activation height is set on the running devnet is UNVERIFIED
  (claim C54). Operators and submitters cannot tell whether a rejected
  tx will burn its fee.
- **Fix:** publish the current `rejected_tx_fee_v2_activation_height`
  (and `require_memo_v2_activation_height`) on a public read method or
  in the network status doc, and announce activation-height changes
  before they take effect so submitters are not surprised by a
  newly-burning rejection.

## R7 LOW — Emit per-entry prune drop reasons and surface deferred-sender stalls

- **Fixes:** F7
- **Justification:** prune already runs on a schedule — on every height
  change (`enter_height`, validator_loop.rs:1763-1767) and at finalization
  (:2474) — and the height event already carries the aggregate pruned
  count (claim C37). What prune does NOT do: report WHY each entry was
  dropped (committed vs dry-run-failing), or remove executable entries
  stuck behind a deferred sender in batch creation (prune keeps entries
  that still execute cleanly, even when batch creation keeps skipping
  them). The simulation confirms prune drops committed + stale entries
  and the next sequence then admits (claim C48).
- **Fix:** emit a mempool event per dropped entry with the reason
  (committed / stale-sequence / dry-run-failing) instead of only the
  aggregate count, and surface senders whose entries are repeatedly
  deferred in batch creation, so a growing pending set is diagnosable
  instead of silent.

## R8 LOW — Publish an operator runbook for a full mempool

- **Fixes:** F1, F2, F8
- **Justification:** a full queue is a normal operating state under
  this design (claims C04, C46, C47): admissions refuse with
  `mempool_full`, the queue drains at ~90 transfers per block, and
  there is no eviction. Operators today have no documented response.
- **Fix:** publish a runbook: how to recognise a full mempool
  (mempool_status pending count, admission refusal rate), what to check
  (burst vs organic load, per-sender distribution), what not to do
  (do not raise the RPC submit limits blindly — that admits the burst
  faster), and when to escalate (queue full for more than N blocks).
  Pair it with the utilisation read method from R1.
