# Failure Modes — PFTL Transaction-Admission and Queue DoS

Pinned source: postfiatl1v2 @ `bdf79d75`. There are 8 failure modes (F1–F8).

Admission caps are 1,024 pending total and 64 per sender; a typical transfer costs 22 atoms (32 to a new account); filling the whole queue costs 22,528 atoms (0.022528 PFT). 0 fee-escalation hits, 0 eviction hits, 3 mempool_full hits, 1 queue_full hit, 1 malleability hit. Batch caps are 1 MiB payload and 1,024 transactions; the byte cap binds first at 90 transfers per block, so a full queue takes 12 blocks to drain.

Each mode names the claim(s) that evidence it and the remediation(s) that
fix it.

## F1 Low-cost burst locks honest senders out

- **Evidence:** 16 senders × 64 at the minimum fee fill the queue for
  22,528 atoms (0.022528 PFT); the 1,025th admission is refused
  `mempool_full` at 100× the minimum fee (claims C18, C19, C46). No fee
  priority exists (claim C20), no eviction (claim C21), and the only
  burst throttle is the operator-configurable RPC submit limit (claim
  C39).
- **Fix:** R1, R8.

## F2 A full queue drains progressively — and refills cheaply

- **Evidence:** the 1 MiB byte cap binds before the 1,024-transaction
  cap (~90 transfers per block), so draining a full queue takes ~12
  blocks (claims C28, C47). Drainage is progressive: each block frees
  ~90 slots, so admissions resume as the queue drains — the lockout is
  at the fill moment, not a continuous multi-block freeze. But the freed
  slots refill for ~90 × 22 = 1,980 atoms per block, and the refill
  simulation proves the queue returns to 1,024 and the next admission
  is refused again — so an attacker who keeps submitting holds the
  queue full at trivial cost.
- **Fix:** R1, R2, R8.

## F3 A re-signed copy evades tx_id dedup

- **Evidence:** the tx_id preimage includes the signature (claim C32),
  so re-signing yields a new tx_id. The duplicate-tx_id check does not
  catch it; only the duplicate-sequence check + strict sequence do
  (claims C30, C34, C48). No malleability check exists (claim C24).
- **Fix:** R3.

## F4 One pending atomic swap blocks the sender entirely

- **Evidence:** a sender with one pending atomic swap is refused ALL
  further admissions (claim C06). The build resolved the open question:
  a third party cannot place a victim into a swap leg without the
  victim's signature (claim C43) — so this is self-inflicted, but it
  still strands a signer who submitted a swap and then needs to
  transact.
- **Fix:** R4.

## F5 The RPC submit throttle is attempt-rate only, with no queue-utilisation awareness

- **Evidence:** 16/peer + 64 total per 60 s sliding window,
  operator-overridable (claim C39). Peer buckets are keyed by IP, not by
  connection, and the shared global limit is checked first — spreading a
  burst across many connections from one IP does not bypass it, and a
  burst across many IPs is still capped at 64 attempts per 60 s. The
  rate-limit simulation confirms it works as specified (claim C49) — the
  gap is what it does not cover: the throttle never tightens as the queue
  fills, and at the default 64/60 s a persistent attacker can still fill
  the queue in ~16 minutes.
- **Fix:** R5.

## F6 A rejected transaction may unexpectedly burn its fee

- **Evidence:** the rejected-fee claim code exists (claims C35, C36),
  but whether the activation height is set on the running devnet is
  UNVERIFIED (claim C54). Submitters cannot tell whether a rejected tx
  will burn its fee until it happens.
- **Fix:** R6.

## F7 Prune drops only unexecutable entries, and reports no per-entry reason

- **Evidence:** the queue drains via inclusion, prune (:3106), or
  terminal reconciliation (:1755) (claim C37). Prune DOES run on a
  schedule — on every height change (`enter_height`, :1763) and at
  finalization (:2474) — and the height event carries the aggregate
  pruned count. What prune does not do: report why each entry was
  dropped (only the aggregate count is emitted), or remove executable
  entries stuck behind a deferred sender in batch creation (prune keeps
  entries that still execute cleanly, even when batch creation keeps
  skipping them).
- **Fix:** R2, R7.

## F8 A single sender fills its 64-slot quota

- **Evidence:** 64 pending per sender (claim C04); the simulation
  admits 64 and refuses the 65th with `mempool_sender_pending_limit`
  (claim C46). One sender's 64 entries can take the first 64 slots of
  a batch, because there is no per-sender reservation or fair-share
  (claim C45).
- **Fix:** R1, R8.
