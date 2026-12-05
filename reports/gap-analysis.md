# Gap Analysis — PFTL Transaction-Admission and Queue DoS

Pinned source: postfiatl1v2 @ `bdf79d75`. There are 8 gaps (G-S1–G-S8).

Admission caps are 1,024 pending total and 64 per sender; a typical transfer costs 22 atoms (32 to a new account); filling the whole queue costs 22,528 atoms (0.022528 PFT). 0 fee-escalation hits, 0 eviction hits, 3 mempool_full hits, 1 queue_full hit, 1 malleability hit. Batch caps are 1 MiB payload and 1,024 transactions; the byte cap binds first at 90 transfers per block, so a full queue takes 12 blocks to drain.

## Gaps found in the pinned tree

### G-S1 No fee-based queue priority

The fee is a flat weight-based minimum with no escalation curve, no
priority fee, and no replace-by-fee (claim C20). At the 1,024 cap the
1,025th transaction is refused with `mempool_full` no matter what fee it
declares (claim C46). A burst at minimum fees deterministically locks
honest senders out. Fixed by R1.

### G-S2 No eviction, no TTL

`evict` = 0 hits in the mempool files; no TTL for pending entries (claim
C21). The queue drains only via block inclusion, prune, or terminal
reconciliation (claim C37). A full queue is a sticky state. Fixed by R2.

### G-S3 The byte cap binds before the transaction cap

A signed transfer is ~11,534 compact bytes (derived from the tree's own
test comment: 110 real signed transfers are ~1.21 MiB compact JSON), so a
1 MiB batch holds ~90 transfers (range 90-91) and the 1,024-transaction
cap is unreachable for transfers (claim C28). Draining a full queue takes
~12 blocks (claim C47) — but drainage is progressive, freeing ~90 slots
per block, and the freed slots refill for 1,980 atoms per block. Fixed by
R1, R2.

### G-S4 tx_id dedup is evaded by re-signing

The tx_id preimage includes the signature (claim C32). Sequence
uniqueness is the single backstop (claims C30, C34); there is no
malleability check (claim C24) and no unsigned-payload dedup. Fixed by R3.

### G-S5 One pending swap blocks the sender entirely

A sender with one pending atomic swap is refused all further admissions
(claim C06). The third-party vector is closed — a victim cannot be placed
in a swap leg without its signature (claim C43) — but the self-inflicted
lockout remains. Fixed by R4.

### G-S6 The RPC submit throttle is the only burst throttle, and it is attempt-rate only

16/peer-IP + 64 total per 60 s sliding window, operator-overridable
(claim C39). Peer buckets are keyed by IP, not by connection, and the
global limit is checked first — so many connections do not bypass it.
It is the only defence before the 1,024 cap, and it has no
queue-utilisation awareness: it never tightens as the queue fills.
Fixed by R5.

### G-S7 Rejected-fee activation height is not published

The claim code exists (claims C35, C36) but whether the activation height
is set on the running devnet is UNVERIFIED (claim C54). Fixed by R6.

### G-S8 No per-sender reservation or fair-share in batch creation

Batch selection is fixed family order, stored order inside a family, capped
by max_transactions and the byte cap (claim C45). A single sender's 64
entries can take the first 64 slots of a batch. Fixed by R1.

## Gaps that are NOT in the pinned tree (checked and absent)

- A third-party atomic-swap victim-placement vector: checked and closed
  (claim C43).
- A fee-escalation or priority mechanism: checked, 0 hits (claim C20).
- An eviction path: checked, 0 hits (claim C21).
- A per-sender reservation: checked, 0 hits (claim C45).
