# Research Report — PFTL Transaction-Admission and Queue DoS

Pinned source: postfiatl1v2 @ `bdf79d75` ("Add the 4 December handoff on the
slowdown, 35 validators and the merged compact vote (#508)", 2026-12-04T14:07:52Z,
author DRavlic, branch main). Local checkout `~/workspace/scratch/pftl1v2-txq` —
`git rev-parse HEAD` returns the pin; `git status --porcelain` is empty (clean
tree). Pipeline: All 184 harness checks PASSED (0 failed, 0 skipped); all 52
audit self-tests PASSED; all 8 mutation tests DETECTED.

This report merges the research notes (RESEARCH.md, 6 Dec ~00:40 WIB) with the
research addendum (6 Dec ~00:40–01:05 WIB) and the build-time verification
(6 Dec ~01:08–02:00 WIB). Every line number below was re-verified with `grep -n`
on the pinned checkout at build time by `audit/run_audit.py` itself — the
harness counts and locates the values, it does not quote the notes. Where the
earlier notes were wrong, the correction is recorded here and the harness uses
the corrected number.

## 0. Method and the pinned-source lesson

The first research pass read line numbers from github.com blob pages. Most were
WRONG — they do not match the pinned tree (they appear to come from a different
revision or a stale render). The addendum re-checked every number with `grep -n`
on the local checkout; the build harness re-verified each one again as a check.
The corrections are in section 1. The lesson, recorded in the operator's
standing notes: ground truth for pinned-commit source is a local git checkout
of the pinned commit PLUS the GitHub API blob SHA/size for each file.

The checkout is under an execution-risk notice: it was read as TEXT ONLY
(grep/read, plus read-only `git rev-parse` / `git show` / `git log` /
`git merge-base --is-ancestor`). Nothing in it was executed, built, tested,
imported, or loaded; no file from it was copied into the pack. The harness
reads the pinned source as text only; CI clones the pin outside the pack via
a source-dir variable; `clean_reproduce.sh` copies from `git archive HEAD`.

## 1. Line-number corrections (earlier notes → verified at the pin)

| Earlier claim | Verified at pin bdf79d75 |
|---|---|
| mempool_dag `MAX_BATCH_PAYLOAD_BYTES` / `MAX_BATCH_TRANSACTIONS` at lib.rs L50, L52 | **L10, L11** (file is 1,781 lines) |
| mempool_dag `build_*_transaction_batch` L114–251, caps at L413/L572/…/L1135 | build fns at **L54, L63, L80, L104, L136, L172, L213, L261**. Cap checks at **L401, L495, L551, L591, L651, L679, L723, L755, L802, L838, L880, L904, L939, L959, L991, L1008** |
| `submit_transfer_to_mempool` mempool_proposals.rs L73–116 | **L46–84** (admission-limits call L58; `next_pending_sender_sequence` L59; fee-quote comment L60–62) |
| `submit_signed_*_to_mempool` L117–250; `MAX_SIGNED_TRANSFER_JSON_BYTES` at L133/L152/…/L912 | Fns at **L85–179** (transfer L85, payment_v2 L106, asset L120, escrow L134, NFT L150, offer L164). JSON-size checks at **L95, L109, L123, L137, L153, L167** (+ atomic-swap L697, FastLane L802). Constant defined in `crates/node/src/lifecycle_queries.rs:15` |
| `admit_signed_transfer_to_mempool` L281–360; `.validate()` L286–290; chain-domain L298–314; dup tx_id L328–338; dup sequence L340–356; dry-run L358+ | Fn at **L205–365**. `.validate()` L210–212; destination-address check L213; chain-domain check L216–226; admission limits L229; dup tx_id L231–237; dup sender sequence L238–246; dry-run ledger + `execute_transfer_with_compatibility` L247–268; pending-family re-execution L269–364 |
| `enforce_mempool_admission_limits` called at 7 sites | **9 call sites**: mempool_proposals.rs **L58, L228, L390, L570, L743, L846, L918, L1099, L1170**. Definition at **L2400–2408** |
| `evict`: 0 matches in mempool_dag | Confirmed 0 in `crates/mempool_dag/src/lib.rs`, and 0 in mempool_proposals.rs and lifecycle_queries.rs |

## 2. Headline findings

### 2.1 Caps are hard and cheap to fill

64 pending per sender, 1,024 total (`lifecycle_queries.rs:12–13`); the
per-sender count spans ALL EIGHT families (`mempool_pending_count_for_sender`,
mempool_proposals.rs:1250–1306). At the cap the 1,025th admission is refused
`mempool_full` — regardless of fee. The three refusals, in order, are
`mempool_full` (:2422), `mempool_sender_in_pending_atomic_swap` (:2432),
`mempool_sender_pending_limit` (:2440), in `mempool_admission_limit_refusal`
(:2415–2447).

### 2.2 No fee-based priority, no escalation curve

Fee is flat `max(1, ceil(weight/512))` atoms + 10 if creating the recipient
account (`fees_offer_planning.rs:9–39`; consts `entrypoints.rs:137–149`).
The weight is signing bytes + algorithm id + public-key hex + signature hex;
an ML-DSA-65 key + signature in hex add 10,522 bytes, so a typical transfer
costs 22 atoms, 32 to a new account (`docs/integrate/exchange-guide.md:344-345`;
the harness recomputes 22 from the formula with a representative signing
payload of 339 bytes, weight 10,870 bytes). Filling the whole queue costs
1,024 × 22 atoms = 22,528 atoms = 0.022528 PFT at minimum fees. No
load fee, no priority fee, no replace-by-fee, no fee-based ordering exists
anywhere in the admission path (0 hits for `priority_fee|replace_by_fee|
load_fee|fee_escalat` across `crates/`).

### 2.3 No eviction at all

`evict` = 0 hits in mempool_dag, mempool_proposals, lifecycle_queries;
`mempool_full` = 3 hits in the whole tree (doc comment :2411, refusal
string :2422, one test); the only `queue_full` in the tree is a different
queue (private-action admission, `private_action_admission.rs:958`). The
queue drains only via block inclusion, `prune_unexecutable_mempool_entries`
(:3106), or `reconcile_terminal_mempool_entries` (:1755). No TTL: "a signed
v1 transfer stays valid until its sequence is used."

### 2.4 The byte cap binds before the transaction cap

Batch caps are 1 MiB payload and 1,024 transactions
(`mempool_dag/src/lib.rs:10–11`), with 16 cap checks in the DAG builders.
A signed transfer is ~11,534 compact bytes — derived from the tree's own
test comment, which records that 110 real signed transfers are ~1.21 MiB
compact JSON (mempool_proposals.rs:5159–5160): 1.21 MiB / 110 = ~11,534
bytes per transfer — so a 1 MiB batch holds ~90 transfers (range 90–91,
from the "~1.21 MiB" approximation), not 1,024. The 1,024-transaction cap
is unreachable for transfers, and draining a full 1,024 queue takes ~12
blocks (harness simulation). Drainage is progressive: each block frees
~90 slots, so admissions resume as the queue drains — but the freed slots
refill for ~90 × 22 = 1,980 atoms per block, and the refill simulation
proves the queue returns to 1,024 and the next admission is refused
again. The lockout is therefore cheaply sustainable, not a one-shot
freeze. (Pre-submit review fix: the ~95 / ~11-block figures in the
first build were assumed from a hardcoded 11,000 bytes per transfer,
not derived from the tree comment; the corrected derivation above is
COMPUTED-FROM-PUBLISHED, claim C28.)

### 2.5 tx_id includes the signature

`tx_hashing.rs:1–12`: the preimage is signing bytes + algorithm + public key
+ signature, hashed under `postfiat.tx_id.v1`. A re-signed copy of the same
unsigned payload gets a DIFFERENT tx_id, so the duplicate-tx_id admission
check (mempool_proposals.rs:231–237) does NOT catch it. The backstop is the
duplicate-sender-sequence check (:238–246, `has_sender_sequence`,
transactions_mempool_receipts.rs:6115) + strict sequence at execution
(`expected = sequence + 1`, entrypoints.rs:682, else `bad_sequence`). No
explicit malleability/canonicality check exists in the tree (the single
`malleab` hit is a test name, `atomic_swap_type_tests.rs:92`).

### 2.6 Retention / recovery (#434)

Commit `8348b9a39dbecd0bd58500c2858e5fe2008fbc43` ("Retain in-flight mempool
proposals, refresh leader carryover on height change, and stop validators
before test reads (#434)") is an ancestor of the pin (verified with
`git merge-base --is-ancestor`, re-verified by `clean_reproduce.sh`).
`create_mempool_batch_with_max_bytes_retaining_pending` (:3301) builds a batch
while leaving unselected entries pending; `is_tx_committed` (:3065) lets
prune drop already-committed entries; leader carryover refreshes on height
change (`validator_loop.rs:1780–1810`, event `leader_tx_refreshed` :1805).
Prune IS scheduled: `enter_height` runs `prune_unexecutable_mempool_entries`
on every height change (`validator_loop.rs:1763`, emitting the pruned count
in the `height` event :1767) and finalization runs it again (:2474).
(Pre-submit review fix: the first build claimed nothing schedules prune;
that was false — see claims C37, F7, R7.)

### 2.7 RPC submit throttle

16/peer, 64 total per 60 s window by default (`cli_dispatch.rs:340–341`,
`rpc_cli.rs:374`), operator-overridable; the global check runs before the
per-peer check (`rpc_cli.rs:1146–1166`); writes are disabled unless
`--allow-mempool-submit` is passed. Peer buckets are keyed by IP, not by
connection: the accept loop builds the context from `peer_addr.ip()`
(`rpc_serve_runtime.rs:284`) and the counters are keyed by that peer_addr
string (`rpc_cli.rs:2483`). The window is sliding and counting is by
attempt: timestamps are pushed before the refusal decision
(`record_rpc_serve_mempool_submit_attempt`, `rpc_cli.rs:2472–2489`) and
each timestamp expires individually when its age exceeds 60 s
(`prune_rpc_serve_rate_limit_window`, :2494–2514). The throttle is
attempt-rate only with no queue-utilisation awareness. This is the ONLY
burst throttle before the 1,024 cap. (Pre-submit review fix: the first
build described the limit as per-connection with a fixed window counting
only successful submits; the corrected model above is what the code does
— see claims C39, C49, F5, R5.)

### 2.8 Rejected-fee claim exists in code

`rejected_fee_claim.rs` (554 lines): from `rejected_tx_fee_activation_height`,
a rejected tx that (1) passes envelope `validate()`, (2) matches chain
domain, (3) authenticates, (4) uses exactly the next sequence, (5) declares
≥ minimum fee and can pay it while keeping reserve — has its declared fee
debited and burned, sequence consumed, receipt code `tec_<reason>`. Never
fee-claimed: 6 codes (`FEE_CLAIM_EXCLUDED_REJECTION_CODES`, :29–36).
Governance wiring: `execution_actions.rs:539, 2774, 3075`. Whether the
activation height is SET on the running devnet is UNVERIFIED — the pack does
not claim the claim is live.

## 3. The three open questions, resolved from the tree

1. **Can a third party place a victim's address into a pending atomic-swap
   leg without the victim's signature? NO.** `SignedAtomicSwapTransaction::
   validate()` is structural only (owner/algorithm match), but admission
   dry-runs the swap through `verify_mempool_state`
   (mempool_proposals.rs:769), and execution verifies each leg's ML-DSA-65
   signature over the unsigned signing bytes (`prepare_atomic_swap_owner`,
   entrypoints.rs:1553–1610), requires the public key to derive the leg
   owner, and enforces strict sequence. The one-swap-blocks-the-sender rule
   therefore needs the victim's own signature: a self-inflicted lockout,
   not a third-party DoS vector. R1 candidate C stays MEDIUM at most.
2. **Does `enforce_mempool_state_limits` cover all eight families? YES.**
   mempool_proposals.rs:2449–2604 loops over all eight families with one
   shared `by_sender` map. It is a post-hoc invariant check (total uses
   `>`, not `>=`), called at :1826 (after admission) and :3338 (batch
   creation) — not an admission gate.
3. **Is there any per-sender reservation, fair-share, or sender-priority
   rule in batch creation? NO.** Selection is fixed family order
   (transfers first, offers last), stored order inside a family after a
   per-sender sequence sort (`sort_mempool_families_by_sender_sequence`,
   :3015), capped by max_transactions and the byte cap. `deferred_senders`
   is sequence-dependency deferral (a failed dry run defers the sender's
   later entries), not fair-share. 0 hits for
   `fair_share|fair-share|per_sender_reserv|sender_reserv|sender_priority|
   round_robin` in mempool_proposals.rs and mempool_dag.

## 4. fee_replay_execution_tests.rs — contents

File is 2,771 lines, **37 `#[test]` fns**. Despite the name it is NOT
primarily a replay suite. Groups reconcile exactly: 7 offer / 6 transfer /
2 scheme / 1 NAV / 1 legacy / 16 vault-bridge / 1 h94 / 1 rotated-route /
2 exit-review. Only ONE test name mentions replay
(`vault_bridge_stage1_deposit_id_replay_rejected`, :1865). There is NO test
named for transfer / payment_v2 replay, duplicate-sequence admission, or
re-signed-copy admission in this file. The admission-level replay protection
lives in mempool_proposals.rs (dup tx_id :231, dup sequence :238) and its
unit tests — the harness tests THOSE paths in simulation, and does NOT claim
this file covers transfer replay.

## 5. Live-testnet premise — settled and re-scoped

The public read edge IS live (`https://rpc.testnet.postfiat.org/l1v2/rpc`,
`healthz` → `{"ready":true}`), BUT it serves reads only:
`mempool_submit_signed_transfer` → HTTP 403 `method_not_served_by_profile`.
Official docs still say no public testnet is open — only the controlled
devnet `postfiat-wan-devnet-2` (6 Foundation validators); the edge is a
Foundation-run PUBLIC READ server for that devnet. The pack's live leg is
read-only probes only. The harness re-probed the edge at build time (see
`reports/live-probe.md` and `outputs/live_probe.json`): healthz 200 on both
edges, `mempool_status` → `{"pending":[]}`, `transfer_fee_quote` param-shape
ladder, submit gating 403. No live submission, no live queue-full test. The
burst / replay / queue-full legs are Python harness simulation mirroring the
pinned Rust logic. The 2026-12-06 probe transcript
(`probe-log-20261206.md`, 00:38–00:44 WIB) is kept as the SECONDARY fallback
if the edge is down at build time.

## 6. The #434 diff limitation

The #434 diff was verified via `git show` hunks + ancestor check, not a full
independent diff review (same limitation as the netarch pack's #499 delta).
The retention conclusion is analysis from textual evidence. The exact #434
file diff is recorded as SECONDARY, not MEASURED.

## 7. UNTESTABLE items (carried forward; not asserted)

1. Whether `rejected_tx_fee_v2_activation_height` /
   `require_memo_v2_activation_height` are SET on the running devnet (docs
   say "whether a v2 height is set on the devnet is not recorded here").
   The pack does not claim rejected-fee claiming is live.
2. Whether the `ml-dsa` crate's verifier accepts more than one valid
   signature for the same message (canonicality is a third-party-crate
   property; the tree only shows a boolean verify over fixed-length
   arrays).
3. Live queue-full / burst / replay behaviour: UNTESTABLE from the public
   edge (writes not served, 403). Harness simulation only.
4. Public-edge read rate limits, if any: not probed (reads answered
   without throttling in this session; no limit was hit and none is
   documented for reads).
5. Devnet validator count at probe time: docs say six Foundation
   validators; the pin's handoff mentions 35 validators (commit subject
   #508) — the live fleet size at probe time was NOT verified; the pack
   does not state it.

## 8. Fee-source table (each figure → primary source)

| Figure | Value | Code source (pin bdf79d75) | Docs source |
|---|---|---|---|
| Byte fee | `max(1, ceil(weight_bytes / 512))` atoms | `minimum_transfer_fee`, fees_offer_planning.rs:19–25 | exchange guide §Fees |
| Weight | signing bytes + algorithm id + public-key hex + signature hex | `transfer_weight_bytes`, fees_offer_planning.rs:9–17 | exchange guide §Fees |
| Account-creation fee | +10 atoms when recipient account does not exist | `TRANSFER_ACCOUNT_CREATION_FEE = 10` (entrypoints.rs:141) | custody-and-exchange §Fees |
| Account reserve | 10 atoms, every account | `ACCOUNT_RESERVE = 10` (entrypoints.rs:140) | custody-and-exchange §Fees |
| Typical transfer cost | 22 atoms (32 to a new account) | Recomputed from the formula (key+sig hex 10,522 bytes; representative signing payload 339 bytes → weight 10,870 → 22) | exchange guide §Fees: "a typical native transfer costs 22 atoms, or 32 atoms when it creates the recipient account" |
| Rejected-tx fee | declared fee burned + sequence consumed, receipt `tec_<reason>`, ONLY from governed `rejected_tx_fee_v2_activation_height` | `rejected_fee_claim.rs`; wiring execution_actions.rs:539/2774/3075 | custody-and-exchange §"Rejected transactions pay their fee" |
| Fee burn | whole fee burns, nothing to validators | `execute_transfer` fee handling (entrypoints.rs:315+) | custody-and-exchange §Fees |
| 1 PFT | 1,000,000 atoms | — (unit convention) | exchange guide "At a glance" |

## 9. Blob SHAs + sizes (pin bdf79d75)

| File | Blob SHA-256 (git) | Bytes | Lines |
|---|---|---|---|
| crates/node/src/mempool_proposals.rs | `344bf9e64dfcdb661da7c5faae90d1ec3f88bda1` | 232,582 | 6,123 |
| crates/node/src/lifecycle_queries.rs | `47b9e87c1362319ada7300d7f96419fcfc54fc5e` | 221,806 | 5,678 |
| crates/mempool_dag/src/lib.rs | `fe5ad75e3702aa5e1f55d96871ce322ec1f2efaa` | 68,636 | 1,781 |
| crates/execution/src/entrypoints.rs | `ff9fbde5d23a17dc8a0e1d5e7b3e8290a9bef929` | 90,508 | 2,614 |
| crates/execution/src/fees_offer_planning.rs | `0aba9e848856e539c2465420379e3ed9de465b08` | 45,483 | 1,244 |
| crates/execution/src/rejected_fee_claim.rs | `fe10bfe600c5da56e4b530e7947cbfbb3f6be73c` | 20,222 | 554 |
| crates/execution/src/fee_replay_execution_tests.rs | `14ef13819a9f48dec4c8019168d194ea1be450b8` | 113,366 | 2,771 |
| crates/execution/src/tx_hashing.rs | `2058ca33d47c0647196b477c69c846ef99109ec1` | 1,880 | 58 |
| crates/crypto_provider/src/lib.rs | `1d3dd49a09bc1f283feaa848c1a022d154f78e36` | 21,369 | 611 |
| crates/types/src/transactions_mempool_receipts.rs | `d82c96013e2d4e743aa7b5011e19a17219aa567a` | 243,514 | 6,358 |
| crates/node/src/rpc_cli.rs | `35c7a9a9a550d7322aaae67aacdbe0e5b62474a0` | 279,322 | 6,866 |
| crates/node/src/validator_loop.rs | `41e74ba75c2f187b1f1c7a212d43d64c14199f3b` | 125,865 | 3,190 |
| crates/node/src/rpc_serve_runtime.rs | `915ecc807a5719a9ff67ad45651f961233d5bc78` | 20,989 | 432 |
| crates/node/src/private_action_admission.rs | `1f97338d15439b1b8e6993add138ba12589455c8` | 58,484 | 1,539 |
