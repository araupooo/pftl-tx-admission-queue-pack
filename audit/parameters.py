"""Expected values and source inventory for the PFTL
transaction-admission and queue DoS harness.

Every value in EXPECTED was established from the pinned source
(postfiatl1v2 @ bdf79d75) during the research phase (see
reports/research-report.md) and is CHECKED against the source by
audit/run_audit.py — the harness counts and locates the actual
values in the code and compares them with this table, so a drifted
source fails the audit instead of silently agreeing with stale
expectations.

Usage: imported by audit/run_audit.py and audit/selftest.py.
Stdlib only. No network access.
"""

from __future__ import annotations

REPO = "postfiatorg/postfiatl1v2"
REPO_URL = "https://github.com/postfiatorg/postfiatl1v2"
PIN = "bdf79d75df66c4943afe5bf71d52dcb8e1557914"
PIN_SHORT = "bdf79d75"
PIN_SUBJECT = ("Add the 4 December handoff on the slowdown, "
               "35 validators and the merged compact vote (#508)")
PIN_PARENT = "8348b9a39dbecd0bd58500c2858e5fe2008fbc43"
PIN_PARENT_SHORT = "8348b9a"
# The #434 commit ("Retain in-flight mempool proposals, refresh
# leader carryover on height change, and stop validators before
# test reads") is an ancestor of the pin, verified with
# `git merge-base --is-ancestor` during research and re-verified
# by scripts/clean_reproduce.sh. The exact #434 diff was NOT
# independently reviewed in full (git show hunks + ancestor check
# only); the retention conclusion is analysis from textual
# evidence, recorded in reports/research-report.md.

# Blob SHAs (git object ids) + sizes at the pin, established with
# `git rev-parse HEAD:<path>` + `git cat-file -s` during research.
# The harness checks sizes/line counts from the text it reads;
# blob SHAs are recorded here for the pack's provenance record
# and re-checked by scripts/clean_reproduce.sh.
BLOBS = {
    "crates/node/src/mempool_proposals.rs": {
        "sha": "344bf9e64dfcdb661da7c5faae90d1ec3f88bda1",
        "bytes": 232582, "lines": 6123},
    "crates/node/src/lifecycle_queries.rs": {
        "sha": "47b9e87c1362319ada7300d7f96419fcfc54fc5e",
        "bytes": 221806, "lines": 5678},
    "crates/mempool_dag/src/lib.rs": {
        "sha": "fe5ad75e3702aa5e1f55d96871ce322ec1f2efaa",
        "bytes": 68636, "lines": 1781},
    "crates/execution/src/entrypoints.rs": {
        "sha": "ff9fbde5d23a17dc8a0e1d5e7b3e8290a9bef929",
        "bytes": 90508, "lines": 2614},
    "crates/execution/src/fees_offer_planning.rs": {
        "sha": "0aba9e848856e539c2465420379e3ed9de465b08",
        "bytes": 45483, "lines": 1244},
    "crates/execution/src/rejected_fee_claim.rs": {
        "sha": "fe10bfe600c5da56e4b530e7947cbfbb3f6be73c",
        "bytes": 20222, "lines": 554},
    "crates/execution/src/fee_replay_execution_tests.rs": {
        "sha": "14ef13819a9f48dec4c8019168d194ea1be450b8",
        "bytes": 113366, "lines": 2771},
    "crates/execution/src/tx_hashing.rs": {
        "sha": "2058ca33d47c0647196b477c69c846ef99109ec1",
        "bytes": 1880, "lines": 58},
    "crates/crypto_provider/src/lib.rs": {
        "sha": "1d3dd49a09bc1f283feaa848c1a022d154f78e36",
        "bytes": 21369, "lines": 611},
    "crates/types/src/transactions_mempool_receipts.rs": {
        "sha": "d82c96013e2d4e743aa7b5011e19a17219aa567a",
        "bytes": 243514, "lines": 6358},
    "crates/node/src/rpc_cli.rs": {
        "sha": "35c7a9a9a550d7322aaae67aacdbe0e5b62474a0",
        "bytes": 279322, "lines": 6866},
    "crates/node/src/validator_loop.rs": {
        "sha": "41e74ba75c2f187b1f1c7a212d43d64c14199f3b",
        "bytes": 125865, "lines": 3190},
    "crates/node/src/rpc_serve_runtime.rs": {
        "sha": "915ecc807a5719a9ff67ad45651f961233d5bc78",
        "bytes": 20989, "lines": 432},
    "crates/node/src/private_action_admission.rs": {
        "sha": "1f97338d15439b1b8e6993add138ba12589455c8",
        "bytes": 58484, "lines": 1539},
}

# Explicit source-file inventory (relative to the pinned checkout).
# The pin check requires these files; a missing file fails its
# check.
SOURCE_FILES = [
    "crates/node/src/mempool_proposals.rs",
    "crates/node/src/lifecycle_queries.rs",
    "crates/node/src/execution_actions.rs",
    "crates/node/src/rpc_cli.rs",
    "crates/node/src/rpc_serve_runtime.rs",
    "crates/node/src/validator_loop.rs",
    "crates/node/src/private_action_admission.rs",
    "crates/node/src/main_parts/cli_dispatch.rs",
    "crates/mempool_dag/src/lib.rs",
    "crates/execution/src/entrypoints.rs",
    "crates/execution/src/fees_offer_planning.rs",
    "crates/execution/src/tx_hashing.rs",
    "crates/execution/src/rejected_fee_claim.rs",
    "crates/execution/src/fee_replay_execution_tests.rs",
    "crates/execution/src/atomic_swap_hashing_tests.rs",
    "crates/crypto_provider/src/lib.rs",
    "crates/types/src/transactions_mempool_receipts.rs",
    "crates/types/src/atomic_swap_type_tests.rs",
    "crates/types/src/core_chain.rs",
    "crates/node/src/tests/external_lane_export_tests.rs",
    "docs/integrate/exchange-guide.md",
]

EXPECTED = {
    # Admission caps (crates/node/src/lifecycle_queries.rs:12-13).
    "max_mempool_pending": 1024,
    "max_mempool_pending_per_sender": 64,
    "max_signed_transfer_json_bytes": 128 * 1024,
    # Refusal codes, in order (mempool_proposals.rs:2415-2447).
    "refusal_codes": ["mempool_full",
                      "mempool_sender_in_pending_atomic_swap",
                      "mempool_sender_pending_limit"],
    "refusal_lines": [2422, 2432, 2440],
    # enforce_mempool_admission_limits call sites (excluding the
    # definition at :2400 and the unit-test calls).
    "admission_limit_call_sites": [58, 228, 390, 570, 743, 846, 918,
                                   1099, 1170],
    # JSON size-cap check lines in the eight submit paths
    # (mempool_proposals.rs).
    "json_cap_lines": [95, 109, 123, 137, 153, 167, 697, 802],
    # Fee constants (crates/execution/src/entrypoints.rs:137-149).
    "min_transfer_fee": 1,
    "transfer_fee_byte_quantum": 512,
    "transfer_fee_per_quantum": 1,
    "account_reserve": 10,
    "transfer_account_creation_fee": 10,
    # Fee formula (fees_offer_planning.rs:9-39). Key+signature hex
    # adds 10,522 bytes to the weight (docs/integrate/exchange-
    # guide.md:344-345); a typical transfer costs 22 atoms, 32
    # when it creates the recipient account.
    "key_sig_hex_bytes": 10522,
    "typical_transfer_fee_atoms": 22,
    "new_account_transfer_fee_atoms": 32,
    "atoms_per_pft": 1_000_000,
    # Batch caps (crates/mempool_dag/src/lib.rs:10-11).
    "max_batch_payload_bytes": 1024 * 1024,
    "max_batch_transactions": 1024,
    # Batch byte-cap derivation (F4 fix): the tree's own test
    # comment (mempool_proposals.rs:5159-5161) records 110 real
    # signed transfers as ~1.21 MiB compact JSON, so one transfer
    # is ~1.21 MiB / 110 = ~11,534 compact bytes and a 1 MiB batch
    # holds floor((1 MiB - 1,024 envelope) / 11,534) = 90 transfers.
    # "~1.21 MiB" is approximate: 1.205-1.215 MiB implies
    # 11,487-11,585 bytes per transfer, i.e. 90-91 per batch; the
    # sim uses the central 11,534 / 90. Drain of a full 1,024 queue
    # is 12 blocks at either end of the range.
    "compact_bytes_per_transfer": 11534,
    "transfers_per_mib_batch": 90,
    "transfers_per_mib_batch_low": 90,
    "transfers_per_mib_batch_high": 91,
    # Batch cap-check lines (count check then payload check per
    # family, alternating) in crates/mempool_dag/src/lib.rs.
    "batch_cap_check_lines": [401, 495, 551, 591, 651, 679, 723, 755,
                              802, 838, 880, 904, 939, 959, 991, 1008],
    # Batch builder fns in crates/mempool_dag/src/lib.rs.
    "batch_builder_lines": [54, 63, 80, 104, 136, 172, 213, 261],
    # Signature / replay (entrypoints.rs, tx_hashing.rs,
    # crypto_provider/src/lib.rs).
    "tx_signature_context": 'b"postfiat-l1-v2/tx/v1"',
    "ml_dsa_65_public_key_bytes": 1952,
    "ml_dsa_65_signature_bytes": 3309,
    # Rate limits (cli_dispatch.rs:340-341, rpc_cli.rs:374).
    "rate_per_peer": 16,
    "rate_total": 64,
    "rate_window_secs": 60,
    # fee_replay_execution_tests.rs: 2,771 lines, 37 #[test] fns,
    # grouped 7 offer / 6 transfer / 2 scheme / 1 NAV / 1 legacy /
    # 16 vault-bridge / 1 h94 / 1 rotated-route / 2 exit-review.
    "fee_replay_lines": 2771,
    "fee_replay_tests": 37,
    "fee_replay_groups": {"offer": 7, "transfer": 6, "scheme": 2,
                          "nav": 1, "legacy": 1, "vault_bridge": 16,
                          "h94": 1, "rotated_route": 1,
                          "exit_review": 2},
    "fee_replay_replay_named": 1,
    # Rejected-fee claim (rejected_fee_claim.rs).
    "fee_claim_excluded_codes": ["swap_expired",
                                 "atomic_swap_paused",
                                 "atomic_swap_not_active",
                                 "account_set_not_active",
                                 "issued_payment_v2_not_active",
                                 "yolo_target_inactive"],
    # Live edge (public read server; probed 2026-12-06).
    "live_rpc_edge": "https://rpc.testnet.postfiat.org/l1v2/rpc",
    "live_archive_edge": "https://archive.testnet.postfiat.org/l1v2/rpc",
    "live_rpc_version": "postfiat-local-rpc-v1",
}
