#!/usr/bin/env python3
"""Self-tests for the transaction-admission harness (pure
functions only).

Tests the fee model, the MempoolSim admission mirror, and the
rate-limiter mirror against small fixtures — not against the
pinned source (that is what the harness itself does).
Deterministic: prints PASS/FAIL lines and a RESULT line; the log
is byte-compared across runs.

Usage: python3 audit/selftest.py   (run from the pack directory)
Writes nothing. Exit 0 iff every self-test passes.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import run_audit as H  # noqa: E402
import parameters as P  # noqa: E402

PASSED = 0
FAILED: list[str] = []


def test(name: str, ok: bool, detail: str = "") -> None:
    global PASSED
    print(f"  {'PASS' if ok else 'FAIL'} {name}"
          + (f" — {detail}" if detail else ""))
    if ok:
        PASSED += 1
    else:
        FAILED.append(name)


def main() -> int:
    print("=== txq harness self-tests ===")

    # --- Fee model (fees_offer_planning.rs:9-25) ---
    test("fee(0 bytes) is the 1-atom minimum",
         H.minimum_transfer_fee(0) == 1)
    test("fee(512 bytes) is 1 atom",
         H.minimum_transfer_fee(512) == 1)
    test("fee(513 bytes) is 2 atoms",
         H.minimum_transfer_fee(513) == 2)
    test("fee(1024 bytes) is 2 atoms",
         H.minimum_transfer_fee(1024) == 2)
    test("fee(10872 bytes) is 22 atoms (typical transfer)",
         H.minimum_transfer_fee(10872) == 22)
    test("fee(11264 bytes) is 22 atoms (upper edge)",
         H.minimum_transfer_fee(11264) == 22)
    test("fee(11265 bytes) is 23 atoms (just over)",
         H.minimum_transfer_fee(11265) == 23)
    test("weight sums signing + algorithm + key hex + sig hex",
         H.transfer_weight_bytes(341, 9, 3904, 6618) == 10872)
    test("key+sig hex is 10,522 bytes",
         1952 * 2 + 3309 * 2 == P.EXPECTED["key_sig_hex_bytes"])
    test("representative signing payload is in the 22-atom band",
         233 <= H.representative_signing_bytes_len() <= 733,
         f"len {H.representative_signing_bytes_len()}")
    test("representative fee recomputes to 22 atoms",
         H.minimum_transfer_fee(
             H.transfer_weight_bytes(
                 H.representative_signing_bytes_len(), 9, 3904, 6618))
         == 22)
    test("fill cost is 22,528 atoms",
         1024 * 22 == 22528)
    test("fill cost is 0.022528 PFT",
         abs(22528 / 1_000_000 - 0.022528) < 1e-12)

    # --- MempoolSim: admission order mirrors the Rust code ---
    m = H.MempoolSim()
    m.set_account("alice", 1_000_000, 0)
    ok, code = m.admit("transfer", ["alice"], 1, "tx-1", 22)
    test("sim admits a valid transfer", ok and code == "accepted")
    ok, code = m.admit("transfer", ["alice"], 1, "tx-1b", 22)
    test("sim refuses a duplicate sender sequence",
         (not ok) and code == "already_pending_sequence")
    ok, code = m.admit("transfer", ["alice"], 2, "tx-1", 22)
    test("sim refuses a duplicate tx_id",
         (not ok) and code == "already_pending")
    ok, code = m.admit("transfer", ["alice"], 2, "tx-2", 0)
    test("sim refuses a fee below the minimum",
         (not ok) and code == "fee_too_low")
    ok, code = m.admit("transfer", ["alice"], 2, "tx-2", 22,
                       chain_ok=False)
    test("sim refuses a wrong chain domain",
         (not ok) and code == "chain_domain_mismatch")
    ok, code = m.admit("transfer", ["alice"], 2, "tx-2", 22)
    test("sim admits the next sequence after refusals",
         ok and code == "accepted")
    ok, code = m.admit("transfer", ["alice"], 1, "tx-1c", 22)
    test("sim refuses a duplicate sequence even with a fresh tx_id",
         (not ok) and code == "already_pending_sequence")
    ok, code = m.admit("transfer", ["alice"], 0, "tx-0", 22)
    test("sim refuses a sequence at/below the account sequence",
         (not ok) and code == "bad_sequence")
    ok, code = m.admit("transfer", ["alice"], 5, "tx-5-gap", 22)
    test("sim refuses a sequence gap (dry run rejects)",
         (not ok) and code == "dry_run_rejected")
    test("sim counts per-sender across families",
         m.count_for_sender("alice") == 2)

    # Per-sender cap, total cap, and refusal precedence.
    m = H.MempoolSim()
    m.set_account("alice", 1_000_000, 0)
    for seq in range(1, 66):
        m.admit("transfer", ["alice"], seq, f"tx-{seq}", 22)
    test("sim caps one sender at 64",
         m.count_for_sender("alice") == 64 and m.total() == 64)
    ok, code = m.admit("transfer", ["alice"], 65, "tx-65", 22)
    test("sim 65th from one sender is sender-limit refused",
         (not ok) and code == "mempool_sender_pending_limit")
    m2 = H.MempoolSim()
    for s in range(16):
        m2.set_account(f"s{s}", 1_000_000, 0)
        for seq in range(1, 65):
            m2.admit("transfer", [f"s{s}"], seq, f"tx-{s}-{seq}", 22)
    test("sim fills to exactly 1,024", m2.total() == 1024)
    ok, code = m2.admit("transfer", ["new"], 1, "tx-new", 2200)
    test("sim total cap beats a 100x fee (mempool_full first)",
         (not ok) and code == "mempool_full")
    test("sim never evicts",
         m2.evictions == [])

    # Atomic-swap sender block.
    m3 = H.MempoolSim()
    m3.set_account("alice", 1_000_000, 0)
    m3.set_account("bob", 1_000_000, 0)
    m3.set_account("carol", 1_000_000, 0)
    ok, _ = m3.admit("atomic_swap", ["alice", "bob"], 1, "swap-1", 44)
    test("sim admits a swap", ok)
    ok, code = m3.admit("transfer", ["bob"], 1, "tx-b1", 22)
    test("sim blocks the other leg owner too",
         (not ok) and code == "mempool_sender_in_pending_atomic_swap")
    ok, code = m3.admit("transfer", ["carol"], 1, "tx-c1", 22)
    test("sim admits an unrelated sender during a swap",
         ok and code == "accepted")

    # Batch selection: byte cap binds before the tx-count cap.
    # ~11,534 compact bytes per transfer (derived from the tree's
    # ~1.21 MiB / 110 comment), so a 1 MiB batch holds ~90.
    sel = m2.create_batch(max_transactions=1024)
    test("sim batch selects 90 (byte cap, not 1,024)",
         len(sel) == 90, f"selected {len(sel)}")
    test("sim batch leaves 934 pending", m2.total() == 934)
    sel = m2.create_batch(max_transactions=1024, retaining=True)
    test("sim retaining batch keeps the rest pending",
         len(sel) == 90 and m2.total() == 934)

    # Prune + reconcile.
    m4 = H.MempoolSim()
    m4.set_account("alice", 1_000_000, 0)
    for seq in range(1, 6):
        m4.admit("transfer", ["alice"], seq, f"tx-{seq}", 22)
    dropped = m4.prune_unexecutable({"tx-2"}, {("alice", 4)})
    test("sim prune drops committed + stale entries",
         dropped == 2 and m4.total() == 3)
    dropped = m4.reconcile_terminal({"tx-1"})
    test("sim reconcile drops the committed tx_id",
         dropped == 1 and "tx-1" not in m4.tx_ids)

    # --- RateLimiterSim: sliding 60 s window, attempt-counting,
    # global before per-peer (rpc_cli.rs:2472-2514, :1146-1166) ---
    rl = H.RateLimiterSim()
    n_ok = sum(1 for _ in range(17)
               if rl.submit("peer-A", now=1000)[0])
    test("rate limiter admits 16 per peer", n_ok == 16)
    ok, code = rl.submit("peer-A", now=1000)
    test("rate limiter refuses the 17th from one peer",
         (not ok) and code == "rpc_mempool_submit_rate_limited")
    test("rate limiter counts refused attempts toward the total",
         rl.total_count == 18, f"total {rl.total_count}")
    rl2 = H.RateLimiterSim()
    n_ok = 0
    last = ""
    for i in range(72):
        ok, last = rl2.submit(f"peer-{i % 8}", now=1000)
        n_ok += ok
    test("rate limiter caps the window total at 64",
         rl2.total_count == 72 and n_ok == 64,
         f"total {rl2.total_count}, admitted {n_ok}")
    test("rate limiter refuses the 65th overall globally",
         last == "rpc_mempool_submit_global_rate_limited")
    ok, code = rl2.submit("peer-A", now=1060)
    test("rate limiter does not slide at age exactly 60 s",
         (not ok) and code == "rpc_mempool_submit_global_rate_limited")
    ok, code = rl2.submit("peer-A", now=1061)
    test("rate limiter resets once timestamps age past 60 s",
         ok and code == "accepted")

    # --- helpers (find_line / grep_tree / read_head_sha) ---
    sample = ["alpha", "beta gamma", "alpha beta", "delta"]
    test("find_line returns the first match (1-based)",
         H.find_line(sample, "beta") == 2)
    test("find_line returns None when absent",
         H.find_line(sample, "omega") is None)
    test("find_all_lines lists every match",
         H.find_all_lines(sample, "alpha") == [1, 3])
    test("count_occurrences counts regex matches per line",
         H.count_occurrences(sample, r"alpha|beta") == 4)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "crates" / "x").mkdir(parents=True)
        (root / "crates" / "x" / "lib.rs").write_text(
            "pub const MAX: usize = 1024;\n// no eviction here\n")
        hits = H.grep_tree(root, ["crates/x"], r"(?i)evict", (".rs",))
        test("grep_tree finds evict with file + line",
             len(hits) == 1 and hits[0][1] == 2)
        test("grep_tree absence pattern finds nothing clean",
             H.grep_tree(root, ["crates/x"],
                         r"priority_fee|replace_by_fee", (".rs",)) == [])
        test("read_head_sha missing .git -> None",
             H.read_head_sha(root) is None)
        (root / ".git").mkdir()
        sha = "bdf79d75df66c4943afe5bf71d52dcb8e1557914"
        (root / ".git" / "HEAD").write_text(sha + "\n")
        test("read_head_sha detached HEAD",
             H.read_head_sha(root) == sha)
        (root / ".git" / "refs").mkdir()
        (root / ".git" / "refs" / "heads").mkdir(parents=True)
        (root / ".git" / "refs" / "heads" / "main").write_text(sha + "\n")
        (root / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
        test("read_head_sha branch ref (loose)",
             H.read_head_sha(root) == sha)

    print("")
    if FAILED:
        print(f"RESULT: FAIL — {len(FAILED)} self-test(s) failed: "
              + ", ".join(FAILED))
        return 1
    print(f"RESULT: all {PASSED} self-tests PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
