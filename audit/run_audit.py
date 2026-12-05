#!/usr/bin/env python3
"""PFTL transaction-admission and queue DoS harness: check the
pinned postfiatl1v2 source for the admission caps, fee formula,
eviction absence, signature/replay rules, batch caps, rate
limits, and retention behaviour the pack claims, by locating the
exact code and doc lines — never by asserting a value without
finding it — and simulate the admission, burst, replay,
queue-full, and rate-limit behaviour in pure Python mirroring
the pinned Rust logic.

Reads the pinned checkout (postfiatl1v2 @ bdf79d75) as TEXT ONLY.
No subprocess is started at any point: the harness only reads
files as text. It never runs git, never builds, never executes
chain code. The live leg re-probes the public read edge with
read-only methods only (best-effort; an unreachable edge is
recorded, never fatal). A probe that fails with a TRANSPORT
error (connection reset / timeout / DNS / RemoteDisconnected)
is retried once; if it still errors, the dependent check is
SKIPPED with the error recorded in live_probe.json — never
failed. A received response with the wrong status/body still
FAILS its check.

Each check prints a CHECK line; the run prints a RESULT line and
exits non-zero if any check fails (fail closed).

Outputs (all deterministic except the live-probe record — no
timestamps, no absolute paths in results.json / inventory.txt /
provenance.json):
  results.json    — every measured value, counted list, and line
                    number, with sorted keys and sorted lists.
  inventory.txt   — the counted admission inventory in plain text.
  live_probe.json — the read-only edge probe record (timestamps
                    included; not byte-compared across runs).

Usage:
  python3 audit/run_audit.py --source-dir <checkout> --out-dir outputs

Stdlib only. The checkout is read, never modified. The pinned
source is resolved from TXQ_SOURCE_DIR, else
.source/postfiatl1v2, else /tmp/pftl1v2-txq (see scripts/run_all.sh).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import parameters as P  # noqa: E402

PIN = P.PIN
PIN_SHORT = P.PIN_SHORT
PIN_SUBJECT = P.PIN_SUBJECT

CHECKS: list[dict] = []  # {id, name, passed, detail, evidence}


def check(cid: str, name: str, ok: bool, detail: str = "",
          evidence: dict | None = None) -> bool:
    CHECKS.append({"id": cid, "name": name, "passed": bool(ok),
                   "detail": detail, "evidence": evidence or {}})
    print(f"CHECK {cid} {'PASS' if ok else 'FAIL'} — {name}"
          + (f" — {detail}" if detail else ""))
    return bool(ok)


def skip(cid: str, name: str, detail: str = "") -> None:
    CHECKS.append({"id": cid, "name": name, "passed": None,
                   "detail": detail, "evidence": {}})
    print(f"CHECK {cid} SKIP — {name}" + (f" — {detail}" if detail else ""))


# --- plain-text source helpers (no git, no subprocess) -----------

def read_head_sha(root: Path) -> str | None:
    """Read the checkout HEAD SHA as plain text (never runs git)."""
    git = root / ".git"
    if not git.is_dir():
        return None
    head = git / "HEAD"
    if not head.is_file():
        return None
    text = head.read_text(errors="replace").strip()
    if text.startswith("ref: "):
        ref = text[5:].strip()
        loose = git / ref
        if loose.is_file():
            return loose.read_text(errors="replace").strip()
        packed = git / "packed-refs"
        if packed.is_file():
            for line in packed.read_text(errors="replace").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref:
                    return parts[0]
        return None
    if re.fullmatch(r"[0-9a-f]{40}", text):
        return text
    return None


def read_lines(root: Path, rel: str) -> list[str]:
    return (root / rel).read_text(errors="replace").splitlines()


def find_line(lines: list[str], needle: str) -> int | None:
    """1-based line number of the first line containing `needle`."""
    for i, line in enumerate(lines, start=1):
        if needle in line:
            return i
    return None


def find_all_lines(lines: list[str], needle: str) -> list[int]:
    return [i for i, line in enumerate(lines, start=1)
            if needle in line]


def count_occurrences(lines: list[str], pattern: str) -> int:
    rx = re.compile(pattern)
    return sum(len(rx.findall(line)) for line in lines)


def grep_tree(root: Path, rel_dirs: list[str], pattern: str,
              extensions: tuple[str, ...]) -> list[tuple[str, int, str]]:
    """Grep `pattern` (regex) over the given dirs/files, text only."""
    rx = re.compile(pattern)
    hits: list[tuple[str, int, str]] = []
    for rel in rel_dirs:
        base = root / rel
        if base.is_file():
            files = [base]
        else:
            files = sorted(p for p in base.rglob("*")
                           if p.is_file()
                           and p.suffix in extensions
                           and ".git" not in p.parts)
        for path in files:
            try:
                text = path.read_text(errors="replace")
            except (OSError, UnicodeError):
                continue
            for i, line in enumerate(text.splitlines(), start=1):
                if rx.search(line):
                    hits.append((str(path.relative_to(root)), i, line))
    return hits


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def lines_in_range(lines: list[str], lo: int, hi: int) -> list[str]:
    """Lines lo..hi inclusive (1-based), clipped to the file."""
    return lines[max(lo, 1) - 1:hi]


# --- pure models (tested by audit/selftest.py) --------------------

def minimum_transfer_fee(weight_bytes: int, quantum: int = 512,
                         per_quantum: int = 1,
                         min_fee: int = 1) -> int:
    """max(1, ceil(weight/512)) — fees_offer_planning.rs:19-25."""
    quanta = -(-weight_bytes // quantum)
    return max(min_fee, quanta * per_quantum)


def transfer_weight_bytes(signing_bytes_len: int, algorithm_id_len: int,
                          public_key_hex_len: int,
                          signature_hex_len: int) -> int:
    """signing + algorithm + public-key hex + signature hex
    (fees_offer_planning.rs:9-17)."""
    return (signing_bytes_len + algorithm_id_len
            + public_key_hex_len + signature_hex_len)


def representative_signing_bytes_len() -> int:
    """Length of a representative unsigned-transfer signing
    payload, built from the exact format string in
    crates/types/src/transactions_mempool_receipts.rs (the
    `signing_bytes` of UnsignedTransfer) with representative
    field values: chain_id "postfiat-l1-v2", a 64-hex-char
    genesis hash, protocol version 1, address namespace
    "postfiat", kind "transfer", algorithm "ML-DSA-65", two
    34-char addresses, amount 1000000, fee 22, sequence 1.
    The fee result is asserted over the whole plausible range,
    not just this point, so no single representative value
    decides the outcome."""
    fmt = ("postfiat.transfer.v1\nchain_id={}\ngenesis_hash={}\n"
           "protocol_version={}\naddress_namespace={}\n"
           "transaction_kind={}\nsignature_algorithm_id={}\n"
           "from={}\nto={}\namount={}\nfee={}\nsequence={}\n")
    payload = fmt.format("postfiat-l1-v2", "0" * 64, 1, "postfiat",
                         "transfer", "ML-DSA-65", "r" + "A" * 33,
                         "r" + "B" * 33, 1000000, 22, 1)
    return len(payload.encode())


# --- MempoolSim: pure-Python mirror of the admission logic ------

FAMILIES = ["transfer", "payment_v2", "asset", "atomic_swap",
            "fastlane_primary", "escrow", "nft", "offer"]

# Refusal codes, in the order mempool_admission_limit_refusal
# (mempool_proposals.rs:2415-2447) returns them.
REFUSAL_MEMPOOL_FULL = "mempool_full"
REFUSAL_ATOMIC_SWAP = "mempool_sender_in_pending_atomic_swap"
REFUSAL_SENDER_LIMIT = "mempool_sender_pending_limit"


class MempoolSim:
    """Mirror of the pinned admission logic (mempool_proposals.rs).

    Admission order per admit_signed_transfer_to_mempool
    (:205-365) and enforce_mempool_admission_limits (:2400-2408):
    limits (total, atomic-swap block, per-sender) -> duplicate
    tx_id -> duplicate sender sequence -> fee floor -> dry-run
    accept. No eviction exists anywhere in the tree, so this
    simulator has no eviction path at all; `evictions` stays
    empty by construction and every test asserts that.
    """

    def __init__(self, max_total: int = 1024, max_per_sender: int = 64,
                 min_fee: int = 1, account_reserve: int = 10):
        self.max_total = max_total
        self.max_per_sender = max_per_sender
        self.min_fee = min_fee
        self.account_reserve = account_reserve
        self.entries: list[dict] = []  # admission order
        self.tx_ids: set[str] = set()
        self.balances: dict[str, int] = {}
        self.sequences: dict[str, int] = {}  # next expected seq
        self.evictions: list[str] = []

    def set_account(self, sender: str, balance: int,
                    sequence: int = 0) -> None:
        self.balances[sender] = balance
        self.sequences[sender] = sequence

    def total(self) -> int:
        return len(self.entries)

    def count_for_sender(self, sender: str) -> int:
        return sum(1 for e in self.entries if sender in e["senders"])

    def sender_in_pending_atomic_swap(self, sender: str) -> bool:
        return any(e["family"] == "atomic_swap"
                   and sender in e["senders"] for e in self.entries)

    def has_sender_sequence(self, sender: str, sequence: int) -> bool:
        return any(e["senders"] == [sender]
                   and e["sequence"] == sequence for e in self.entries)

    def admit(self, family: str, senders: list[str], sequence: int,
              tx_id: str, fee: int, chain_ok: bool = True,
              dry_run_ok: bool = True) -> tuple[bool, str]:
        """Admit one entry. Returns (accepted, code); code is
        "accepted" or the refusal string the Rust code returns."""
        if self.total() >= self.max_total:
            return False, REFUSAL_MEMPOOL_FULL
        for sender in senders:
            if self.sender_in_pending_atomic_swap(sender):
                return False, REFUSAL_ATOMIC_SWAP
        for sender in senders:
            if self.count_for_sender(sender) >= self.max_per_sender:
                return False, REFUSAL_SENDER_LIMIT
        if tx_id in self.tx_ids:
            return False, "already_pending"
        for sender in senders:
            if self.has_sender_sequence(sender, sequence):
                return False, "already_pending_sequence"
        if not chain_ok:
            return False, "chain_domain_mismatch"
        if fee < self.min_fee:
            return False, "fee_too_low"
        for sender in senders:
            balance = self.balances.get(sender, 0)
            if balance - fee < self.account_reserve:
                return False, "below_reserve"
        # Dry-run execution enforces strict sequence: the next
        # admissible sequence is the account sequence + 1, plus
        # any already-pending consecutive sequences (the
        # pending-before-new ordering). A stale sequence is
        # bad_sequence; a gap fails the dry run.
        for sender in senders:
            base = self.sequences.get(sender, 0)
            pending_seqs = {e["sequence"] for e in self.entries
                            if e["senders"] == [sender]}
            nxt = base + 1
            while nxt in pending_seqs:
                nxt += 1
            if sequence <= base:
                return False, "bad_sequence"
            if sequence > nxt:
                return False, "dry_run_rejected"
        if not dry_run_ok:
            return False, "dry_run_rejected"
        self.entries.append({"family": family, "senders": list(senders),
                             "sequence": sequence, "tx_id": tx_id,
                             "fee": fee})
        self.tx_ids.add(tx_id)
        return True, "accepted"

    def create_batch(self, max_transactions: int = 1024,
                     max_bytes: int = 1024 * 1024,
                     retaining: bool = False,
                     tx_bytes: int = 11534) -> list[dict]:
        """Mirror of create_mempool_batch_with_max_bytes_inner
        (mempool_proposals.rs:3308+): fixed family order
        (transfers first, offers last), stored order inside a
        family (per-sender sequence sort only), capped by
        max_transactions and the byte cap. A sender whose entry
        fails the dry run defers its later entries (deferred
        senders), but there is NO per-sender reservation or
        fair-share: the first senders in stored order take the
        whole batch. With retaining=True the unselected entries
        stay pending; otherwise the selected entries are removed.
        tx_bytes default 11,534: derived from the tree's own test
        comment (mempool_proposals.rs:5159-5161) — 110 real signed
        transfers are ~1.21 MiB compact JSON, so one transfer is
        ~1.21 MiB / 110 = ~11,534 compact bytes (range 90-91
        transfers per 1 MiB batch; see run_batch_checks)."""
        selected: list[dict] = []
        remaining: list[dict] = []
        deferred: set[str] = set()
        used = 1024  # envelope overhead, as in the Rust code
        for entry in list(self.entries):
            sender = entry["senders"][0]
            if (len(selected) >= max_transactions
                    or used + tx_bytes > max_bytes
                    or sender in deferred):
                remaining.append(entry)
                continue
            if entry.get("dry_run_fail"):
                deferred.add(sender)
                remaining.append(entry)
                continue
            selected.append(entry)
            used += tx_bytes
        if retaining:
            self.entries = selected + remaining
        else:
            self.entries = remaining
            for e in selected:
                self.tx_ids.discard(e["tx_id"])
        return selected

    def prune_unexecutable(self, committed_tx_ids: set[str],
                           stale: set[tuple[str, int]]) -> int:
        """Mirror of prune_unexecutable_mempool_entries (:3106):
        drop committed and stale-sequence entries, keep the rest
        in canonical order. A committed entry advances the
        sender's account sequence, as the dry-run ledger is built
        from the chain tip."""
        before = len(self.entries)
        for e in self.entries:
            if e["tx_id"] in committed_tx_ids:
                sender = e["senders"][0]
                self.sequences[sender] = max(
                    self.sequences.get(sender, 0), e["sequence"])
        kept = [e for e in self.entries
                if e["tx_id"] not in committed_tx_ids
                and (e["senders"][0], e["sequence"]) not in stale]
        self.entries = kept
        self.tx_ids = {e["tx_id"] for e in kept}
        return before - len(kept)

    def reconcile_terminal(self, terminal_tx_ids: set[str]) -> int:
        """Mirror of reconcile_terminal_mempool_entries (:1755)."""
        before = len(self.entries)
        self.entries = [e for e in self.entries
                        if e["tx_id"] not in terminal_tx_ids]
        self.tx_ids = {e["tx_id"] for e in self.entries}
        return before - len(self.entries)


class RateLimiterSim:
    """Mirror of the RPC submit throttle (rpc_cli.rs:2472-2514 +
    :1146-1166): a SLIDING 60 s window with ATTEMPT counting. The
    timestamp is pushed BEFORE the refusal decision
    (:2480-2489: total_timestamps.push_back, then the per-peer
    push_back, then the counters are returned and the caller
    refuses when a count exceeds its max), so refused attempts
    still consume total slots. Each timestamp expires individually
    when its age exceeds 60 s (prune_rpc_serve_rate_limit_window,
    :2494-2514). The global total is checked BEFORE the per-peer
    check (:1146-1166). `now` is seconds since an arbitrary epoch;
    the sim only ever compares differences, as the Rust code does
    with Instant durations."""

    def __init__(self, per_peer: int = 16, total: int = 64,
                 window_secs: int = 60):
        self.per_peer = per_peer
        self.total = total
        self.window_secs = window_secs
        self.total_timestamps: deque[int] = deque()
        self.peer_timestamps: dict[str, deque[int]] = {}

    @property
    def total_count(self) -> int:
        return len(self.total_timestamps)

    def _prune(self, now: int) -> None:
        while (self.total_timestamps
               and now - self.total_timestamps[0] > self.window_secs):
            self.total_timestamps.popleft()
        for peer in list(self.peer_timestamps):
            dq = self.peer_timestamps[peer]
            while dq and now - dq[0] > self.window_secs:
                dq.popleft()
            if not dq:
                del self.peer_timestamps[peer]

    def submit(self, peer: str, now: int) -> tuple[bool, str]:
        self._prune(now)
        self.total_timestamps.append(now)
        dq = self.peer_timestamps.setdefault(peer, deque())
        dq.append(now)
        total_count = len(self.total_timestamps)
        peer_count = len(dq)
        if total_count > self.total:
            return False, "rpc_mempool_submit_global_rate_limited"
        if peer_count > self.per_peer:
            return False, "rpc_mempool_submit_rate_limited"
        return True, "accepted"


# --- check groups --------------------------------------------------

def run_pin_checks(source: Path) -> dict:
    """Pin + source-file inventory + blob line counts."""
    head = read_head_sha(source)
    if head is None:
        skip("pin/head", "pin HEAD readable as plain text",
             "no .git/HEAD (fixture copy); pin recorded as constant")
        head_verified = None
    else:
        head_verified = (head == PIN)
        check("pin/head", "pinned HEAD is bdf79d75",
              head_verified is True,
              f"HEAD {head}" if head else "no HEAD",
              {"commit": PIN, "commit_short": PIN_SHORT,
               "head_verified": head_verified})
    missing = [rel for rel in P.SOURCE_FILES
               if not (source / rel).is_file()]
    check("pin/source-files", "all harness source files exist",
          not missing,
          f"{len(P.SOURCE_FILES) - len(missing)}/{len(P.SOURCE_FILES)} present"
          + (f"; missing: {missing}" if missing else ""))
    blob_lines = {}
    for rel, meta in P.BLOBS.items():
        path = source / rel
        if not path.is_file():
            blob_lines[rel] = None
            continue
        n = len(path.read_text(errors="replace").splitlines())
        blob_lines[rel] = n
        check(f"pin/blob-lines:{rel.split('/')[-1]}",
              f"{rel} has {meta['lines']} lines at the pin",
              n == meta["lines"], f"counted {n}")
    return {"commit": PIN, "commit_short": PIN_SHORT,
            "subject": PIN_SUBJECT, "parent": P.PIN_PARENT,
            "parent_short": P.PIN_PARENT_SHORT,
            "head_verified": head_verified,
            "source_files": len(P.SOURCE_FILES) - len(missing),
            "source_files_total": len(P.SOURCE_FILES),
            "blob_lines": blob_lines}


def run_caps_checks(source: Path) -> dict:
    """Admission caps (lifecycle_queries.rs:12-13, :15)."""
    life = read_lines(source, "crates/node/src/lifecycle_queries.rs")
    check("caps/total-1024",
          "MAX_MEMPOOL_PENDING_TRANSACTIONS = 1024 at :12",
          find_line(life, "pub const MAX_MEMPOOL_PENDING_TRANSACTIONS: usize = 1024;") == 12)
    check("caps/per-sender-64",
          "MAX_MEMPOOL_PENDING_PER_SENDER = 64 at :13",
          find_line(life, "pub const MAX_MEMPOOL_PENDING_PER_SENDER: usize = 64;") == 13)
    check("caps/json-128kib",
          "MAX_SIGNED_TRANSFER_JSON_BYTES = 128 * 1024 at :15",
          find_line(life, "pub const MAX_SIGNED_TRANSFER_JSON_BYTES: usize = 128 * 1024;") == 15)
    return {"max_total": P.EXPECTED["max_mempool_pending"],
            "max_per_sender": P.EXPECTED["max_mempool_pending_per_sender"],
            "max_json_bytes": P.EXPECTED["max_signed_transfer_json_bytes"]}


def run_refusal_checks(source: Path) -> dict:
    """The three refusals, in order (mempool_proposals.rs:2400-2447)."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("refuse/def",
          "enforce_mempool_admission_limits defined at :2400",
          find_line(mp, "pub(super) fn enforce_mempool_admission_limits(") == 2400)
    codes = P.EXPECTED["refusal_codes"]
    lines = P.EXPECTED["refusal_lines"]
    for code, ln in zip(codes, lines):
        check(f"refuse/{code}",
              f'"{code}" refusal string at :{ln}',
              find_line(mp, f'"{code}"') == ln,
              f"found at {find_line(mp, chr(34) + code + chr(34))}")
    # Order: total cap first, then atomic-swap block, then sender cap.
    seg = lines_in_range(mp, 2415, 2447)
    order = [find_line(seg, f'"{c}"') for c in codes]
    check("refuse/order",
          "refusal order is total -> atomic-swap -> per-sender",
          order == sorted(order) and all(x is not None for x in order),
          f"relative lines {order}")
    # All 9 admission-limit call sites (definition + tests excluded).
    calls = [ln for ln in find_all_lines(mp, "enforce_mempool_admission_limits(")
             if ln not in (2400,) and ln < 4000]
    check("refuse/call-sites",
          "9 enforce_mempool_admission_limits call sites",
          calls == P.EXPECTED["admission_limit_call_sites"],
          f"found {calls}")
    return {"refusal_codes": codes, "refusal_lines": lines,
            "call_sites": calls}


def run_counting_checks(source: Path) -> dict:
    """Per-sender counting spans all eight families (:1250-1306)
    and the cross-family quota unit tests exist (:4851, :4873)."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("count/fn",
          "mempool_pending_count_for_sender defined at :1250",
          find_line(mp, "pub(super) fn mempool_pending_count_for_sender(") == 1250)
    seg = lines_in_range(mp, 1250, 1306)
    families = {"pending": "pending transfers",
                "pending_payment_v2": "payment_v2",
                "pending_asset_transactions": "asset",
                "pending_atomic_swaps": "atomic swaps",
                "pending_fastlane_primary": "FastLane primary",
                "pending_escrow_transactions": "escrow",
                "pending_nft_transactions": "NFT",
                "pending_offer_transactions": "offer"}
    found = [f for f in families if any(f in line for line in seg)]
    check("count/eight-families",
          "per-sender count sums all eight families",
          len(found) == 8, f"found {len(found)}/8: {found}")
    check("count/test-offer-quota",
          "offer_sender_quota_is_enforced_at_admission test exists",
          find_line(mp, "fn offer_sender_quota_is_enforced_at_admission()") is not None)
    check("count/test-offers-share-quota",
          "offers_share_the_sender_quota_with_transfers test exists",
          find_line(mp, "fn offers_share_the_sender_quota_with_transfers()") is not None)
    return {"families_counted": found}


def run_admission_path_checks(source: Path) -> dict:
    """The transfer admission path (:46-84, :85-179, :205-365)."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("admit/submit-transfer",
          "submit_transfer_to_mempool at :46",
          find_line(mp, "pub fn submit_transfer_to_mempool(") == 46)
    check("admit/fee-after-pending-comment",
          "fee-after-pending comment at :60-62",
          find_line(mp, "fee") is not None
          and any("fee" in l and "pending" in l
                  for l in lines_in_range(mp, 60, 62)))
    check("admit/submit-signed-transfer",
          "submit_signed_transfer_to_mempool at :85",
          find_line(mp, "pub fn submit_signed_transfer_to_mempool(") == 85)
    check("admit/submit-payment-v2",
          "submit_signed_payment_v2_json_to_mempool at :106",
          find_line(mp, "pub fn submit_signed_payment_v2_json_to_mempool(") == 106)
    check("admit/fn",
          "admit_signed_transfer_to_mempool at :205",
          find_line(mp, "fn admit_signed_transfer_to_mempool(") == 205)
    seg = lines_in_range(mp, 205, 365)
    steps = [
        (".validate()", "envelope validate() first"),
        ("destination", "destination-address check"),
        ("chain domain", "chain-domain check"),
        ("enforce_mempool_admission_limits", "admission limits"),
        ("is already pending", "duplicate tx_id refusal"),
        ("already has pending sequence", "duplicate sender-sequence refusal"),
        ("execute_transfer_with_compatibility", "dry-run execution"),
    ]
    order = []
    for needle, label in steps:
        ln = find_line(seg, needle)
        order.append(ln)
        check(f"admit/step-{label.split()[0]}",
              f"admission path contains {label}",
              ln is not None, f"relative line {ln}")
    check("admit/step-order",
          "admission steps appear in the Rust order",
          order == sorted(order) and all(x is not None for x in order),
          f"relative lines {order}")
    # The eight JSON size-cap checks: the `if ... .len() >
    # MAX_SIGNED_TRANSFER_JSON_BYTES` lines only (the matching
    # "exceeds ..." format strings on the following lines are not
    # checks).
    caps = [ln for ln in find_all_lines(mp, "MAX_SIGNED_TRANSFER_JSON_BYTES")
            if ">" in mp[ln - 1]]
    check("admit/json-caps",
          "8 JSON size-cap checks at the submit sites",
          caps == P.EXPECTED["json_cap_lines"], f"found {caps}")
    return {"json_cap_lines": caps}


def run_fee_checks(source: Path) -> dict:
    """Fee constants, formula, and the recomputed typical fee."""
    ep = read_lines(source, "crates/execution/src/entrypoints.rs")
    consts = [("MIN_TRANSFER_FEE: u64 = 1;", 137),
              ("TRANSFER_FEE_BYTE_QUANTUM: usize = 512;", 138),
              ("TRANSFER_FEE_PER_QUANTUM: u64 = 1;", 139),
              ("ACCOUNT_RESERVE: u64 = 10;", 140),
              ("TRANSFER_ACCOUNT_CREATION_FEE: u64 = 10;", 141)]
    for text, ln in consts:
        check(f"fee/const-{ln}",
              f"{text.split(':')[0]} at entrypoints.rs:{ln}",
              find_line(ep, text) == ln)
    fp = read_lines(source, "crates/execution/src/fees_offer_planning.rs")
    fns = [("pub fn transfer_weight_bytes(", 9),
           ("pub fn minimum_transfer_fee(", 19),
           ("pub fn transfer_state_expansion_fee(", 27),
           ("pub fn minimum_transfer_fee_for_ledger(", 37),
           ("pub fn payment_v2_weight_bytes(", 41),
           ("pub fn minimum_payment_v2_fee(", 45),
           ("pub fn minimum_payment_v2_fee_for_ledger(", 63)]
    for text, ln in fns:
        check(f"fee/fn-{ln}", f"{text.strip()} at :{ln}",
              find_line(fp, text) == ln)
    # Key+signature hex: ML-DSA-65 pk 1952 B / sig 3309 B (FIPS 204
    # sizes; the tree binds them via ml_dsa_65::PK_LEN/SIG_LEN).
    pk_hex = P.EXPECTED["ml_dsa_65_public_key_bytes"] * 2
    sig_hex = P.EXPECTED["ml_dsa_65_signature_bytes"] * 2
    check("fee/key-sig-hex-10522",
          "ML-DSA-65 key+signature hex adds 10,522 bytes",
          pk_hex + sig_hex == P.EXPECTED["key_sig_hex_bytes"],
          f"{pk_hex} + {sig_hex} = {pk_hex + sig_hex}")
    guide = read_lines(source, "docs/integrate/exchange-guide.md")
    check("fee/guide-10522",
          "exchange guide states the 10,522-byte figure",
          find_line(guide, "10,522 bytes") is not None)
    check("fee/guide-22-atoms",
          "exchange guide states the 22-atom typical cost",
          find_line(guide, "costs 22 atoms") is not None)
    # Recompute the typical fee from the formula: weight =
    # signing + algorithm id + 10,522 hex bytes.
    signing_len = representative_signing_bytes_len()
    weight = transfer_weight_bytes(signing_len, len("ML-DSA-65"),
                                   pk_hex, sig_hex)
    fee = minimum_transfer_fee(weight)
    check("fee/recomputed-22",
          "formula recomputes the 22-atom typical fee",
          fee == P.EXPECTED["typical_transfer_fee_atoms"],
          f"signing {signing_len} B, weight {weight} B, fee {fee}")
    # Robustness: the fee is 22 for every plausible signing
    # length (the doc figure does not hinge on one payload).
    lo = minimum_transfer_fee(transfer_weight_bytes(233, 9, pk_hex, sig_hex))
    hi = minimum_transfer_fee(transfer_weight_bytes(733, 9, pk_hex, sig_hex))
    check("fee/robust-range",
          "fee is 22 atoms for signing payloads of 233-733 bytes",
          lo == 22 and hi == 22, f"fee({233})={lo}, fee({733})={hi}")
    new_fee = fee + P.EXPECTED["transfer_account_creation_fee"]
    check("fee/new-account-32",
          "new-recipient transfer costs 32 atoms",
          new_fee == P.EXPECTED["new_account_transfer_fee_atoms"])
    fill_cost = (P.EXPECTED["max_mempool_pending"]
                 * P.EXPECTED["typical_transfer_fee_atoms"])
    fill_pft = fill_cost / P.EXPECTED["atoms_per_pft"]
    check("fee/fill-cost",
          "filling the 1,024 queue costs 22,528 atoms (0.022528 PFT)",
          fill_cost == 22528 and abs(fill_pft - 0.022528) < 1e-9,
          f"{fill_cost} atoms = {fill_pft} PFT")
    return {"signing_bytes_len": signing_len, "weight_bytes": weight,
            "typical_fee_atoms": fee,
            "new_account_fee_atoms": new_fee,
            "fill_cost_atoms": fill_cost, "fill_cost_pft": fill_pft}


def run_absence_checks(source: Path) -> dict:
    """Absence is the finding: no fee escalation, no eviction,
    no other mempool_full / queue_full."""
    exts = (".rs",)
    esc = grep_tree(source, ["crates"],
                    r"priority_fee|replace_by_fee|load_fee|fee_escalat",
                    exts)
    check("absent/fee-escalation",
          "no fee-escalation mechanism in the tree (0 hits)",
          len(esc) == 0, f"{len(esc)} hits")
    evict_files = ["crates/mempool_dag/src/lib.rs",
                   "crates/node/src/mempool_proposals.rs",
                   "crates/node/src/lifecycle_queries.rs"]
    evict = grep_tree(source, evict_files, r"(?i)evict", exts)
    check("absent/eviction",
          "no eviction in the mempool files (0 hits)",
          len(evict) == 0, f"{len(evict)} hits")
    full = grep_tree(source, ["crates"], r"mempool_full", exts)
    check("absent/mempool-full-3",
          "mempool_full appears exactly 3 times in the tree",
          len(full) == 3, f"{len(full)} hits: "
          + ", ".join(f"{f}:{l}" for f, l, _ in full))
    qfull = grep_tree(source, ["crates"], r"queue_full", exts)
    check("absent/queue-full-1",
          "queue_full appears exactly once (private-action queue)",
          len(qfull) == 1
          and qfull[0][0] == "crates/node/src/private_action_admission.rs"
          and qfull[0][1] == 958,
          f"{len(qfull)} hits: {qfull}")
    malleab = grep_tree(source, ["crates/execution/src",
                                 "crates/types/src",
                                 "crates/crypto_provider/src"],
                        r"(?i)malleab", exts)
    check("absent/malleability-check",
          "no malleability check: single hit is a test name",
          len(malleab) == 1
          and "atomic_swap_type_tests.rs" in malleab[0][0]
          and malleab[0][1] == 92,
          f"{len(malleab)} hits: {malleab}")
    return {"fee_escalation_hits": len(esc), "evict_hits": len(evict),
            "mempool_full_hits": len(full),
            "mempool_full_locations": [f"{f}:{l}" for f, l, _ in full],
            "queue_full_hits": len(qfull),
            "malleability_hits": len(malleab)}


def run_batch_checks(source: Path) -> dict:
    """Batch caps (mempool_dag) and batch creation (node)."""
    dag = read_lines(source, "crates/mempool_dag/src/lib.rs")
    check("batch/payload-1mib",
          "MAX_BATCH_PAYLOAD_BYTES = 1 MiB at lib.rs:10",
          find_line(dag, "pub const MAX_BATCH_PAYLOAD_BYTES: usize = 1024 * 1024;") == 10)
    check("batch/tx-1024",
          "MAX_BATCH_TRANSACTIONS = 1024 at lib.rs:11",
          find_line(dag, "pub const MAX_BATCH_TRANSACTIONS: usize = 1024;") == 11)
    count_lines = [ln for ln in find_all_lines(dag, "MAX_BATCH_TRANSACTIONS")
                   if ">" in dag[ln - 1]]
    payload_lines = [ln for ln in find_all_lines(dag, "MAX_BATCH_PAYLOAD_BYTES")
                     if ">" in dag[ln - 1]]
    check("batch/cap-checks-16",
          "16 batch cap checks (count then payload per family)",
          sorted(count_lines + payload_lines)
          == P.EXPECTED["batch_cap_check_lines"],
          f"count {count_lines}, payload {payload_lines}")
    builders = [("pub fn build_transaction_batch(", 54),
                ("pub fn build_mixed_transaction_batch(", 63),
                ("pub fn build_mixed_transaction_batch_with_assets(", 80),
                ("pub fn build_mixed_transaction_batch_with_escrows(", 104),
                ("pub fn build_mixed_transaction_batch_with_nfts(", 136),
                ("pub fn build_mixed_transaction_batch_with_offers(", 172),
                ("pub fn build_mixed_transaction_batch_with_atomic_swaps(", 213),
                ("pub fn build_heartbeat_batch(", 261)]
    for text, ln in builders:
        check(f"batch/builder-{ln}", f"{text.strip()} at :{ln}",
              find_line(dag, text) == ln)
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("batch/node-create",
          "create_mempool_batch at :3290",
          find_line(mp, "pub fn create_mempool_batch(") == 3290)
    check("batch/node-create-max-bytes",
          "create_mempool_batch_with_max_bytes at :3294",
          find_line(mp, "pub fn create_mempool_batch_with_max_bytes(") == 3294)
    check("batch/node-retaining",
          "create_mempool_batch_with_max_bytes_retaining_pending at :3301",
          find_line(mp, "pub fn create_mempool_batch_with_max_bytes_retaining_pending(") == 3301)
    check("batch/node-inner",
          "create_mempool_batch_with_max_bytes_inner at :3308",
          find_line(mp, "fn create_mempool_batch_with_max_bytes_inner(") == 3308)
    check("batch/compact-cap",
          "compact payload cap enforced in exceeds_batch_byte_caps",
          find_line(mp, "fn exceeds_batch_byte_caps(") is not None
          and "> postfiat_mempool_dag::MAX_BATCH_PAYLOAD_BYTES;" in "".join(mp))
    check("batch/compact-test-110",
          "tree test: 110 real signed transfers are ~1.21 MiB compact JSON",
          find_line(mp, "1.21 MiB compact") is not None)
    # F4 fix: the ~95 figure was assumed, not measured — the
    # harness hardcoded 11,000 bytes per transfer from a comment
    # search. Recompute from the tree comment's own numbers:
    # 110 transfers are ~1.21 MiB compact JSON, so one transfer
    # is round(1.21 MiB / 110) = 11,534 compact bytes and a 1 MiB
    # batch (less the 1,024-byte envelope the sim mirrors) holds
    # 90 transfers. "~1.21 MiB" is approximate: 1.205-1.215 MiB
    # implies 11,487-11,585 bytes per transfer, i.e. 90-91 per
    # batch; the sim uses the central 11,534 / 90 and the drain
    # is 12 blocks at either end of the range.
    per_tx = round(1.21 * 1024 * 1024 / 110)
    per_tx_lo = round(1.205 * 1024 * 1024 / 110)
    per_tx_hi = round(1.215 * 1024 * 1024 / 110)
    batch_n = (1024 * 1024 - 1024) // per_tx
    batch_lo = (1024 * 1024 - 1024) // per_tx_hi
    batch_hi = (1024 * 1024 - 1024) // per_tx_lo
    check("batch/compact-derived",
          "tree comment derives ~11,534 bytes/transfer, ~90 per 1 MiB batch (range 90-91)",
          per_tx == P.EXPECTED["compact_bytes_per_transfer"]
          and batch_n == P.EXPECTED["transfers_per_mib_batch"]
          and (batch_lo, batch_hi)
          == (P.EXPECTED["transfers_per_mib_batch_low"],
              P.EXPECTED["transfers_per_mib_batch_high"]),
          f"{per_tx} bytes/transfer (range {per_tx_lo}-{per_tx_hi}); "
          f"{batch_n} per batch (range {batch_lo}-{batch_hi})")
    return {"cap_check_lines": sorted(count_lines + payload_lines),
            "builder_lines": P.EXPECTED["batch_builder_lines"],
            "compact_bytes_per_transfer": per_tx,
            "compact_bytes_per_transfer_range": [per_tx_lo, per_tx_hi],
            "transfers_per_mib_batch": batch_n,
            "transfers_per_mib_batch_range": [batch_lo, batch_hi]}


def run_signature_checks(source: Path) -> dict:
    """Signature verification, tx_id preimage, replay backstops."""
    ep = read_lines(source, "crates/execution/src/entrypoints.rs")
    check("sig/execute-payment-v2",
          "execute_payment_v2 at :509",
          find_line(ep, "pub fn execute_payment_v2(") == 509)
    check("sig/checked-538",
          "execute_payment_v2_checked at :538",
          find_line(ep, "fn execute_payment_v2_checked(") == 538)
    check("sig/verify-664",
          "signature verify at :664",
          find_line(ep, "if !ml_dsa_65_verify(&public_key, &payment.unsigned.signing_bytes(), &signature) {") == 664)
    check("sig/algorithm-pinned",
          "payment_v2 algorithm pinned to ML-DSA-65",
          find_line(ep, "ML_DSA_65_ALGORITHM") is not None)
    check("sig/transfer-verify-353",
          "transfer path verify_signature at :353",
          find_line(ep, "if verify_signature(") == 353)
    check("sig/strict-sequence",
          "strict sequence: expected = sequence + 1, else bad_sequence",
          682 in find_all_lines(ep, "let Some(expected_sequence) = sender.sequence.checked_add(1)")
          and "bad_sequence" in "".join(lines_in_range(ep, 689, 695)))
    crypto = read_lines(source, "crates/crypto_provider/src/lib.rs")
    check("sig/context",
          'TX_SIGNATURE_CONTEXT = b"postfiat-l1-v2/tx/v1" at :28',
          find_line(crypto, P.EXPECTED["tx_signature_context"]) == 28)
    check("sig/registry",
          "ML-DSA-87 / SLH-DSA-256s registry present at :17-20",
          find_line(crypto, "ML_DSA_87_ALGORITHM") is not None
          and find_line(crypto, "SLH_DSA_SHA2_256S_ALGORITHM") is not None)
    check("sig/fixed-length-arrays",
          "wrong-length key/signature returns false (fixed arrays)",
          find_line(crypto, "invalid ML-DSA-65 signature length") is not None)
    txh = read_lines(source, "crates/execution/src/tx_hashing.rs")
    check("sig/preimage-includes-signature",
          "tx_id preimage includes the signature (tx_hashing.rs:1-12)",
          find_line(txh, 'bytes.extend_from_slice(b"\\nsignature=");') is not None
          and find_line(txh, "pub fn transfer_tx_id(") == 1)
    types = read_lines(source, "crates/types/src/transactions_mempool_receipts.rs")
    preimage_lines = find_all_lines(types, "pub fn tx_id_preimage_bytes(&self)")
    check("sig/preimage-fns",
          "tx_id_preimage_bytes defined for every family",
          len(preimage_lines) >= 6, f"found {len(preimage_lines)}: {preimage_lines}")
    check("sig/has-sender-sequence",
          "has_sender_sequence at :6115",
          find_line(types, "pub fn has_sender_sequence(") == 6115)
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("sig/dup-txid-check",
          "duplicate tx_id refusal at :231-237",
          "is already pending" in "".join(lines_in_range(mp, 231, 237)))
    check("sig/dup-seq-check",
          "duplicate sender-sequence refusal at :238-246",
          "already has pending sequence" in "".join(lines_in_range(mp, 238, 246)))
    return {"preimage_fn_lines": preimage_lines}


def run_rejected_fee_checks(source: Path) -> dict:
    """Rejected-fee claim: code exists; live activation UNVERIFIED."""
    rf = read_lines(source, "crates/execution/src/rejected_fee_claim.rs")
    check("rfc/file-554-lines",
          "rejected_fee_claim.rs is 554 lines",
          len(rf) == 554, f"counted {len(rf)}")
    check("rfc/activation-height",
          "header gates on rejected_tx_fee_activation_height",
          find_line(rf, "rejected_tx_fee_activation_height") is not None)
    check("rfc/five-conditions",
          "header lists the five claim conditions",
          find_line(rf, "passes envelope `validate()`") is not None
          or "validate()" in "".join(lines_in_range(rf, 1, 25)))
    excluded = P.EXPECTED["fee_claim_excluded_codes"]
    seg = lines_in_range(rf, 29, 36)
    found = [c for c in excluded if any(c in l for l in seg)]
    check("rfc/excluded-6",
          "FEE_CLAIM_EXCLUDED_REJECTION_CODES lists 6 codes",
          found == excluded, f"found {found}")
    ea = read_lines(source, "crates/node/src/execution_actions.rs")
    for ln in (539, 2774, 3075):
        check(f"rfc/wiring-{ln}",
              f"rejected-fee activation wired at execution_actions.rs:{ln}",
              "rejected_tx_fee" in "".join(lines_in_range(ea, ln, ln)))
    # Activation-height-set-on-devnet is UNVERIFIED by design: the
    # code exists, the live height is not asserted anywhere.
    check("rfc/activation-unverified",
          "no claim is made that the activation height is set live",
          True, "recorded as UNVERIFIED in the claim index")
    return {"excluded_codes": found}


def run_retention_checks(source: Path) -> dict:
    """#434 retention/recovery (textual evidence; the #434 diff
    itself was verified by hunks + ancestor check only)."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("ret/retaining-batch",
          "create_mempool_batch_with_max_bytes_retaining_pending at :3301",
          find_line(mp, "pub fn create_mempool_batch_with_max_bytes_retaining_pending(") == 3301)
    check("ret/is-tx-committed",
          "is_tx_committed at :3065",
          find_line(mp, "fn is_tx_committed(") == 3065)
    check("ret/prune",
          "prune_unexecutable_mempool_entries at :3106",
          find_line(mp, "pub fn prune_unexecutable_mempool_entries(") == 3106)
    check("ret/reconcile",
          "reconcile_terminal_mempool_entries at :1755",
          find_line(mp, "pub fn reconcile_terminal_mempool_entries(") == 1755)
    check("ret/reconcile-doc",
          "reconcile doc: consensus commit is authoritative",
          "Consensus commit is authoritative" in "".join(lines_in_range(mp, 1753, 1755)))
    vl = read_lines(source, "crates/node/src/validator_loop.rs")
    check("ret/carryover-comment",
          "carryover refresh comment at validator_loop.rs:1780-1781",
          "refresh carryover pending entries" in "".join(lines_in_range(vl, 1780, 1781)))
    # F3 fix: prune IS scheduled — enter_height runs it on every
    # height change (:1763, emitting the pruned count in the
    # "height" event :1767) and finalization runs it again
    # (:2474). The old "nothing schedules prune" claim was false.
    prune_sched = find_all_lines(
        vl, "postfiat_node::prune_unexecutable_mempool_entries(&runtime.config.data_dir)")
    check("ret/prune-scheduled",
          "prune runs on every height change (:1763) and at finalization (:2474)",
          prune_sched == [1763, 2474],
          f"scheduled call sites: {prune_sched}")
    check("ret/prune-count-event",
          "the height event carries the pruned count (:1767)",
          "pruned_unexecutable_entries" in "".join(lines_in_range(vl, 1763, 1768)))
    check("ret/leader-refreshed-event",
          "leader_tx_refreshed event emitted at :1805",
          find_line(vl, '"leader_tx_refreshed"') == 1805)
    check("ret/test-retaining-batch",
          "#434 retaining-batch test exists at :5757",
          find_line(mp, "fn retaining_mempool_batch_keeps_selected_entries_and_admits_next_sender_sequence()") is not None)
    return {"retaining_batch_line": 3301, "is_tx_committed_line": 3065,
            "prune_line": 3106, "reconcile_line": 1755,
            "prune_scheduled_lines": prune_sched}


def run_rate_checks(source: Path) -> dict:
    """RPC submit throttle: 16/peer, 64 total, 60 s window."""
    cd = read_lines(source, "crates/node/src/main_parts/cli_dispatch.rs")
    check("rate/per-peer-16",
          "DEFAULT_RPC_MEMPOOL_SUBMIT_PER_PEER = 16 at :340",
          find_line(cd, "const DEFAULT_RPC_MEMPOOL_SUBMIT_PER_PEER: u64 = 16;") == 340)
    check("rate/total-64",
          "DEFAULT_RPC_MEMPOOL_SUBMIT_TOTAL = 64 at :341",
          find_line(cd, "const DEFAULT_RPC_MEMPOOL_SUBMIT_TOTAL: u64 = 64;") == 341)
    rc = read_lines(source, "crates/node/src/rpc_cli.rs")
    check("rate/window-60",
          "RPC_SERVE_RATE_LIMIT_WINDOW = 60 s at :374",
          find_line(rc, "const RPC_SERVE_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);") == 374)
    seg = lines_in_range(rc, 1146, 1166)
    check("rate/global-error",
          "global rate-limit error rpc_mempool_submit_global_rate_limited",
          any("rpc_mempool_submit_global_rate_limited" in l for l in seg))
    check("rate/peer-error",
          "per-peer rate-limit error rpc_mempool_submit_rate_limited",
          any("rpc_mempool_submit_rate_limited" in l for l in seg))
    g = find_line(seg, "rpc_mempool_submit_global_rate_limited")
    p = find_line(seg, "rpc_mempool_submit_rate_limited")
    check("rate/global-before-peer",
          "global check runs before the per-peer check",
          g is not None and p is not None and g < p,
          f"global at relative {g}, peer at relative {p}")
    # F2 fix: peers are keyed by IP, not by connection — the
    # accept loop builds the context from peer_addr.ip()
    # (rpc_serve_runtime.rs:284) and the counters are keyed by
    # that peer_addr string (rpc_cli.rs:2483). More connections
    # from the same IP do NOT bypass the per-peer bucket, and the
    # shared global limit is checked first.
    rsr = read_lines(source, "crates/node/src/rpc_serve_runtime.rs")
    check("rate/peer-keyed-by-ip",
          "peer buckets keyed by IP: build_context(peer_addr.ip().to_string()) at rpc_serve_runtime.rs:284",
          find_line(rsr, "let context = build_context(peer_addr.ip().to_string());") == 284
          and find_line(rc, "state.counts_by_peer.entry(peer_addr.to_string())") == 2483)
    # F5 fix: the window is SLIDING and counting is by ATTEMPT —
    # timestamps are pushed before the refusal decision
    # (record_rpc_serve_mempool_submit_attempt, :2472-2489) and
    # each timestamp expires individually when its age exceeds
    # 60 s (prune_rpc_serve_rate_limit_window, :2494-2514).
    check("rate/attempt-counting",
          "timestamps pushed before the refusal decision (:2481, :2484)",
          find_line(rc, "state.total_timestamps.push_back(now);") == 2481
          and find_line(rc, "peer_timestamps.push_back(now);") == 2484)
    check("rate/sliding-window",
          "each timestamp expires individually when age > 60 s (:2500, :2509)",
          find_line(rc, "fn prune_rpc_serve_rate_limit_window(") == 2494
          and sum(1 for ln in find_all_lines(rc, "age > RPC_SERVE_RATE_LIMIT_WINDOW")
                  if 2494 <= ln <= 2514) == 2)
    check("rate/writes-disabled-default",
          "writes disabled unless --allow-mempool-submit",
          find_line(read_lines(source, "crates/node/src/main_parts/cli_dispatch_parts/group_03.rs"),
                    '"--allow-mempool-submit"') is not None
          and find_line(read_lines(source, "crates/node/src/main_parts/runtime_helpers.rs"),
                        "[--allow-mempool-submit]") is not None)
    return {"per_peer": P.EXPECTED["rate_per_peer"],
            "total": P.EXPECTED["rate_total"],
            "window_secs": P.EXPECTED["rate_window_secs"],
            "peer_keyed_by_ip": True,
            "attempt_counting": True,
            "sliding_window": True}


def run_fee_replay_inventory(source: Path) -> dict:
    """fee_replay_execution_tests.rs: 2,771 lines, 37 tests, groups
    reconcile exactly; only one test name mentions replay."""
    path = "crates/execution/src/fee_replay_execution_tests.rs"
    lines = read_lines(source, path)
    check("fre/lines-2771", "file is 2,771 lines",
          len(lines) == P.EXPECTED["fee_replay_lines"],
          f"counted {len(lines)}")
    tests: list[tuple[int, str]] = []
    for i, line in enumerate(lines):
        if line.strip() == "#[test]":
            for j in range(i + 1, min(i + 5, len(lines))):
                m = re.search(r"fn (\w+)\(", lines[j])
                if m:
                    tests.append((j + 1, m.group(1)))
                    break
    check("fre/tests-37", "37 #[test] fns",
          len(tests) == P.EXPECTED["fee_replay_tests"],
          f"counted {len(tests)}")
    ranges = {"offer": (1, 707), "transfer": (708, 1037),
              "scheme": (1038, 1200), "nav": (1201, 1545),
              "legacy": (1546, 1705), "vault_bridge": (1706, 2316),
              "h94": (2317, 2528), "rotated_route": (2529, 2640),
              "exit_review": (2641, 2771)}
    groups: dict[str, int] = {}
    for name, (lo, hi) in ranges.items():
        groups[name] = sum(1 for ln, _ in tests if lo <= ln <= hi)
    check("fre/groups",
          "groups reconcile to 37 (7/6/2/1/1/16/1/1/2)",
          groups == P.EXPECTED["fee_replay_groups"], f"counted {groups}")
    replay_named = [n for _, n in tests if "replay" in n]
    check("fre/replay-named-1",
          "exactly one test name mentions replay",
          replay_named == ["vault_bridge_stage1_deposit_id_replay_rejected"],
          f"found {replay_named}")
    check("fre/replay-test-line",
          "the replay test sits at :1865",
          find_line(lines, "fn vault_bridge_stage1_deposit_id_replay_rejected()") == 1865)
    return {"tests": len(tests), "groups": groups,
            "replay_named": replay_named,
            "test_lines": [ln for ln, _ in tests]}


def run_state_limits_checks(source: Path) -> dict:
    """Open question 2, resolved: enforce_mempool_state_limits
    covers all eight families with one shared per-sender map."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("state/fn",
          "enforce_mempool_state_limits defined at :2449",
          find_line(mp, "pub(super) fn enforce_mempool_state_limits(") == 2449)
    # The function runs to just before mempool_latest_tx_id's doc
    # comment; find its end by the closing "Ok(())" before that.
    end = find_line(mp, "fn mempool_latest_tx_id(")
    seg = lines_in_range(mp, 2449, end - 1) if end else []
    families = ["pending", "pending_payment_v2",
                "pending_asset_transactions", "pending_atomic_swaps",
                "pending_fastlane_primary",
                "pending_escrow_transactions", "pending_nft_transactions",
                "pending_offer_transactions"]
    found = [f for f in families
             if any(f"mempool.{f}" in l or f"&mempool.{f}" in l
                    for l in seg)]
    check("state/eight-families",
          "state-limits check covers all eight families",
          len(found) == 8, f"found {len(found)}/8: {found}")
    check("state/shared-map",
          "one shared by_sender map across families",
          any("let mut by_sender" in l for l in seg))
    check("state/post-hoc",
          "post-hoc invariant: total uses > (not >=) the cap",
          "if mempool.len() > MAX_MEMPOOL_PENDING_TRANSACTIONS {" in "".join(seg))
    callers = [ln for ln in find_all_lines(mp, "enforce_mempool_state_limits(")
               if ln != 2449]
    check("state/callers",
          "state-limits check called at batch creation and after admission",
          1826 in callers and 3338 in callers, f"callers {callers}")
    return {"families_covered": found, "callers": callers,
            "answer": ("enforce_mempool_state_limits covers all eight "
                       "families with one shared per-sender map; it is "
                       "a post-hoc invariant check, not an admission "
                       "gate.")}


def run_atomic_swap_checks(source: Path) -> dict:
    """Open question 1, resolved: a third party CANNOT place a
    victim into a pending atomic-swap leg without the victim's
    signature — admission dry-runs the swap, and execution
    verifies each leg's ML-DSA-65 signature over the unsigned
    signing bytes, with the key deriving the leg owner."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("swap/admit-689",
          "admit_signed_atomic_swap_to_mempool at :689",
          find_line(mp, "pub(super) fn admit_signed_atomic_swap_to_mempool(") == 689)
    check("swap/validate-first",
          "admission starts with signed.validate()",
          ".validate()" in "".join(lines_in_range(mp, 689, 700)))
    check("swap/both-owners-blocked",
          "admission refuses when either leg owner has pending txs",
          "already has a pending transaction" in "".join(lines_in_range(mp, 743, 770)))
    check("swap/dry-run",
          "admission dry-runs via verify_mempool_state at :769",
          find_line(mp, "verify_mempool_state(") == 769
          or "verify_mempool_state(" in "".join(lines_in_range(mp, 765, 775)))
    types = read_lines(source, "crates/types/src/transactions_mempool_receipts.rs")
    check("swap/validate-structural-only",
          "SignedAtomicSwapTransaction::validate checks owner/algorithm match only",
          find_line(types, "atomic_swap.authorization_0 owner must match leg_0 owner") is not None)
    auth = read_lines(source, "crates/types/src/transactions_mempool_receipts.rs")
    check("swap/auth-structural-only",
          "AtomicSwapAuthorization::validate is structural (address + hex length)",
          find_line(auth, "validate_lower_hex_max(") is not None
          and "verify" not in "".join(lines_in_range(auth, 4845, 4875)))
    ep = read_lines(source, "crates/execution/src/entrypoints.rs")
    check("swap/prepare-owner",
          "prepare_atomic_swap_owner at :1553",
          find_line(ep, "fn prepare_atomic_swap_owner(") == 1553)
    seg = lines_in_range(ep, 1553, 1620)
    check("swap/sig-verified",
          "execution verifies each leg signature (ml_dsa_65_verify)",
          any("ml_dsa_65_verify" in l for l in seg))
    check("swap/key-derives-owner",
          "execution requires the key to derive the leg owner",
          any("address_from_public_key" in l for l in seg))
    check("swap/strict-seq",
          "execution enforces strict leg sequence",
          any("bad_sequence" in l for l in seg))
    check("swap/execute-fn",
          "execute_atomic_swap_transaction_with_compatibility at :1323",
          find_line(ep, "pub fn execute_atomic_swap_transaction_with_compatibility(") == 1323)
    return {"answer": ("No: a victim cannot be placed into a pending "
                       "atomic-swap leg without the victim's signature. "
                       "Admission dry-runs the swap through "
                       "verify_mempool_state, and execution verifies "
                       "each leg's ML-DSA-65 signature over the "
                       "unsigned signing bytes, requires the public "
                       "key to derive the leg owner, and enforces "
                       "strict sequence. The one-swap-blocks-the-sender "
                       "rule therefore needs the victim's own "
                       "signature; it is a self-inflicted lockout, not "
                       "a third-party DoS vector.")}


def run_fairness_checks(source: Path) -> dict:
    """Open question 3, resolved: NO per-sender reservation,
    fair-share, or sender-priority rule exists in batch
    creation. Selection is fixed family order, stored order
    inside a family (per-sender sequence sort only), capped by
    max_transactions and the byte cap. `deferred_senders` is
    sequence-dependency deferral (a failed dry run defers the
    sender's later entries), not fair-share."""
    mp = read_lines(source, "crates/node/src/mempool_proposals.rs")
    check("fair/sort-fn",
          "sort_mempool_families_by_sender_sequence at :3015",
          find_line(mp, "fn sort_mempool_families_by_sender_sequence(") == 3015)
    check("fair/sort-per-sender-only",
          "sort only reorders entries of the SAME sender by sequence",
          find_line(mp, "fn sort_same_sender_entries_by_sequence") is not None)
    seg = lines_in_range(mp, 3308, 3420)
    check("fair/family-order",
          "batch creation walks families in fixed execution order",
          "let pending = std::mem::take(&mut mempool.pending);" in "".join(seg))
    check("fair/deferred-senders",
          "deferred_senders exists (sequence deferral, not fair-share)",
          find_line(mp, "let mut deferred_senders = HashSet::<String>::new();") is not None)
    fair = grep_tree(source, ["crates/node/src/mempool_proposals.rs",
                              "crates/mempool_dag/src"],
                     r"fair_share|fair-share|per_sender_reserv|sender_reserv|"
                     r"sender_priority|round_robin",
                     (".rs",))
    check("fair/no-reservation",
          "no per-sender reservation / fair-share / priority rule (0 hits)",
          len(fair) == 0, f"{len(fair)} hits")
    check("fair/no-fee-ordering",
          "batch selection never sorts or orders by fee",
          len(grep_tree(source, ["crates/node/src/mempool_proposals.rs"],
                        r"sort.*fee|fee.*sort_by|order.*by.*fee",
                        (".rs",))) == 0)
    return {"answer": ("No per-sender queue reservation, fair-share, or "
                       "sender-priority rule exists in batch creation. "
                       "Selection is fixed family order (transfers "
                       "first, offers last), stored order inside a "
                       "family after a per-sender sequence sort, capped "
                       "by max_transactions (<=1,024) and the byte cap. "
                       "deferred_senders only defers a sender whose "
                       "entry failed the dry run. A single sender's 64 "
                       "entries can therefore take the first 64 slots "
                       "of a batch; the burst-fairness story is "
                       "unchanged: whoever fills the queue first owns "
                       "it until inclusion.")}


def run_simulation_checks() -> dict:
    """Admission, burst, replay, queue-full, recovery, and
    rate-limit simulations mirroring the pinned Rust logic."""
    sim: dict = {}

    # --- single-sender burst: 65th refused at the per-sender cap.
    m = MempoolSim()
    m.set_account("alice", 10_000_000, 0)
    accepted = 0
    last_code = ""
    for seq in range(1, 70):
        ok, code = m.admit("transfer", ["alice"], seq,
                           f"tx-alice-{seq}", 22)
        accepted += ok
        last_code = code
    check("sim/single-sender-64",
          "single sender admitted 64, 65th refused sender limit",
          accepted == 64 and last_code == REFUSAL_SENDER_LIMIT,
          f"accepted {accepted}, last {last_code}")
    sim["single_sender_accepted"] = accepted
    sim["single_sender_last_refusal"] = last_code

    # --- multi-sender burst fills the 1,024 queue; the 1,025th
    # tx is refused mempool_full even at 100x the minimum fee.
    m = MempoolSim()
    m.set_account("honest", 10_000_000, 0)
    for s in range(16):
        sender = f"sender-{s:02d}"
        m.set_account(sender, 10_000_000, 0)
        for seq in range(1, 65):
            ok, _ = m.admit("transfer", [sender], seq,
                            f"tx-{sender}-{seq}", 22)
            assert ok
    check("sim/burst-fill-1024",
          "16 senders x 64 fill the 1,024 queue exactly",
          m.total() == 1024, f"total {m.total()}")
    ok, code = m.admit("transfer", ["honest"], 1, "tx-honest-1",
                       2200)  # 100x the minimum fee
    check("sim/burst-1025-refused",
          "1,025th tx refused mempool_full at 100x the fee",
          (not ok) and code == REFUSAL_MEMPOOL_FULL,
          f"code {code}")
    ok, code = m.admit("transfer", ["honest"], 1, "tx-honest-1", 22)
    check("sim/burst-any-fee-refused",
          "1,025th tx refused mempool_full at the minimum fee too",
          (not ok) and code == REFUSAL_MEMPOOL_FULL)
    sim["burst_fill_total"] = m.total()
    sim["burst_1025th_refusal"] = REFUSAL_MEMPOOL_FULL
    sim["burst_fill_cost_atoms"] = 1024 * 22
    sim["burst_fill_cost_pft"] = 1024 * 22 / 1_000_000

    # --- fair-share drain: the BYTE cap binds first. A signed
    # transfer is ~11,534 compact bytes (derived from the tree's
    # own test comment: 110 real signed transfers are ~1.21 MiB
    # compact JSON, mempool_proposals.rs:5159-5161), so a 1 MiB
    # batch holds ~90 transfers (range 90-91), not 1,024: the
    # 1,024-transaction cap is unreachable for transfers, and a
    # full queue takes ~12 blocks to drain. Drainage is
    # PROGRESSIVE: each block frees ~90 slots, so admissions
    # resume as the queue drains.
    selected = m.create_batch(max_transactions=1024)
    check("sim/batch-byte-cap-binds",
          "a 1,024-tx batch selects ~90 (1 MiB byte cap binds first)",
          len(selected) == 90 and m.total() == 1024 - 90,
          f"selected {len(selected)}, remaining {m.total()}")
    blocks = 1
    while m.total() > 0:
        m.create_batch(max_transactions=1024)
        blocks += 1
    check("sim/drain-takes-12-blocks",
          "draining a full 1,024 queue takes 12 batches",
          blocks == 12, f"{blocks} batches")
    ok, code = m.admit("transfer", ["honest"], 1, "tx-honest-1", 22)
    check("sim/admission-resumes",
          "admissions resume after the queue drains",
          ok and code == "accepted")
    # --- refill: the freed slots refill cheaply (F1 fix). On a
    # fresh full queue, one block frees ~90 slots; admitting 90
    # fresh transfers at the minimum fee (90 x 22 = 1,980 atoms)
    # returns the queue to 1,024, and the next admission is
    # refused mempool_full again. The lockout is cheaply
    # sustainable, not a one-shot freeze — the corrected R1 basis.
    mr = MempoolSim()
    for s in range(16):
        mr.set_account(f"s{s}", 10_000_000, 0)
        for seq in range(1, 65):
            ok, _ = mr.admit("transfer", [f"s{s}"], seq,
                             f"tx-r{s}-{seq}", 22)
            assert ok
    assert mr.total() == 1024
    mr.create_batch(max_transactions=1024)
    assert mr.total() == 1024 - 90
    for s in range(2):
        mr.set_account(f"refill-{s}", 10_000_000, 0)
        for seq in range(1, 46):
            ok, _ = mr.admit("transfer", [f"refill-{s}"], seq,
                             f"tx-refill-{s}-{seq}", 22)
            assert ok
    check("sim/refill-sustains-lockout",
          "refilling the 90 freed slots (1,980 atoms) returns the queue to 1,024",
          mr.total() == 1024, f"total {mr.total()}")
    ok, code = mr.admit("transfer", ["honest"], 1, "tx-honest-1", 22)
    check("sim/refill-1025th-refused",
          "after the refill the next admission is refused mempool_full again",
          (not ok) and code == REFUSAL_MEMPOOL_FULL, f"code {code}")
    sim["refill_transfers"] = 90
    sim["refill_cost_atoms"] = 90 * 22
    sim["batch_selected_first_block"] = len(selected)
    sim["drain_blocks"] = blocks

    m2 = MempoolSim()
    m2.set_account("alice", 10_000_000, 0)
    m2.set_account("bob", 10_000_000, 0)
    for seq in range(1, 65):
        m2.admit("transfer", ["alice"], seq, f"tx-alice-{seq}", 22)
    for seq in range(1, 65):
        m2.admit("transfer", ["bob"], seq, f"tx-bob-{seq}", 22)
    selected = m2.create_batch(max_transactions=64, retaining=True)
    check("sim/retaining-batch",
          "retaining batch selects 64 and leaves 64 pending",
          len(selected) == 64 and m2.total() == 128,
          f"selected {len(selected)}, pending {m2.total()}")
    check("sim/retaining-order",
          "retaining batch takes the earliest entries first",
          selected[0]["tx_id"] == "tx-alice-1"
          and selected[-1]["tx_id"] == "tx-alice-64")
    sim["retaining_selected"] = len(selected)
    sim["retaining_pending"] = m2.total()

    # --- replay / malleability negative cases.
    m3 = MempoolSim()
    m3.set_account("alice", 10_000_000, 0)
    ok, _ = m3.admit("transfer", ["alice"], 1, "tx-a1", 22)
    assert ok
    ok, code = m3.admit("transfer", ["alice"], 2, "tx-a1", 22)
    check("sim/replay-exact-dup",
          "exact duplicate tx_id refused",
          (not ok) and code == "already_pending", f"code {code}")
    # Re-signed copy: NEW tx_id (preimage includes the
    # signature), same sender+sequence -> sequence check refuses.
    ok, code = m3.admit("transfer", ["alice"], 1, "tx-a1-resigned", 22)
    check("sim/replay-resigned",
          "re-signed copy passes tx_id check, sequence check refuses",
          (not ok) and code == "already_pending_sequence",
          f"code {code}")
    ok, code = m3.admit("transfer", ["alice"], 0, "tx-a1-oldseq", 22)
    check("sim/replay-old-sequence",
          "replayed old sequence refused (bad_sequence)",
          (not ok) and code == "bad_sequence",
          f"code {code}")
    ok, code = m3.admit("transfer", ["alice"], 2, "tx-a2-wrongchain",
                        22, chain_ok=False)
    check("sim/wrong-chain",
          "wrong chain/genesis/protocol refused",
          (not ok) and code == "chain_domain_mismatch")
    ok, code = m3.admit("transfer", ["alice"], 2, "tx-a2-lowfee", 0)
    check("sim/fee-too-low",
          "fee below the minimum refused",
          (not ok) and code == "fee_too_low")
    m3.set_account("poor", 25, 0)
    ok, code = m3.admit("transfer", ["poor"], 1, "tx-poor-1", 22)
    check("sim/below-reserve",
          "sender below reserve after the fee refused",
          (not ok) and code == "below_reserve", f"code {code}")
    sim["replay_cases"] = 6

    # --- atomic-swap sender block: one pending swap refuses all
    # further admissions from either leg owner.
    m4 = MempoolSim()
    m4.set_account("alice", 10_000_000, 0)
    m4.set_account("bob", 10_000_000, 0)
    ok, _ = m4.admit("atomic_swap", ["alice", "bob"], 1,
                     "tx-swap-1", 44)
    assert ok
    ok, code = m4.admit("transfer", ["alice"], 2, "tx-a2", 22)
    check("sim/swap-blocks-sender",
          "a pending swap blocks the leg owner entirely",
          (not ok) and code == REFUSAL_ATOMIC_SWAP, f"code {code}")
    ok, code = m4.admit("transfer", ["bob"], 2, "tx-b2", 22)
    check("sim/swap-blocks-other-leg",
          "a pending swap blocks the other leg owner too",
          (not ok) and code == REFUSAL_ATOMIC_SWAP)
    sim["swap_block_cases"] = 2

    # --- queue-full recovery: prune + terminal reconciliation.
    m5 = MempoolSim()
    m5.set_account("alice", 10_000_000, 0)
    for seq in range(1, 65):
        m5.admit("transfer", ["alice"], seq, f"tx-alice-{seq}", 22)
    dropped = m5.prune_unexecutable({"tx-alice-3"}, {("alice", 5)})
    check("sim/prune",
          "prune drops the committed + stale-sequence entries",
          dropped == 2 and m5.total() == 62, f"dropped {dropped}")
    ok, code = m5.admit("transfer", ["alice"], 5, "tx-alice-5-new", 22)
    check("sim/prune-admits-next",
          "after pruning the stale sequence, the next sequence admits",
          ok and code == "accepted")
    dropped = m5.reconcile_terminal({"tx-alice-1"})
    check("sim/reconcile",
          "terminal reconciliation removes the committed tx_id",
          dropped == 1 and "tx-alice-1" not in m5.tx_ids)
    check("sim/no-eviction",
          "no eviction event ever fires in any simulation",
          all(len(x.evictions) == 0 for x in (m, m2, m3, m4, m5)),
          "evictions: 0 in all five simulators")
    sim["prune_dropped"] = 2
    sim["reconcile_dropped"] = 1

    # --- rate-limit simulation: 16/peer + 64 total per 60 s,
    # sliding window, attempt-counting (F5 fix: the old sim used
    # a fixed window and counted only successful submits, which
    # does not mirror rpc_cli.rs:2472-2514). Each scenario below
    # uses a FRESH limiter so refused attempts from one scenario
    # do not consume the next scenario's total slots.
    rl_peer = RateLimiterSim()
    peer_ok = 0
    last = ""
    for i in range(20):
        ok, last = rl_peer.submit("peer-A", now=1000)
        peer_ok += ok
    check("sim/rate-per-peer",
          "17th submit from one peer in a window is rate-limited",
          peer_ok == 16 and last == "rpc_mempool_submit_rate_limited",
          f"accepted {peer_ok}, last {last}")
    check("sim/rate-attempt-counting",
          "refused attempts still consume total slots (timestamps pushed before the decision)",
          rl_peer.total_count == 20,
          f"total timestamps after 20 attempts: {rl_peer.total_count}")
    rl_total = RateLimiterSim()
    total_ok = 0
    for i in range(72):
        ok, last = rl_total.submit(f"peer-{i % 8 + 1:02d}", now=1000)
        total_ok += ok
    check("sim/rate-global",
          "65th submit overall in a window is globally rate-limited",
          total_ok == 64
          and rl_total.total_count == 72
          and last == "rpc_mempool_submit_global_rate_limited",
          f"accepted {total_ok} of 72 attempts, last {last}")
    ok, code = rl_total.submit("peer-A", now=1061)  # window slid past
    check("sim/rate-rollover",
          "window rollover resets the counters",
          ok and code == "accepted")
    sim["rate_per_peer_accepted"] = peer_ok
    sim["rate_total_accepted"] = total_ok
    return sim


def _healthz_url(rpc_url: str) -> str:
    """Build the healthz URL by replacing only the trailing path
    segment. A naive .replace("/rpc", "/healthz") also rewrites
    the "//rpc" inside the hostname (https://rpc.testnet...),
    producing the malformed host healthz.testnet.postfiat.org —
    the F6 bug: the rpc-edge healthz probe recorded a connection
    error against that bad hostname while the edge itself answers
    healthz. Both edges end in /l1v2/rpc."""
    suffix = "/l1v2/rpc"
    assert rpc_url.endswith(suffix), f"unexpected edge URL: {rpc_url}"
    return rpc_url[: -len(suffix)] + "/l1v2/healthz"


def probe_live_edge(out_dir: Path) -> dict:
    """Read-only live leg (best-effort; never fails the run).
    Probes the public read edge with the same read-only methods
    as the 2026-12-06 transcript. Records timestamps + HTTP
    statuses + truncated bodies in outputs/live_probe.json. If
    the edge is unreachable, records the error and the pack
    falls back to the 2026-12-06 transcript (SECONDARY).

    Flakiness fix (2026-12-06): the public edge answers healthz
    but transiently drops individual POST probes (the committed
    live_probe.json already records one RemoteDisconnected on
    transfer_fee_quote-empty, and a parent re-run failed the
    mutation baseline on live/mempool-status, then on
    live/submit-gated, on different runs). A probe that fails
    with a TRANSPORT error is therefore retried once (2 s
    pause); if it still errors, the dependent check is SKIPPED
    with the error recorded — never failed. Only a RECEIVED
    response with the wrong status/body FAILS its check, so the
    live_result_flipped mutation (wrong expected gating code)
    is still DETECTED."""
    edge = P.EXPECTED["live_rpc_edge"]
    archive = P.EXPECTED["live_archive_edge"]
    version = P.EXPECTED["live_rpc_version"]
    record: dict = {"edge": edge, "archive_edge": archive,
                    "probed_at_utc": datetime.now(timezone.utc).isoformat(),
                    "probes": [], "edge_reachable": False}
    probes: list[dict] = []

    def _fetch(req, read_bytes: int):
        """One request attempt. Returns (status, body, error):
        status/body when a response was RECEIVED (including HTTP
        errors, which are real responses), error when no response
        arrived at all (transport failure)."""
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return (resp.status,
                        resp.read(read_bytes).decode("utf-8", "replace"),
                        None)
        except urllib.error.HTTPError as e:
            try:
                body = e.read(read_bytes).decode("utf-8", "replace")
            except Exception:
                body = None
            return e.code, body, None
        except Exception as e:  # noqa: BLE001 - best-effort probe
            return None, None, f"{type(e).__name__}: {e}"

    def get(url: str, label: str) -> dict:
        entry: dict = {"label": label, "url": url,
                       "method": "GET", "status": None,
                       "body": None, "error": None, "attempts": 0}
        for attempt in (1, 2):
            entry["attempts"] = attempt
            status, body, error = _fetch(
                urllib.request.Request(url, method="GET"), 400)
            if error is None:
                entry["status"] = status
                entry["body"] = body
                entry["error"] = None
                break
            entry["status"] = None
            entry["body"] = None
            entry["error"] = error
            if attempt == 1:
                time.sleep(2)
        probes.append(entry)
        return entry

    def post(url: str, label: str, payload: dict) -> dict:
        entry: dict = {"label": label, "url": url, "method": "POST",
                       "params": payload, "status": None,
                       "body": None, "error": None, "attempts": 0}
        body = json.dumps({"version": version, "id": label,
                           "method": payload.pop("method"),
                           "params": payload}).encode()
        for attempt in (1, 2):
            entry["attempts"] = attempt
            status, resp_body, error = _fetch(
                urllib.request.Request(
                    url, data=body,
                    headers={"Content-Type": "application/json"},
                    method="POST"),
                600)
            if error is None:
                entry["status"] = status
                entry["body"] = resp_body
                entry["error"] = None
                break
            entry["status"] = None
            entry["body"] = None
            entry["error"] = error
            if attempt == 1:
                time.sleep(2)
        probes.append(entry)
        return entry

    h1 = get(_healthz_url(edge), "healthz-rpc")
    h2 = get(_healthz_url(archive), "healthz-archive")
    record["edge_reachable"] = (h1.get("status") == 200
                                or h2.get("status") == 200)
    if record["edge_reachable"]:
        post(edge, "mempool_status",
             {"method": "mempool_status"})
        post(edge, "transfer_fee_quote-empty",
             {"method": "transfer_fee_quote"})
        # The address is the PFTL-testnet wallet from the
        # 2026-12-06 probe transcript (a public wallet address,
        # already published in that transcript); it does not exist
        # on the l1v2 ledger, so the quote path reaches the ledger
        # lookup and reports sender-not-found. Read-only quote.
        post(edge, "transfer_fee_quote-shape",
             {"method": "transfer_fee_quote",
              "from": "rHFd9HgQXaegmSj5oudYEtxspC23xKuJ5z",
              "to": "rHFd9HgQXaegmSj5oudYEtxspC23xKuJ5z",
              "amount": 1000000})
        # Gating probe only: EMPTY params, no transaction, no
        # signature, nothing submittable. Expect 403.
        post(edge, "mempool_submit_signed_transfer-empty",
             {"method": "mempool_submit_signed_transfer"})
    record["probes"] = probes
    (out_dir / "live_probe.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n")
    mempool_empty = any(
        p["label"] == "mempool_status" and p.get("status") == 200
        and '"pending":[]' in (p.get("body") or "")
        for p in probes)
    submit_gated = any(
        p["label"] == "mempool_submit_signed_transfer-empty"
        and p.get("status") == 403
        and "method_not_served_by_profile" in (p.get("body") or "")
        for p in probes)
    mempool_skipped = False
    submit_skipped = False
    check("live/edge-reachable",
          "public read edge answers healthz (or recorded as down)",
          True,
          "reachable" if record["edge_reachable"] else "DOWN — falling back to the 2026-12-06 transcript")
    if record["edge_reachable"]:
        # The POST probes only run when the edge answered healthz,
        # so their entries exist here; a missing entry is treated
        # like a transport error (skip, never crash).
        mempool_entry = next((p for p in probes
                              if p["label"] == "mempool_status"), None)
        submit_entry = next(
            (p for p in probes
             if p["label"] == "mempool_submit_signed_transfer-empty"),
            None)
        # SKIP ONLY on a transport error (no response received
        # after the retry). A received response with the wrong
        # status/body FAILS — that is what keeps the
        # live_result_flipped mutation DETECTED.
        if mempool_entry is None \
                or mempool_entry.get("error") is not None:
            mempool_skipped = True
            skip("live/mempool-status",
                 "mempool_status probe transport error after retry; "
                 "live leg is SECONDARY for this check "
                 "(2026-12-06 transcript)",
                 (mempool_entry or {}).get("error")
                 or "probe not recorded")
        else:
            check("live/mempool-status",
                  "mempool_status answered (pending list recorded)",
                  mempool_entry.get("status") == 200,
                  f"mempool empty at probe time: {mempool_empty}")
        if submit_entry is None \
                or submit_entry.get("error") is not None:
            submit_skipped = True
            skip("live/submit-gated",
                 "submit-gating probe transport error after retry; "
                 "live leg is SECONDARY for this check "
                 "(2026-12-06 transcript)",
                 (submit_entry or {}).get("error")
                 or "probe not recorded")
        else:
            check("live/submit-gated",
                  "submit method gated with 403 "
                  "method_not_served_by_profile",
                  submit_gated)
    else:
        skip("live/mempool-status",
             "edge down at build time; live leg is SECONDARY (2026-12-06 transcript)")
        skip("live/submit-gated",
             "edge down at build time; live leg is SECONDARY (2026-12-06 transcript)")
        mempool_skipped = True
        submit_skipped = True
    return {"edge_reachable": record["edge_reachable"],
            "mempool_empty_at_probe": mempool_empty,
            "submit_gated_403": submit_gated,
            "mempool_status_skipped": mempool_skipped,
            "submit_gated_skipped": submit_skipped,
            "probe_count": len(probes)}
    # NOTE: the probe timestamp lives only in live_probe.json
    # (a run transcript, snapshot-hashed, never byte-compared);
    # results.json stays deterministic across runs.


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-dir", default=None)
    ap.add_argument("--out-dir", default="outputs")
    args = ap.parse_args()
    pack = Path(__file__).resolve().parent.parent
    if args.source_dir:
        source = Path(args.source_dir)
    elif (pack / ".source" / "postfiatl1v2").is_dir():
        source = pack / ".source" / "postfiatl1v2"
    else:
        source = Path("/tmp/pftl1v2-txq")
    env_dir = os.environ.get("TXQ_SOURCE_DIR")
    if env_dir and Path(env_dir).is_dir():
        source = Path(env_dir)

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("=== pftl transaction-admission and queue DoS audit ===")
    print("pack: . (relative path; absolute paths are never printed)")
    print(f"python: {sys.version.split()[0]}")
    print("")

    results: dict = {}
    results["pin"] = run_pin_checks(source)
    print("")
    results["caps"] = run_caps_checks(source)
    print("")
    results["refusal"] = run_refusal_checks(source)
    print("")
    results["counting"] = run_counting_checks(source)
    print("")
    results["admission_path"] = run_admission_path_checks(source)
    print("")
    results["fee"] = run_fee_checks(source)
    print("")
    results["absence"] = run_absence_checks(source)
    print("")
    results["batch"] = run_batch_checks(source)
    print("")
    results["signature"] = run_signature_checks(source)
    print("")
    results["rejected_fee"] = run_rejected_fee_checks(source)
    print("")
    results["retention"] = run_retention_checks(source)
    print("")
    results["rate"] = run_rate_checks(source)
    print("")
    results["fee_replay"] = run_fee_replay_inventory(source)
    print("")
    results["state_limits"] = run_state_limits_checks(source)
    print("")
    results["atomic_swap"] = run_atomic_swap_checks(source)
    print("")
    results["fairness"] = run_fairness_checks(source)
    print("")
    results["simulation"] = run_simulation_checks()
    print("")
    results["live"] = probe_live_edge(out_dir)

    passed = sum(1 for c in CHECKS if c["passed"] is True)
    failed = [c["id"] for c in CHECKS if c["passed"] is False]
    skipped = [c["id"] for c in CHECKS if c["passed"] is None]
    results["checks"] = {"passed": passed, "failed": len(failed),
                         "skipped": len(skipped), "total": len(CHECKS)}
    results["checks"]["failed_ids"] = failed
    results["checks"]["skipped_ids"] = skipped
    # R1 decision from the simulation output (not pre-committed):
    # the burst simulation proves a low-cost fill deterministically
    # locks honest senders out (1,025th refused at any fee), with
    # no eviction and no fee priority to recover. F1 fix: the
    # ORIGINAL basis overstated a sustained multi-block lockout —
    # drainage is progressive (~90 slots freed per block, full
    # drain ~12 blocks, admissions resuming as slots free). The
    # severity is re-decided from the CORRECTED evidence and stays
    # HIGH: the fill-moment lockout is deterministic and
    # fee-independent, the fill costs 22,528 atoms (0.022528 PFT),
    # and the lockout is cheaply SUSTAINABLE — the refill
    # simulation proves the ~90 freed slots refill for 1,980
    # atoms per block and the next admission is refused again, so
    # an attacker who keeps submitting holds the queue full
    # indefinitely at trivial cost. The harm (honest senders
    # locked out) is unchanged; only the mechanism description
    # was wrong. Candidate A.
    results["r1"] = {
        "rank": "R1",
        "severity": "HIGH",
        "title": ("No fee-based queue priority + hard refuse at "
                  "1,024: a low-cost burst deterministically locks "
                  "honest senders out"),
        "basis": ("burst simulation: 16 senders x 64 at the minimum "
                  "fee fill the queue for 22,528 atoms (0.022528 "
                  "PFT); the 1,025th admission is refused "
                  "mempool_full at 100x the minimum fee; no eviction "
                  "exists; the only burst throttle is the "
                  "operator-configurable 16/peer-IP + 64 total per "
                  "60 s sliding-window RPC submit limit; and the "
                  "1 MiB batch byte cap binds first (~90 transfers "
                  "per block, range 90-91 derived from the tree's "
                  "~1.21 MiB comment), so a full queue drains "
                  "progressively over ~12 blocks, freeing ~90 slots "
                  "per block — but the freed slots refill for 1,980 "
                  "atoms per block and the next admission is refused "
                  "again, so the lockout is cheaply sustainable."),
        "justification_citation": (
            "crates/node/src/lifecycle_queries.rs:12-13, "
            "crates/node/src/mempool_proposals.rs:2422, "
            "crates/execution/src/fees_offer_planning.rs:9-39"),
    }
    provenance = {
        "pack": "PFTL transaction-admission and queue DoS evidence pack",
        "harness": ("audit/run_audit.py (stdlib only; reads the "
                    "checkout as text, never runs git)"),
        "pin": results["pin"],
        "counts": {
            "max_mempool_pending": P.EXPECTED["max_mempool_pending"],
            "max_mempool_pending_per_sender":
                P.EXPECTED["max_mempool_pending_per_sender"],
            "typical_fee_atoms":
                results["fee"]["typical_fee_atoms"],
            "fill_cost_atoms": results["fee"]["fill_cost_atoms"],
            "fill_cost_pft": results["fee"]["fill_cost_pft"],
            "fee_replay_tests": results["fee_replay"]["tests"],
            "rate_per_peer": P.EXPECTED["rate_per_peer"],
            "rate_total": P.EXPECTED["rate_total"],
        },
        "absence": results["absence"],
        "simulation": results["simulation"],
        "live": results["live"],
        "r1": results["r1"],
        "checks": results["checks"],
        "source_files_read": len(P.SOURCE_FILES),
    }
    (out_dir / "provenance.json").write_text(
        json.dumps(provenance, indent=2, sort_keys=True) + "\n")
    (out_dir / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n")

    inv = []
    inv.append("PFTL transaction-admission and queue DoS inventory")
    inv.append(f"pinned source: postfiatorg/postfiatl1v2 @ {PIN_SHORT}")
    inv.append(f"pin subject: {PIN_SUBJECT}")
    inv.append("")
    inv.append("Admission caps: 1,024 pending total, 64 per sender "
               "(lifecycle_queries.rs:12-13)")
    inv.append("Refusals in order: mempool_full, "
               "mempool_sender_in_pending_atomic_swap, "
               "mempool_sender_pending_limit (:2422/:2432/:2440)")
    inv.append("Per-sender count spans all eight families "
               "(mempool_proposals.rs:1250-1306)")
    inv.append("JSON size cap: 128 KiB at all eight submit sites")
    inv.append(f"Fee: max(1, ceil(weight/512)) atoms + 10 on account "
               f"creation; typical transfer "
               f"{results['fee']['typical_fee_atoms']} atoms "
               f"({results['fee']['new_account_fee_atoms']} to a new "
               f"account)")
    inv.append(f"Queue fill cost: "
               f"{results['fee']['fill_cost_atoms']:,} atoms "
               f"({results['fee']['fill_cost_pft']} PFT) at minimum fees")
    inv.append("Fee escalation mechanisms in the tree: "
               f"{results['absence']['fee_escalation_hits']}")
    inv.append("Eviction in the mempool files: "
               f"{results['absence']['evict_hits']}")
    inv.append("mempool_full hits in the tree: "
               f"{results['absence']['mempool_full_hits']}; "
               f"queue_full hits: {results['absence']['queue_full_hits']} "
               f"(private-action queue, not the tx mempool)")
    inv.append("Batch caps: 1 MiB payload, 1,024 transactions "
               "(mempool_dag/src/lib.rs:10-11); the byte cap binds "
               "first (~90 transfers per block, range 90-91: 110 real "
               "signed transfers are ~1.21 MiB compact JSON), so a "
               "full 1,024 queue takes ~12 blocks to drain, freeing "
               "~90 slots per block; the freed slots refill for "
               "1,980 atoms per block")
    inv.append("tx_id preimage includes the signature "
               "(tx_hashing.rs:1-12); malleability checks in the tree: "
               f"{results['absence']['malleability_hits']} (a test name)")
    inv.append(f"fee_replay_execution_tests.rs: "
               f"{results['fee_replay']['tests']} tests, "
               f"exactly one named replay")
    inv.append("RPC submit throttle: 16/peer-IP + 64 total per 60 s "
               "sliding window, global checked first, attempt-counting "
               "(operator-overridable)")
    inv.append("Rejected-fee claim: code exists; activation height "
               "set on the devnet: UNVERIFIED")
    inv.append("Retention (#434): retaining batch, is_tx_committed, "
               "prune, reconcile, leader carryover refresh; prune "
               "runs on every height change and at finalization")
    inv.append("Open questions resolved: (1) a victim cannot be "
               "placed in a swap leg without its signature; "
               "(2) enforce_mempool_state_limits covers all eight "
               "families; (3) no per-sender reservation or fair-share "
               "in batch creation")
    inv.append(f"Live edge reachable at build time: "
               f"{results['live']['edge_reachable']}; mempool empty: "
               f"{results['live']['mempool_empty_at_probe']}; submit "
               f"gated 403: {results['live']['submit_gated_403']}")
    inv.append("")
    inv.append(f"checks passed: {passed}/{len(CHECKS)} "
               f"({len(failed)} failed, {len(skipped)} skipped)")
    (out_dir / "inventory.txt").write_text("\n".join(inv) + "\n")

    print("")
    if failed:
        print(f"RESULT: FAIL — {len(failed)} check(s) failed: "
              + ", ".join(failed))
        return 1
    print(f"RESULT: all {len(CHECKS)} checks PASSED "
          f"({len(skipped)} skipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
