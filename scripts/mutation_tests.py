#!/usr/bin/env python3
"""Mutation tests: deliberately broken source must FAIL the checks.

Each test mutates ONE file in a fixture copy of the pinned source
(only the files the harness reads) or ONE file in a copy of
audit/ (for harness-table mutations), then runs the harness in a
FRESH process against the mutated fixture and asserts the harness
exits non-zero with the expected check in its FAILED list — except
mutation 5 (removing a check), which is detected by the check
disappearing from the harness output and the check count dropping.
A mutation the checks do not catch means the fail-closed wiring is
broken, and this script exits non-zero.

Why a fixture copy: the harness reads the source read-only, so a
mutation must land in a copy. The fixture lives in a temp
directory (tempfile.mkdtemp under $TXQ_TMPDIR / $TMPDIR / /tmp,
deleted afterwards) and is never inside the pack. The harness is
run as a subprocess (fresh interpreter, no shared in-memory
state), so a check cannot agree with itself.

Fixture design (small by design): the harness's greps only read
files with the extension .rs (plus docs/integrate/*.md), so the
fixture copies exactly those files out of the scope trees
(crates/node, crates/execution, crates/mempool_dag,
crates/crypto_provider, crates/types, docs/integrate) plus the
SOURCE_FILES read directly. That preserves every grep result
exactly (the whole-tree greps — fee escalation, mempool_full,
queue_full — all resolve inside these trees) while skipping
binaries and blobs. There is no .git in the fixture, so pin/head
is SKIPPED there by design; the baseline asserts exactly that
(exit 0, no FAILs, pin/head skipped, allowing any subset of the
two live-leg SKIPs if the public edge is down or a probe fails
with a transport error after retry at run time).

Mutations (each targets one check in audit/run_audit.py):
  1. claim_citation_corrupted (fixture) -- the
     MAX_MEMPOOL_PENDING_TRANSACTIONS const name is renamed in
     lifecycle_queries.rs. Must trip caps/total-1024.
  2. cap_1024_changed (fixture) -- the 1024 total cap becomes
     2048. Must trip caps/total-1024.
  3. cap_64_changed (fixture) -- the 64 per-sender cap becomes
     32. Must trip caps/per-sender-64.
  4. fee_quantum_flipped (fixture) -- TRANSFER_FEE_BYTE_QUANTUM
     512 -> 1024 in entrypoints.rs. Must trip fee/const-138.
  5. eviction_check_removed (audit copy) -- the absent/eviction
     check is deleted from run_audit.py. Detected by the check
     disappearing from the harness output and the total check
     count dropping (the narrative pins the count).
  6. live_result_flipped (audit copy) -- the live probe's
     submit-gating expectation is flipped to a wrong error code.
     Must trip live/submit-gated.
  7. preimage_altered (fixture) -- the tx_id preimage's
     "signature=" marker becomes "sig=" in tx_hashing.rs. Must
     trip sig/preimage-includes-signature.
  8. static_source_check_removed (fixture) -- the fee-after-
     pending comment is deleted from submit_transfer_to_mempool.
     Must trip admit/fee-after-pending-comment.

Usage: python3 scripts/mutation_tests.py   (run from the pack directory)
Writes nothing into the pack; every run is in a temp directory.
Exit 0 iff every mutation is detected; exit 1 otherwise.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PACK / "audit"))
import parameters as P  # noqa: E402

PIN = P.PIN
HARNESS = PACK / "audit" / "run_audit.py"

# Extensions the harness's greps read (audit/run_audit.py
# grep_tree / read_lines). Files with any other extension are
# never read, so they are not copied into the fixture.
GREP_EXTENSIONS = (".rs", ".md")

# Scope trees the harness greps or reads directly (audit/parameters.py
# SOURCE_FILES, unioned). The whole-tree absence greps
# (fee escalation, mempool_full, queue_full) resolve inside
# these trees, so the fixture preserves their counts exactly.
FIXTURE_TREES = ("crates/node", "crates/execution",
                 "crates/mempool_dag", "crates/crypto_provider",
                 "crates/types", "docs/integrate")


def resolve_source() -> Path:
    """Same resolution as scripts/run_all.sh (no cloning here)."""
    env = os.environ.get("TXQ_SOURCE_DIR")
    if env and Path(env).is_dir():
        return Path(env)
    if (PACK / ".source" / "postfiatl1v2").is_dir():
        return PACK / ".source" / "postfiatl1v2"
    if Path("/tmp/pftl1v2-txq").is_dir():
        return Path("/tmp/pftl1v2-txq")
    raise SystemExit(
        "mutation_tests.py: no pinned postfiatl1v2 checkout found; "
        "set TXQ_SOURCE_DIR or place a checkout at "
        ".source/postfiatl1v2 or /tmp/pftl1v2-txq (see scripts/run_all.sh)")


def build_fixture(source: Path) -> Path:
    """Extension-filtered copy of the scope trees + SOURCE_FILES.
    Preserves every grep result exactly; no .git (pin/head is
    SKIPPED on the fixture by design)."""
    tmp = Path(tempfile.mkdtemp(prefix="txq-mut-fixture-"))
    for tree in FIXTURE_TREES:
        src_dir = source / tree
        if not src_dir.is_dir():
            continue
        for path in sorted(src_dir.rglob("*")):
            if path.is_file() and path.suffix in GREP_EXTENSIONS:
                rel = path.relative_to(source)
                dst = tmp / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, dst)
    # SOURCE_FILES are read directly (read_lines), not via the
    # greps — copy every one explicitly, whatever its extension.
    for rel in P.SOURCE_FILES:
        src_file = source / rel
        dst_file = tmp / rel
        if src_file.is_file() and not dst_file.is_file():
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_file, dst_file)
    missing = [rel for rel in P.SOURCE_FILES
               if not (tmp / rel).is_file()]
    assert not missing, f"fixture missing source files: {missing}"
    return tmp


def run_harness_fresh(source_dir: Path,
                      audit_dir: Path | None = None) -> tuple[int, str]:
    """Run the harness in a fresh interpreter. audit_dir, when
    given, is a copy of audit/ to run instead of the pack's own
    (used by the harness-table mutation tests). Returns (exit code,
    combined output)."""
    harness = (audit_dir / "run_audit.py") if audit_dir else HARNESS
    out_dir = Path(tempfile.mkdtemp(prefix="txq-mut-out-"))
    try:
        env = {"PATH": "/usr/bin:/bin",
               "PYTHONDONTWRITEBYTECODE": "1",
               "PYTHONHASHSEED": "0",
               # Pass TMPDIR through: /tmp on this machine is a
               # nearly-full 512 MB tmpfs; the caller sets TMPDIR
               # to a scratch dir with room when needed.
               "TMPDIR": os.environ.get("TMPDIR", "/tmp")}
        # The live leg needs the runtime egress proxy (this VM has
        # no direct egress). Pass the proxy variables through by
        # NAME only; their values are never printed or recorded.
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy",
                    "https_proxy", "ALL_PROXY", "all_proxy",
                    "NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY"):
            if var in os.environ:
                env[var] = os.environ[var]
        proc = subprocess.run(
            [sys.executable, str(harness),
             "--source-dir", str(source_dir),
             "--out-dir", str(out_dir)],
            capture_output=True, text=True, env=env)
        return proc.returncode, proc.stdout + proc.stderr
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def run_baseline(fixture: Path) -> bool:
    """The unmutated fixture must pass the harness (pin/head is
    skipped there — no .git — and nothing else may fail). Any
    subset of the two live-leg checks may also be skipped if the
    public edge is down or a probe fails with a transport error
    after retry at run time; that is recorded, not a fixture
    failure. A baseline failure means the fixture is
    incomplete, not that a mutation was detected."""
    code, out = run_harness_fresh(fixture)
    failed = re.findall(r"CHECK (\S+) FAIL", out)
    skipped = re.findall(r"CHECK (\S+) SKIP", out)
    # pin/head is skipped there — no .git — and any subset of the
    # two live-leg checks may also be skipped if the public edge
    # is down or a probe fails with a transport error after
    # retry at run time; a partial skip (one live check only) is
    # possible now, so the allowed set is checked, not an exact
    # list. That is recorded, not a fixture failure.
    allowed_skips = {"pin/head", "live/mempool-status",
                     "live/submit-gated"}
    ok = (code == 0 and not failed
          and "pin/head" in skipped
          and set(skipped) <= allowed_skips)
    print(f"  baseline (unmutated fixture): harness exit {code}; "
          f"failed: {failed if failed else '(none)'}; "
          f"skipped: {skipped}")
    return ok


def _test(fixture: Path, name: str, marker: str, mutate) -> bool:
    """Apply `mutate` to the fixture, run the harness fresh, restore;
    return True iff the mutation was detected with the expected
    marker."""
    saved = mutate(fixture)
    try:
        code, out = run_harness_fresh(fixture)
    finally:
        saved()
    failed = re.findall(r"CHECK (\S+) FAIL", out)
    detected = (code != 0) and (marker in failed)
    print(f"  {'DETECTED' if detected else 'NOT DETECTED'} {name}: "
          f"harness exit {code}; failed checks: "
          f"{failed if failed else '(none)'} "
          f"(expected marker: {marker})")
    return detected


def _test_audit_copy(name: str, marker: str, mutate) -> bool:
    """Like _test, but the mutation lands in a COPY of audit/ and
    the harness is run from that copy against the REAL (unmutated)
    source. Proves the check compares the harness tables against
    the source/fixture instead of agreeing with itself."""
    tmp = Path(tempfile.mkdtemp(prefix="txq-mut-audit-"))
    try:
        shutil.copytree(PACK / "audit", tmp / "audit",
                        ignore=shutil.ignore_patterns("__pycache__"))
        mutate(tmp / "audit")
        code, out = run_harness_fresh(resolve_source(),
                                      audit_dir=tmp / "audit")
        failed = re.findall(r"CHECK (\S+) FAIL", out)
        detected = (code != 0) and (marker in failed)
        print(f"  {'DETECTED' if detected else 'NOT DETECTED'} "
              f"{name}: harness exit {code}; failed checks: "
              f"{failed if failed else '(none)'} "
              f"(expected marker: {marker})")
        if not detected:
            print("  fresh-process output (tail):")
            print("\n".join(out.strip().splitlines()[-8:]))
        return detected
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _test_audit_copy_removal(name: str, removed_check: str) -> bool:
    """Removal detection: the mutation deletes a check from a COPY
    of audit/; it is DETECTED iff the harness output no longer
    contains that CHECK line at all and the total check count
    drops (the narrative pins the count, so a removed check
    cannot silently pass)."""
    tmp = Path(tempfile.mkdtemp(prefix="txq-mut-audit-"))
    try:
        shutil.copytree(PACK / "audit", tmp / "audit",
                        ignore=shutil.ignore_patterns("__pycache__"))
        path = tmp / "audit" / "run_audit.py"
        text = path.read_text()
        start = text.index(f'check("{removed_check}",')
        # The check call ends at the next "\n    check(" or "\n    "
        # at the same indent followed by a non-continuation line;
        # cut from `start` to the end of the call's closing paren.
        depth = 0
        i = text.index("(", start)
        j = i
        while True:
            ch = text[j]
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        removed = text[start:j + 1]
        assert removed_check in removed
        path.write_text(text[:start] + text[j + 1:])
        code, out = run_harness_fresh(resolve_source(),
                                      audit_dir=tmp / "audit")
        present = f"CHECK {removed_check} " in out
        m = re.search(r"RESULT: all (\d+) checks PASSED", out)
        total = int(m.group(1)) if m else -1
        detected = (not present) and total == 183
        print(f"  {'DETECTED' if detected else 'NOT DETECTED'} "
              f"{name}: check present in output: {present}; "
              f"total checks now {total} (was 184)")
        return detected
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _replace_once(path: Path, old: str, new: str):
    text = path.read_text()
    assert old in text, f"mutation anchor not found in {path}: {old!r}"
    assert text.count(old) == 1, (
        f"mutation anchor not unique in {path}: {old!r} "
        f"({text.count(old)} occurrences)")
    path.write_text(text.replace(old, new, 1))

    def restore():
        path.write_text(text)
    return restore


def _claim_citation_corrupted(fixture: Path):
    return _replace_once(
        fixture / "crates/node/src/lifecycle_queries.rs",
        "pub const MAX_MEMPOOL_PENDING_TRANSACTIONS: usize = 1024;",
        "pub const MAX_MEMPOOL_PENDING_TRANSACTIONS_X: usize = 1024;")


def _cap_1024_changed(fixture: Path):
    return _replace_once(
        fixture / "crates/node/src/lifecycle_queries.rs",
        "pub const MAX_MEMPOOL_PENDING_TRANSACTIONS: usize = 1024;",
        "pub const MAX_MEMPOOL_PENDING_TRANSACTIONS: usize = 2048;")


def _cap_64_changed(fixture: Path):
    return _replace_once(
        fixture / "crates/node/src/lifecycle_queries.rs",
        "pub const MAX_MEMPOOL_PENDING_PER_SENDER: usize = 64;",
        "pub const MAX_MEMPOOL_PENDING_PER_SENDER: usize = 32;")


def _fee_quantum_flipped(fixture: Path):
    return _replace_once(
        fixture / "crates/execution/src/entrypoints.rs",
        "pub const TRANSFER_FEE_BYTE_QUANTUM: usize = 512;",
        "pub const TRANSFER_FEE_BYTE_QUANTUM: usize = 1024;")


def _preimage_altered(fixture: Path):
    return _replace_once(
        fixture / "crates/execution/src/tx_hashing.rs",
        'bytes.extend_from_slice(b"\\nsignature=");',
        'bytes.extend_from_slice(b"\\nsig=");')


def _static_source_check_removed(fixture: Path):
    # Two lines replace two lines: the mutation must not shift
    # any later line number, or every line-anchored check trips
    # with it. The replacement text contains neither "fee" nor
    # "pending", so only admit/fee-after-pending-comment trips.
    return _replace_once(
        fixture / "crates/node/src/mempool_proposals.rs",
        "    // Declare the fee of the ledger this transfer executes on, as\n"
        "    // `transfer_fee_quote` quotes it: after the pending plain transfers.\n",
        "    // (comment removed by mutation test)\n"
        "    // (second line keeps the line numbers stable)\n")


def _live_result_flipped(audit_dir: Path):
    path = audit_dir / "run_audit.py"
    text = path.read_text()
    old = ('and "method_not_served_by_profile" in (p.get("body") or "")')
    assert text.count(old) == 1, "live gating anchor not unique"
    path.write_text(text.replace(
        old,
        'and "method_not_served_by_profilX" in (p.get("body") or "")',
        1))


def main() -> int:
    print("=== mutation tests (broken source must FAIL) ===")
    source = resolve_source()
    fixture = build_fixture(source)
    try:
        if not run_baseline(fixture):
            print("RESULT: FAIL — baseline failed; the fixture is "
                  "incomplete, so no mutation result is meaningful")
            return 1
        results = []
        # Fixture (source) mutations.
        for name, marker, mutate in [
            ("claim_citation_corrupted (cap const renamed)",
             "caps/total-1024", _claim_citation_corrupted),
            ("cap_1024_changed (1024 -> 2048)",
             "caps/total-1024", _cap_1024_changed),
            ("cap_64_changed (64 -> 32)",
             "caps/per-sender-64", _cap_64_changed),
            ("fee_quantum_flipped (512 -> 1024)",
             "fee/const-138", _fee_quantum_flipped),
            ("preimage_altered (tx_id preimage drops signature)",
             "sig/preimage-includes-signature", _preimage_altered),
            ("static_source_check_removed (fee comment deleted)",
             "admit/fee-after-pending-comment",
             _static_source_check_removed),
        ]:
            results.append(_test(fixture, name, marker, mutate))
    finally:
        shutil.rmtree(fixture, ignore_errors=True)
    # Harness-table mutations (audit copy, real source).
    results.append(_test_audit_copy(
        "live_result_flipped (live leg expects a wrong gating code)",
        "live/submit-gated", _live_result_flipped))
    results.append(_test_audit_copy_removal(
        "eviction_check_removed (absent/eviction check deleted)",
        "absent/eviction"))
    print("")
    if all(results):
        print(f"RESULT: all {len(results)} mutations DETECTED")
        return 0
    print(f"RESULT: FAIL — {results.count(False)} of {len(results)} "
          "mutations NOT detected")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
