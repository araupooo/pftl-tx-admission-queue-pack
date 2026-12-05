#!/bin/bash
# Run the full PFTL transaction-admission and queue DoS pipeline end to end:
#   audit self-tests -> transaction-admission and queue DoS harness (unedited log ->
#   outputs/audit.log) -> regenerate the deterministic manifests
#   -> verify them (snapshot skipped mid-run) -> mutation tests
#   -> re-sync the narrative to the fresh outputs -> regenerate
#   ALL manifests (including the snapshot manifest, now that the
#   transcripts are closed) -> verify all three manifests ->
#   claim pointers + narrative vs this run's outputs.
# Usage: bash scripts/run_all.sh   (run from the pack directory)
# Exit code is non-zero if any step fails. The harness itself exits
# non-zero on any check failure (fail closed: a passing exit means
# the invariants passed, not merely that the runner ran), and this
# script fails fast on that exit code instead of announcing success.
#
# The whole run is also written to outputs/run_all_console.txt
# (snapshot-hashed only, once closed — see below) and printed to the
# terminal. The transcript is produced by piping main() through tee
# (not by exec + process substitution, which can hang the shell at exit
# waiting for the tee process).
#
# Determinism note: results.json, inventory.txt, provenance.json,
# selftest.log and audit.log are deterministic (no timestamps, no
# randomness, no absolute paths; PYTHONHASHSEED=0 below and sorted
# JSON keys), so the manifests verify both before and after a run.
# The reports and index.html carry only deterministic numbers too,
# but they are sync-managed files (scripts/sync_narrative.py
# rewrites their number-dependent sentences on every run), so they
# are pinned by the snapshot manifest, not by the deterministic
# root manifest (see scripts/make_manifests.sh).
#
# Source resolution (the harness reads the pinned checkout, never
# modified, never vendored into the pack):
#   TXQ_SOURCE_DIR env var, else .source/postfiatl1v2 (a scratch
#   checkout inside the pack, gitignored), else /tmp/pftl1v2-txq.
#   If none exists the script FAILS with the exact commands to
#   obtain the checkout — it never clones by itself. (A fresh
#   checkout is a git operation on repo content; the operator or
#   CI performs it, this script does not.)
#
# After the harness, scripts/sync_narrative.py re-syncs the
# reports' number-dependent sentences to the fresh run's outputs
# (it is wired into this script as step 6, AFTER tee has closed
# run_all_console.txt, so the mutation RESULT line is complete),
# then the manifests are regenerated and the narrative check
# (scripts/check_narrative.py) runs against the fresh run's
# reports. The narrative check therefore validates EVERY run, not
# just the committed snapshot: a fresh run whose reports went
# stale fails here instead of shipping. reports/*.md, README.md
# and index.html carry harness counts, so they are sync-managed
# files pinned by the SNAPSHOT manifest, not by the deterministic
# root manifest (see scripts/make_manifests.sh).
#
# Snapshot ordering (why there are two manifest generations): the
# snapshot manifest hashes run_all_console.txt, which tee is still
# writing while main() runs — hashing it mid-run would record a
# half-written file. So main() generates the deterministic manifests
# with SNAPSHOT_TRANSCRIPTS=0 and verifies with --skip-snapshot; the
# final step below, AFTER tee has closed, regenerates all manifests
# with SNAPSHOT_TRANSCRIPTS=1 and verifies all three.
set -euo pipefail

# Never write interpreter bytecode into the repo; fix hash seed so
# output does not depend on interpreter hash randomisation.
export PYTHONDONTWRITEBYTECODE=1
export PYTHONHASHSEED=0

PACK="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PACK"

PIN="bdf79d75df66c4943afe5bf71d52dcb8e1557914"

resolve_source() {
    if [ -n "${TXQ_SOURCE_DIR:-}" ] && [ -d "$TXQ_SOURCE_DIR" ]; then
        echo "$TXQ_SOURCE_DIR"
        return 0
    fi
    if [ -d "$PACK/.source/postfiatl1v2" ]; then
        echo "$PACK/.source/postfiatl1v2"
        return 0
    fi
    if [ -d /tmp/pftl1v2-txq ]; then
        echo "/tmp/pftl1v2-txq"
        return 0
    fi
    echo "FAILED: no pinned postfiatl1v2 checkout found." >&2
    echo "Obtain one first (the operator or CI performs the clone;" >&2
    echo "this script never clones by itself):" >&2
    echo "  git clone --filter=blob:none https://github.com/postfiatorg/postfiatl1v2.git .source/postfiatl1v2" >&2
    echo "  git -C .source/postfiatl1v2 checkout $PIN" >&2
    echo "or set TXQ_SOURCE_DIR to an existing checkout at the pin." >&2
    return 1
}

main() {
    echo "=== pftl transaction-admission and queue DoS pack ==="
    echo "pack: . (relative path; absolute paths are never printed)"
    echo "python: $(python3 --version)"
    echo ""

    SOURCE_DIR="$(resolve_source)" || return 1
    echo "pinned source: postfiatorg/postfiatl1v2 @ bdf79d75"
    echo "source dir: (resolved; absolute paths are never printed)"
    echo ""

    echo "--- 1. self-tests (unedited log -> outputs/selftest.log) ---"
    set +e
    PYTHONHASHSEED=0 python3 audit/selftest.py > outputs/selftest.log 2>&1
    SELF_EXIT=$?
    set -e
    echo "self-test exit code: $SELF_EXIT"
    cat outputs/selftest.log
    if [ "$SELF_EXIT" -ne 0 ]; then
        echo "self-tests FAILED (exit $SELF_EXIT); failing fast --"
        echo "no harness run, no manifests regenerated, no success announced"
        return 1
    fi
    echo ""

    echo "--- 2. run the transaction-admission and queue DoS harness (unedited log -> outputs/audit.log) ---"
    # Fail fast on the harness's exit code: it exits non-zero on any
    # check failure. Capture it explicitly (set -e would otherwise
    # abort before the log is printed).
    set +e
    PYTHONHASHSEED=0 python3 audit/run_audit.py \
        --source-dir "$SOURCE_DIR" --out-dir outputs \
        > outputs/audit.log 2>&1
    HARNESS_EXIT=$?
    set -e
    echo "harness exit code: $HARNESS_EXIT"
    cat outputs/audit.log
    if [ "$HARNESS_EXIT" -ne 0 ]; then
        echo "harness FAILED (exit $HARNESS_EXIT); failing fast --"
        echo "no manifests regenerated, no success announced"
        return 1
    fi
    echo ""

    echo "--- 3. regenerate deterministic manifests (snapshot transcripts pending) ---"
    SNAPSHOT_TRANSCRIPTS=0 bash "$PACK/scripts/make_manifests.sh"
    echo ""

    echo "--- 4. verify digests (root + per-outputs; snapshot skipped mid-run) ---"
    bash "$PACK/scripts/verify_digests.sh" --skip-snapshot
    echo ""

    echo "--- 5. mutation tests (broken source must FAIL) ---"
    PYTHONHASHSEED=0 python3 "$PACK/scripts/mutation_tests.py"
    echo ""
    echo "=== run_all.sh main pipeline: ALL STEPS PASSED ==="
}

main "$@" 2>&1 | tee outputs/run_all_console.txt

# Step 6, AFTER tee has closed run_all_console.txt: re-sync the
# reports' number-dependent sentences to this run's outputs.
# (sync reads the mutation RESULT line from the closed console, so
# it cannot run inside main() while tee is still writing.)
echo ""
echo "--- 6. re-sync the narrative to this run's outputs ---"
PYTHONHASHSEED=0 python3 "$PACK/scripts/sync_narrative.py"
echo ""
echo "--- 7. regenerate all manifests (snapshot incl. closed transcripts) ---"
SNAPSHOT_TRANSCRIPTS=1 bash "$PACK/scripts/make_manifests.sh"
echo ""
echo "--- 8. verify all three manifests ---"
bash "$PACK/scripts/verify_digests.sh"
echo ""
echo "--- 9. claim pointers + narrative vs this run's outputs ---"
PYTHONHASHSEED=0 python3 "$PACK/scripts/check_claims.py"
PYTHONHASHSEED=0 python3 "$PACK/scripts/check_narrative.py"
echo ""
echo "=== run_all.sh: ALL STEPS PASSED ==="
