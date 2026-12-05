#!/bin/bash
# Prove reproducibility: copy the pack to a fresh temp directory, wipe
# all generated outputs there, re-run the whole pipeline, and compare
# every DETERMINISTIC regenerated file byte-for-byte against the
# originals. All outputs here are deterministic (no wall clocks, no
# randomness, no absolute paths), so every generated file is
# byte-compared — there is no timing-structure check to do instead.
#
# Phase 1b proves the fail-closed fix: the copied (committed)
# manifests are verified against the copied files BEFORE any output
# is wiped or regenerated, so a drifted committed state cannot
# acquire new matching digests and pass. The committed narrative
# (reports vs committed outputs) and claim-index pointers are checked
# there too, against the committed snapshot.
#
# The pipeline itself now re-syncs the narrative and checks it after
# every regeneration (scripts/run_all.sh steps 6 and 9), so the
# narrative check is valid against a fresh run as well as the
# committed snapshot — phase 1c still checks the committed pair
# here, and phase 3's run_all.sh checks the regenerated pair there.
#
# Pristine-copy rule: the copy MUST be the committed snapshot, not
# the working tree. The CI workflow runs the full pipeline in place
# before this script, so by the time phase 1 runs the working tree
# already holds fresh outputs. With a .git present the copy is taken
# from `git archive HEAD`; without one (standalone staging dir)
# the working tree IS the snapshot and cp -r is correct.
#
# Phase 2 proves the manifest carry-forward fix: the temp copy is made
# into a git checkout (git init) WITH a .git directory present, and the
# regenerated root manifest is diffed against the committed one. If
# make_manifests.sh leaked ./.git/* entries into the manifest, this
# phase fails.
#
# Usage: bash scripts/clean_reproduce.sh   (run from the pack directory)
# The report is written to outputs/clean_reproduce.log (snapshot-hashed
# only, once closed — see scripts/make_manifests.sh) and printed to the
# terminal. While the run is in progress the report lives in a temp file
# outside the pack (see the note at the top of the script) and is
# installed into outputs/ only when complete. Exits non-zero on any
# mismatch. The temp copy is removed on exit. After main() finishes,
# the snapshot manifest is regenerated for the new clean_reproduce.log
# and all three manifests verified.
#
# Note on temp space: this script's temp copy holds only the pack
# (~2 MB) plus the mutation fixture the pipeline builds inside it
# (~45 MB of extension-filtered source copies, see
# scripts/mutation_tests.py). /tmp on this machine is a 512 MB
# tmpfs shared with the pinned source checkout and is typically
# nearly full, so the temp locations default to $TXQ_TMPDIR,
# then $TMPDIR, then /tmp — set TXQ_TMPDIR to a writable
# directory with room (e.g. the task scratch dir) when /tmp is
# full; CI runners have room in /tmp and need no override. The
# pinned source checkout the pipeline reads is resolved by
# scripts/run_all.sh (TXQ_SOURCE_DIR, .source/, or /tmp/pftl1v2-txq).
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1
export PYTHONHASHSEED=0

PACK="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PACK"

# All temp locations (mktemp dirs/files AND the stdlib
# tempfile.mkdtemp() calls inside the pipeline) share one base, so
# a full /tmp cannot break the run halfway through.
REPRO_BASE="${TXQ_TMPDIR:-${TMPDIR:-/tmp}}"
mkdir -p "$REPRO_BASE"
export TMPDIR="$REPRO_BASE"

# The run log is written OUTSIDE the pack while the run is in
# progress, and installed into outputs/ only when complete. If
# main() tee'd straight into outputs/clean_reproduce.log, phase 1's
# `cp -r` would copy a half-written log into the temp copy while
# the snapshot manifest still hashes the previous complete log —
# and phase 1b would (correctly) fail the run on the mismatch.
# A log file in the pack is therefore always complete: the previous
# run's, until this run installs its own at the end.

main() {
    FAIL=0
    TMP="$(mktemp -d "$REPRO_BASE/txq-repro.XXXXXX")"
    trap 'rm -rf "$TMP"' EXIT
    COPY="$TMP/pack"

    echo "=== clean_reproduce.sh: fresh-temp-copy reproducibility proof ==="
    echo "pack: . (relative path; absolute paths are never printed)"
    echo "temp copy: <mktemp dir>/pack"
    echo ""
    echo "--- 1. copy pack to temp dir (COMMITTED snapshot) ---"
    echo "With a .git present the copy comes from git archive HEAD,"
    echo "never from the working tree (see the header note): the"
    echo "workflow runs the pipeline in place first, so the working"
    echo "tree may already hold fresh outputs. Without .git the"
    echo "working tree IS the snapshot, so cp -r is correct."
    mkdir -p "$COPY"
    if [ -d "$PACK/.git" ]; then
        git -C "$PACK" archive HEAD | tar -x -C "$COPY"
        echo "copied from git archive HEAD (committed snapshot)"
    else
        cp -r "$PACK"/. "$COPY"/
        echo "copied (no .git; working tree is the snapshot)"
    fi
    echo ""

    echo "--- 1b. verify the COMMITTED manifests before any regeneration ---"
    echo "The copied manifests must match the copied files as committed;"
    echo "a mismatch here means the committed state itself is inconsistent,"
    echo "and no regeneration may paper over it."
    if (cd "$COPY" && sh scripts/verify_digests.sh > "$TMP/phase1b.log" 2>&1); then
        echo "committed manifests verify (before regeneration)"
    else
        echo "FAILED: committed manifests do NOT verify before regeneration"
        cat "$TMP/phase1b.log"
        FAIL=1
    fi
    echo "--- 1c. check the COMMITTED narrative and claim pointers ---"
    echo "Reports must match the COMMITTED outputs (the snapshot), and"
    echo "every claim-index output pointer must resolve. Checked here,"
    echo "before regeneration; the pipeline's own run_all.sh checks"
    echo "the regenerated pair again in phase 3."
    if (cd "$COPY" && PYTHONHASHSEED=0 python3 scripts/check_claims.py > "$TMP/phase1c-claims.log" 2>&1); then
        echo "committed claim-index pointers resolve"
    else
        echo "FAILED: committed claim-index pointers do NOT all resolve"
        cat "$TMP/phase1c-claims.log"
        FAIL=1
    fi
    if (cd "$COPY" && PYTHONHASHSEED=0 python3 scripts/check_narrative.py > "$TMP/phase1c-narrative.log" 2>&1); then
        echo "committed narrative matches committed outputs"
    else
        echo "FAILED: committed narrative does NOT match committed outputs"
        cat "$TMP/phase1c-narrative.log"
        FAIL=1
    fi
    echo ""
    echo "--- 1d. verify the pinned source: HEAD == pin, 8348b9a ancestor ---"
    echo "Read-only git verification (rev-parse + merge-base"
    echo "--is-ancestor) against the pinned checkout the pipeline"
    echo "reads; the harness itself never runs git."
    SRC=""
    if [ -n "${TXQ_SOURCE_DIR:-}" ] && [ -d "$TXQ_SOURCE_DIR" ]; then SRC="$TXQ_SOURCE_DIR";
    elif [ -d "$PACK/.source/postfiatl1v2" ]; then SRC="$PACK/.source/postfiatl1v2";
    elif [ -d /tmp/pftl1v2-txq ]; then SRC="/tmp/pftl1v2-txq"; fi
    if [ -z "$SRC" ]; then
        echo "FAILED: no pinned source checkout found (TXQ_SOURCE_DIR, .source/postfiatl1v2, /tmp/pftl1v2-txq)"
        FAIL=1
    else
        HEAD="$(git -C "$SRC" rev-parse HEAD)"
        if [ "$HEAD" = "bdf79d75df66c4943afe5bf71d52dcb8e1557914" ]; then
            echo "HEAD == pin bdf79d75"
        else
            echo "FAILED: HEAD $HEAD is not the pin"
            FAIL=1
        fi
        if git -C "$SRC" merge-base --is-ancestor 8348b9a39dbecd0bd58500c2858e5fe2008fbc43 HEAD; then
            echo "8348b9a (#434) is an ancestor of the pin"
        else
            echo "FAILED: 8348b9a is NOT an ancestor of the pin"
            FAIL=1
        fi
    fi
    echo ""

    echo "--- 2. wipe generated outputs in the temp copy ---"
    rm -f "$COPY/outputs/results.json" "$COPY/outputs/inventory.txt" \
          "$COPY/outputs/provenance.json" "$COPY/outputs/selftest.log" \
          "$COPY/outputs/audit.log" "$COPY/outputs/SHA256SUMS" \
          "$COPY/outputs/SNAPSHOT-SHA256SUMS" \
          "$COPY/outputs/run_all_console.txt" \
          "$COPY/outputs/clean_reproduce.log"
    rm -f "$COPY/SHA256SUMS" "$COPY/MANIFESTS.md"
    echo "wiped outputs/*, SHA256SUMS, MANIFESTS.md"
    echo ""

    echo "--- 3. re-run the whole pipeline in the temp copy ---"
    if (cd "$COPY" && bash scripts/run_all.sh > /dev/null 2>&1); then
        echo "run_all.sh in temp copy: exit 0"
    else
        echo "run_all.sh in temp copy: FAILED (non-zero exit)"
        FAIL=1
    fi
    echo ""

    echo "--- 4. byte-compare DETERMINISTIC regenerated files ---"
    echo "(Every generated file here is deterministic: no wall clocks,"
    echo "no randomness, no absolute paths. All of them are compared.)"
    compare() {
        local rel="$1"
        if cmp -s "$PACK/$rel" "$COPY/$rel"; then
            echo "IDENTICAL $rel"
            echo "  SHA-256: $(sha256sum "$PACK/$rel" | awk '{print $1}')"
        else
            echo "MISMATCH $rel"
            FAIL=1
        fi
    }
    compare outputs/results.json
    compare outputs/inventory.txt
    compare outputs/provenance.json
    compare outputs/selftest.log
    compare outputs/audit.log
    echo ""

    echo "--- 4b. RESULT lines in the regenerated logs ---"
    if grep -q "RESULT: all .* checks PASSED" "$COPY/outputs/audit.log" \
       && grep -q "RESULT: all .* self-tests PASSED" "$COPY/outputs/selftest.log" \
       && grep -q "RESULT: all .* mutations DETECTED" "$COPY/outputs/run_all_console.txt"; then
        echo "regenerated logs contain the passing RESULT lines"
    else
        echo "FAILED: regenerated logs lack the passing RESULT lines"
        FAIL=1
    fi
    echo ""

    echo "--- 5. regenerate the manifests in the temp copy and diff ---"
    echo "(The snapshot manifest is NOT diffed: fresh transcripts"
    echo "legitimately change its hashes. Only the deterministic"
    echo "manifests are byte-compared.)"
    (cd "$COPY" && SNAPSHOT_TRANSCRIPTS=1 bash scripts/make_manifests.sh > /dev/null 2>&1)
    if cmp -s "$PACK/SHA256SUMS" "$COPY/SHA256SUMS"; then
        echo "IDENTICAL SHA256SUMS (root manifest)"
    else
        echo "MISMATCH SHA256SUMS (root manifest)"
        diff "$PACK/SHA256SUMS" "$COPY/SHA256SUMS" || true
        FAIL=1
    fi
    if cmp -s "$PACK/outputs/SHA256SUMS" "$COPY/outputs/SHA256SUMS"; then
        echo "IDENTICAL outputs/SHA256SUMS (per-outputs manifest)"
    else
        echo "MISMATCH outputs/SHA256SUMS (per-outputs manifest)"
        diff "$PACK/outputs/SHA256SUMS" "$COPY/outputs/SHA256SUMS" || true
        FAIL=1
    fi
    echo ""

    echo "--- 6. manifest check WITH a .git present (carry-forward fix) ---"
    (cd "$COPY" && git init -q . && git add -A && git -c user.email=repro@example.invalid -c user.name=repro commit -qm "repro snapshot")
    echo "temp copy is now a git checkout (.git present, committed)"
    (cd "$COPY" && SNAPSHOT_TRANSCRIPTS=1 bash scripts/make_manifests.sh > /dev/null 2>&1)
    if cmp -s "$PACK/SHA256SUMS" "$COPY/SHA256SUMS"; then
        echo "IDENTICAL SHA256SUMS with .git present (no .git entries leaked)"
    else
        echo "MISMATCH SHA256SUMS with .git present"
        diff "$PACK/SHA256SUMS" "$COPY/SHA256SUMS" | head -20 || true
        FAIL=1
    fi
    if grep -q '^\.git\| \./\.git/' "$COPY/SHA256SUMS"; then
        echo "FAIL: regenerated manifest contains .git paths"
        FAIL=1
    else
        echo "no .git paths in regenerated manifest"
    fi
    if (cd "$COPY" && bash scripts/verify_digests.sh > /dev/null 2>&1); then
        echo "verify_digests.sh passes in the git checkout"
    else
        echo "FAILED: verify_digests.sh fails in the git checkout"
        FAIL=1
    fi
    echo ""

    if [ "$FAIL" -eq 0 ]; then
        echo "=== clean_reproduce.sh: REPRODUCIBLE — deterministic outputs byte-identical ==="
    else
        echo "=== clean_reproduce.sh: FAILED — see MISMATCH lines above ==="
        return 1
    fi
}

CLEAN_LOG_TMP="$(mktemp "$REPRO_BASE/txq-cleanrepro-log.XXXXXX")"
# (No EXIT trap here: main() installs its own trap, which would
# replace it. The file is removed explicitly after install below;
# on a failed run it simply stays in /tmp, which is ephemeral.)
main "$@" 2>&1 | tee "$CLEAN_LOG_TMP"

# Install the finished log into the pack (atomically for the next
# run's snapshot), then regenerate the snapshot manifest for the new
# log and verify all three manifests. (A failure here fails the
# whole script.)
cp "$CLEAN_LOG_TMP" "$PACK/outputs/clean_reproduce.log"
rm -f "$CLEAN_LOG_TMP"
echo ""
echo "--- post-run: install finished log, regenerate snapshot manifest ---"
SNAPSHOT_TRANSCRIPTS=1 bash "$PACK/scripts/make_manifests.sh" > /dev/null 2>&1
bash "$PACK/scripts/verify_digests.sh"
echo "snapshot manifest regenerated and verified"
