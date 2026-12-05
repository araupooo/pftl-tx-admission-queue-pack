#!/usr/bin/env python3
"""Re-sync the narrative numbers to the CURRENT run.

Reads outputs/results.json, outputs/selftest.log and
outputs/run_all_console.txt, then updates the volatile numbers in
reports/claim-index.md, reports/inventory.md,
reports/failure-modes.md, reports/gap-analysis.md,
reports/remediation-guide.md, README.md and index.html:

  * the pipeline RESULT counts (checks / self-tests / mutations);
  * the caps + fee figures (1,024 / 64, 22 / 32 atoms, 22,528 atoms
    / 0.022528 PFT);
  * the absence-grep tallies (fee-escalation / eviction /
    mempool_full / queue_full / malleability hits);
  * the batch figures (90 transfers per block, 12 blocks to drain);
  * the structural counts (56 claims, 8 gaps, 8 failure modes,
    8 remediations, 3 UNTESTABLE claims C54, C55, C56);
  * the label distribution (50 MEASURED / 2 COMPUTED-FROM-PUBLISHED /
    1 SECONDARY / 3 UNTESTABLE).

IDEMPOTENCY (the F8 fix, carried over from the ML-DSA, governance,
ML-KEM, and netarch packs): every substitution is a REGEX match on
the sentence shape, not a one-shot {{TOKEN}} replacement. The old
token scheme was destructive -- after one sync the tokens were gone,
so a second sync after a fresh run_all.sh could not update the prose
and the narrative went stale. Here each pattern must match EXACTLY
ONCE in its file; if a pattern is missing (because the prose was
reworded without updating this script), sync fails loudly instead
of silently leaving stale numbers. Only the capturing-group spans
(the numbers themselves) are replaced; all other matched text --
including line breaks -- is preserved byte-for-byte, so a sync
with unchanged numbers is a no-op. Patterns are written as
literal sentence templates and converted by _ws(), so a space in
the template matches any whitespace run (a line wrap in the
prose is fine). Run AFTER scripts/run_all.sh produces fresh
outputs; scripts/run_all.sh runs this script itself, before
regenerating the manifests and running the narrative check.

reports/research-report.md is NOT sync-managed: it is the dated
research-first report, written once from the harness run; if the
harness ever changes, a human updates it. scripts/check_narrative.py
still asserts its headline numbers against the outputs.

The live-leg sentence ("The public read edge answered at build
time; ...") is handled separately: if the edge did not answer at
build time, sync swaps in the fallback sentence (SECONDARY leg);
if the edge answered healthz but a probe failed with a transport
error after retry, sync swaps in the partial-fallback sentence
(SECONDARY for the affected leg) — instead of leaving a false
MEASURED claim in either case.

Usage: python3 scripts/sync_narrative.py   (run from the pack directory)
Writes the patched files (only files whose content changes).
Exit 0 iff every pattern resolved.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []


def _ws(template: str) -> str:
    """Turn a literal sentence template into a wrap-proof regex.

    Every whitespace run in the template becomes \\s+, so the
    pattern matches whether the prose puts the words on one line
    or wraps them. Regex escapes already in the template (\\(, \\),
    \\., character classes) are untouched: they contain no
    whitespace.
    """
    return re.sub(r"\s+", r"\\s+", template)


def _sub_groups(text: str, template: str, values: list[str],
                where: str) -> str:
    """Replace exactly one regex match's capturing groups.

    The template (via _ws) must contain exactly len(values)
    capturing groups, each matching one synced number. Only the
    group spans are replaced (right to left, so offsets stay
    valid); every other matched character -- including line breaks
    -- is preserved. Fails closed unless the template matches
    exactly once.
    """
    pattern = _ws(template)
    ms = list(re.finditer(pattern, text))
    if len(ms) != 1:
        FAILURES.append(
            f"{where}: pattern matched {len(ms)}x (expected 1): "
            f"{template}")
        return text
    m = ms[0]
    if m.lastindex != len(values):
        FAILURES.append(
            f"{where}: pattern has {m.lastindex} groups, "
            f"got {len(values)} values: {template}")
        return text
    out = text
    for gi, val in reversed(list(enumerate(values, start=1))):
        s, e = m.span(gi)
        out = out[:s] + val + out[e:]
    return out


def _count_headings(path: Path, pattern: str) -> int:
    """Count headings matching the given regex (anchored, one per line).

    The pattern must pin the heading level: the H1 title line
    ("# Failure Modes ...", "# Remediation Guide ...") would
    otherwise match a bare prefix ("F", "R") and inflate the count
    by one -- that bug wrote "9 failure modes / 9 remediations"
    into the narrative before it was caught by check_narrative.py.
    """
    return sum(1 for line in path.read_text().splitlines()
               if re.match(pattern, line))


def _count_claim_rows() -> int:
    index = PACK / "reports" / "claim-index.md"
    return sum(1 for line in index.read_text().splitlines()
               if line.startswith("| C"))


def _untestable_ids() -> list[str]:
    index = PACK / "reports" / "claim-index.md"
    return sorted(set(
        re.findall(r"^\| (C\d\d) \|[^|]*\| UNTESTABLE \|",
                   index.read_text(), re.M)))


def _label_counts() -> dict[str, int]:
    index = PACK / "reports" / "claim-index.md"
    labels = re.findall(
        r"^\| (C\d\d) \|[^|]*\| (MEASURED|COMPUTED-FROM-PUBLISHED|SECONDARY|UNTESTABLE) \|",
        index.read_text(), re.M)
    out: dict[str, int] = {"MEASURED": 0, "COMPUTED-FROM-PUBLISHED": 0,
                           "SECONDARY": 0, "UNTESTABLE": 0}
    for _, label in labels:
        out[label] += 1
    return out


LIVE_OK = ("The public read edge answered at build time; mempool_status "
           "returned an empty pending list; submit is gated with 403 "
           "method_not_served_by_profile.")
LIVE_DOWN = ("The public read edge did not answer at build time; the live "
             "leg falls back to the 2026-12-06 probe transcript "
             "(SECONDARY).")
# Edge answered healthz but a POST probe failed with a transport
# error even after the harness's retry: the affected live leg is
# SECONDARY (2026-12-06 transcript), never a MEASURED result the
# harness did not record. (Flakiness fix, 2026-12-06.)
LIVE_PARTIAL = ("The public read edge answered healthz at build time, "
                "but a live probe failed with a transport error after "
                "retry; the affected live leg falls back to the "
                "2026-12-06 probe transcript (SECONDARY).")
LIVE_VARIANTS = (LIVE_OK, LIVE_DOWN, LIVE_PARTIAL)


def _sentence_pat(sentence: str) -> str:
    """Regex for a literal sentence, wrap-proof.

    Escapes regex metacharacters but leaves spaces unescaped, so
    _ws can then turn each whitespace run into \\s+. (re.escape
    escapes spaces as "\\ ", which _ws would corrupt into "\\\\s+"
    -- a literal backslash followed by s+ -- and the pattern would
    never match. That bug made sync fail on the live-leg sentence.)
    """
    esc = re.sub(r"([.^$*+?{}[\]|()])", r"\\\1", sentence)
    return re.sub(r"\s+", r"\\s+", esc)


def _live_sentence_for(live: dict) -> str:
    """The live-leg sentence matching this run's probe outcome.

    LIVE_OK only when BOTH live checks were measured; LIVE_DOWN
    when the edge never answered; LIVE_PARTIAL when the edge
    answered healthz but a probe failed with a transport error
    after retry (that leg is SECONDARY, never MEASURED)."""
    if not live["edge_reachable"]:
        return LIVE_DOWN
    if live.get("mempool_status_skipped") \
            or live.get("submit_gated_skipped"):
        return LIVE_PARTIAL
    return LIVE_OK


def _sync_live_sentence(text: str, live: dict, where: str) -> str:
    """Swap the live-leg sentence to the variant matching the run.

    The wanted variant must be present already (no-op) or exactly
    one of the other variants must appear exactly once
    (wrap-proof: whitespace runs in the sentence match any
    whitespace run); a file carrying neither (or both) fails
    loudly.
    """
    want = _live_sentence_for(live)
    want_pat = _sentence_pat(want)
    if re.search(want_pat, text):
        return text
    found = []
    for variant in LIVE_VARIANTS:
        if variant == want:
            continue
        found.extend(re.finditer(_sentence_pat(variant), text))
    if len(found) != 1:
        FAILURES.append(
            f"{where}: live-leg sentence found "
            f"{len(found)}x (expected 1)")
        return text
    m = found[0]
    return text[:m.start()] + want + text[m.end():]


def main() -> int:
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    selftest_log = (PACK / "outputs" / "selftest.log").read_text()
    console = (PACK / "outputs" / "run_all_console.txt").read_text()

    chk = results["checks"]
    caps = results["caps"]
    fee = results["fee"]
    absence = results["absence"]
    batch = results["batch"]
    live = results["live"]
    simulation = results["simulation"]

    m = re.search(r"RESULT: all (\d+) self-tests PASSED", selftest_log)
    if not m:
        print("FAIL: no self-test RESULT line in outputs/selftest.log")
        return 1
    selftest_n = m.group(1)
    m = re.search(r"RESULT: all (\d+) mutations DETECTED", console)
    if not m:
        print("FAIL: no mutation RESULT line in "
              "outputs/run_all_console.txt")
        return 1
    mutation_n = m.group(1)

    n_claims = _count_claim_rows()
    claim_ids = [f"C{i:02d}" for i in range(1, n_claims + 1)]
    untestable = _untestable_ids()
    labels = _label_counts()
    n_gaps = _count_headings(PACK / "reports" / "gap-analysis.md",
                             r"^### G-S\d+")
    n_fail = _count_headings(PACK / "reports" / "failure-modes.md",
                             r"^## F\d+ ")
    n_rem = _count_headings(PACK / "reports" / "remediation-guide.md",
                            r"^## R\d+ ")

    pipeline = [str(chk["passed"]), str(chk["failed"]),
                str(chk["skipped"]), selftest_n, mutation_n]
    # Thousands separators split into two groups each ("1","024").
    caps_vals = [str(caps["max_total"])[:-3], str(caps["max_total"])[-3:],
                 str(caps["max_per_sender"]),
                 str(fee["typical_fee_atoms"]),
                 str(fee["new_account_fee_atoms"]),
                 str(fee["fill_cost_atoms"])[:-3],
                 str(fee["fill_cost_atoms"])[-3:],
                 str(fee["fill_cost_pft"])]
    absence_vals = [str(absence["fee_escalation_hits"]),
                    str(absence["evict_hits"]),
                    str(absence["mempool_full_hits"]),
                    str(absence["queue_full_hits"]),
                    str(absence["malleability_hits"])]
    batch_vals = [str(batch["transfers_per_mib_batch"]),
                  str(simulation["drain_blocks"])]
    untestable_frag = (f"({len(untestable)} UNTESTABLE claims "
                       f"({', '.join(untestable)})")

    def sync_file(rel: str, subs: list[tuple[str, list[str]]],
                  live_sentence: bool = False) -> None:
        path = PACK / rel
        text = path.read_text()
        new = text
        for template, values in subs:
            new = _sub_groups(new, template, values, rel)
        if live_sentence:
            new = _sync_live_sentence(new, live, rel)
        if new != text:
            path.write_text(new)
            print(f"  synced {rel}")
        else:
            print(f"  unchanged {rel}")

    print("=== sync_narrative.py: re-syncing narrative numbers ===")
    pipeline_t = (r"All (\d+) harness checks PASSED \((\d+) failed, "
                  r"(\d+) skipped\); all (\d+) audit self-tests PASSED; "
                  r"all (\d+) mutation tests DETECTED")
    caps_t = (r"Admission caps are (\d+),(\d+) pending total and (\d+) "
              r"per sender; a typical transfer costs (\d+) atoms "
              r"\((\d+) to a new account\); filling the whole queue "
              r"costs (\d+),(\d+) atoms \((\d+\.\d+) PFT\)")
    absence_t = (r"(\d+) fee-escalation hits, (\d+) eviction hits, "
                 r"(\d+) mempool_full hits, (\d+) queue_full hit, "
                 r"(\d+) malleability hit")
    batch_t = (r"Batch caps are 1 MiB payload and 1,024 transactions; "
               r"the byte cap binds first at (\d+) transfers per block, "
               r"so a full queue takes (\d+) blocks to drain")

    sync_file("reports/claim-index.md", [
        (pipeline_t, pipeline),
        (r"There are (\d+) claims: C01–C(\d+)\.",
         [str(n_claims), claim_ids[-1][1:]]),
        (r"Labels: (\d+) MEASURED, (\d+) COMPUTED-FROM-PUBLISHED, "
         r"(\d+) SECONDARY, (\d+) UNTESTABLE\.",
         [str(labels["MEASURED"]),
          str(labels["COMPUTED-FROM-PUBLISHED"]),
          str(labels["SECONDARY"]), str(labels["UNTESTABLE"])]),
    ])
    sync_file("reports/inventory.md", [
        (pipeline_t, pipeline),
        (caps_t, caps_vals),
        (absence_t, absence_vals),
        (batch_t, batch_vals),
        (r"— (\d+) gaps, (\d+) failure modes \(F1–F8\), "
         r"(\d+) severity-ranked remediations \(R1–R8\), "
         r"(\d+) UNTESTABLE claims \(C54, C55, C56\)",
         [str(n_gaps), str(n_fail), str(n_rem),
          str(len(untestable))]),
    ], live_sentence=True)
    sync_file("reports/live-probe.md", [], live_sentence=True)
    sync_file("reports/failure-modes.md", [
        (caps_t, caps_vals),
        (absence_t, absence_vals),
        (batch_t, batch_vals),
        (r"There are (\d+) failure modes \(F1–F8\)\.", [str(n_fail)]),
    ])
    sync_file("reports/gap-analysis.md", [
        (caps_t, caps_vals),
        (absence_t, absence_vals),
        (batch_t, batch_vals),
        (r"There are (\d+) gaps \(G-S1–G-S8\)\.", [str(n_gaps)]),
    ])
    sync_file("reports/remediation-guide.md", [
        (pipeline_t, pipeline),
        (r"There are (\d+) severity-ranked remediations \(R1–R8\)\.",
         [str(n_rem)]),
    ])
    sync_file("README.md", [
        (pipeline_t, pipeline),
        (caps_t, caps_vals),
        (absence_t, absence_vals),
        (batch_t, batch_vals),
        (r"(\d+) claims, (\d+) gaps, (\d+) failure modes, "
         r"(\d+) severity-ranked remediations",
         [str(n_claims), str(n_gaps), str(n_fail), str(n_rem)]),
        (r"(\d+) UNTESTABLE claims \(C54, C55, C56\)",
         [str(len(untestable))]),
    ])
    sync_file("index.html", [
        (pipeline_t, pipeline),
        (caps_t, caps_vals),
        (absence_t, absence_vals),
        (batch_t, batch_vals),
        (r"\((\d+) claims", [str(n_claims)]),
        (r"\((\d+) gaps\)", [str(n_gaps)]),
        (r"\((\d+) failure modes\)", [str(n_fail)]),
        (r"\((\d+) severity-ranked remediations\)", [str(n_rem)]),
        (r"(\d+) UNTESTABLE claims \(C54, C55, C56\)",
         [str(len(untestable))]),
    ])

    if FAILURES:
        print(f"FAIL: sync_narrative.py: {len(FAILURES)} pattern(s) "
              f"did not resolve")
        for f in FAILURES:
            print(f"  FAIL {f}")
        return 1
    print("OK: narrative numbers re-synced to this run's outputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
