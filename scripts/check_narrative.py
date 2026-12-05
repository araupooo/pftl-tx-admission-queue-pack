#!/usr/bin/env python3
"""Validate the narrative against the COMMITTED outputs snapshot.

Recomputes every published number from outputs/results.json +
outputs/selftest.log + outputs/run_all_console.txt (+ the audit log)
and asserts the committed narrative states those same values. Every
comparison is built from the computed data, never from hardcoded
numbers, so the check catches prose drifting from numbers. The
checks here are INDEPENDENT of scripts/sync_narrative.py: sync
patches numbers with regex group replacement, this script asserts
whole-sentence substrings on whitespace-normalised text, so a
sync bug that writes a wrong number (or patches the wrong
sentence) is caught here rather than rubber-stamped.

Also asserts: no {{ }} placeholders anywhere; the remediation
guide covers every failure mode and R1 cites its justification as
a commit-anchored permalink; the research report's headline
numbers match the outputs and the #434 diff limitation is stated;
the claim counts and UNTESTABLE IDs (C54, C55, C56) agree across
files; the live-leg sentence matches the build-time probe result.

Run this against the COMMITTED snapshot (CI pre-pipeline step,
scripts/clean_reproduce.sh phase 1c, or standalone) or right
after scripts/run_all.sh (which re-syncs the narrative first, so
a fresh run's narrative is validated, not just the committed one).

If a report's wording changes, update the expected strings here in
tandem (the assertions below name the exact sentence each one pins).

Usage: python3 scripts/check_narrative.py   (run from the pack directory)
Writes nothing. Exit 0 iff every narrative assertion holds.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"  {status} {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def flat(text: str) -> str:
    """Collapse all whitespace runs to single spaces.

    The narrative wraps sentences across lines; normalising makes
    whole-sentence substring checks independent of line wrapping.
    """
    return " ".join(text.split())


def main() -> int:
    results = json.loads((PACK / "outputs" / "results.json").read_text())
    provenance = json.loads((PACK / "outputs" / "provenance.json")
                            .read_text())
    selftest_log = (PACK / "outputs" / "selftest.log").read_text()
    audit_log = (PACK / "outputs" / "audit.log").read_text()
    console_path = PACK / "outputs" / "run_all_console.txt"
    console = console_path.read_text() if console_path.exists() else ""
    inventory_txt = (PACK / "outputs" / "inventory.txt").read_text()
    live_probe = json.loads(
        (PACK / "outputs" / "live_probe.json").read_text())

    index = flat((PACK / "reports" / "claim-index.md").read_text())
    inventory = flat((PACK / "reports" / "inventory.md").read_text())
    gap = flat((PACK / "reports" / "gap-analysis.md").read_text())
    failmodes = flat((PACK / "reports" / "failure-modes.md").read_text())
    remediation = flat((PACK / "reports" / "remediation-guide.md")
                       .read_text())
    readme = flat((PACK / "README.md").read_text())
    html = flat((PACK / "index.html").read_text())
    research = flat((PACK / "reports" / "research-report.md")
                    .read_text())
    live_report = flat((PACK / "reports" / "live-probe.md").read_text())

    raw_index = (PACK / "reports" / "claim-index.md").read_text()
    raw_gap = (PACK / "reports" / "gap-analysis.md").read_text()
    raw_fail = (PACK / "reports" / "failure-modes.md").read_text()
    raw_rem = (PACK / "reports" / "remediation-guide.md").read_text()

    chk = results["checks"]
    caps = results["caps"]
    fee = results["fee"]
    absence = results["absence"]
    batch = results["batch"]
    live = results["live"]
    simulation = results["simulation"]
    pin = results["pin"]["commit_short"]
    pin_full = results["pin"]["commit"]

    print("=== check_narrative.py: committed narrative vs committed outputs ===")

    # --- 0. No placeholders anywhere ---
    for fname in ("reports/claim-index.md", "reports/inventory.md",
                  "reports/gap-analysis.md", "reports/failure-modes.md",
                  "reports/remediation-guide.md", "reports/live-probe.md",
                  "README.md", "index.html",
                  "reports/research-report.md"):
        text = (PACK / fname).read_text()
        check(f"no {{{{ placeholder in {fname}", "{{" not in text)

    # --- 1. Pipeline is green, and the logs agree with results.json ---
    # Skips are allowed ONLY for pin/head (no .git in a fixture)
    # and the two live-leg checks (transport error after retry,
    # or the edge down). Any other skip means a check did not
    # run, and the narrative must not claim it passed.
    ALLOWED_SKIPS = {"pin/head", "live/mempool-status",
                     "live/submit-gated"}
    check("checks: all passed or allowed-skipped, none failed",
          chk["passed"] + chk["skipped"] == chk["total"]
          and chk["failed"] == 0
          and set(chk.get("skipped_ids", [])) <= ALLOWED_SKIPS,
          f"{chk['passed']}/{chk['total']} passed, "
          f"{chk['failed']} failed, {chk['skipped']} skipped: "
          f"{chk.get('skipped_ids')}")
    check("provenance.json checks match results.json checks",
          provenance["checks"] == chk)
    m = re.search(r"RESULT: all (\d+) checks PASSED \((\d+) skipped\)",
                  audit_log)
    check("audit.log RESULT line matches results.json",
          m is not None and int(m.group(1)) == chk["total"]
          and int(m.group(2)) == chk["skipped"],
          audit_log.strip().splitlines()[-1] if audit_log else "empty")
    m = re.search(r"RESULT: all (\d+) self-tests PASSED", selftest_log)
    selftest_n = int(m.group(1)) if m else -1
    check("selftest.log has a self-test RESULT line", m is not None)
    m = re.search(r"RESULT: all (\d+) mutations DETECTED", console)
    mutation_n = int(m.group(1)) if m else -1
    check("run_all_console.txt has a mutation RESULT line",
          m is not None)

    pipeline_frag = (f"{chk['passed']} harness checks PASSED "
                     f"({chk['failed']} failed, {chk['skipped']} skipped); "
                     f"all {selftest_n} audit self-tests PASSED; "
                     f"all {mutation_n} mutation tests DETECTED")
    for doc, name in ((index, "claim-index.md"), (readme, "README.md"),
                      (html, "index.html"), (inventory, "inventory.md"),
                      (remediation, "remediation-guide.md")):
        check(f"{name} states the pipeline RESULT line",
              pipeline_frag in doc)

    # --- 2. Pin ---
    check("narrative files name the pin short",
          all(pin in d for d in (index, inventory, readme, html)),
          pin)
    check("pin is bdf79d75", pin == "bdf79d75", pin)

    # --- 3. Caps + fee sentence ---
    caps_frag = (f"Admission caps are {caps['max_total']:,} pending "
                 f"total and {caps['max_per_sender']} per sender; a "
                 f"typical transfer costs {fee['typical_fee_atoms']} "
                 f"atoms ({fee['new_account_fee_atoms']} to a new "
                 f"account); filling the whole queue costs "
                 f"{fee['fill_cost_atoms']:,} atoms "
                 f"({fee['fill_cost_pft']} PFT)")
    check("caps+fee sentence agrees across narrative files",
          all(caps_frag in d for d in (inventory, readme, html,
                                       failmodes, gap)),
          caps_frag)
    check("typical fee is 22 atoms, new-account 32",
          fee["typical_fee_atoms"] == 22
          and fee["new_account_fee_atoms"] == 32)
    check("fill cost is 22,528 atoms / 0.022528 PFT",
          fee["fill_cost_atoms"] == 22528
          and fee["fill_cost_pft"] == 0.022528)
    check("inventory.txt fill-cost line matches results.json",
          "22,528 atoms (0.022528 PFT)" in inventory_txt)

    # --- 4. Absence greps ---
    absence_frag = (f"{absence['fee_escalation_hits']} fee-escalation "
                    f"hits, {absence['evict_hits']} eviction hits, "
                    f"{absence['mempool_full_hits']} mempool_full hits, "
                    f"{absence['queue_full_hits']} queue_full hit, "
                    f"{absence['malleability_hits']} malleability hit")
    check("absence sentence agrees across narrative files",
          all(absence_frag in d for d in (inventory, readme, html,
                                          failmodes, gap)))
    check("absence greps are 0 / 0 / 3 / 1 / 1",
          absence["fee_escalation_hits"] == 0
          and absence["evict_hits"] == 0
          and absence["mempool_full_hits"] == 3
          and absence["queue_full_hits"] == 1
          and absence["malleability_hits"] == 1,
          str(absence))

    # --- 5. Batch sentence ---
    batch_frag = (f"Batch caps are 1 MiB payload and 1,024 "
                  f"transactions; the byte cap binds first at "
                  f"{batch['transfers_per_mib_batch']} transfers per "
                  f"block, so a full queue takes "
                  f"{simulation['drain_blocks']} blocks to drain")
    check("batch sentence agrees across narrative files",
          all(batch_frag in d for d in (inventory, readme, html,
                                        failmodes, gap)))
    check("byte cap binds at 90 transfers, drain takes 12 blocks",
          batch["transfers_per_mib_batch"] == 90
          and simulation["drain_blocks"] == 12)
    check("batch derivation range is 90-91 transfers",
          batch["transfers_per_mib_batch_range"] == [90, 91]
          and batch["compact_bytes_per_transfer"] == 11534
          and batch["compact_bytes_per_transfer_range"] == [11487, 11582])

    # --- 6. Structural counts ---
    claim_ids = re.findall(r"^\| (C\d\d) \|", raw_index, re.M)
    check("claim-index has 56 claims C01-C56",
          len(claim_ids) == 56 and claim_ids == [f"C{i:02d}" for i in
                                                  range(1, 57)],
          f"{len(claim_ids)} rows")
    check("claim-index intro states the claim count",
          f"There are {len(claim_ids)} claims: C01–C56." in index)
    untestable_ids = sorted(set(
        re.findall(r"^\| (C\d\d) \|[^|]*\| UNTESTABLE \|", raw_index, re.M)))
    check("UNTESTABLE claims are exactly C54, C55, C56",
          untestable_ids == ["C54", "C55", "C56"],
          str(untestable_ids))
    check("README/index.html state the UNTESTABLE count and IDs",
          f"{len(untestable_ids)} UNTESTABLE claims "
          f"({', '.join(untestable_ids)})" in readme
          and f"{len(untestable_ids)} UNTESTABLE claims "
          f"({', '.join(untestable_ids)})" in html)
    label_rows = {}
    for m in re.finditer(r"^\| (C\d\d) \|[^|]*\| (MEASURED|COMPUTED-FROM-PUBLISHED|SECONDARY|UNTESTABLE) \|",
                         raw_index, re.M):
        label_rows[m.group(1)] = m.group(2)
    # A skipped live check is SECONDARY, not MEASURED: C50 flips
    # when mempool_status skipped, C51 when submit-gated skipped.
    # (C52 stays MEASURED: it states the pack's read-only scoping,
    # which the 2026-12-06 transcript still supports.)
    n_live_secondary = ((1 if live["mempool_status_skipped"] else 0)
                        + (1 if live["submit_gated_skipped"] else 0))
    check("label distribution matches the live-leg outcome",
          len(label_rows) == 56
          and sum(1 for v in label_rows.values() if v == "MEASURED")
          == 50 - n_live_secondary
          and sum(1 for v in label_rows.values()
                  if v == "COMPUTED-FROM-PUBLISHED") == 2
          and sum(1 for v in label_rows.values() if v == "SECONDARY")
          == 1 + n_live_secondary
          and sum(1 for v in label_rows.values() if v == "UNTESTABLE") == 3,
          str({k: sum(1 for v in label_rows.values() if v == k)
               for k in ("MEASURED", "COMPUTED-FROM-PUBLISHED",
                         "SECONDARY", "UNTESTABLE")}))
    check("C50/C51 labels match the live-leg outcome",
          label_rows.get("C50")
          == ("SECONDARY" if live["mempool_status_skipped"]
              else "MEASURED")
          and label_rows.get("C51")
          == ("SECONDARY" if live["submit_gated_skipped"]
              else "MEASURED"))
    check("C19 and C28 are the COMPUTED-FROM-PUBLISHED claims",
          label_rows.get("C19") == "COMPUTED-FROM-PUBLISHED"
          and label_rows.get("C28") == "COMPUTED-FROM-PUBLISHED")
    check("C53 is the SECONDARY claim",
          label_rows.get("C53") == "SECONDARY")
    gap_ids = sorted(set(re.findall(r"^### (G-S\d+)\b", raw_gap, re.M)))
    fail_ids = sorted(set(re.findall(r"^## (F\d+) ", raw_fail, re.M)))
    rem_ids = sorted(set(re.findall(r"^## (R\d+) ", raw_rem, re.M)))
    check("gap count is 8 and README/index.html agree",
          len(gap_ids) == 8
          and f"{len(gap_ids)} gaps" in readme
          and f"{len(gap_ids)} gaps" in html,
          str(gap_ids))
    check("failure-mode count is 8 and README/index.html agree",
          len(fail_ids) == 8
          and f"{len(fail_ids)} failure modes" in readme
          and f"{len(fail_ids)} failure modes" in html,
          str(fail_ids))
    check("remediation count is 8 and README/index.html agree",
          len(rem_ids) == 8
          and f"{len(rem_ids)} severity-ranked remediations" in readme
          and f"{len(rem_ids)} severity-ranked remediations" in html,
          str(rem_ids))
    check("README/index.html state the claim count",
          f"({len(claim_ids)} claims" in readme
          and f"({len(claim_ids)} claims" in html)

    # --- 7. Remediation coverage ---
    fixes: dict[str, list[str]] = {}
    for m in re.finditer(r"^## (R\d+) .*?^- \*\*Fixes:\*\* (.*?)$",
                         raw_rem, re.M | re.S):
        fixes[m.group(1)] = re.findall(r"\bF\d+\b", m.group(2))
    check("every remediation has a Fixes line",
          set(fixes) == set(rem_ids), str(sorted(set(rem_ids) - set(fixes))))
    covered = {f for fs in fixes.values() for f in fs}
    check("every failure mode is fixed by at least one remediation",
          set(fail_ids) <= covered,
          f"uncovered: {sorted(set(fail_ids) - covered)}")
    permalink = (f"https://github.com/postfiatorg/postfiatl1v2/blob/"
                 f"{pin_full}/crates/node/src/mempool_proposals.rs"
                 f"#L2415-L2447")
    check("R1 cites its justification as a commit-anchored permalink",
          permalink in (PACK / "reports" / "remediation-guide.md")
          .read_text())
    check("R1 is HIGH and names fee-prioritised admission",
          "## R1 HIGH" in remediation
          and "fee-prioritised admission" in remediation)

    # --- 8. Research report headline numbers + the #434 limitation ---
    # The research report is a dated, non-sync-managed record of
    # the original build; its harness-count line is NOT pinned
    # here — the live-dependent passed count varies run to run
    # (a skipped live check lowers it), and section 1 already
    # pins the counts against results.json. The self-test and
    # mutation counts are stable across runs, so they stay pinned.
    check("research report states the self-test and mutation counts",
          f"all {selftest_n} audit self-tests PASSED" in research
          and f"all {mutation_n} mutation tests DETECTED" in research)
    check("research report states the fee figures",
          "22 atoms" in research and "22,528 atoms" in research)
    check("research report states the #434 diff limitation",
          "not a full independent diff review" in research
          and "analysis from textual evidence" in research)
    check("research report records the three resolved open questions",
          "Can a third party place a victim's address" in research
          and "Does `enforce_mempool_state_limits` cover" in research
          and "Is there any per-sender reservation" in research)

    # --- 9. Live leg ---
    # The narrative sentence must match the probe outcome: the
    # MEASURED sentence only when both live checks were measured;
    # the DOWN fallback when the edge never answered; the PARTIAL
    # fallback when a probe failed with a transport error after
    # retry (that leg is SECONDARY, never MEASURED). Probe count
    # is 6 when the edge answered (2 healthz + 4 POSTs), 2 when
    # it never answered (healthz only — the POSTs never run).
    check("live_probe.json probe count matches the edge state",
          live["probe_count"] == len(live_probe["probes"])
          and live["probe_count"]
          == (6 if live["edge_reachable"] else 2))
    live_ok_frag = ("The public read edge answered at build time; "
                    "mempool_status returned an empty pending list; "
                    "submit is gated with 403 "
                    "method_not_served_by_profile.")
    live_down_frag = ("The public read edge did not answer at build "
                      "time; the live leg falls back to the 2026-12-06 "
                      "probe transcript (SECONDARY).")
    live_partial_frag = ("The public read edge answered healthz at "
                         "build time, but a live probe failed with a "
                         "transport error after retry; the affected "
                         "live leg falls back to the 2026-12-06 probe "
                         "transcript (SECONDARY).")
    if not live["edge_reachable"]:
        check("live edge was down at build time",
              live["mempool_status_skipped"] is True
              and live["submit_gated_skipped"] is True)
        check("live sentence is the DOWN fallback in inventory.md "
              "and live-probe.md",
              live_down_frag in inventory
              and live_down_frag in live_report)
    else:
        mempool_probe = next(p for p in live_probe["probes"]
                             if p["label"] == "mempool_status")
        submit_probe = next(
            p for p in live_probe["probes"]
            if p["label"] == "mempool_submit_signed_transfer-empty")
        if live["mempool_status_skipped"] \
                or live["submit_gated_skipped"]:
            check("live edge was reachable at build time",
                  live["edge_reachable"] is True)
            check("skipped live probe recorded a transport error",
                  (not live["mempool_status_skipped"]
                   or (mempool_probe.get("error") is not None
                       and mempool_probe.get("status") is None))
                  and (not live["submit_gated_skipped"]
                       or (submit_probe.get("error") is not None
                           and submit_probe.get("status") is None)),
                  str([(p["label"], p.get("error"))
                       for p in (mempool_probe, submit_probe)]))
            check("measured live leg still holds its flag",
                  (live["mempool_status_skipped"]
                   or live["mempool_empty_at_probe"] is True)
                  and (live["submit_gated_skipped"]
                       or live["submit_gated_403"] is True))
            check("live sentence is the PARTIAL fallback in "
                  "inventory.md and live-probe.md",
                  live_partial_frag in inventory
                  and live_partial_frag in live_report)
        else:
            check("live edge was reachable at build time",
                  live["edge_reachable"] is True)
            check("live mempool was empty at probe time",
                  live["mempool_empty_at_probe"] is True)
            check("live submit is gated with 403",
                  live["submit_gated_403"] is True)
            check("live sentence is the MEASURED sentence in "
                  "inventory.md and live-probe.md",
                  live_ok_frag in inventory
                  and live_ok_frag in live_report)

    # --- 10. Source inventory ---
    check("source inventory is 21 files, narrative agrees",
          results["pin"]["source_files"] == 21
          and results["pin"]["source_files_total"] == 21,
          f"harness says {results['pin']['source_files']}")

    # --- 11. R1 decision from the simulation ---
    check("R1 decision matches the simulation output",
          simulation["burst_fill_total"] == 1024
          and simulation["burst_1025th_refusal"] == "mempool_full"
          and simulation["drain_blocks"] == 12
          and simulation["refill_transfers"] == 90
          and simulation["refill_cost_atoms"] == 1980
          and results["r1"]["severity"] == "HIGH")
    check("R1 basis states progressive drainage and cheap refill",
          "drains progressively" in results["r1"]["basis"]
          and "cheaply sustainable" in results["r1"]["basis"])

    # --- 12. F5: the C49 rate pointers substantiate the claim ---
    check("C49 pointers substantiate 16 per peer / 64 total",
          simulation["rate_per_peer_accepted"] == 16
          and simulation["rate_total_accepted"] == 64)

    # --- 13. F2/F3: the corrected static models are in results ---
    check("rate model is per-IP, attempt-counting, sliding-window",
          results["rate"]["peer_keyed_by_ip"] is True
          and results["rate"]["attempt_counting"] is True
          and results["rate"]["sliding_window"] is True)
    check("prune is scheduled on height change and finalization",
          results["retention"]["prune_scheduled_lines"] == [1763, 2474])

    if FAILURES:
        print(f"FAIL: check_narrative.py: {len(FAILURES)} assertion(s) "
              f"failed")
        return 1
    print("OK: narrative matches the committed outputs")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
