#!/usr/bin/env python3
"""Resolve every claim-index output pointer against the pack files.

Parses reports/claim-index.md and, for every claim row, checks that
each backticked output pointer actually resolves in the file it
names. Exit 0 iff every pointer resolves; exit 1 otherwise.

Pointer conventions (documented in the claim-index header):
  - JSON files: JSON Pointer form (/sig_sizes/ML-DSA-87/
    sig_bytes) or dotted key paths (sig_sizes.ML-DSA-*). `*` matches one
    key level and must match at least one key; a trailing `*` on a
    key prefix (sig_sizes.ML-DSA-*) matches all keys with that prefix.
    A bare word is checked as a key existing anywhere in the JSON
    document.
  - Text files (.txt/.log/.md/.py): a backticked token is checked as
    a literal substring (`*` is a .* wildcard).
  - "section X.Y" written after a .md file token is checked as a
    heading (## X.Y) in that file.
  - Rows whose Output cell says "No output" (UNTESTABLE rows) have
    no output pointer to resolve, by design — but any file or
    section reference they cite is still checked (a pointer to a
    missing file or section is a broken reference, not an open
    question).
  - Scenario cells: a backticked token naming a `.py`/`.sh` path
    is verified to exist as a file in the pack (a Scenario that
    names a script that is not there fails the check).
  - Source-column URLs are NOT fetched here: this checker runs
    offline (no network at check time), so URL liveness cannot be
    checked by it. Liveness of the CITATIONS.md URLs is a manual
    pre-submit step, verified live when a URL is added or changed.

Run this against the COMMITTED snapshot (CI pre-pipeline step,
scripts/clean_reproduce.sh phase 1b, or standalone) or against the
current tree after scripts/run_all.sh has re-synced the narrative
(run_all.sh runs it as its final gate). It checks pointers, which
do not depend on wall-clock timings, so it is valid in both states.

Usage: python3 scripts/check_claims.py   (run from the pack directory)
Writes nothing. Exit 0 iff all pointers resolve.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True

PACK = Path(__file__).resolve().parent.parent

FILE_TOKEN = re.compile(r"^[\w./-]+\.(json|txt|log|md|py)$")
SCRIPT_TOKEN = re.compile(r"^[\w./-]+\.(py|sh)$")
SECTION_RE = re.compile(r"section (\d+(?:\.\d+)*)")


def load_json(path: Path):
    return json.loads(path.read_text())


def resolve_json_pointer(doc, pointer: str) -> list:
    """Resolve a JSON Pointer (with `*` wildcard segments). A segment
    that is exactly `*` matches all keys at that level; a segment
    ending in `*` (e.g. `ML-DSA-*`) matches all keys with that
    prefix. Returns the list of resolved values (empty if it does
    not resolve)."""
    parts = [p.replace("~1", "/").replace("~0", "~")
             for p in pointer.lstrip("/").split("/") if p != ""]
    current: list = [doc]
    for part in parts:
        nxt: list = []
        for node in current:
            if not isinstance(node, dict):
                continue
            if part == "*":
                nxt.extend(node.values())
            elif part.endswith("*"):
                prefix = part[:-1]
                nxt.extend(v for k, v in node.items()
                           if k.startswith(prefix))
            elif part in node:
                nxt.append(node[part])
        current = nxt
        if not current:
            return []
    return [v for v in current if v is not None]


def resolve_dotted(doc, dotted: str) -> list:
    """Resolve a dotted key path (with `*` wildcard segments; a
    segment ending in `*` matches all keys with that prefix)."""
    parts = dotted.split(".")
    current: list = [doc]
    for part in parts:
        nxt: list = []
        for node in current:
            if not isinstance(node, dict):
                continue
            if part == "*":
                nxt.extend(node.values())
            elif part.endswith("*"):
                prefix = part[:-1]
                nxt.extend(v for k, v in node.items()
                           if k.startswith(prefix))
            elif part in node:
                nxt.append(node[part])
        current = nxt
        if not current:
            return []
    return [v for v in current if v is not None]


def key_exists_anywhere(doc, key: str) -> bool:
    if isinstance(doc, dict):
        if key in doc:
            return True
        return any(key_exists_anywhere(v, key) for v in doc.values())
    if isinstance(doc, list):
        return any(key_exists_anywhere(v, key) for v in doc)
    return False


def substring_in_text(text: str, token: str) -> bool:
    pattern = re.escape(token).replace(r"\*", ".*")
    return re.search(pattern, text) is not None


def check_row(cid: str, output_cell: str) -> list[str]:
    """Check one claim row's Output cell. Returns a list of failures
    (empty means the row resolves)."""
    failures: list[str] = []
    if "No output" in output_cell:
        # UNTESTABLE row: no output pointer to resolve, by design —
        # but any file/section reference it cites (e.g. "see
        # `research/research-report.md` section 4") is still
        # checked: a pointer to a missing file or section is a
        # broken reference, not an open question.
        for tok in re.findall(r"`([^`]+)`", output_cell):
            if FILE_TOKEN.match(tok) and not (PACK / tok).is_file():
                failures.append(f"{cid}: file {tok} does not exist")
        segments = re.split(r"(`[^`]+`)", output_cell)
        pending_file: Path | None = None
        for seg in segments:
            m = re.fullmatch(r"`([^`]+)`", seg or "")
            if m and FILE_TOKEN.match(m.group(1)):
                pending_file = PACK / m.group(1)
                continue
            for sec in SECTION_RE.findall(seg or ""):
                if pending_file is not None \
                        and pending_file.suffix == ".md":
                    text = pending_file.read_text(errors="replace")
                    if not re.search(rf"^#+\s+{re.escape(sec)}\b",
                                     text, re.MULTILINE):
                        failures.append(
                            f"{cid}: section {sec} not found as a heading "
                            f"in {pending_file.name}")
        return failures
    tokens = re.findall(r"`([^`]+)`", output_cell)
    if not tokens:
        return [f"{cid}: Output cell has no checkable pointer"]
    current_file: Path | None = None
    current_text: str | None = None
    current_json = None
    # Plain-text "section X.Y" after a .md token: check the heading.
    # Split the cell into segments per file token to scope sections.
    segments = re.split(r"(`[^`]+`)", output_cell)
    pending_file: Path | None = None
    for seg in segments:
        m = re.fullmatch(r"`([^`]+)`", seg or "")
        if m:
            tok = m.group(1)
            if FILE_TOKEN.match(tok):
                pending_file = PACK / tok
                current_file = pending_file
                if not pending_file.is_file():
                    failures.append(f"{cid}: file {tok} does not exist")
                    current_text = None
                    current_json = None
                    continue
                current_text = pending_file.read_text(errors="replace")
                current_json = (load_json(pending_file)
                                if tok.endswith(".json") else None)
                continue
            if current_file is None:
                failures.append(f"{cid}: pointer {tok!r} has no file")
                continue
            if current_file.suffix == ".json":
                if tok.startswith("/"):
                    vals = resolve_json_pointer(current_json, tok)
                elif "." in tok:
                    vals = resolve_dotted(current_json, tok)
                else:
                    vals = ([tok] if key_exists_anywhere(current_json, tok)
                            else [])
                if not vals:
                    failures.append(
                        f"{cid}: {tok!r} does not resolve in "
                        f"{current_file.name}")
            else:
                if not substring_in_text(current_text or "", tok):
                    failures.append(
                        f"{cid}: {tok!r} not found in "
                        f"{current_file.name}")
        else:
            # Plain text between tokens: check "section X.Y" claims
            # against the most recent .md file.
            for sec in SECTION_RE.findall(seg or ""):
                if pending_file is not None and pending_file.suffix == ".md":
                    text = pending_file.read_text(errors="replace")
                    if not re.search(rf"^#+\s+{re.escape(sec)}\b",
                                     text, re.MULTILINE):
                        failures.append(
                            f"{cid}: section {sec} not found as a heading "
                            f"in {pending_file.name}")
    return failures


def main() -> int:
    index = PACK / "reports" / "claim-index.md"
    rows = []
    for line in index.read_text().splitlines():
        if not line.startswith("| C"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 6:
            continue
        rows.append((cells[0], cells[3], cells[4]))
    print(f"=== check_claims.py: resolving pointers for {len(rows)} claims ===")
    all_failures: list[str] = []
    for cid, scenario_cell, output_cell in rows:
        # Scenario cell: a backticked .py/.sh path must exist.
        for tok in re.findall(r"`([^`]+)`", scenario_cell):
            if SCRIPT_TOKEN.match(tok) and not (PACK / tok).is_file():
                all_failures.append(
                    f"{cid}: scenario path {tok!r} does not exist")
                print(f"  FAIL {cid}: scenario path {tok!r} does not exist")
        failures = check_row(cid, output_cell)
        if failures:
            all_failures.extend(failures)
            for f in failures:
                print(f"  FAIL {f}")
        else:
            print(f"  PASS {cid}")
    print("")
    if all_failures:
        print(f"RESULT: FAIL — {len(all_failures)} pointer(s) do not resolve")
        return 1
    print(f"RESULT: all {len(rows)} claim rows resolve")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
