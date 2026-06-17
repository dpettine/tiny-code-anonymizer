#!/usr/bin/env python3
"""
PII Rollback — replace ANONY_ hash tokens with original PII values.

Usage:
    python3 rollback.py /path/to/anonymized/code [--mapping pii-mapping.json]
                                                  [--journal pii-journal.log]
                                                  [--log     rollback.log]

Reads pii-mapping.json and pii-journal.log produced by plan.py.

The anonymized source tree is NEVER modified.  Instead, a full copy is
created in a sibling "rollback" directory at the same level as the
"anonymized" directory, and token replacement is applied there:

    ~/                             (parent of all trees)
    ├── pii_test_app/              original source — untouched
    ├── anonymized/
    │   └── pii_test_app/          anonymized tree — untouched
    └── rollback/
        └── pii_test_app/          de-anonymized copy  ← output
            └── rollback.log       change log

rollback.log sections per file:
  row.N | ANONY_<md5>  | <original value>   — token restored
  row.N | ANONY_<md5>  | NOT_FOUND          — hash not in mapping

At the end of the log, a global section lists every journal entry whose
ANONY_ tokens were not found anywhere in the target directory tree
(i.e. PII that existed in the original source but was removed during
refactoring or not copied to the new code base).
"""

import argparse
import json
import re
import shutil
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

DEFAULT_MAPPING = "pii-mapping.json"
DEFAULT_JOURNAL = "pii-journal.log"
DEFAULT_LOG     = "rollback.log"

# Matches ANONY_<32 lowercase hex chars> anywhere in text.
ANONY_RE = re.compile(r"ANONY_[0-9a-f]{32}")

UNMATCHED_HEADER = "Unmatched PII data from pii-journal.log"
UNMATCHED_SEP    = "-" * 43


# ── data structures ───────────────────────────────────────────────────────────

@dataclass
class LogEntry:
    """One rollback.log line for a single token occurrence."""
    lineno: int
    token: str
    restored: str          # original value, or "NOT_FOUND"


@dataclass
class JournalEntry:
    """One row from pii-journal.log."""
    source_file: str       # absolute path of the original source file
    row_num: int
    original_line: str
    anon_line: str
    tokens: Set[str] = field(default_factory=set)


# ── loaders ───────────────────────────────────────────────────────────────────

def load_mapping(mapping_path: Path) -> Dict[str, str]:
    """Return {ANONY_token: original_value} from pii-mapping.json."""
    raw = json.loads(mapping_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("pii-mapping.json must contain a JSON object.")
    return raw


def parse_journal(journal_path: Path) -> List[JournalEntry]:
    """
    Parse pii-journal.log and return a list of JournalEntry objects.
    Ignores the '# source:' header line and blank lines.
    The optional 4th '| SECURITY WARNING' field is stripped automatically.
    """
    entries: List[JournalEntry] = []
    current_file: Optional[str] = None

    for raw in journal_path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if not line or line.startswith("# source:"):
            continue
        if line.startswith("row."):
            if current_file is None:
                continue
            # Split into at most 4 parts so the optional "| SECURITY WARNING"
            # 4th field does not bleed into the anonymized-line field.
            parts = line.split(" | ", 3)
            if len(parts) < 3:
                continue
            row_id = parts[0][4:]           # strip "row."
            if not row_id.isdigit():
                continue
            anon_line = parts[2]            # parts[3] would be SECURITY WARNING
            entry = JournalEntry(
                source_file=current_file,
                row_num=int(row_id),
                original_line=parts[1],
                anon_line=anon_line,
                tokens=set(ANONY_RE.findall(anon_line)),
            )
            entries.append(entry)
        else:
            current_file = line

    return entries


# ── file processing ───────────────────────────────────────────────────────────

def restore_file(
    dst_path: Path,
    mapping: Dict[str, str],
) -> Tuple[List[LogEntry], Set[str]]:
    """
    Replace ANONY_ tokens in ``dst_path`` and return (log_entries, found_tokens).

    ``dst_path`` is a file in the rollback copy — the original anonymized file
    is never touched.

    log_entries — one LogEntry per unique (lineno, token) occurrence found.
    found_tokens — every ANONY_ token seen in this file (known or unknown).
    Skips binary/unreadable files silently (returns empty results).
    """
    try:
        content = dst_path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, PermissionError):
        return [], set()

    if not ANONY_RE.search(content):
        return [], set()

    log_entries: List[LogEntry] = []
    found_tokens: Set[str] = set()
    out_lines: List[str] = []
    seen: Set[Tuple[int, str]] = set()   # deduplicate (lineno, token) pairs

    for lineno, line in enumerate(content.splitlines(keepends=True), start=1):
        tokens_here = ANONY_RE.findall(line)
        for token in tokens_here:
            found_tokens.add(token)
            key = (lineno, token)
            if key not in seen:
                seen.add(key)
                restored = mapping.get(token, "NOT_FOUND")
                log_entries.append(LogEntry(lineno, token, restored))
            if token in mapping:
                line = line.replace(token, mapping[token])
            # unknown tokens are left as-is in the file
        out_lines.append(line)

    dst_path.write_text("".join(out_lines), encoding="utf-8")
    return log_entries, found_tokens


# ── log formatting ────────────────────────────────────────────────────────────

def format_file_block(file_path: Path, entries: List[LogEntry]) -> str:
    lines = [str(file_path)]
    for e in entries:
        lines.append(f"row.{e.lineno} | {e.token} | {e.restored}")
    return "\n".join(lines)


def format_unmatched_section(
    journal_entries: List[JournalEntry],
    found_tokens: Set[str],
) -> Optional[str]:
    """
    Build the 'Unmatched PII data' section for journal entries whose tokens
    were not found anywhere in the target directory.
    Returns None if every journal entry was covered.
    """
    # Group unmatched entries by original source file.
    by_file: Dict[str, List[JournalEntry]] = {}
    for je in journal_entries:
        if je.tokens and not je.tokens.issubset(found_tokens):
            by_file.setdefault(je.source_file, []).append(je)

    if not by_file:
        return None

    lines = [UNMATCHED_HEADER, UNMATCHED_SEP]
    for source_file, file_entries in sorted(by_file.items()):
        lines.append(source_file)
        for je in file_entries:
            lines.append(
                f"row.{je.row_num} | {je.original_line} | {je.anon_line}"
            )
        lines.append("")   # blank line between file groups

    return "\n".join(lines).rstrip()


def compute_rollback_root(target_root: Path) -> Path:
    """
    Derive the rollback output directory from the anonymized target path.

    Convention (mirrors anonym.py):
        <base>/anonymized/<name>  →  <base>/rollback/<name>

    If target_root is not inside an 'anonymized' directory, fall back to
        <target_parent>/rollback/<name>
    """
    if target_root.parent.name == "anonymized":
        return target_root.parent.parent / "rollback" / target_root.name
    return target_root.parent / "rollback" / target_root.name


def write_log(
    log_path: Path,
    source_root: Path,
    rollback_root: Path,
    file_blocks: List[str],
    unmatched: Optional[str],
) -> None:
    parts = [
        f"# source (anonymized) : {source_root}",
        f"# rollback            : {rollback_root}",
    ]
    if file_blocks:
        parts.append("\n".join(file_blocks))
    if unmatched:
        parts.append(unmatched)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    log_path.write_text("\n\n".join(parts) + "\n", encoding="utf-8")


# ── main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Copy an anonymized source tree to a 'rollback' directory and "
            "replace ANONY_<md5> tokens with their original PII values. "
            "The anonymized directory is left completely untouched. "
            "rollback.log is written inside the rollback output directory."
        )
    )
    parser.add_argument(
        "target_dir",
        help=(
            "Root of the anonymized source tree to de-anonymize "
            "(e.g. ~/anonymized/pii_test_app).  "
            "This directory is NOT modified — a copy is created under "
            "<parent>/rollback/<name>/."
        ),
    )
    parser.add_argument(
        "--mapping",
        default=DEFAULT_MAPPING,
        help=f"pii-mapping.json from plan.py. Default: {DEFAULT_MAPPING}",
    )
    parser.add_argument(
        "--journal",
        default=DEFAULT_JOURNAL,
        help=(
            f"pii-journal.log from plan.py (used to detect unmatched PII). "
            f"Default: {DEFAULT_JOURNAL}"
        ),
    )
    parser.add_argument(
        "--log",
        default=None,
        help=(
            "Path for the rollback log. "
            "Default: <rollback_root>/rollback.log"
        ),
    )

    args = parser.parse_args()

    target_root  = Path(args.target_dir).resolve()
    mapping_path = Path(args.mapping).resolve()
    journal_path = Path(args.journal).resolve()

    # ── validation ──
    if not target_root.exists() or not target_root.is_dir():
        print(f"Error: not a directory: {target_root}", file=sys.stderr)
        return 1
    if not mapping_path.exists():
        print(f"Error: mapping not found: {mapping_path}", file=sys.stderr)
        print("Run plan.py first to generate pii-mapping.json.", file=sys.stderr)
        return 1
    if not journal_path.exists():
        print(f"Error: journal not found: {journal_path}", file=sys.stderr)
        print("Run plan.py first to generate pii-journal.log.", file=sys.stderr)
        return 1

    # ── derive rollback output directory ──
    rollback_root = compute_rollback_root(target_root)
    log_path = Path(args.log).resolve() if args.log else rollback_root / DEFAULT_LOG

    # ── load ──
    try:
        mapping = load_mapping(mapping_path)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"Error reading mapping: {exc}", file=sys.stderr)
        return 1

    journal_entries = parse_journal(journal_path)

    print(f"Mapping  : {mapping_path}  ({len(mapping)} token(s))")
    print(f"Journal  : {journal_path}  ({len(journal_entries)} row(s))")
    print(f"Source   : {target_root}  (anonymized — untouched)")
    print(f"Output   : {rollback_root}")
    print(f"Log      : {log_path}")
    print()

    # ── copy anonymized tree → rollback directory ──
    if rollback_root.exists():
        shutil.rmtree(rollback_root)
    shutil.copytree(target_root, rollback_root)
    print(f"  Copied {target_root.name} → {rollback_root}")
    print()

    # ── process files in the rollback copy ──
    all_found_tokens: Set[str] = set()
    file_blocks: List[str] = []
    total_restored = 0
    total_not_found = 0

    for path in sorted(rollback_root.rglob("*")):
        if not path.is_file():
            continue

        log_entries, found = restore_file(path, mapping)
        all_found_tokens |= found

        if not log_entries:
            continue

        rel = path.relative_to(rollback_root)
        restored_count  = sum(1 for e in log_entries if e.restored != "NOT_FOUND")
        not_found_count = sum(1 for e in log_entries if e.restored == "NOT_FOUND")
        total_restored  += restored_count
        total_not_found += not_found_count

        status_parts = []
        if restored_count:
            status_parts.append(f"{restored_count} restored")
        if not_found_count:
            status_parts.append(f"{not_found_count} NOT_FOUND")
        print(f"  {rel}  [{', '.join(status_parts)}]")

        file_blocks.append(format_file_block(path, log_entries))

    # ── unmatched journal entries ──
    unmatched = format_unmatched_section(journal_entries, all_found_tokens)
    unmatched_count = (
        sum(1 for je in journal_entries
            if je.tokens and not je.tokens.issubset(all_found_tokens))
        if journal_entries else 0
    )

    # ── write log inside the rollback directory ──
    write_log(log_path, target_root, rollback_root, file_blocks, unmatched)

    # ── summary ──
    print()
    print("Done.")
    print(f"  Anonymized source   : {target_root}  (unchanged)")
    print(f"  Rollback output     : {rollback_root}")
    print(f"  Tokens restored     : {total_restored}")
    if total_not_found:
        print(f"  Tokens NOT_FOUND    : {total_not_found}  (unknown hashes — left in files)")
    if unmatched_count:
        print(f"  Unmatched journal   : {unmatched_count} row(s) absent from target tree")
    print(f"  Rollback log        : {log_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
