#!/usr/bin/env python3
"""
PII Anonymizer — apply journal changes to a source tree.

Usage:
    python3 anonym.py [--journal pii-journal.log]

Reads pii-journal.log produced by plan.py (which embeds the source directory
path) and applies ONLY the replacements listed there. Every other character in
every other line is preserved exactly as-is.

Output directory:
    <source_parent>/anonymized/<source_name>/

Example:
    python3 plan.py  ~/dpettine/example   # creates pii-journal.log
    python3 anonym.py                     # creates ~/dpettine/anonymized/example/
"""

import argparse
import shutil
import sys
from pathlib import Path
from typing import Dict

DEFAULT_JOURNAL = "pii-journal.log"

# Type alias: {absolute_path_str: {1_based_lineno: anonymized_line_content}}
JournalMap = Dict[str, Dict[int, str]]


# ── journal parsing ────────────────────────────────────────────────────────────

def parse_journal(journal_path: Path) -> tuple[Path, JournalMap]:
    """
    Parse pii-journal.log into (source_root, file→{lineno→anonymized_line}).

    Expected format (produced by plan.py):

        # source: /abs/path/to/source_dir

        /abs/path/File1.java
        row.13 | original line | anonymized line
        row.15 | original line | anonymized line

        /abs/path/File2.java
        row.5 | original line | anonymized line
    """
    result: JournalMap = {}
    source_root: Path | None = None
    current_file: str | None = None

    for raw in journal_path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()

        if not line:
            continue

        if line.startswith("# source:"):
            source_root = Path(line[len("# source:"):].strip())
            continue

        if line.startswith("row."):
            if current_file is None:
                continue
            # Split into at most 4 parts so that the optional "| SECURITY WARNING"
            # 4th field does not bleed into the anonymized-line field.
            parts = line.split(" | ", 3)
            if len(parts) < 3:
                continue
            tag = parts[0]          # "row.13" or "row.ERROR"
            row_id = tag[4:]        # "13" or "ERROR"
            if not row_id.isdigit():
                continue            # skip row.ERROR and malformed entries
            lineno = int(row_id)
            anonymized_line = parts[2]   # third field; parts[3] would be SECURITY WARNING
            result[current_file][lineno] = anonymized_line
        else:
            # Any non-empty, non-comment, non-row line is a file path header.
            current_file = line
            result.setdefault(current_file, {})

    if source_root is None:
        raise ValueError(
            "Journal is missing '# source:' header. "
            "Re-run plan.py to regenerate it."
        )

    return source_root, result


# ── file processing ────────────────────────────────────────────────────────────

def apply_replacements(original_text: str, replacements: Dict[int, str]) -> str:
    """
    Return original_text with only the lines listed in `replacements` changed.

    The original line ending (\n, \r\n, \r) is preserved on each replaced line
    so the output file is byte-for-byte identical to the source except for the
    PII tokens.
    """
    lines = original_text.splitlines(keepends=True)
    out: list[str] = []

    for i, original_line in enumerate(lines, start=1):
        if i in replacements:
            # Detect and preserve the original line ending.
            if original_line.endswith("\r\n"):
                ending = "\r\n"
            elif original_line.endswith("\n"):
                ending = "\n"
            elif original_line.endswith("\r"):
                ending = "\r"
            else:
                ending = ""
            out.append(replacements[i] + ending)
        else:
            out.append(original_line)

    return "".join(out)


def compute_output_root(source_root: Path) -> Path:
    """
    /Users/dpettine/example  →  /Users/dpettine/anonymized/example
    """
    return source_root.parent / "anonymized" / source_root.name


def process_tree(
    source_root: Path,
    output_root: Path,
    journal: JournalMap,
) -> tuple[int, int]:
    """
    Walk the entire source tree and write to output_root.

    - Files listed in journal with replacements: apply changes, write.
    - All other files: copy as-is (shutil.copy2 preserves metadata).

    Returns (anonymized_count, copied_count).
    """
    anonymized = 0
    copied = 0

    for src_file in sorted(source_root.rglob("*")):
        if not src_file.is_file():
            continue

        rel = src_file.relative_to(source_root)
        dst_file = output_root / rel
        dst_file.parent.mkdir(parents=True, exist_ok=True)

        file_key = str(src_file)
        line_map = journal.get(file_key, {})

        if line_map:
            original = src_file.read_text(encoding="utf-8", errors="replace")
            modified = apply_replacements(original, line_map)
            dst_file.write_text(modified, encoding="utf-8")
            print(f"  anonymized ({len(line_map)} row(s)): {rel}")
            anonymized += 1
        else:
            shutil.copy2(src_file, dst_file)
            copied += 1

    return anonymized, copied


# ── main ──────────────────────────────────────────────────────────────────────

def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Apply PII journal changes to a source tree and write "
            "anonymized files to <source_parent>/anonymized/<source_name>/. "
            "The source directory is read from the journal — no path argument needed."
        )
    )
    parser.add_argument(
        "--journal",
        default=DEFAULT_JOURNAL,
        help=f"Path to pii-journal.log produced by plan.py. Default: {DEFAULT_JOURNAL}",
    )

    args = parser.parse_args()

    journal_path = Path(args.journal).resolve()

    if not journal_path.exists():
        print(f"Error: journal not found: {journal_path}", file=sys.stderr)
        print("Run plan.py first to generate the journal.", file=sys.stderr)
        return 1

    # ── parse (source_root comes from journal header) ──
    try:
        source_root, journal = parse_journal(journal_path)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    output_root = compute_output_root(source_root)

    if not source_root.exists() or not source_root.is_dir():
        print(f"Error: source directory from journal not found: {source_root}", file=sys.stderr)
        return 1

    pii_file_count = sum(1 for v in journal.values() if v)

    print(f"Journal  : {journal_path}  ({pii_file_count} file(s) with PII)")
    print(f"Source   : {source_root}")
    print(f"Output   : {output_root}")
    print()

    # ── process ──
    anonymized, copied = process_tree(source_root, output_root, journal)

    print()
    print(f"Done.")
    print(f"  Anonymized : {anonymized} file(s)")
    print(f"  Copied     : {copied} file(s) (no PII changes)")
    print(f"  Output dir : {output_root}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
