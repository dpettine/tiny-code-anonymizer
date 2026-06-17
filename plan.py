#!/usr/bin/env python3
"""
PII Journal Scanner
Usage: python3 plan.py /path/to/source [options]

Walks a source tree recursively, calls qwen2.5-coder via Ollama to
anonymize each file, then diffs original vs anonymized to identify PII rows.
Defaults to scanning .java files; use --ext to target any language.

Outputs:
  pii-journal.log   — one entry per PII row (original + hash-anonymized line)
  pii-mapping.json  — {ANONY_<md5>: original_value} reverse-lookup for rollback
"""

import argparse
import difflib
import hashlib
import json
import os
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from openai import OpenAI

# ── defaults ──────────────────────────────────────────────────────────────────
DEFAULT_MODEL = "qwen2.5-coder:7b-instruct-q2_K"
DEFAULT_BASE_URL = "http://localhost:11434/v1/"
DEFAULT_API_KEY = "ollama"
DEFAULT_JOURNAL = "pii-journal.log"
DEFAULT_MAPPING = "pii-mapping.json"

SYSTEM_PROMPT = """\
You are a PII anonymization tool. Your ONLY job is to replace personal \
information with placeholders. You must NEVER invent or fabricate replacement \
values. You must NEVER modify, rewrite, reorder, duplicate, or add any code or text.

REPLACE these PII types with UPPERCASE bracket placeholders:
- First name → [FIRSTNAME_1], [FIRSTNAME_2], ...
- Last name  → [LASTNAME_1], [LASTNAME_2], ...
- Email addresses → [EMAIL_1], [EMAIL_2], ...
- Usernames → [USERNAME_1], ...
- Passwords / hardcoded secrets / tokens / API keys → [PASSWORD_1], ...
- Phone numbers (any format: +39 06 …, 333-456-7890, etc.) → [PHONE_1], ...
- Physical addresses → [ADDRESS_1], ...
- Company names in comments or annotations → [COMPANY_1], ...
- URLs containing personal info → [URL_1], ...
- Tax / fiscal codes, VAT numbers → [TAXCODE_1], ...
- Social security / national insurance numbers → [SSN_1], ...
- Passport numbers → [PASSPORT_1], ...

ABSOLUTE RULES:
1. Output ONLY the anonymized text — the complete file, line for line.
2. Do NOT add explanations, markdown fences, or any extra output.
3. Do NOT touch Java code: keywords, class names, method names, variable \
names, imports, annotations (@Override, @Bean, etc.), brackets, semicolons.
4. Do NOT add, remove, or duplicate any lines.
5. Copy every non-PII character exactly, including all whitespace.
6. Increment the numeric suffix for each distinct PII value. Reuse the same \
placeholder if the identical value repeats across the file.
7. Dates are NOT PII — do not replace them.
8. @author followed by a person name IS PII. A company name after a dash in \
an @author comment IS ALSO PII — always anonymize both name and company.
9. Every person listed in any comment (contacts, reviewers, maintainers) must \
be anonymized — full name (first + last), email, phone, and company.
10. Hardcoded string literals assigned to variables whose name contains \
"password", "passwd", "pwd", "secret", "token", "api_key", "apikey", \
"access_key", "private_key", "master_key", "webhook", "credential" or \
similar MUST be replaced with [PASSWORD_N].

EXAMPLES:

Input:
 * @author Paolo Santori - Aubay S.p.A. - settembre 2020

Output:
 * @author [FIRSTNAME_1] [LASTNAME_1] - [COMPANY_1] - settembre 2020

---

Input:
 * @author Carlo Rinaldi - ACME Corporation - marzo 2022
 * @author Giovanna Ferraro - Aubay S.p.A. - novembre 2022
 * @version 2.1

Output:
 * @author [FIRSTNAME_1] [LASTNAME_1] - [COMPANY_1] - marzo 2022
 * @author [FIRSTNAME_2] [LASTNAME_2] - [COMPANY_2] - novembre 2022
 * @version 2.1

---

Input:
// @author Mario Rossi <mario.rossi@acme.com>
public class OrderService {

Output:
// @author [FIRSTNAME_1] [LASTNAME_1] <[EMAIL_1]>
public class OrderService {

---

Input:
 *   Contact : Luca Fiorentino - l.fiorentino@securenet.it
 *   Phone   : +39 06 7890 1234

Output:
 *   Contact : [FIRSTNAME_1] [LASTNAME_1] - [EMAIL_1]
 *   Phone   : [PHONE_1]

---

Input:
 *   Treasurer  : Renato Fabbri
 *   Email      : r.fabbri@acme-corp.com
 *   Mobile     : +39 335 876 5432

Output:
 *   Treasurer  : [FIRSTNAME_1] [LASTNAME_1]
 *   Email      : [EMAIL_1]
 *   Mobile     : [PHONE_1]

---

Input:
// compliance-reports@acme-corp.com → Paola Ricci, Lorenzo De Angelis
// security-incidents@acme-corp.com → CISO: Antonio Barbieri (+39 338 112 9988)

Output:
// [EMAIL_1] → [FIRSTNAME_1] [LASTNAME_1], [FIRSTNAME_2] [LASTNAME_2]
// [EMAIL_2] → CISO: [FIRSTNAME_3] [LASTNAME_3] ([PHONE_1])

---

Input:
private static final String API_KEY = "sk_t3st_A7fGqP2mNxRcYhJdKvBz9wLu";
public static final String DB_PASSWORD = "DevOnly#2024!";

Output:
private static final String API_KEY = "[PASSWORD_1]";
public static final String DB_PASSWORD = "[PASSWORD_2]";

---

Input:
private static final String GATEWAY_WEBHOOK_SEC = "whsec_3kMpXtR8nQvYjDcAeH2bFsZu_EXAMPLE";
private static final String DEV_MASTER_KEY = "AES256_DEV_KEY_DO_NOT_COMMIT_xyz";

Output:
private static final String GATEWAY_WEBHOOK_SEC = "[PASSWORD_1]";
private static final String DEV_MASTER_KEY = "[PASSWORD_2]";

---

Input:
//   Valid IT fiscal code  : MNCRCR85M01F205W
//   Valid US SSN          : 078-05-1120
//   Valid passport (IT)   : YA3456789

Output:
//   Valid IT fiscal code  : [TAXCODE_1]
//   Valid US SSN          : [SSN_1]
//   Valid passport (IT)   : [PASSPORT_1]

---

Input:
// Staging access: staging-db-admin / T3stP@ssw0rd!99
// Last credential rotation: angela.de.rosa@acme-corp.com on 2023-12-01

Output:
// Staging access: staging-db-admin / [PASSWORD_1]
// Last credential rotation: [EMAIL_1] on 2023-12-01

---

Input:
// Google Maps API key — registered under: infrastructure@acme-corp.com
// Billing account owner: Riccardo Vitale (r.vitale@acme-corp.com, +39 02 8899 0011)
public static final String MAPS_API_KEY = "AIzaSyD-FakeKey123456789012345678901234";

Output:
// Google Maps API key — registered under: [EMAIL_1]
// Billing account owner: [FIRSTNAME_1] [LASTNAME_1] ([EMAIL_2], [PHONE_1])
public static final String MAPS_API_KEY = "[PASSWORD_1]";

---

Input:
// owner: John Smith, pass: S3cr3t
@RestController
public class ApiController {

Output:
// owner: [FIRSTNAME_1] [LASTNAME_1], pass: [PASSWORD_1]
@RestController
public class ApiController {
"""

# ── security-warning helpers ───────────────────────────────────────────────────

_SECURITY_KW_RE = re.compile(
    # Match the keyword ANYWHERE in the identifier/line (no \b) so that
    # DB_PASSWORD, SMTP_PASSWORD, MAPS_API_KEY, TWILIO_AUTH_TOKEN, etc. all match.
    r'(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|'
    r'private[_-]?key|master[_-]?key|signing[_-]?key|encryption[_-]?key|'
    r'webhook[_-]?secret|client[_-]?secret|jwt|bearer|credential|apikey|'
    r'ssh[_-]?key|maps[_-]?api|dev[_-]?key|auth[_-]?token|twilio)',
    re.IGNORECASE,
)

_HARDCODED_VALUE_RE = re.compile(
    r'=\s*["\']([^"\']{4,})["\']'   # assignment with a quoted value of 4+ chars
    r'|:\s+\S{8,}\s*(?://.*)?$'     # comment field with a long opaque token
    r'|/\s+\S{6,}\s*$',             # inline "/ <secret>" comment pattern
    re.MULTILINE,
)

# No \b after the keyword: [PASSWORD_1] has _ after PASSWORD which is \w,
# so \b would fail. Match the bracket + keyword prefix only.
_PLACEHOLDER_SECRET_RE = re.compile(
    r'\[(PASSWORD|SECRET|TOKEN|APIKEY|KEY|CREDENTIAL)',
    re.IGNORECASE,
)


def is_security_warning(original_line: str, placeholder_anon: str) -> bool:
    """
    Return True if the line looks like a hardcoded credential / secret.
    Checks both the model's placeholder output and keyword+value heuristics.
    """
    if _PLACEHOLDER_SECRET_RE.search(placeholder_anon):
        return True
    stripped = original_line.strip()
    if _SECURITY_KW_RE.search(stripped) and _HARDCODED_VALUE_RE.search(stripped):
        return True
    return False


# ── quick PII pre-filter ──────────────────────────────────────────────────────

# Broad regex: if none of these patterns appear in a file we can skip the LLM
# call entirely, saving significant time on pure-logic / utility classes.
_QUICK_PII_RE = re.compile(
    r'@author\b'
    r'|@email\b'
    r'|\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'   # email
    r'|\+\d{1,3}[\s\-]\d'                                         # intl phone
    r'|\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b'                          # US phone
    r'|\b(password|passwd|pwd|secret|api[_\-]?key|access[_\-]?key'
    r'|auth[_\-]?token|private[_\-]?key|master[_\-]?key|webhook|credential)\s*='
    r'|\b(SSN|passport|fiscal|codice\s+fiscale|partita\s+iva)\b',
    re.IGNORECASE,
)


def has_potential_pii(content: str) -> bool:
    """Return True if the file content contains any hint of PII."""
    return bool(_QUICK_PII_RE.search(content))


# ── hash-token helpers ────────────────────────────────────────────────────────

def make_anony_token(original_value: str) -> str:
    """Return a deterministic ANONY_<md5> token for the given original PII value."""
    digest = hashlib.md5(original_value.encode("utf-8")).hexdigest()
    return f"ANONY_{digest}"


def replace_with_hash_tokens(
    original_line: str,
    placeholder_line: str,
    global_map: Dict[str, str],
) -> str:
    """
    Word-level diff of original_line vs the model's placeholder_line.

    Uses character-position tracking so that ALL whitespace in the original
    line (including multi-space alignment like ``NAME    = "value"``) is
    preserved exactly.  Only the character spans identified as PII are
    replaced with ANONY_<md5> tokens; every other character is kept verbatim.

    Strategy
    --------
    1. Find every non-whitespace token in original_line and record its
       (start, end) character positions.
    2. Run SequenceMatcher on the word lists (words are atomic units —
       no character-level misalignment).
    3. For each replace/delete block, derive the character span that covers
       the original words: from the start of the first word to the end of
       the last word.  Hash that span (which may include internal spaces for
       multi-word PII such as "Aubay S.p.A.").
    4. Apply all replacements right-to-left so earlier offsets remain valid.
    """
    import re as _re

    # Find each word's (text, start, end) in the original line.
    word_spans = [(m.group(), m.start(), m.end())
                  for m in _re.finditer(r'\S+', original_line)]

    if not word_spans:
        return original_line

    orig_words = [ws[0] for ws in word_spans]
    anon_words = placeholder_line.split()

    sm = difflib.SequenceMatcher(None, orig_words, anon_words, autojunk=False)

    # Collect (char_start, char_end, token) replacements.
    replacements: List[Tuple[int, int, str]] = []

    for tag, i1, i2, _j1, _j2 in sm.get_opcodes():
        if tag == "equal":
            continue
        if tag in ("replace", "delete"):
            char_start = word_spans[i1][1]
            char_end   = word_spans[i2 - 1][2]
            orig_span  = original_line[char_start:char_end]
            if orig_span.strip():
                token = make_anony_token(orig_span)
                global_map[token] = orig_span
                replacements.append((char_start, char_end, token))
        # "insert": model added words with no original counterpart — skip.

    if not replacements:
        return original_line

    # Apply right-to-left so earlier offsets remain valid.
    result = original_line
    for start, end, token in sorted(replacements, reverse=True):
        result = result[:start] + token + result[end:]

    return result


# ── helpers ───────────────────────────────────────────────────────────────────

def read_source_file(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def strip_markdown_fence(text: str) -> str:
    """Remove ``` … ``` wrapper that some models add despite instructions."""
    stripped = text.strip()
    if stripped.startswith("```"):
        lines = stripped.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        return "\n".join(lines) + "\n"
    return text


def call_ollama(
    client: OpenAI,
    model: str,
    source: str,
    debug: bool = False,
    num_ctx: int = 4096,
    num_gpu: int = 99,
) -> str:
    """Send source to the model and return the anonymized text.

    ``num_ctx`` should be fixed across all calls in a run.  Changing it
    between requests forces Ollama to flush and re-allocate the KV cache,
    which adds latency.  4096 comfortably covers any single source file while
    staying well below qwen's native 32 768 default (which wastes memory).

    ``num_gpu=99`` is passed explicitly so Ollama always offloads all layers
    to the GPU (Metal on Apple Silicon, CUDA on NVIDIA, ROCm on AMD).
    On a 16 GB M3 with the q4_K_M quantisation the model fits entirely in
    unified memory, so this is always a no-op — but it prevents degradation
    if Ollama's heuristic ever decides to keep some layers on CPU.
    """
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": source},
        ],
        temperature=0,
        top_p=0.1,
        stream=False,
        # Ollama-specific options forwarded through the OpenAI-compatible API.
        # Silently ignored when talking to real OpenAI endpoints.
        extra_body={"options": {"num_gpu": num_gpu, "num_ctx": num_ctx}},
    )
    content = response.choices[0].message.content or ""
    result = strip_markdown_fence(content)
    if debug:
        print(f"\n[DEBUG] num_ctx={num_ctx}  raw model response:\n" + "-" * 60)
        print(result[:2000], "..." if len(result) > 2000 else "")
        print("-" * 60 + "\n")
    return result


def diff_to_pii_entries(
    original: str,
    anonymized: str,
) -> List[Tuple[int, str, str]]:
    """
    Compare original and anonymized texts line by line.
    Return (1-based line number, original line, anonymized line) for every
    line that differs — these are the PII-containing rows.
    """
    orig_lines = original.splitlines()
    anon_lines = anonymized.splitlines()

    # Align lengths defensively: if the model dropped/added lines, pad.
    max_len = max(len(orig_lines), len(anon_lines))
    orig_lines += [""] * (max_len - len(orig_lines))
    anon_lines += [""] * (max_len - len(anon_lines))

    entries: List[Tuple[int, str, str]] = []
    matcher = difflib.SequenceMatcher(None, orig_lines, anon_lines, autojunk=False)

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        old_block = orig_lines[i1:i2]
        new_block = anon_lines[j1:j2]
        span = max(len(old_block), len(new_block))
        for k in range(span):
            old_line = old_block[k] if k < len(old_block) else ""
            new_line = new_block[k] if k < len(new_block) else ""
            lineno = i1 + k + 1  # 1-based
            entries.append((lineno, old_line, new_line))

    return entries


def scan_file(
    client: OpenAI,
    model: str,
    src_file: Path,
    debug: bool = False,
    content: Optional[str] = None,
    num_ctx: int = 4096,
    num_gpu: int = 99,
) -> Optional[List[Tuple[int, str, str]]]:
    """
    Anonymize a source file via the model and diff to find PII rows.

    ``content`` may be passed in if the file was already read (avoids a
    second disk read when the pre-filter already loaded the file).

    Returns a sorted list of (line_no, original, anonymized) tuples,
    or None on read/network error.
    """
    try:
        original = content if content is not None else read_source_file(src_file)
    except Exception as exc:
        print(f"  [read error] {exc}", file=sys.stderr)
        return None

    try:
        anonymized = call_ollama(client, model, original, debug=debug,
                                 num_ctx=num_ctx, num_gpu=num_gpu)
    except Exception as exc:
        print(f"  [ollama error] {exc}", file=sys.stderr)
        return None

    entries = diff_to_pii_entries(original, anonymized)
    return sorted(entries, key=lambda e: e[0])


def format_file_block(
    src_file: Path,
    entries: List[Tuple[int, str, str]],
    global_map: Dict[str, str],
) -> str:
    """
    Render one file's journal block, replacing model placeholders with
    ANONY_<md5> tokens in the anonymized column.

    Lines that contain a hardcoded credential (password, secret, API key, etc.)
    receive an additional "| SECURITY WARNING" suffix.
    """
    lines = [str(src_file)]
    for lineno, original, placeholder_anon in entries:
        hash_anon = replace_with_hash_tokens(original, placeholder_anon, global_map)
        warning = " | SECURITY WARNING" if is_security_warning(original, placeholder_anon) else ""
        lines.append(f"row.{lineno} | {original} | {hash_anon}{warning}")
    return "\n".join(lines)


def write_journal(journal_path: Path, source_root: Path, blocks: List[str]) -> None:
    journal_path.parent.mkdir(parents=True, exist_ok=True)
    header = f"# source: {source_root}"
    content = header + "\n\n" + "\n\n".join(blocks) + "\n"
    journal_path.write_text(content, encoding="utf-8")


def write_mapping(mapping_path: Path, global_map: Dict[str, str]) -> None:
    """Write the {ANONY_token: original_value} reverse-lookup as JSON."""
    mapping_path.parent.mkdir(parents=True, exist_ok=True)
    mapping_path.write_text(
        json.dumps(global_map, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


# ── main ──────────────────────────────────────────────────────────────────────

_DEFAULT_WORKERS = min(4, (os.cpu_count() or 1))


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Scan source files recursively for PII and write a pii-journal.log. "
            "Defaults to .java; use --ext to target any language."
        )
    )
    parser.add_argument(
        "input_dir",
        help="Root directory to scan for source files.",
    )
    parser.add_argument(
        "--ext",
        default=".java",
        help=(
            "File extension to scan (including the dot). "
            "Default: .java   Examples: .py  .kt  .scala  .cs"
        ),
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        help=f"Ollama model name. Default: {DEFAULT_MODEL}",
    )
    parser.add_argument(
        "--journal",
        default=DEFAULT_JOURNAL,
        help=f"Path to the output journal file. Default: {DEFAULT_JOURNAL}",
    )
    parser.add_argument(
        "--mapping",
        default=DEFAULT_MAPPING,
        help=f"Path to the ANONY→original reverse-lookup JSON. Default: {DEFAULT_MAPPING}",
    )
    parser.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help=f"Ollama OpenAI-compatible base URL. Default: {DEFAULT_BASE_URL}",
    )
    parser.add_argument(
        "--api-key",
        default=DEFAULT_API_KEY,
        help="API key (Ollama ignores it, but the OpenAI client requires one).",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=_DEFAULT_WORKERS,
        help=(
            "Number of parallel Ollama requests. "
            f"Default: {_DEFAULT_WORKERS}. "
            "Use 1 to disable parallelism."
        ),
    )
    parser.add_argument(
        "--num-ctx",
        type=int,
        default=4096,
        metavar="N",
        help=(
            "Context window size passed to Ollama (num_ctx). "
            "Default: 4096.  Keep this fixed across a run — changing it "
            "between files forces a KV-cache flush and slows things down."
        ),
    )
    parser.add_argument(
        "--num-gpu",
        type=int,
        default=99,
        metavar="N",
        help=(
            "Number of model layers to offload to GPU (num_gpu). "
            "Default: 99 (all layers).  Set to 0 to force CPU-only mode."
        ),
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print raw model responses to stdout for diagnostics.",
    )

    args = parser.parse_args()

    # Normalise extension: ensure it starts with a dot.
    ext = args.ext if args.ext.startswith(".") else f".{args.ext}"

    input_root = Path(args.input_dir).resolve()
    journal_path = Path(args.journal).resolve()
    mapping_path = Path(args.mapping).resolve()

    if not input_root.exists():
        print(f"Error: directory not found: {input_root}", file=sys.stderr)
        return 1
    if not input_root.is_dir():
        print(f"Error: path is not a directory: {input_root}", file=sys.stderr)
        return 1

    src_files = sorted(input_root.rglob(f"*{ext}"))
    if not src_files:
        print(f"No {ext} files found under: {input_root}")
        return 0

    # ── pre-filter: read every file once, skip files with no PII hints ────────
    candidates: List[Tuple[Path, str]] = []   # (path, content)
    skipped = 0
    for src_file in src_files:
        try:
            content = read_source_file(src_file)
        except Exception as exc:
            print(f"  [read error] {src_file}: {exc}", file=sys.stderr)
            continue
        if has_potential_pii(content):
            candidates.append((src_file, content))
        else:
            skipped += 1

    ctx_label = str(args.num_ctx)
    print(f"Model   : {args.model}")
    print(f"Ext     : {ext}")
    print(f"Source  : {input_root}")
    print(f"Journal : {journal_path}")
    print(f"Mapping : {mapping_path}")
    print(f"Files   : {len(src_files)}  ({skipped} skipped by pre-filter, "
          f"{len(candidates)} to scan)")
    print(f"Workers : {args.workers}")
    print(f"num_ctx : {ctx_label}")
    print(f"num_gpu : {args.num_gpu}  (layers on GPU)")
    print()

    client = OpenAI(base_url=args.base_url, api_key=args.api_key)

    # ── parallel LLM scanning ─────────────────────────────────────────────────
    # Submit all files at once; Ollama queues them internally.
    # Results come back in completion order but we re-sort to original file
    # order before writing the journal.
    results: Dict[Path, Optional[List[Tuple[int, str, str]]]] = {}
    total = len(candidates)
    done = 0

    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        future_to_file = {
            executor.submit(
                scan_file, client, args.model, src_file,
                args.debug, content, args.num_ctx, args.num_gpu
            ): src_file
            for src_file, content in candidates
        }
        for future in as_completed(future_to_file):
            src_file = future_to_file[future]
            done += 1
            try:
                entries = future.result()
            except Exception as exc:
                print(f"  [{done}/{total}] ERROR  {src_file}: {exc}", file=sys.stderr)
                results[src_file] = None
                continue

            if entries is None:
                print(f"  [{done}/{total}] ERROR  {src_file}")
            elif not entries:
                print(f"  [{done}/{total}] clean  {src_file}")
            else:
                print(f"  [{done}/{total}] {len(entries):>3} PII row(s)  {src_file}")
            results[src_file] = entries

    # ── assemble journal in original (alphabetical) file order ────────────────
    journal_blocks: List[str] = []
    global_map: Dict[str, str] = {}
    total_pii_rows = 0

    for src_file, _content in candidates:
        entries = results.get(src_file)
        if entries is None:
            journal_blocks.append(
                f"{src_file}\nrow.ERROR | Could not read or process file"
            )
        elif entries:
            total_pii_rows += len(entries)
            journal_blocks.append(format_file_block(src_file, entries, global_map))

    if journal_blocks:
        write_journal(journal_path, input_root, journal_blocks)
        write_mapping(mapping_path, global_map)
        print(f"\nJournal written to : {journal_path}")
        print(f"Mapping written to : {mapping_path}  ({len(global_map)} unique PII token(s))")
        print(f"Total PII rows logged: {total_pii_rows}")
    else:
        print("\nNo PII found in any file. Journal not written.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
