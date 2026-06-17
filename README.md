# Tiny Code Anonymizer

A three-step CLI toolkit that detects, anonymizes, and reverses PII
(Personally Identifiable Information) in source trees using a local
[Ollama](https://ollama.com) LLM — **no data ever leaves your machine**.

> **Higher-recall variant** — uses `qwen2.5-coder:7b-instruct-q2_K` (~3.0 GB)
> instead of the standard `q4_K_M` (~4.7 GB).  Benchmarked on a 16 GB M3:
> **87 % recall, F1 = 91.6 %** — slightly better than q4_K_M (85 %, F1 = 90.4 %).
> Wall-clock time is identical (~23 min for 11 files): on M3 unified-memory GPUs
> both 7B models saturate the same compute path regardless of quantisation.

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture & workflow](#architecture--workflow)
3. [Prerequisites](#prerequisites)
4. [Installation](#installation)
5. [Project layout](#project-layout)
6. [Step-by-step usage](#step-by-step-usage)
   - [Step 1 — Scan & plan (`plan.py`)](#step-1--scan--plan-planpy)
   - [Step 2 — Anonymize (`anonym.py`)](#step-2--anonymize-anonympy)
   - [Step 3 — Rollback (`rollback.py`)](#step-3--rollback-rollbackpy)
7. [File formats](#file-formats)
   - [pii-journal.log](#pii-journallog)
   - [pii-mapping.json](#pii-mappingjson)
   - [rollback.log](#rollbacklog)
8. [PII types detected](#pii-types-detected)
9. [Security WARNING tag](#security-warning-tag)
10. [Directory conventions](#directory-conventions)
11. [Command reference](#command-reference)
12. [Performance tuning](#performance-tuning)
13. [Known limitations](#known-limitations)
14. [Troubleshooting](#troubleshooting)

---

## Overview

Source code often contains PII embedded in comments, Javadoc, docstrings,
and hardcoded literals — author names, email addresses, phone numbers, fiscal
codes, API keys, and more.

This toolkit lets you:

| Goal | Tool |
|------|------|
| Detect PII and produce an audit journal | `plan.py` |
| Create an anonymized copy of the source tree | `anonym.py` |
| Restore original PII values from the anonymized copy | `rollback.py` |

All PII is replaced with deterministic `ANONY_<md5>` tokens so that the
reverse mapping is always possible, and identical PII values always produce
the same token across the entire codebase.

---

## Architecture & workflow

```
┌─────────────────────────────────────────────────────────────────┐
│                        Your workstation                         │
│                                                                 │
│  ~/tiny_code_anonimizer/          (this project)             │
│    plan.py                                                      │
│    anonym.py                                                    │
│    rollback.py                                                  │
│    install.sh                                                   │
│                                                                 │
│  ~/my_project/                      (original source)          │
│                                                                 │
│  ~/anonymized/my_project/           (anonymized copy)          │
│                                                                 │
│  ~/rollback/my_project/             (de-anonymized copy)       │
│                                                                 │
│  Ollama (localhost:11434)           (local LLM server)         │
│    └── qwen2.5-coder:7b-instruct-q2_K                       │
└─────────────────────────────────────────────────────────────────┘

                    ┌──────────────┐
                    │  my_project/ │  original source
                    └──────┬───────┘
                           │ plan.py
                           ▼
               ┌───────────────────────┐
               │  pii-journal.log      │  which lines changed & how
               │  pii-mapping.json     │  token → original PII lookup
               └───────────┬───────────┘
                           │ anonym.py
                           ▼
               ┌───────────────────────┐
               │ anonymized/my_project │  ANONY_ tokens in place of PII
               └───────────┬───────────┘
           (share / refactor│/ audit)
                           │ rollback.py
                           ▼
               ┌───────────────────────┐
               │  rollback/my_project  │  original PII values restored
               │  rollback.log         │  log of every token replaced
               └───────────────────────┘
```

---

## Prerequisites

| Requirement | Minimum version | Notes |
|-------------|-----------------|-------|
| macOS or Linux | macOS 12+ / Ubuntu 20.04+ | Windows not tested |
| Python | 3.9+ | 3.11+ recommended |
| Disk space | 4 GB free | ~3.0 GB for the LLM weights |
| RAM | 8 GB | 16 GB recommended for comfortable M-series use |
| Ollama | latest | installed by `install.sh` |

> **Apple Silicon (M1/M2/M3/M4):** the model runs on the Neural Engine via
> Metal — inference is fast and silent. No GPU card needed.

---

## Installation

```bash
# 1. Clone this repository
git clone https://gitlab.example.com/your-org/tiny-code-anonymizer.git
cd tiny-code-anonymizer

# 2. Run the one-shot installer
chmod +x install.sh
./install.sh
```

The installer performs these steps automatically, **skipping any already-present components**:

1. Checks Python 3.9+ (installs via Homebrew on macOS or apt/dnf on Linux)
2. Creates a Python virtual environment at `.venv/`
3. Installs the `openai` Python package (used to call Ollama's OpenAI-compatible API)
4. Installs Ollama inference server
5. Starts the Ollama server
6. Downloads `qwen2.5-coder:7b-instruct-q2_K` (~3.0 GB)
7. Runs a smoke test to confirm the model responds

After installation, activate the virtual environment before running any script:

```bash
source .venv/bin/activate
```

---

## Project layout

```
tiny-code-anonymizer/
├── install.sh          # One-shot setup script
├── plan.py             # Step 1 — scan source tree, produce journal + mapping
├── anonym.py           # Step 2 — apply journal changes, create anonymized copy
├── rollback.py         # Step 3 — reverse anonymization into a rollback copy
├── requirements.txt    # Python dependencies  (openai>=1.0)
├── pii-journal.log     # Generated by plan.py  — do NOT edit manually
└── pii-mapping.json    # Generated by plan.py  — do NOT edit manually
```

**Runtime directories** (created automatically, never committed):

```
~/
├── my_project/                  original source  (read-only by these tools)
├── anonymized/
│   └── my_project/              ANONY-tokenized copy
└── rollback/
    └── my_project/
        └── rollback.log         de-anonymized copy + change log
```

---

## Step-by-step usage

### Step 1 — Scan & plan (`plan.py`)

`plan.py` walks the source tree, sends each file to the LLM for
anonymization, then diffs original vs anonymized output to record every
PII-bearing line in `pii-journal.log`. Defaults to `.java`; use `--ext`
to target any language (`.py`, `.kt`, `.scala`, `.cs`, …).

```bash
python3 plan.py ~/my_project
python3 plan.py ~/my_project --ext .py   # Python project
```

**What happens:**

1. Every source file is pre-filtered by a fast regex (files with no PII
   hint are skipped before calling the LLM).
2. Files are submitted to Ollama in parallel (default: 4 workers).
3. The LLM returns the full file with PII replaced by bracket placeholders
   such as `[FIRSTNAME_1]`, `[EMAIL_1]`, `[PASSWORD_1]`, etc.
4. Python diffs original vs LLM output line-by-line to find changed rows.
5. For each changed line, every replaced span is hashed with MD5:
   `ANONY_<32-hex-chars>` — the same PII value always produces the same token.
6. `pii-journal.log` and `pii-mapping.json` are written to the current
   working directory.

**Output:**

```
Model   : qwen2.5-coder:7b-instruct-q2_K
Ext     : .java
Source  : /Users/dpettine/my_project
Journal : /Users/dpettine/tiny_code_anonimizer/pii-journal.log
Mapping : /Users/dpettine/tiny_code_anonimizer/pii-mapping.json
Files   : 11  (0 skipped by pre-filter, 11 to scan)
Workers : 4

  [1/11] 8 PII row(s)  /Users/dpettine/my_project/src/.../Customer.java
  [2/11] 3 PII row(s)  /Users/dpettine/my_project/src/.../AppConfig.java
  ...

Journal written to : pii-journal.log
Mapping written to : pii-mapping.json  (168 unique PII token(s))
Total PII rows logged: 162
```

**Options:**

```
python3 plan.py <source_dir> [options]

Positional:
  source_dir          Root directory to scan for source files

Options:
  --ext EXT           File extension to scan (with dot)   Default: .java
                      Examples: .py  .kt  .scala  .cs  .go
  --model MODEL       Ollama model name
                      Default: qwen2.5-coder:7b-instruct-q2_K
  --journal FILE      Path for pii-journal.log   Default: pii-journal.log
  --mapping FILE      Path for pii-mapping.json  Default: pii-mapping.json
  --base-url URL      Ollama API base URL         Default: http://localhost:11434/v1/
  --workers N         Parallel Ollama requests    Default: 4
  --debug             Print raw LLM responses to stdout
```

> **Tip:** Review `pii-journal.log` before proceeding to Step 2.
> The journal is human-readable — cross-check detected PII against your
> knowledge of the codebase.

---

### Step 2 — Anonymize (`anonym.py`)

`anonym.py` reads `pii-journal.log` (which embeds the source path in its
header) and applies **only** the listed changes to a copy of the source tree.
Every other character in every other line is preserved byte-for-byte.

```bash
python3 anonym.py
```

No arguments needed — the source directory is read from the journal header.

**Output directory:**

```
<source_parent>/anonymized/<source_name>/
```

Example: if source is `~/my_project`, output is `~/anonymized/my_project/`.

**What it guarantees:**

- Only the rows listed in the journal are changed.
- All other lines (including blank lines and comments) are identical to the original.
- File line counts never change.
- Line endings (`\n`, `\r\n`, `\r`) are preserved per-line.

**Options:**

```
python3 anonym.py [options]

Options:
  --journal FILE    Path to pii-journal.log   Default: pii-journal.log
```

---

### Step 3 — Rollback (`rollback.py`)

`rollback.py` creates a de-anonymized copy of any directory that contains
`ANONY_<md5>` tokens. The **anonymized directory is never modified**.
The result is written to a sibling `rollback/` directory.

```bash
python3 rollback.py ~/anonymized/my_project
```

**Directory layout after rollback:**

```
~/
├── my_project/                  original — untouched
├── anonymized/my_project/       ANONY tokens — untouched
└── rollback/my_project/         original PII restored
    └── rollback.log             change log
```

> **Use case:** the anonymized source may be refactored, renamed, or sent
> to a third party.  Pass the refactored directory to `rollback.py` and it
> will restore all PII it can find via `pii-mapping.json`, flagging any
> `ANONY_` tokens that are absent from the mapping as `NOT_FOUND`.

**Options:**

```
python3 rollback.py <target_dir> [options]

Positional:
  target_dir        Directory containing ANONY_ tokens (anonymized source)

Options:
  --mapping FILE    pii-mapping.json from plan.py   Default: pii-mapping.json
  --journal FILE    pii-journal.log  from plan.py   Default: pii-journal.log
  --log     FILE    Override rollback log path
                    Default: <rollback_root>/rollback.log
```

---

## File formats

### pii-journal.log

Produced by `plan.py`. Records every PII-bearing line in the source tree.

```
# source: /Users/dpettine/my_project

/Users/dpettine/my_project/src/main/java/com/acme/model/Customer.java
row.12 | <original line> | <anonymized line>
row.13 | <original line> | <anonymized line>

/Users/dpettine/my_project/src/main/java/com/acme/config/AppConfig.java
row.25 | <original line> | <anonymized line> | SECURITY WARNING
row.33 | <original line> | <anonymized line> | SECURITY WARNING
```

**Fields:**

| Field | Meaning |
|-------|---------|
| `# source:` | Absolute path of the original source root (read by `anonym.py`) |
| File path | Absolute path of the source file |
| `row.N` | 1-based line number in the original file |
| Field 2 | Original line content |
| Field 3 | Anonymized line with `ANONY_<md5>` tokens |
| `SECURITY WARNING` | Optional 4th field — present when the line contains a hardcoded credential |

### pii-mapping.json

Produced by `plan.py`. A flat JSON object mapping every token to its original value.
Used by `rollback.py` to reverse the anonymization.

```json
{
  "ANONY_badff393d5c2d95d5713ac3c33c49708": "Marco Bianchi",
  "ANONY_d9c0319f591442e3137c8ef8179c1885": "Aubay S.p.A.",
  "ANONY_042e6aa2c61e229cadfcd39ed7f8127d": "giovanni.russo@example.it",
  ...
}
```

> Keep `pii-mapping.json` **secret** — it contains the original PII values.
> Store it separately from the anonymized code and protect it with the same
> controls you apply to the original source.

### rollback.log

Produced by `rollback.py`. Stored inside `rollback/<project_name>/`.

```
# source (anonymized) : /Users/dpettine/anonymized/my_project
# rollback            : /Users/dpettine/rollback/my_project

/Users/dpettine/rollback/my_project/src/main/java/com/acme/model/Customer.java
row.12 | ANONY_badff393d5c2d95d5713ac3c33c49708 | Marco Bianchi
row.13 | ANONY_5b477dc19fd62895aa51639b14533ee8 | Laura Ferragni

/Users/dpettine/rollback/my_project/src/main/java/com/acme/config/AppConfig.java
row.42 | ANONY_d0bef828c32429e057cc7ef7b40da230 | ACd3f7a1b2c4e5f6789012345<EXAMPLE>
row.99 | ANONY_000000000000000000000000deadbeef | NOT_FOUND

Unmatched PII data from pii-journal.log
-------------------------------------------
/Users/dpettine/my_project/src/main/java/com/acme/service/OldService.java
row.55 | * @author Carlo Bianchi | * @author ANONY_ab12... (token absent from target tree)
```

**Status markers:**

| Marker | Meaning |
|--------|---------|
| `<original value>` | Token was found and restored |
| `NOT_FOUND` | Token is not in `pii-mapping.json` (unknown hash — left in file) |
| `Unmatched PII data` section | Journal entries whose tokens were not present anywhere in the target directory (e.g. file was deleted or renamed during refactoring) |

---

## PII types detected

The LLM is instructed to detect and replace all of the following:

| Category | Example | Placeholder |
|----------|---------|-------------|
| First name | `Marco` | `[FIRSTNAME_1]` |
| Last name | `Bianchi` | `[LASTNAME_1]` |
| Email address | `m.bianchi@acme-corp.com` | `[EMAIL_1]` |
| Phone number | `+39 02 9876 5432` | `[PHONE_1]` |
| Physical address | `Via Garibaldi 18, 20121 Milano` | `[ADDRESS_1]` |
| Company name | `Aubay S.p.A.` | `[COMPANY_1]` |
| Italian fiscal code | `RSSGNN85T10F205V` | `[TAXCODE_1]` |
| VAT number | `IT03456781004` | `[TAXCODE_1]` |
| US Social Security Number | `532-88-1047` | `[SSN_1]` |
| Passport number | `YA4928301` | `[PASSPORT_1]` |
| Password / hardcoded secret | `DevOnly#2024!` | `[PASSWORD_1]` |
| API key / token | `sk_t3st_A7fG...` | `[PASSWORD_1]` |
| Webhook secret | `whsec_3kMp..._EXAMPLE` | `[PASSWORD_1]` |
| URL with personal info | `https://user:pass@host` | `[URL_1]` |

Dates, generic class names, method names, imports, and language keywords are
**never** modified.

---

## Security WARNING tag

When a line contains a hardcoded credential — a password, secret, API key,
private key, token, or similar value — the journal entry is tagged with a
fourth field `| SECURITY WARNING`:

```
row.25 | public static final String DB_PASSWORD = "DevOnly#2024!"; \
       | public static final String DB_PASSWORD = ANONY_09dd06... \
       | SECURITY WARNING
```

**Detection criteria (either condition triggers the tag):**

1. The LLM classified the value as `[PASSWORD_N]`, `[TOKEN_N]`, `[KEY_N]`,
   or `[CREDENTIAL_N]`.
2. The line contains a security keyword (`password`, `passwd`, `pwd`,
   `secret`, `api_key`, `access_key`, `auth_token`, `private_key`,
   `master_key`, `webhook`, `credential`, `jwt`, `bearer`, `twilio`, …)
   **and** a hardcoded quoted value or opaque token.

> Use the SECURITY WARNING lines as a checklist for credential hygiene — any
> flagged value should be moved to a secrets manager or environment variable.

---

## Directory conventions

The three runtime directories are always siblings, derived automatically:

```
<base>/
├── <project_name>/                  ← pass this to plan.py
├── anonymized/<project_name>/       ← created by anonym.py
└── rollback/<project_name>/         ← created by rollback.py
    └── rollback.log
```

This convention means you never need to specify output paths — the tools
derive them from the source path and from the `# source:` header embedded
in `pii-journal.log`.

---

## Command reference

```bash
# Activate environment (required before any script)
source .venv/bin/activate

# ── Scan a project for PII ───────────────────────────────────────────────────
python3 plan.py ~/my_project

# Scan a Python project
python3 plan.py ~/my_project --ext .py

# Scan with more parallel workers (faster on larger projects)
python3 plan.py ~/my_project --workers 6

# Debug: print raw LLM responses
python3 plan.py ~/my_project --debug

# Use a custom Ollama URL (e.g. remote server)
python3 plan.py ~/my_project --base-url http://192.168.1.100:11434/v1/

# ── Anonymize ────────────────────────────────────────────────────────────────
python3 anonym.py

# Use a journal from a non-default location
python3 anonym.py --journal /path/to/pii-journal.log

# ── Rollback ─────────────────────────────────────────────────────────────────
python3 rollback.py ~/anonymized/my_project

# Rollback with custom mapping/journal (if stored elsewhere)
python3 rollback.py ~/anonymized/my_project \
    --mapping /secure/vault/pii-mapping.json \
    --journal /secure/vault/pii-journal.log

# ── Ollama management ────────────────────────────────────────────────────────
# Start server manually
ollama serve

# Check running models
ollama list

# Remove the model to free disk space
ollama rm qwen2.5-coder:7b-instruct-q2_K

# Re-pull after removal
ollama pull qwen2.5-coder:7b-instruct-q2_K
```

---

## Performance tuning

| Parameter | Default | Guidance |
|-----------|---------|---------|
| `--workers` | 4 | Increase to 6–8 on large projects. Ollama queues excess requests internally. Decrease to 1 if you see out-of-memory errors. |
| `--model` | `qwen2.5-coder:7b-instruct-q2_K` | Default. Slightly higher recall than `q4_K_M` at the same wall-clock speed on M3. For a 2.4× speed-up (at ~47 % recall) use `qwen2.5-coder:3b-instruct-q4_K_M`. |
| Pre-filter | automatic | Files with no `@author`, email, phone, or credential hint are skipped before any LLM call. No tuning needed. |

**Measured throughput** on a MacBook Air M3 16 GB (4 workers):

| Model | 11 files | Recall |
|---|---|---|
| `qwen2.5-coder:7b-instruct-q2_K` (this project) | ~23 min | **87 %** |
| `qwen2.5-coder:7b-instruct-q4_K_M` (standard) | ~23 min | 85 % |
| `qwen2.5-coder:3b-instruct-q4_K_M` (micro) | ~10 min | 47 % |

> Both 7B models run at the same speed on M3 unified memory regardless of
> quantisation.  The only way to get a genuine speed-up is to drop to the 3B
> architecture (`micro_code_anonimizer`), which trades half the recall for 2.4×
> faster execution.

---

## Known limitations

1. **Model detection gaps** — the LLM may miss PII that does not match the
   patterns in its system prompt (e.g. PII in unusual comment styles,
   obfuscated variable names). Always review `pii-journal.log` manually
   before sharing anonymized code.

2. **Partial-line anonymization** — when the LLM anonymizes only part of a
   PII-bearing line (e.g. detects the name but misses the associated phone
   number), the remaining PII is left in plain text in the anonymized file.
   The journal row will show the line with some ANONY tokens and some
   plaintext PII.

3. **Extension-scoped scanning** — only files matching `--ext` (default
   `.java`) are scanned. Other file types (`.properties`, `.yaml`, `.xml`,
   `.py`, …) are not scanned unless you explicitly request them with `--ext`.
   Run `plan.py` multiple times with different `--ext` values to cover a
   multi-language project.

4. **No binary file support** — binary files are copied as-is and never
   scanned for tokens.

5. **Mapping is per-run** — `pii-mapping.json` is overwritten each time
   `plan.py` runs. Keep the mapping from each run archived alongside the
   anonymized code it produced.

---

## Troubleshooting

### `Error: model not found`

Ollama is running but the model has not been pulled:

```bash
ollama pull qwen2.5-coder:7b-instruct-q2_K
```

### `Connection refused` when calling Ollama

The Ollama server is not running:

```bash
ollama serve          # foreground (for debugging)
# or
nohup ollama serve &  # background
```

### LLM response is empty / plan.py reports 0 PII rows

- Run with `--debug` to inspect raw responses.
- The file may have been skipped by the pre-filter. Check whether it
  contains any of the PII hint patterns (`@author`, email, phone, credential).
- The model may have returned a markdown-fenced response — `plan.py`
  strips ``` fences automatically but very unusual wrapping may slip through.

### Journal row `row.ERROR`

`plan.py` could not read or process the file. Check file encoding (must be
UTF-8) and file permissions.

### `NOT_FOUND` entries in rollback.log

The `ANONY_` token in the target file is not present in `pii-mapping.json`.
Possible causes:

- The anonymized file was edited after anonymization and a token was introduced
  manually or by a merge.
- The wrong `pii-mapping.json` was used (each plan.py run produces its own).
- The token was corrupted (e.g. truncated by a diff tool).

`NOT_FOUND` tokens are left as-is in the rollback output file so you can
locate and handle them manually.

### Whitespace differences after rollback

If `pii-journal.log` was generated with a version of `plan.py` older than
the whitespace-preserving fix (June 2026), the anonymized column in the
journal may have collapsed alignment spaces. Re-running `plan.py` to
regenerate the journal with the current version resolves this.
