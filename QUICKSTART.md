# Source Code Anonymizer — Quick Start

## 1. Install

```bash
git clone https://gitlab.example.com/your-org/source-code-anonymizer.git
cd source-code-anonymizer
chmod +x install.sh && ./install.sh
source .venv/bin/activate
```

> Requires Python 3.9+ and ~6 GB free disk (LLM weights). On first run `install.sh` installs Ollama and pulls the model automatically.

---

## 2. Scan for PII — `plan.py`

```bash
python3 plan.py ~/my_project
```

Walks the source tree, sends each file to the LLM, and writes:

- **`pii-journal.log`** — one entry per PII-bearing line:
  ```
  # source: /Users/you/my_project

  /abs/path/to/File.java
  row.12 | * @author Marco Bianchi - Acme S.p.A. | * @author ANONY_badff3... ANONY_d9c031...
  row.25 | String pwd = "s3cr3t!"; | String pwd = ANONY_09dd06...; | SECURITY WARNING
  ```
- **`pii-mapping.json`** — `{ "ANONY_<md5>": "<original value>" }` — keep this secret, it holds all original PII.

```bash
# Options
python3 plan.py ~/my_project --ext .py     # scan Python files instead
python3 plan.py ~/my_project --workers 6   # more parallel LLM requests (faster)
python3 plan.py ~/my_project --debug       # print raw LLM responses
```

> **Review `pii-journal.log` before proceeding.** Lines tagged `SECURITY WARNING` contain hardcoded credentials that should be moved to a secrets manager.

---

## 3. Create anonymized copy — `anonym.py`

```bash
python3 anonym.py
```

Reads `pii-journal.log` (source path is embedded in it — no arguments needed) and applies **only** the listed changes. Output goes to:

```
<source_parent>/anonymized/<source_name>/
```

Everything else — blank lines, comments, formatting, line endings — is preserved byte-for-byte.

---

## 4. Rollback — `rollback.py`

```bash
python3 rollback.py ~/anonymized/my_project
```

Replaces all `ANONY_<md5>` tokens with original values from `pii-mapping.json`. The anonymized directory is **never modified**. A de-anonymized copy is created at:

```
~/rollback/my_project/
```

A **`rollback.log`** is written there, mirroring the journal format:

```
row.12 | ANONY_badff3... | Marco Bianchi
row.99 | ANONY_unknown.. | NOT_FOUND          ← token missing from mapping
```

Tokens present in the journal but absent from the target files are listed at the end under `Unmatched PII data from pii-journal.log`.

---

## Directory layout at a glance

```
~/
├── my_project/               original source — never touched
├── anonymized/my_project/    ANONY_ tokens in place of PII
└── rollback/my_project/      PII restored
    └── rollback.log
```

`pii-journal.log` and `pii-mapping.json` live in the `source_code_anonimizer/` project directory.
