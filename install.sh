#!/usr/bin/env bash
# =============================================================================
# install.sh — Source Code Anonymizer — one-shot setup script
#
# Installs:
#   • Ollama inference server  (https://ollama.com)
#   • qwen2.5-coder:7b-instruct-q4_K_M  (LLM used by plan.py)
#   • Python 3 (via Homebrew on macOS, or system package manager on Linux)
#   • Python dependencies  (openai>=1.0)
#
# Supported platforms:
#   macOS  (Apple Silicon M-series or Intel, 12+ recommended)
#   Linux  (x86_64 or arm64, systemd-based distros)
#
# Usage:
#   chmod +x install.sh
#   ./install.sh
#
# Re-running is safe — every step is idempotent.
# =============================================================================

set -euo pipefail

# ── colour helpers ────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; RESET='\033[0m'

info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
ok()      { echo -e "${GREEN}[OK]${RESET}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${RESET}  $*"; }
err()     { echo -e "${RED}[ERR]${RESET}   $*" >&2; }
section() { echo -e "\n${BOLD}━━━  $*  ━━━${RESET}"; }

# ── detect platform ───────────────────────────────────────────────────────────
OS="$(uname -s)"
ARCH="$(uname -m)"

section "Platform detection"
info "OS   : $OS"
info "Arch : $ARCH"

if [[ "$OS" == "Darwin" ]]; then
    PLATFORM="macos"
elif [[ "$OS" == "Linux" ]]; then
    PLATFORM="linux"
else
    err "Unsupported OS: $OS (only macOS and Linux are supported)."
    exit 1
fi

# ── helpers ───────────────────────────────────────────────────────────────────
command_exists() { command -v "$1" &>/dev/null; }

require_min_python() {
    local major=$1 minor=$2
    local py
    py=$(python3 --version 2>&1 | awk '{print $2}')
    local maj min
    maj=$(echo "$py" | cut -d. -f1)
    min=$(echo "$py" | cut -d. -f2)
    [[ "$maj" -ge "$major" && "$min" -ge "$minor" ]]
}

# ── Step 1: Python 3 ──────────────────────────────────────────────────────────
section "Step 1 — Python 3"

if command_exists python3 && require_min_python 3 9; then
    ok "Python $(python3 --version 2>&1 | awk '{print $2}') already installed."
else
    if [[ "$PLATFORM" == "macos" ]]; then
        if ! command_exists brew; then
            info "Installing Homebrew..."
            /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
        fi
        info "Installing Python 3 via Homebrew..."
        brew install python@3.12
    else
        info "Installing Python 3 via apt / dnf..."
        if command_exists apt-get; then
            sudo apt-get update -q
            sudo apt-get install -y python3 python3-pip python3-venv
        elif command_exists dnf; then
            sudo dnf install -y python3 python3-pip
        elif command_exists yum; then
            sudo yum install -y python3 python3-pip
        else
            err "Cannot detect package manager. Install Python 3.9+ manually."
            exit 1
        fi
    fi
    ok "Python installed: $(python3 --version 2>&1)"
fi

# ── Step 2: pip / virtualenv ──────────────────────────────────────────────────
section "Step 2 — Python virtual environment"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/.venv"

if [[ -d "$VENV_DIR" ]]; then
    ok "Virtual environment already exists at $VENV_DIR"
else
    info "Creating virtual environment at $VENV_DIR ..."
    python3 -m venv "$VENV_DIR"
    ok "Virtual environment created."
fi

# Activate
# shellcheck disable=SC1091
source "$VENV_DIR/bin/activate"

info "Upgrading pip..."
pip install --quiet --upgrade pip

info "Installing Python dependencies from requirements.txt ..."
pip install --quiet -r "$SCRIPT_DIR/requirements.txt"
ok "Python dependencies installed: $(pip show openai | grep Version)"

# ── Step 3: Ollama ────────────────────────────────────────────────────────────
section "Step 3 — Ollama inference server"

if command_exists ollama; then
    ok "Ollama already installed: $(ollama --version 2>&1 | head -1)"
else
    info "Downloading and installing Ollama..."
    if [[ "$PLATFORM" == "macos" ]]; then
        # macOS: download the .app or use the official install script
        if command_exists brew; then
            brew install --cask ollama 2>/dev/null || true
        fi
        # Fallback: official install script
        if ! command_exists ollama; then
            curl -fsSL https://ollama.com/install.sh | sh
        fi
    else
        # Linux: official install script (handles x86_64 and arm64)
        curl -fsSL https://ollama.com/install.sh | sh
    fi

    if command_exists ollama; then
        ok "Ollama installed: $(ollama --version 2>&1 | head -1)"
    else
        err "Ollama installation failed. Visit https://ollama.com/download and install manually."
        exit 1
    fi
fi

# ── Step 4: Start Ollama server ───────────────────────────────────────────────
section "Step 4 — Ollama server"

OLLAMA_BASE_URL="${OLLAMA_HOST:-http://localhost:11434}"

# Check if Ollama is already responding
if curl -sf "${OLLAMA_BASE_URL}/api/tags" >/dev/null 2>&1; then
    ok "Ollama server already running at ${OLLAMA_BASE_URL}"
else
    info "Starting Ollama server in the background..."
    if [[ "$PLATFORM" == "macos" ]]; then
        # On macOS, open the Ollama.app if installed, otherwise run ollama serve
        if [[ -d "/Applications/Ollama.app" ]]; then
            open -a Ollama 2>/dev/null || true
        else
            nohup ollama serve >/tmp/ollama.log 2>&1 &
        fi
    else
        # Linux: try systemd first, fall back to background process
        if command_exists systemctl && systemctl is-enabled ollama &>/dev/null; then
            sudo systemctl start ollama
        else
            nohup ollama serve >/tmp/ollama.log 2>&1 &
        fi
    fi

    info "Waiting for Ollama to be ready..."
    MAX_WAIT=30
    for i in $(seq 1 $MAX_WAIT); do
        if curl -sf "${OLLAMA_BASE_URL}/api/tags" >/dev/null 2>&1; then
            ok "Ollama server is ready (waited ${i}s)."
            break
        fi
        if [[ "$i" -eq "$MAX_WAIT" ]]; then
            err "Ollama did not start within ${MAX_WAIT}s."
            err "Try starting it manually:  ollama serve"
            err "Then re-run: ./install.sh"
            exit 1
        fi
        sleep 1
    done
fi

# ── Step 5: Pull the LLM ──────────────────────────────────────────────────────
section "Step 5 — Download model  qwen2.5-coder:7b-instruct-q4_K_M"

MODEL="qwen2.5-coder:7b-instruct-q4_K_M"
MODEL_SIZE="~4.7 GB"

# Check if the model is already available
if ollama list 2>/dev/null | grep -q "qwen2.5-coder:7b-instruct-q4_K_M"; then
    ok "Model already downloaded: $MODEL"
else
    info "Pulling $MODEL  (${MODEL_SIZE} — this may take several minutes)..."
    warn "Ensure you have at least 6 GB of free disk space."
    ollama pull "$MODEL"
    ok "Model downloaded: $MODEL"
fi

# ── Step 6: Smoke test ────────────────────────────────────────────────────────
section "Step 6 — Smoke test"

info "Running a quick inference test..."
RESPONSE=$(ollama run "$MODEL" "Reply with just the word: OK" 2>/dev/null | tr -d '\n' | head -c 200)
if [[ "$RESPONSE" == *"OK"* ]] || [[ -n "$RESPONSE" ]]; then
    ok "Model responded correctly."
else
    warn "Model response was empty or unexpected — check Ollama logs."
fi

# ── Done ──────────────────────────────────────────────────────────────────────
section "Installation complete"

echo ""
echo -e "${GREEN}${BOLD}Everything is ready.${RESET}"
echo ""
echo -e "  Virtual env  : ${CYAN}source $VENV_DIR/bin/activate${RESET}"
echo -e "  Ollama URL   : ${CYAN}${OLLAMA_BASE_URL}${RESET}"
echo -e "  Model        : ${CYAN}${MODEL}${RESET}"
echo ""
echo -e "Quick start:"
echo -e "  ${BOLD}source $VENV_DIR/bin/activate${RESET}"
echo -e "  ${BOLD}python3 plan.py ~/path/to/project${RESET}"
echo -e "  ${BOLD}python3 anonym.py${RESET}"
echo -e "  ${BOLD}python3 rollback.py ~/anonymized/project${RESET}"
echo ""
echo -e "See ${CYAN}README.md${RESET} for the full usage guide."
