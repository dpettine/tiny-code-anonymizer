#!/usr/bin/env bash
# launch-ollama.sh — start Ollama with performance-optimised settings.
#
# Supports:
#   Apple Silicon (M1/M2/M3/M4) — Metal GPU via Accelerate framework
#   Linux  NVIDIA                — CUDA (auto-detected by Ollama)
#   Linux  AMD                   — ROCm (auto-detected; may need HSA_OVERRIDE)
#
# Usage:
#   chmod +x launch-ollama.sh
#   ./launch-ollama.sh          # foreground (Ctrl-C to stop)
#   ./launch-ollama.sh &        # background

set -euo pipefail

# ── Flash Attention ────────────────────────────────────────────────────────
# Enables Flash Attention 2 kernel.  ~30–50 % speedup on long sequences.
# Works on Metal (M-series) and NVIDIA CUDA.  Safe to set unconditionally.
export OLLAMA_FLASH_ATTENTION=1

# ── KV-cache quantisation ─────────────────────────────────────────────────
# Stores key/value attention cache at 8-bit instead of 16-bit.
# Halves KV-cache VRAM, letting Ollama fit more layers on GPU.
# Options: f16 (default), q8_0, q4_0.  q8_0 has no visible quality loss.
export OLLAMA_KV_CACHE_TYPE=q8_0

# ── Parallel request slots ─────────────────────────────────────────────────
# How many simultaneous inference requests Ollama will queue.
# Match this with --workers in plan.py (default 4).
export OLLAMA_NUM_PARALLEL=4

# ── Keep model in memory ──────────────────────────────────────────────────
# Prevents the model from being evicted between plan.py worker calls.
# Increase if you have multiple models and need them all resident.
export OLLAMA_MAX_LOADED_MODELS=1

# ── Model keep-alive (seconds) ────────────────────────────────────────────
# How long to keep the model loaded after the last request.
# -1 = forever (reload only on explicit unload).
export OLLAMA_KEEP_ALIVE=-1

# ── Linux NVIDIA: explicit GPU selection (optional) ───────────────────────
# Uncomment and set to your GPU index if you have multiple GPUs.
# export CUDA_VISIBLE_DEVICES=0

# ── Linux AMD: ROCm version override (optional) ───────────────────────────
# Some AMD GPUs need an explicit GFX version override for ROCm.
# Uncomment and adjust if Ollama fails to detect your AMD GPU.
# export HSA_OVERRIDE_GFX_VERSION=11.0.0

# ── Apple Silicon: GPU overhead reservation ───────────────────────────────
# Reserves this many bytes of unified memory for the OS/display.
# Lowering it frees more for the model.  Default is ~512 MB.
# Uncomment if you want to squeeze out every last MB on a 16 GB M-series.
# export OLLAMA_GPU_OVERHEAD=268435456   # 256 MB

# ── Report active settings ────────────────────────────────────────────────
echo "Starting Ollama with performance settings:"
echo "  OLLAMA_FLASH_ATTENTION  = $OLLAMA_FLASH_ATTENTION"
echo "  OLLAMA_KV_CACHE_TYPE    = $OLLAMA_KV_CACHE_TYPE"
echo "  OLLAMA_NUM_PARALLEL     = $OLLAMA_NUM_PARALLEL"
echo "  OLLAMA_MAX_LOADED_MODELS= $OLLAMA_MAX_LOADED_MODELS"
echo "  OLLAMA_KEEP_ALIVE       = $OLLAMA_KEEP_ALIVE"
echo ""

exec ollama serve
