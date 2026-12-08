#!/usr/bin/env bash
# Graft Robotics Sleep-Time Consolidation Pipeline via Google Colab CLI (`colab_consolidate.sh`).
#
# Usage:
#   ./trainer/colab_consolidate.sh --gpu L4|A100|H100|G4 --mode vlm-lora|micro-head|smolvla|all [options]
#
# Safety & Cost Guardrails:
#   - `trap cleanup EXIT INT TERM` ALWAYS stops any active Colab runtime via `colab stop`
#     so compute units never idle-burn after training finishes or fails.
#   - Hardware Safety Boundary: 0 PL/SIL software training orchestration only. Never replaces
#     hardware safety controllers or hardwired ISO 13850 emergency stops, and never widens
#     ROBOT.md or Envelope 0.2 bounds.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GPU="L4"
MODE="all"
MODEL="gemma-4-e2b"
ADAPTER_ID="cell-vlm-lora-v1"
WORKSPACE="."
OUT_DIR=""
BENCH_DIR=""
MUJOCO_DIR=""
SYNTHETIC_VLM_COUNT="120"
SYNTHETIC_MICRO_COUNT="480"
EPOCHS="3"
EVAL_SAMPLES="40"
EXPORT_GGUF=0
EXPORT_MERGED_Q4=0
SYNC="none"
HF_REPO=""
DRIVE_DIR="/content/drive/MyDrive/graft-cell-adapters"
COLAB_AUTH="oauth2"
DRY_RUN=0
COLAB_SESSION_ID=""
COLAB_ACTIVE=0

usage() {
  cat <<'EOF'
Graft Robotics Google Colab CLI Sleep-Time Consolidation

Options:
  --gpu L4|A100|H100|G4            Target Colab GPU runtime (G4 = 96 GB Blackwell) [default: L4]
  --mode vlm-lora|micro-head|vlm+micro|smolvla|all   Consolidation mode [default: all]
  --model gemma-4-e2b|gemma-4-e4b|qwen3.5-2b  Base VLM preset [default: gemma-4-e2b]
  --auth oauth2|adc                Colab CLI auth strategy [default: oauth2]
  --workspace <dir>                Robot cell workspace containing .robot-gate/ [default: .]
  --bench-dir <dir>                Optional bench-record.json directory to ingest
  --mujoco-dir <dir>               Optional directory of MuJoCo .xml scenes to ingest
  --synthetic-vlm-count <int>      Synthetic VLM SFT sample count [default: 120]
  --synthetic-micro-count <int>    Synthetic T1 micro-head sample count [default: 480]
  --epochs <int>                   VLM LoRA training epochs [default: 3]
  --eval-samples <int>             Validation rows to evaluate live on Colab GPU [default: 40]
  --export-gguf                    Convert trained PEFT LoRA to Ollama/llama.cpp f16 GGUF on Colab
  --export-merged-q4               Merge LoRA into base model & quantize standalone Q4_K_M GGUF (mmap=true on Pi 5)
  --out-dir <dir>                  Output directory for datasets, adapters, eval gate
  --sync none|hf|drive             Checkpoint sync target [default: none]
  --hf-repo <org/repo>             Hugging Face Hub repo ID when --sync hf
  --drive-dir <path>               Google Drive destination when --sync drive
  --dry-run                        Run local dataset + dry-run trainers + local micro-head + eval gate (0 Colab units)
  -h, --help                       Show this help

Hardware Safety Boundary: 0 PL/SIL software tooling only. Never replaces ISO 13850 hardwired E-stops.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --gpu) GPU="${2:-}"; shift 2 ;;
    --mode) MODE="${2:-}"; shift 2 ;;
    --model) MODEL="${2:-}"; shift 2 ;;
    --adapter-id) ADAPTER_ID="${2:-}"; shift 2 ;;
    --auth) COLAB_AUTH="${2:-}"; shift 2 ;;
    --workspace) WORKSPACE="${2:-}"; shift 2 ;;
    --bench-dir) BENCH_DIR="${2:-}"; shift 2 ;;
    --mujoco-dir) MUJOCO_DIR="${2:-}"; shift 2 ;;
    --synthetic-vlm-count) SYNTHETIC_VLM_COUNT="${2:-}"; shift 2 ;;
    --synthetic-micro-count) SYNTHETIC_MICRO_COUNT="${2:-}"; shift 2 ;;
    --epochs) EPOCHS="${2:-}"; shift 2 ;;
    --eval-samples) EVAL_SAMPLES="${2:-}"; shift 2 ;;
    --export-gguf) EXPORT_GGUF=1; shift ;;
    --export-merged-q4) EXPORT_MERGED_Q4=1; shift ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --sync) SYNC="${2:-}"; shift 2 ;;
    --hf-repo) HF_REPO="${2:-}"; shift 2 ;;
    --drive-dir) DRIVE_DIR="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$GPU" in
  T4|L4|A100|H100|G4) ;;
  *) echo "Invalid --gpu '$GPU' (expected T4|L4|A100|H100|G4)" >&2; exit 2 ;;
esac

case "$MODE" in
  vlm-lora|micro-head|vlm+micro|smolvla|all) ;;
  *) echo "Invalid --mode '$MODE' (expected vlm-lora|micro-head|vlm+micro|smolvla|all)" >&2; exit 2 ;;
esac

case "$SYNC" in
  none|hf|drive) ;;
  *) echo "Invalid --sync '$SYNC' (expected none|hf|drive)" >&2; exit 2 ;;
esac

if [[ "$SYNC" == "hf" && -z "$HF_REPO" ]]; then
  echo "--sync hf requires --hf-repo <org/repo>" >&2
  exit 2
fi

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="${WORKSPACE}/.robot-gate/trainer_runs/${TIMESTAMP}"
fi
mkdir -p "$OUT_DIR"

colab_cmd() {
  if command -v colab >/dev/null 2>&1; then
    colab --auth "$COLAB_AUTH" "$@"
  elif command -v uv >/dev/null 2>&1; then
    uv tool run --from google-colab-cli colab --auth "$COLAB_AUTH" "$@"
  else
    echo "Neither 'colab' nor 'uv' found on PATH. Install google-colab-cli first." >&2
    return 127
  fi
}

cleanup() {
  local rc=$?
  if [[ "$COLAB_ACTIVE" -eq 1 ]]; then
    echo "[cleanup] Stopping Colab runtime to prevent idle compute burn..."
    if [[ -n "$COLAB_SESSION_ID" ]]; then
      colab_cmd stop -s "$COLAB_SESSION_ID" || true
    else
      colab_cmd stop --all || true
    fi
    COLAB_ACTIVE=0
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

echo "=== Graft Robotics Sleep-Time Consolidation ==="
echo "  gpu=${GPU} mode=${MODE} model=${MODEL} sync=${SYNC} dry_run=${DRY_RUN}"
echo "  workspace=${WORKSPACE}"
echo "  out_dir=${OUT_DIR}"
echo "  notice: 0 PL/SIL software tooling only; never replaces hardwired ISO 13850 E-stops."

# Step 1: Build local offline SFT + Micro-Head datasets from .robot-gate artifacts
DATASET_DIR="${OUT_DIR}/dataset"
DS_ARGS=(
  --workspace "$WORKSPACE"
  --out-dir "$DATASET_DIR"
  --synthetic-vlm-count "$SYNTHETIC_VLM_COUNT"
  --synthetic-micro-count "$SYNTHETIC_MICRO_COUNT"
)
if [[ -n "$BENCH_DIR" ]]; then
  DS_ARGS+=(--bench-dir "$BENCH_DIR")
fi
if [[ -n "$MUJOCO_DIR" ]]; then
  DS_ARGS+=(--mujoco-dir "$MUJOCO_DIR")
fi
python3 "${SCRIPT_DIR}/dataset_builder.py" "${DS_ARGS[@]}"

# Step 2: Train T1 Micro-Head locally on CPU (<2s on Pi 5, <50 KB artifact)
MICRO_DIR="${OUT_DIR}/micro_head"
if [[ "$MODE" == "micro-head" || "$MODE" == "vlm+micro" || "$MODE" == "all" ]]; then
  python3 "${SCRIPT_DIR}/train_micro_head.py" \
    --dataset "${DATASET_DIR}/micro_head_dataset.jsonl" \
    --out-dir "$MICRO_DIR"
fi

# Step 3: VLM LoRA & optional SmolVLA (dry-run offline vs remote Colab GPU)
LORA_DIR="${OUT_DIR}/vlm_lora"
SMOLVLA_DIR="${OUT_DIR}/smolvla"

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Validating Colab GPU recipes offline (0 compute units consumed)."
  if [[ "$MODE" == "vlm-lora" || "$MODE" == "vlm+micro" || "$MODE" == "all" ]]; then
    python3 "${SCRIPT_DIR}/train_vlm_lora.py" \
      --dataset "${DATASET_DIR}/vlm_sft.jsonl" \
      --out-dir "$LORA_DIR" \
      --model "$MODEL" \
      --gpu "$GPU" \
      --epochs "$EPOCHS" \
      --dry-run
  fi
  if [[ "$MODE" == "smolvla" || "$MODE" == "all" ]]; then
    python3 "${SCRIPT_DIR}/train_smolvla_skill.py" \
      --out-dir "$SMOLVLA_DIR" \
      --gpu "$GPU" \
      --dry-run
  fi
  echo "[dry-run] Planned Colab CLI invocation (skipped):"
  echo "  colab --auth ${COLAB_AUTH} new -s graft-consolidate-${TIMESTAMP} --gpu ${GPU}"
  echo "  colab --auth ${COLAB_AUTH} upload -s graft-consolidate-${TIMESTAMP} <bundle.tar.gz> /content/graft_bundle.tar.gz"
  echo "  colab --auth ${COLAB_AUTH} exec -s graft-consolidate-${TIMESTAMP} --timeout 0 <train_runner.py>"
  echo "  colab --auth ${COLAB_AUTH} download -s graft-consolidate-${TIMESTAMP} /content/graft_out.tar.gz ${OUT_DIR}/graft_out.tar.gz"
  echo "  colab --auth ${COLAB_AUTH} stop -s graft-consolidate-${TIMESTAMP}  # always enforced by EXIT/INT/TERM trap"
elif [[ "$MODE" != "micro-head" ]]; then
  echo "[colab] Provisioning Colab runtime (--gpu ${GPU}, --auth ${COLAB_AUTH})..."
  COLAB_SESSION_ID="graft-consolidate-${TIMESTAMP}"
  colab_cmd new -s "$COLAB_SESSION_ID" --gpu "$GPU"
  COLAB_ACTIVE=1

  BUNDLE_TAR="${OUT_DIR}/graft_bundle.tar.gz"
  tar -czf "$BUNDLE_TAR" \
    -C "$OUT_DIR" dataset \
    -C "$(dirname "$SCRIPT_DIR")" "$(basename "$SCRIPT_DIR")"
  colab_cmd upload -s "$COLAB_SESSION_ID" "$BUNDLE_TAR" /content/graft_bundle.tar.gz

  EXEC_ENV_ARGS=(
    --env "GRAFT_MODE=${MODE}"
    --env "GRAFT_MODEL=${MODEL}"
    --env "GRAFT_ADAPTER_ID=${ADAPTER_ID}"
    --env "GRAFT_GPU=${GPU}"
    --env "GRAFT_EPOCHS=${EPOCHS}"
    --env "GRAFT_EVAL_SAMPLES=${EVAL_SAMPLES}"
    --env "GRAFT_EXPORT_GGUF=${EXPORT_GGUF}"
    --env "GRAFT_EXPORT_MERGED_Q4=${EXPORT_MERGED_Q4}"
    --env "GRAFT_SYNC=${SYNC}"
    --env "GRAFT_DRIVE_DIR=${DRIVE_DIR}/${TIMESTAMP}"
  )
  RESOLVED_HF_TOKEN="${HF_TOKEN:-}"
  if [[ -z "$RESOLVED_HF_TOKEN" && -f "${HOME}/.cache/huggingface/token" ]]; then
    RESOLVED_HF_TOKEN="$(tr -d '\r\n' < "${HOME}/.cache/huggingface/token")"
  fi
  if [[ -n "$RESOLVED_HF_TOKEN" ]]; then
    EXEC_ENV_ARGS+=(--env "HF_TOKEN=${RESOLVED_HF_TOKEN}")
  fi

  colab_cmd exec -s "$COLAB_SESSION_ID" --timeout 0 "${EXEC_ENV_ARGS[@]}" <<'PYEOF'
import os, pathlib, subprocess, sys, tarfile

def run_stream(cmd):
    print("[colab] $", " ".join(cmd), flush=True)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="", flush=True)
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"Command failed with exit code {rc}: {' '.join(cmd)}")

work = pathlib.Path("/content/graft_work")
out = pathlib.Path("/content/out")
work.mkdir(parents=True, exist_ok=True)
out.mkdir(parents=True, exist_ok=True)
with tarfile.open("/content/graft_bundle.tar.gz", "r:gz") as tf:
    tf.extractall(work, filter="data")

mode = os.environ["GRAFT_MODE"]
model = os.environ["GRAFT_MODEL"]
adapter_id = os.environ.get("GRAFT_ADAPTER_ID", "cell-vlm-lora-v1")
gpu = os.environ["GRAFT_GPU"]
epochs = os.environ.get("GRAFT_EPOCHS", "3")
eval_samples = os.environ.get("GRAFT_EVAL_SAMPLES", "40")
export_gguf = os.environ.get("GRAFT_EXPORT_GGUF", "0") == "1"
export_merged_q4 = os.environ.get("GRAFT_EXPORT_MERGED_Q4", "0") == "1"

if mode in ("vlm-lora", "vlm+micro", "all"):
    print("[colab] Installing/upgrading transformers, peft, trl, datasets, accelerate, bitsandbytes, sentencepiece...", flush=True)
    run_stream(
        [sys.executable, "-m", "pip", "install", "-q", "-U", "transformers", "peft", "trl", "datasets", "accelerate", "bitsandbytes", "sentencepiece"]
    )
    vlm_cmd = [
        sys.executable,
        str(work / "trainer" / "train_vlm_lora.py"),
        "--dataset",
        str(work / "dataset" / "vlm_sft.jsonl"),
        "--out-dir",
        str(out / "vlm_lora"),
        "--model",
        model,
        "--adapter-id",
        adapter_id,
        "--gpu",
        gpu,
        "--epochs",
        epochs,
        "--eval-samples",
        eval_samples,
    ]
    if export_gguf:
        vlm_cmd.append("--export-gguf")
    if export_merged_q4:
        vlm_cmd.append("--export-merged-q4")
    run_stream(vlm_cmd)

if mode in ("smolvla", "all"):
    print("[colab] Installing lerobot for SmolVLA skill recipe...", flush=True)
    run_stream([sys.executable, "-m", "pip", "install", "-q", "lerobot"])
    run_stream(
        [
            sys.executable,
            str(work / "trainer" / "train_smolvla_skill.py"),
            "--out-dir",
            str(out / "smolvla"),
            "--gpu",
            gpu,
        ]
    )

def _pack_filter(tarinfo):
    # Skip large tokenizer.json / checkpoints / standalone merged GGUF (downloaded directly uncompressed)
    base = pathlib.Path(tarinfo.name).name
    if base in ("tokenizer.json", "checkpoints") or "-merged-" in base and base.endswith(".gguf"):
        return None
    return tarinfo

with tarfile.open("/content/graft_out.tar.gz", "w:gz") as tf:
    tf.add(out, arcname=".", filter=_pack_filter)
print("REMOTE_OUT_TAR=/content/graft_out.tar.gz", flush=True)
PYEOF

  colab_cmd download -s "$COLAB_SESSION_ID" /content/graft_out.tar.gz "${OUT_DIR}/graft_out.tar.gz"
  tar -xzf "${OUT_DIR}/graft_out.tar.gz" -C "$OUT_DIR"

  if [[ "$EXPORT_MERGED_Q4" -eq 1 ]]; then
    MERGED_REMOTE="$(python3 -c 'import json, sys; m=json.load(open(sys.argv[1])); print((m.get("artifacts") or {}).get("merged_gguf", {}).get("path", ""))' "${LORA_DIR}/adapter_manifest.json" 2>/dev/null || true)"
    if [[ -n "$MERGED_REMOTE" ]]; then
      MERGED_NAME="$(basename "$MERGED_REMOTE")"
      echo "[colab] Downloading standalone mmapped GGUF (${MERGED_NAME})..."
      colab_cmd download -s "$COLAB_SESSION_ID" "$MERGED_REMOTE" "${LORA_DIR}/${MERGED_NAME}"
    fi
  fi

  if [[ "$SYNC" == "hf" ]]; then
    echo "[sync] Uploading adapters to Hugging Face Hub repo: ${HF_REPO}"
    if command -v hf >/dev/null 2>&1; then
      hf upload "$HF_REPO" "$OUT_DIR" "runs/${TIMESTAMP}" --repo-type model
    else
      echo "WARNING: 'hf' CLI not found; skipping Hub sync (artifacts saved locally in ${OUT_DIR})." >&2
    fi
  elif [[ "$SYNC" == "drive" ]]; then
    echo "[sync] Note: mount Drive interactively via 'colab drivemount' before copying to ${DRIVE_DIR}/${TIMESTAMP}."
  fi
fi

# Step 4: Strict offline release evaluation gate
EVAL_DIR="${OUT_DIR}/eval"
EVAL_ARGS=(
  --vlm-dataset "${DATASET_DIR}/vlm_sft.jsonl"
  --out-dir "$EVAL_DIR"
)
if [[ -f "${LORA_DIR}/vlm_predictions.jsonl" ]]; then
  EVAL_ARGS+=(--vlm-predictions "${LORA_DIR}/vlm_predictions.jsonl")
fi
if [[ -f "${MICRO_DIR}/graft_micro_head.json" ]]; then
  EVAL_ARGS+=(
    --micro-head-weights "${MICRO_DIR}/graft_micro_head.json"
    --micro-head-dataset "${DATASET_DIR}/micro_head_dataset.jsonl"
  )
fi
python3 "${SCRIPT_DIR}/eval_suite.py" "${EVAL_ARGS[@]}"

echo "=== Consolidation Complete ==="
echo "  Eval report: ${EVAL_DIR}/eval_report.json"
echo "  Next: register pinned SHA-256 adapter with 'robot-gate model register' and verify offline with 'graft-verify memory'."
