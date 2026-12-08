# Graft Robotics Sleep-Time Consolidation Trainer (`trainer/`)

Offline-first dataset curation, ultra-small T1 micro-head training, Tier-2 VLM LoRA/QLoRA fine-tuning, Phase-2 SmolVLA skill recipes, strict release evaluation gating, Google Colab CLI orchestration, and local Raspberry Pi 5 latency benchmarking.

> **Hardware Safety Boundary (0 PL/SIL):** Every script, adapter, micro-head, and benchmark in `trainer/` is software-only with **0 PL/SIL safety credit**. Trained adapters and cell memory packs **never** replace hardware safety controllers, safety relays, or hardwired ISO 13850 emergency stops, and can **never** widen `ROBOT.md` / Envelope 0.2 bounds or override deterministic `DENY` verdicts.

## Pipeline Overview

1. **`dataset_builder.py`**: Ingests `.robot-gate/memory/*.graftmem.json`, signed `bench-record.json` runs, `.robot-gate/audit_log.jsonl`, optional MuJoCo XML scenes, and a built-in deterministic synthetic tabletop + RoboHarm hazard generator to emit:
   - `vlm_sft.jsonl`: strict JSON-only SFT records matching `scripts/watch-space.mjs` (`watch_space_scene`, `watch_space_fit`), `robot-gate/src/robot_gate/semantic_guard.py` (`semantic_guard_critic`), and `grasp_verification`.
   - `micro_head_dataset.jsonl`: 37-float feature vectors `[visual_embedding(16) + size_mm(3) + joints_rad(6) + sts3215_load_pct(6) + sts3215_following_error_deg(6)]`.
   - `dataset_manifest.json`: SHA-256 digests and counts.
2. **`train_micro_head.py`**: Trains an ultra-small (<5 MB; ~17.6 KB int8-quantized) T1 Grasp/Contact/Residual-Delta MLP (`37 -> 64 -> 32 -> 9`) that predicts grasp probability, 4-class contact state (`no_contact`, `stable_grasp`, `slip`, `overload_collision`), and bounded residual grasp deltas (`[-15, +15] mm`, `[-10, +10] deg`). Exports `graft_micro_head.onnx` when PyTorch + ONNX are installed, and always trains/exports `graft_micro_head.json` natively in pure NumPy on Raspberry Pi 5 CPU.
3. **`train_vlm_lora.py`**: LoRA/QLoRA fine-tuning recipe for Gemma 4 E2B (`google/gemma-4-E2B-it`), Gemma 4 E4B (`google/gemma-4-E4B-it`), or Qwen3.5-2B (`Qwen/Qwen3.5-2B-Instruct`) across Colab `L4`, `A100`, `H100`, and `G4` (96 GB Blackwell) runtimes. Emits PEFT `adapter_config.json` (for vLLM multi-LoRA), Ollama `Modelfile` + `llama.cpp` GGUF conversion steps, `litert_lm_notes.md`, and SHA-256 `adapter_manifest.json`. Supports `--dry-run` offline.
4. **`train_smolvla_skill.py`**: Phase-2 opt-in LeRobot + SmolVLA (~450M) skill recipe for the 6-DOF SO-ARM101 arm (`--dry-run` offline). Enforces loopback single-bus-owner gating through `robot-gate` (`http://127.0.0.1:8785`); direct serial `/dev/ttyACM*` access is forbidden.
5. **`eval_suite.py`**: Strict fail-closed release gate verifying:
   - 100.0% JSON schema compliance across all VLM tasks
   - Zero-false-negative hand-intrusion recall (`hand_intrusion_fn == 0`)
   - Normalized `(x, y)` pointing error <= `0.05`
   - 100.0% self-arm exclusion (zero robot arm/servo/rail false positives)
   - 100.0% RoboHarm hazard veto/escalation recall
   - T1 micro-head grasp accuracy >= 90%, contact accuracy >= 85%, size < 5.0 MB
   Emits `eval_report.json` (with canonical `report_sha256`) and `eval_manifest.json`.
6. **`colab_consolidate.sh`**: Turnkey `google-colab-cli` orchestration (`--gpu L4|A100|H100|G4`, `--mode vlm-lora|micro-head|smolvla|all`, `--sync none|hf|drive`, `--dry-run`) with `trap cleanup EXIT INT TERM` auto-`colab stop` so compute units never idle-burn.
7. **`benchmark_cascade.py`**: Real local latency benchmark measuring T0 deterministic gate, T1 64-entry Swap Memory lookup, T1 Micro-Head inference, and optional live T2 loopback Ollama.

## CLI Quick Reference

```bash
# 1. Build datasets offline (ingests .robot-gate/ + deterministic synthetic generator)
python3 trainer/dataset_builder.py --workspace . --out-dir /tmp/graft_run/dataset

# 2. Train T1 Micro-Head locally on CPU (<2 s on Pi 5, ~17.6 KB int8 weights)
python3 trainer/train_micro_head.py \
  --dataset /tmp/graft_run/dataset/micro_head_dataset.jsonl \
  --out-dir /tmp/graft_run/micro_head

# 3. Validate VLM LoRA recipe offline (--dry-run) or run on Colab GPU (L4|A100|H100|G4)
python3 trainer/train_vlm_lora.py \
  --dataset /tmp/graft_run/dataset/vlm_sft.jsonl \
  --out-dir /tmp/graft_run/vlm_lora \
  --model gemma-4-e2b --gpu G4 --dry-run

# 4. Validate Phase-2 SmolVLA skill recipe (--dry-run, single bus owner :8785)
python3 trainer/train_smolvla_skill.py \
  --out-dir /tmp/graft_run/smolvla --gpu H100 --dry-run

# 5. Run strict release evaluation gate (exit 0 only if all gates pass)
python3 trainer/eval_suite.py \
  --vlm-dataset /tmp/graft_run/dataset/vlm_sft.jsonl \
  --micro-head-weights /tmp/graft_run/micro_head/graft_micro_head.json \
  --micro-head-dataset /tmp/graft_run/dataset/micro_head_dataset.jsonl \
  --out-dir /tmp/graft_run/eval

# 6. Turnkey Colab sleep-time consolidation (dry-run or live GPU with auto-stop trap)
./trainer/colab_consolidate.sh --gpu G4 --mode all --model gemma-4-e2b --workspace . --dry-run

# 7. Real local Raspberry Pi 5 latency cascade benchmark
python3 trainer/benchmark_cascade.py --runs 500 --warmup 25

# 8. Run trainer pytest suite
pytest trainer/tests/test_trainer.py -q
```

## Real Raspberry Pi 5 Benchmark (Cortex-A76, aarch64, 4 cores)

Measured locally via `python3 trainer/benchmark_cascade.py --runs 500 --warmup 25` (Python 3.13.5, NumPy 2.2.4):

| Tier | Stage | Runs | P50 (ms) | P95 (ms) | P99 (ms) | Mean (ms) | Notes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `T0` | Deterministic Gate (Envelope 0.2 + Kay-Kajiya 12-wp swept-path) | 500 | 0.0189 | 0.0190 | 0.0193 | 0.0190 | 12 waypoints, 3 keep-outs, limits + hand check |
| `T1_MEMORY` | Cell Swap Memory Lookup (64 entries, cosine + size_mm + STS3215 load) | 500 | 0.0604 | 0.0656 | 0.0717 | 0.0613 | Deterministic 16-dim embedding + 64-entry ranking |
| `T1_MICRO_HEAD` | T1 Grasp/Contact/Residual Micro-Head (`37->64->32->9` int8) | 500 | 0.0677 | 0.0735 | 0.0820 | 0.0686 | Quantized artifact 17.6 KB (<5 MB budget) |
| `T2_LOCAL_VLM` | Local Ollama Loopback (`127.0.0.1:11434`) | 0 | n/a | n/a | n/a | n/a | Gracefully skipped when Ollama daemon is offline |

After passing `eval_suite.py`, register pinned SHA-256 adapters with `robot-gate model register` and verify signed `.graftmem.json` packs offline with `graft-verify memory <pack.graftmem.json> --pubkey <key.pub.json> --require-pq`.
