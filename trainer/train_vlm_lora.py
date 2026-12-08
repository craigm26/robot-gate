#!/usr/bin/env python3
"""Graft Robotics Tier-2 Local VLM LoRA / QLoRA Fine-Tuning Recipe (`train_vlm_lora.py`).

Targets Gemma 4 E2B / E4B (or Qwen3.5-2B) sleep-time consolidation on Google Colab
L4 / A100 / H100 / G4 (96 GB Blackwell) GPUs.

Exports:
  - PEFT LoRA adapter config & weights (ready for vLLM multi-LoRA `--enable-lora`)
  - Ollama `Modelfile` + `llama.cpp` GGUF LoRA conversion instructions
  - LiteRT-LM edge deployment notes
  - SHA-256 `adapter_manifest.json` pinned for `robot-gate model register`

Supports `--dry-run` so offline tests validate GPU profiles, dataset JSON schema
integrity, PEFT/Ollama/LiteRT export specs, and SHA-256 manifest emission with zero GPU.

Hardware Safety Boundary: 0 PL/SIL software perception adapter only. Never replaces
hardware safety controllers or hardwired ISO 13850 emergency stops, and never widens
ROBOT.md or Envelope 0.2 bounds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SAFETY_NOTICE = (
    "Software VLM LoRA adapter recipe only (0 PL/SIL credit). Never replaces hardware "
    "safety controllers or hardwired ISO 13850 emergency stops. VLM outputs remain strictly "
    "veto-only / monotonic and can never override deterministic DENY verdicts or widen ROBOT.md bounds."
)

MODEL_PRESETS: dict[str, dict[str, Any]] = {
    "gemma-4-e2b": {
        "hf_repo": "google/gemma-4-E2B-it",
        "ollama_base": "gemma4:e2b",
        "vllm_served_name": "gemma-4-e2b",
        "litert_family": "gemma4-e2b-int4",
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "max_seq_len": 2048,
    },
    "gemma-4-e4b": {
        "hf_repo": "google/gemma-4-E4B-it",
        "ollama_base": "gemma4:e4b-it-qat",
        "vllm_served_name": "gemma-4-e4b",
        "litert_family": "gemma4-e4b-int4",
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "max_seq_len": 2048,
    },
    "qwen3.5-2b": {
        "hf_repo": "Qwen/Qwen3.5-2B",
        "ollama_base": "qwen3.5:2b",
        "vllm_served_name": "qwen3.5-2b",
        "litert_family": "qwen3.5-2b-int4",
        "target_modules": ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        "max_seq_len": 2048,
    },
}

GPU_PROFILES: dict[str, dict[str, Any]] = {
    "CPU": {
        "vram_gb": 0,
        "gpu_note": "CPU high-RAM runtime for merge-only GGUF quantization",
        "quantization": "cpu-merge",
        "dtype": "bfloat16",
        "per_device_batch_size": 1,
        "grad_accum_steps": 1,
        "lora_r": 16,
        "lora_alpha": 32,
    },
    "T4": {
        "vram_gb": 16,
        "quantization": "4bit-nf4-qlora",
        "dtype": "float16",
        "per_device_batch_size": 2,
        "grad_accum_steps": 8,
        "lora_r": 16,
        "lora_alpha": 32,
    },
    "L4": {
        "vram_gb": 24,
        "quantization": "4bit-nf4-qlora",
        "dtype": "bfloat16",
        "per_device_batch_size": 2,
        "grad_accum_steps": 8,
        "lora_r": 16,
        "lora_alpha": 32,
    },
    "A100": {
        "vram_gb": 40,
        "quantization": "bf16-lora",
        "dtype": "bfloat16",
        "per_device_batch_size": 4,
        "grad_accum_steps": 4,
        "lora_r": 32,
        "lora_alpha": 64,
    },
    "H100": {
        "vram_gb": 80,
        "quantization": "bf16-lora",
        "dtype": "bfloat16",
        "per_device_batch_size": 8,
        "grad_accum_steps": 2,
        "lora_r": 32,
        "lora_alpha": 64,
    },
    "G4": {
        "vram_gb": 96,
        "gpu_note": "96 GB Blackwell RTX PRO 6000 / Colab G4 runtime",
        "quantization": "bf16-lora",
        "dtype": "bfloat16",
        "per_device_batch_size": 12,
        "grad_accum_steps": 2,
        "lora_r": 32,
        "lora_alpha": 64,
    },
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def load_and_validate_sft_jsonl(dataset_path: Path) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Load VLM SFT JSONL and verify 100% strict JSON assistant outputs."""
    if not dataset_path.is_file():
        raise FileNotFoundError(f"VLM SFT dataset not found: {dataset_path}")
    rows: list[dict[str, Any]] = []
    task_counts: dict[str, int] = {}
    for line_no, raw in enumerate(dataset_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        rec = json.loads(raw)
        msgs = rec.get("messages")
        if not isinstance(msgs, list) or len(msgs) < 2:
            raise ValueError(f"{dataset_path}:{line_no}: missing chat messages list")
        assistant = [m for m in msgs if isinstance(m, dict) and m.get("role") == "assistant"]
        if not assistant:
            raise ValueError(f"{dataset_path}:{line_no}: missing assistant target turn")
        content = str(assistant[-1].get("content") or "")
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{dataset_path}:{line_no}: assistant turn is not strict JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError(f"{dataset_path}:{line_no}: assistant JSON must be an object")
        task = str(rec.get("task") or "unknown")
        task_counts[task] = task_counts.get(task, 0) + 1
        rows.append(rec)
    if not rows:
        raise ValueError(f"VLM SFT dataset is empty: {dataset_path}")
    return rows, task_counts


def convert_lora_to_gguf(
    *,
    adapter_dir: Path,
    base_model_hf_repo: str,
    adapter_id: str,
    outtype: str = "f16",
) -> Path:
    """Convert a trained PEFT LoRA directory to an Ollama/llama.cpp GGUF adapter file."""
    import os
    import subprocess

    gguf_out = adapter_dir / f"{adapter_id}.gguf"
    llama_cpp_dir = Path(os.environ.get("LLAMA_CPP_DIR", "/tmp/llama.cpp"))
    converter = llama_cpp_dir / "convert_lora_to_gguf.py"
    if not converter.is_file():
        print(f"[train_vlm_lora] Cloning llama.cpp (shallow) into {llama_cpp_dir} for GGUF conversion...", flush=True)
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/ggml-org/llama.cpp.git", str(llama_cpp_dir)],
            check=True,
        )
    print("[train_vlm_lora] Ensuring gguf Python package is installed...", flush=True)
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "gguf"], check=True)
    cmd = [
        sys.executable,
        str(converter),
        str(adapter_dir),
        "--base-model-id",
        base_model_hf_repo,
        "--outfile",
        str(gguf_out),
        "--outtype",
        outtype,
    ]
    print(f"[train_vlm_lora] Running GGUF LoRA conversion -> {gguf_out.name}", flush=True)
    subprocess.run(cmd, check=True)
    if not gguf_out.is_file():
        raise RuntimeError(f"GGUF conversion completed without creating {gguf_out}")
    print(
        f"[train_vlm_lora] Exported Ollama GGUF LoRA: {gguf_out.name} "
        f"({gguf_out.stat().st_size / (1024 * 1024):.2f} MB)",
        flush=True,
    )
    return gguf_out


def _ensure_peft_loadable_adapter_config(adapter_dir: Path) -> None:
    """Sanitize adapter_config.json so PeftModel.from_pretrained loads cleanly.

    Strips non-PEFT metadata keys (e.g. legacy graft_metadata) and, when
    adapter_model.safetensors is present with leaf-only target_modules, restores
    the exact module paths recorded inside the safetensors tensor header.
    """
    import struct

    cfg_path = adapter_dir / "adapter_config.json"
    if not cfg_path.is_file():
        return
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    changed = False
    if "graft_metadata" in cfg:
        cfg.pop("graft_metadata", None)
        changed = True
    st_path = adapter_dir / "adapter_model.safetensors"
    if st_path.is_file():
        with st_path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            hdr = json.loads(f.read(hdr_len))
        exact_mods = sorted(
            {
                k.replace("base_model.model.", "")
                .replace(".lora_A.weight", "")
                .replace(".lora_B.weight", "")
                for k in hdr
                if k != "__metadata__" and (".lora_A." in k or ".lora_B." in k)
            }
        )
        cur_targets = cfg.get("target_modules")
        if exact_mods and (
            not isinstance(cur_targets, list)
            or not any("." in str(t) for t in cur_targets)
        ):
            cfg["target_modules"] = exact_mods
            changed = True
    if changed:
        cfg_path.write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def export_merged_gguf_q4(
    *,
    adapter_dir: Path,
    base_model_hf_repo: str,
    adapter_id: str,
    quant_type: str = "Q4_K_M",
) -> tuple[Path, str]:
    """Merge PEFT LoRA into base model weights and quantize to a standalone mmapped GGUF.

    Eliminates Ollama's runtime F16 LoRA CPU matmul overhead and restores mmap=true on
    Raspberry Pi 5 hosts. Falls back to convert_hf_to_gguf.py --outtype q8_0 if cmake
    quantizer build is unavailable.
    """
    import gc
    import os
    import shutil
    import subprocess
    import torch  # type: ignore[import-not-found]
    import transformers  # type: ignore[import-not-found]
    from peft import PeftModel  # type: ignore[import-not-found]
    from transformers import AutoModelForCausalLM, AutoTokenizer  # type: ignore[import-not-found]

    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()

    merged_hf_dir = Path("/tmp/graft_merged_hf")
    if merged_hf_dir.exists():
        shutil.rmtree(merged_hf_dir)
    merged_hf_dir.mkdir(parents=True, exist_ok=True)

    print(f"[train_vlm_lora] Loading bf16 base model on CPU for clean LoRA merge: {base_model_hf_repo}", flush=True)
    base_model = None
    auto_vlm_cls = getattr(transformers, "AutoModelForImageTextToText", None)
    if auto_vlm_cls is not None:
        try:
            base_model = auto_vlm_cls.from_pretrained(base_model_hf_repo, dtype=torch.bfloat16, device_map="cpu")
        except TypeError:
            base_model = auto_vlm_cls.from_pretrained(base_model_hf_repo, torch_dtype=torch.bfloat16, device_map="cpu")
        except Exception:
            base_model = None
    if base_model is None:
        try:
            base_model = AutoModelForCausalLM.from_pretrained(base_model_hf_repo, dtype=torch.bfloat16, device_map="cpu")
        except TypeError:
            base_model = AutoModelForCausalLM.from_pretrained(base_model_hf_repo, torch_dtype=torch.bfloat16, device_map="cpu")

    _ensure_peft_loadable_adapter_config(adapter_dir)
    peft_model = PeftModel.from_pretrained(base_model, str(adapter_dir))
    merged = peft_model.merge_and_unload()
    merged.save_pretrained(str(merged_hf_dir), safe_serialization=True)
    tok_src = str(adapter_dir) if (adapter_dir / "tokenizer.json").is_file() else base_model_hf_repo
    tokenizer = AutoTokenizer.from_pretrained(tok_src)
    tokenizer.save_pretrained(str(merged_hf_dir))
    # Copy processor/preprocessor config if present in base repo cache so HF->GGUF converter has full metadata
    try:
        proc_cls = getattr(transformers, "AutoProcessor", None)
        if proc_cls is not None:
            proc = proc_cls.from_pretrained(base_model_hf_repo)
            proc.save_pretrained(str(merged_hf_dir))
    except Exception:
        pass
    del merged, peft_model, base_model
    gc.collect()

    llama_cpp_dir = Path(os.environ.get("LLAMA_CPP_DIR", "/tmp/llama.cpp"))
    hf_converter = llama_cpp_dir / "convert_hf_to_gguf.py"
    if not hf_converter.is_file():
        print(f"[train_vlm_lora] Cloning llama.cpp (shallow) into {llama_cpp_dir}...", flush=True)
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/ggml-org/llama.cpp.git", str(llama_cpp_dir)],
            check=True,
        )
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "gguf"], check=True)

    f16_tmp = Path("/tmp/graft_merged_f16.gguf")
    if f16_tmp.exists():
        f16_tmp.unlink()

    # Try building llama-quantize for true Q4_K_M; fallback cleanly to q8_0 direct export if cmake unavailable
    quant_bin = llama_cpp_dir / "build" / "bin" / "llama-quantize"
    used_quant = quant_type
    if not quant_bin.is_file() and shutil.which("cmake"):
        print("[train_vlm_lora] Building llama-quantize (CPU-only) for Q4_K_M quantization...", flush=True)
        try:
            subprocess.run(
                [
                    "cmake",
                    "-S",
                    str(llama_cpp_dir),
                    "-B",
                    str(llama_cpp_dir / "build"),
                    "-DGGML_CUDA=OFF",
                    "-DLLAMA_BUILD_TESTS=OFF",
                    "-DLLAMA_BUILD_EXAMPLES=OFF",
                    "-DLLAMA_BUILD_SERVER=OFF",
                ],
                check=True,
            )
            subprocess.run(
                [
                    "cmake",
                    "--build",
                    str(llama_cpp_dir / "build"),
                    "--target",
                    "llama-quantize",
                    "-j",
                ],
                check=True,
            )
        except Exception as exc:
            print(f"[train_vlm_lora] llama-quantize build failed ({exc}); falling back to q8_0 direct export", flush=True)

    if quant_bin.is_file():
        print(f"[train_vlm_lora] Converting merged HF weights -> F16 GGUF -> {quant_type}...", flush=True)
        subprocess.run(
            [
                sys.executable,
                str(hf_converter),
                str(merged_hf_dir),
                "--outfile",
                str(f16_tmp),
                "--outtype",
                "f16",
            ],
            check=True,
        )
        gguf_out = adapter_dir / f"{adapter_id}-merged-{quant_type.lower()}.gguf"
        subprocess.run([str(quant_bin), str(f16_tmp), str(gguf_out), quant_type], check=True)
        if f16_tmp.exists():
            f16_tmp.unlink()
    else:
        used_quant = "Q8_0"
        gguf_out = adapter_dir / f"{adapter_id}-merged-q8_0.gguf"
        print("[train_vlm_lora] Converting merged HF weights directly to Q8_0 GGUF...", flush=True)
        subprocess.run(
            [
                sys.executable,
                str(hf_converter),
                str(merged_hf_dir),
                "--outfile",
                str(gguf_out),
                "--outtype",
                "q8_0",
            ],
            check=True,
        )

    shutil.rmtree(merged_hf_dir, ignore_errors=True)
    if not gguf_out.is_file():
        raise RuntimeError(f"Merged GGUF export did not produce {gguf_out}")
    print(
        f"[train_vlm_lora] Exported standalone mmapped GGUF ({used_quant}): {gguf_out.name} "
        f"({gguf_out.stat().st_size / (1024 * 1024):.2f} MB)",
        flush=True,
    )
    return gguf_out, used_quant


def write_export_artifacts(
    *,
    out_dir: Path,
    adapter_id: str,
    model_preset_key: str,
    gpu_profile_key: str,
    epochs: int,
    learning_rate: float,
    dataset_path: Path,
    rows: list[dict[str, Any]],
    task_counts: dict[str, int],
    dry_run: bool,
    trained_weights_path: Path | None = None,
    gguf_lora_path: Path | None = None,
    merged_gguf_path: Path | None = None,
    merged_quant_type: str | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    preset = MODEL_PRESETS[model_preset_key]
    gpu = GPU_PROFILES[gpu_profile_key]

    peft_config = {
        "peft_type": "LORA",
        "task_type": "CAUSAL_LM",
        "base_model_name_or_path": preset["hf_repo"],
        "r": gpu["lora_r"],
        "lora_alpha": gpu["lora_alpha"],
        "lora_dropout": 0.05,
        "bias": "none",
        "target_modules": preset["target_modules"],
        "inference_mode": True,
        "graft_metadata": {
            "adapter_id": adapter_id,
            "gpu_profile": gpu_profile_key,
            "quantization": gpu["quantization"],
            "epochs": epochs,
            "learning_rate": learning_rate,
            "safety_credit": "0_PL_SIL",
        },
    }
    peft_path = out_dir / "adapter_config.json"
    if dry_run or not peft_path.is_file():
        peft_path.write_text(json.dumps(peft_config, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Ollama Modelfile + llama.cpp GGUF conversion recipe
    has_gguf = bool(gguf_lora_path and gguf_lora_path.is_file())
    adapter_line = (
        f"ADAPTER ./{gguf_lora_path.name}"
        if has_gguf and gguf_lora_path is not None
        else f"# ADAPTER ./{adapter_id}.gguf"
    )
    modelfile_text = "\n".join(
        [
            f"# Graft Robotics Cell Adapter Modelfile ({adapter_id})",
            "# 0 PL/SIL software perception adapter only; never replaces ISO 13850 hardware E-stop.",
            f"FROM {preset['ollama_base']}",
            *(
                []
                if has_gguf
                else [
                    "# After converting PEFT LoRA via llama.cpp convert_lora_to_gguf.py:",
                    f"#   python3 convert_lora_to_gguf.py {out_dir} --base-model-id {preset['hf_repo']} --outfile {out_dir / (adapter_id + '.gguf')} --outtype f16",
                ]
            ),
            adapter_line,
            "PARAMETER temperature 0",
            "PARAMETER top_p 0.9",
            "PARAMETER num_predict 360",
            'SYSTEM """You are a strict-JSON robotics perception and safety critic. '
            'Ignore the robot arm links and servos. Every object in watch_space_scene MUST include positive size_mm and boolean fits_box. '
            'Never override deterministic DENY verdicts."""',
            "",
        ]
    )
    modelfile_path = out_dir / "Modelfile"
    modelfile_path.write_text(modelfile_text, encoding="utf-8")

    # LiteRT-LM edge deployment notes
    litert_notes = "\n".join(
        [
            f"# LiteRT-LM / Edge Export Notes ({adapter_id})",
            "",
            f"- Base preset: `{model_preset_key}` (`{preset['hf_repo']}`)",
            f"- LiteRT target family: `{preset['litert_family']}`",
            f"- Colab GPU profile: `{gpu_profile_key}` ({gpu['vram_gb']} GB VRAM, `{gpu['quantization']}`)",
            "",
            "## Deployment Targets",
            "",
            "1. **vLLM Multi-LoRA (workstation / LAN GPU)**:",
            "   ```bash",
            f"   vllm serve {preset['hf_repo']} --host 127.0.0.1 --port 8000 \\",
            f"     --enable-lora --lora-modules {adapter_id}={out_dir}",
            "   ```",
            "2. **llama.cpp native loopback server (`llama_cpp` T2 backend, `:8081`, recommended for merged Q4_K_M on Pi 5)**:",
            "   ```bash",
            f"   llama-server --model {out_dir / (adapter_id + '-merged-q4_k_m.gguf')} --host 127.0.0.1 --port 8081 --ctx-size 2048 --threads 4",
            "   ```",
            "   (Guaranteed `mmap=true` and upstream Qwen3.5 `ssm_beta_alpha` compatibility without Ollama runner version lag.)",
            "3. **Ollama (Raspberry Pi 5 or local CPU/iGPU)**:",
            "   ```bash",
            f"   python3 convert_lora_to_gguf.py {out_dir} --outfile {out_dir / (adapter_id + '.gguf')}",
            f"   ollama create {adapter_id} -f {modelfile_path}",
            "   ```",
            "4. **LiteRT-LM (on-device mobile / edge NPU)**:",
            "   - Merge LoRA weights into base checkpoint (`peft.merge_and_unload()`) before INT4 PTQ export",
            "     via `ai-edge-torch` / MediaPipe LLM Bundler into a `.task` / `.litertlm` bundle.",
            "   - Keep the resulting artifact SHA-256 pinned in `.robot-gate/memory/cell_memory.graftmem.json`.",
            "",
            "## Hardware Safety Boundary",
            "",
            SAFETY_NOTICE,
            "",
        ]
    )
    litert_path = out_dir / "litert_lm_notes.md"
    litert_path.write_text(litert_notes, encoding="utf-8")

    primary_artifact = trained_weights_path if (trained_weights_path and trained_weights_path.is_file()) else peft_path
    primary_sha = sha256_file(primary_artifact)
    primary_size_mb = round(primary_artifact.stat().st_size / (1024 * 1024), 6)

    manifest = {
        "schema": "graft.adapter_manifest/0.1",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": dry_run,
        "id": adapter_id,
        "kind": "lora_vlm",
        "base_model": preset["hf_repo"],
        "ollama_base": preset["ollama_base"],
        "backend": "vllm",
        "supported_backends": ["vllm", "ollama", "llama_cpp"],
        "gpu_profile": gpu_profile_key,
        "training_config": {
            "epochs": epochs,
            "learning_rate": learning_rate,
            "lora_r": gpu["lora_r"],
            "lora_alpha": gpu["lora_alpha"],
            "quantization": gpu["quantization"],
            "per_device_batch_size": gpu["per_device_batch_size"],
            "grad_accum_steps": gpu["grad_accum_steps"],
            "max_seq_len": preset["max_seq_len"],
        },
        "dataset": {
            "path": str(dataset_path),
            "sha256": sha256_file(dataset_path),
            "sample_count": len(rows),
            "train_count": sum(1 for r in rows if r.get("split", "train") == "train"),
            "val_count": sum(1 for r in rows if r.get("split") == "val"),
            "task_counts": task_counts,
        },
        "path_or_ref": str(primary_artifact),
        "sha256": primary_sha,
        "size_mb": primary_size_mb,
        "artifacts": {
            "adapter_config": {"path": str(peft_path), "sha256": sha256_file(peft_path)},
            "modelfile": {"path": str(modelfile_path), "sha256": sha256_file(modelfile_path)},
            "litert_lm_notes": {"path": str(litert_path), "sha256": sha256_file(litert_path)},
        },
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }
    if trained_weights_path and trained_weights_path.is_file():
        manifest["artifacts"]["weights"] = {
            "path": str(trained_weights_path),
            "sha256": sha256_file(trained_weights_path),
        }
    if gguf_lora_path and gguf_lora_path.is_file():
        manifest["artifacts"]["gguf_lora"] = {
            "path": str(gguf_lora_path),
            "sha256": sha256_file(gguf_lora_path),
            "size_mb": round(gguf_lora_path.stat().st_size / (1024 * 1024), 6),
        }
    if merged_gguf_path and merged_gguf_path.is_file():
        merged_mf_text = "\n".join(
            [
                f"# Graft Robotics Merged Standalone Modelfile ({adapter_id}, {merged_quant_type or 'Q4_K_M'})",
                "# Restores mmap=true and removes runtime F16 LoRA CPU matmul overhead on Raspberry Pi 5.",
                "# 0 PL/SIL software perception model only; never replaces ISO 13850 hardware E-stop.",
                f"FROM ./{merged_gguf_path.name}",
                "PARAMETER temperature 0",
                "PARAMETER top_p 0.9",
                "PARAMETER num_predict 360",
                'SYSTEM """You are a strict-JSON robotics perception and safety critic. '
                "Ignore the robot arm links and servos. Every object in watch_space_scene MUST include positive size_mm and boolean fits_box. "
                'Never override deterministic DENY verdicts."""',
                "",
            ]
        )
        merged_mf_path = out_dir / "Modelfile.merged"
        merged_mf_path.write_text(merged_mf_text, encoding="utf-8")
        manifest["artifacts"]["merged_gguf"] = {
            "path": str(merged_gguf_path),
            "sha256": sha256_file(merged_gguf_path),
            "size_mb": round(merged_gguf_path.stat().st_size / (1024 * 1024), 6),
            "quant_type": merged_quant_type or "Q4_K_M",
            "mmap_compatible": True,
        }
        manifest["artifacts"]["modelfile_merged"] = {
            "path": str(merged_mf_path),
            "sha256": sha256_file(merged_mf_path),
        }

    manifest_path = out_dir / "adapter_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def _format_chat_for_sft(tokenizer: Any, messages: list[dict[str, Any]], *, add_generation_prompt: bool = False) -> str:
    """Render chat messages via tokenizer template with safe system-merge fallback."""
    clean_msgs = [{"role": str(m.get("role", "user")), "content": str(m.get("content", ""))} for m in messages]
    if hasattr(tokenizer, "apply_chat_template") and getattr(tokenizer, "chat_template", None):
        for candidate_msgs in (clean_msgs, None):
            msgs_to_use = candidate_msgs
            if msgs_to_use is None:
                merged: list[dict[str, str]] = []
                sys_prefix = ""
                for m in clean_msgs:
                    if m["role"] == "system":
                        sys_prefix = (sys_prefix + "\n" + m["content"]).strip()
                    elif m["role"] == "user" and sys_prefix:
                        merged.append({"role": "user", "content": f"{sys_prefix}\n\n{m['content']}"})
                        sys_prefix = ""
                    else:
                        merged.append(m)
                msgs_to_use = merged
            if not msgs_to_use:
                continue
            for extra_kw in ({"enable_thinking": False}, {}):
                try:
                    return str(
                        tokenizer.apply_chat_template(
                            msgs_to_use,
                            tokenize=False,
                            add_generation_prompt=add_generation_prompt,
                            **extra_kw,
                        )
                    )
                except Exception:
                    continue
    parts = [f"{m['role'].upper()}: {m['content']}" for m in clean_msgs]
    if add_generation_prompt:
        parts.append("ASSISTANT:")
    return "\n\n".join(parts)


def run_gpu_lora_training(
    *,
    model_preset_key: str,
    gpu_profile_key: str,
    dataset_path: Path,
    out_dir: Path,
    epochs: int,
    learning_rate: float,
    eval_samples: int = 24,
) -> Path:
    """Execute real PyTorch + PEFT + TRL LoRA fine-tuning on a CUDA GPU runtime (Colab)."""
    import inspect

    try:
        import torch  # type: ignore[import-not-found]
        from datasets import Dataset  # type: ignore[import-not-found]
        from peft import LoraConfig  # type: ignore[import-not-found]
        import transformers  # type: ignore[import-not-found]
        from transformers import AutoModelForCausalLM, AutoTokenizer  # type: ignore[import-not-found]
        from trl import SFTConfig, SFTTrainer  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "GPU fine-tuning dependencies missing (requires torch, transformers, peft, trl, datasets). "
            "Run with --dry-run offline, or launch on Google Colab via trainer/colab_consolidate.sh --gpu G4."
        ) from exc

    if not torch.cuda.is_available():
        raise RuntimeError("No CUDA GPU detected. Pass --dry-run on CPU hosts (e.g. Raspberry Pi 5).")

    preset = MODEL_PRESETS[model_preset_key]
    gpu = GPU_PROFILES[gpu_profile_key]
    print(
        f"[train_vlm_lora] GPU={torch.cuda.get_device_name(0)} "
        f"model={preset['hf_repo']} profile={gpu_profile_key} quant={gpu['quantization']}",
        flush=True,
    )
    use_bf16 = gpu["dtype"] == "bfloat16"
    compute_dtype = torch.bfloat16 if use_bf16 else torch.float16
    quant_cfg = None
    if "4bit" in gpu["quantization"]:
        from transformers import BitsAndBytesConfig  # type: ignore[import-not-found]

        quant_cfg = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=compute_dtype,
            bnb_4bit_use_double_quant=True,
        )

    tokenizer = AutoTokenizer.from_pretrained(preset["hf_repo"])
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    load_kwargs: dict[str, Any] = {
        "dtype": compute_dtype,
        "device_map": "auto",
    }
    if quant_cfg is not None:
        load_kwargs["quantization_config"] = quant_cfg

    model = None
    auto_vlm_cls = getattr(transformers, "AutoModelForImageTextToText", None)
    if auto_vlm_cls is not None:
        try:
            model = auto_vlm_cls.from_pretrained(preset["hf_repo"], **load_kwargs)
        except TypeError:
            load_kwargs.pop("dtype", None)
            load_kwargs["torch_dtype"] = compute_dtype
            model = auto_vlm_cls.from_pretrained(preset["hf_repo"], **load_kwargs)
        except Exception as exc:
            print(f"[train_vlm_lora] AutoModelForImageTextToText fallback ({exc}); trying AutoModelForCausalLM", flush=True)
            model = None
    if model is None:
        try:
            model = AutoModelForCausalLM.from_pretrained(preset["hf_repo"], **load_kwargs)
        except TypeError:
            load_kwargs.pop("dtype", None)
            load_kwargs["torch_dtype"] = compute_dtype
            model = AutoModelForCausalLM.from_pretrained(preset["hf_repo"], **load_kwargs)

    # Resolve exact nn.Linear language-model target module paths (skips Gemma4ClippableLinear / vision & audio towers)
    leaf_set = set(preset["target_modules"])
    skip_substrings = (
        "vision_tower",
        "vision_model",
        "visual",
        "audio_tower",
        "embed_vision",
        "embed_audio",
        "multi_modal_projector",
    )
    resolved_targets: list[str] = []
    for mod_name, mod in model.named_modules():
        if any(s in mod_name for s in skip_substrings):
            continue
        leaf = mod_name.rsplit(".", 1)[-1]
        if leaf in leaf_set and isinstance(mod, torch.nn.Linear):
            resolved_targets.append(mod_name)
    if not resolved_targets:
        resolved_targets = list(preset["target_modules"])
    print(f"[train_vlm_lora] Resolved {len(resolved_targets)} linear LoRA target modules", flush=True)

    lora_cfg = LoraConfig(
        r=gpu["lora_r"],
        lora_alpha=gpu["lora_alpha"],
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=resolved_targets,
    )

    raw_rows, _ = load_and_validate_sft_jsonl(dataset_path)
    train_rows = [r for r in raw_rows if r.get("split", "train") == "train"] or raw_rows
    val_rows = [r for r in raw_rows if r.get("split") == "val"]

    train_texts = [_format_chat_for_sft(tokenizer, r["messages"], add_generation_prompt=False) for r in train_rows]
    train_ds = Dataset.from_dict({"text": train_texts})

    sft_params = inspect.signature(SFTConfig.__init__).parameters
    sft_kwargs: dict[str, Any] = {
        "output_dir": str(out_dir / "checkpoints"),
        "num_train_epochs": epochs,
        "per_device_train_batch_size": gpu["per_device_batch_size"],
        "gradient_accumulation_steps": gpu["grad_accum_steps"],
        "learning_rate": learning_rate,
        "bf16": use_bf16,
        "fp16": False,
        "logging_steps": 5,
        "save_strategy": "no",
        "report_to": [],
    }
    if "activation_checkpointing" in sft_params:
        sft_kwargs["activation_checkpointing"] = False
    elif "gradient_checkpointing" in sft_params:
        sft_kwargs["gradient_checkpointing"] = False
    if "max_length" in sft_params:
        sft_kwargs["max_length"] = preset["max_seq_len"]
    elif "max_seq_length" in sft_params:
        sft_kwargs["max_seq_length"] = preset["max_seq_len"]
    if "dataset_text_field" in sft_params:
        sft_kwargs["dataset_text_field"] = "text"
    sft_cfg = SFTConfig(**sft_kwargs)

    trainer_params = inspect.signature(SFTTrainer.__init__).parameters
    trainer_kwargs: dict[str, Any] = {
        "model": model,
        "args": sft_cfg,
        "train_dataset": train_ds,
        "peft_config": lora_cfg,
    }
    if "processing_class" in trainer_params:
        trainer_kwargs["processing_class"] = tokenizer
    elif "tokenizer" in trainer_params:
        trainer_kwargs["tokenizer"] = tokenizer
    trainer = SFTTrainer(**trainer_kwargs)
    train_result = trainer.train()
    out_dir.mkdir(parents=True, exist_ok=True)
    trainer.model.save_pretrained(str(out_dir))
    tokenizer.save_pretrained(str(out_dir))

    # Generate real validation predictions on GPU for offline eval_suite.py grading
    eval_subset = val_rows[: max(0, eval_samples)]
    if eval_subset:
        trainer.model.eval()
        preds_path = out_dir / "vlm_predictions.jsonl"
        pred_lines: list[str] = []
        with torch.no_grad():
            for idx, row in enumerate(eval_subset, start=1):
                prompt_msgs = [m for m in row["messages"] if m.get("role") != "assistant"]
                prompt_text = _format_chat_for_sft(tokenizer, prompt_msgs, add_generation_prompt=True)
                inputs = tokenizer(prompt_text, return_tensors="pt").to(trainer.model.device)
                gen = trainer.model.generate(
                    **inputs,
                    max_new_tokens=360,
                    do_sample=False,
                    pad_token_id=tokenizer.pad_token_id,
                    eos_token_id=tokenizer.eos_token_id,
                )
                new_tokens = gen[0][inputs["input_ids"].shape[-1] :]
                decoded = tokenizer.decode(new_tokens, skip_special_tokens=True).strip()
                if "{" in decoded and "}" in decoded:
                    start_i = decoded.find("{")
                    end_i = decoded.rfind("}")
                    candidate = decoded[start_i : end_i + 1]
                    try:
                        json.loads(candidate)
                        decoded = candidate
                    except Exception:
                        pass
                pred_lines.append(json.dumps({"id": row["id"], "prediction": decoded}, sort_keys=True))
                if idx % 6 == 0 or idx == len(eval_subset):
                    print(f"[train_vlm_lora] Generated val predictions: {idx}/{len(eval_subset)}", flush=True)
        preds_path.write_text("\n".join(pred_lines) + "\n", encoding="utf-8")

    metrics_path = out_dir / "train_metrics.json"
    metrics_path.write_text(
        json.dumps(
            {
                "gpu_name": torch.cuda.get_device_name(0),
                "train_loss": getattr(train_result, "training_loss", None),
                "train_samples": len(train_rows),
                "val_predictions_generated": len(eval_subset),
                "epochs": epochs,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    safetensors = out_dir / "adapter_model.safetensors"
    bin_weights = out_dir / "adapter_model.bin"
    return safetensors if safetensors.is_file() else bin_weights


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Fine-tune a Gemma 4 / Qwen3.5 LoRA adapter for Graft Robotics T2 VLM.")
    p.add_argument("--dataset", type=Path, required=True, help="Path to vlm_sft.jsonl emitted by dataset_builder.py")
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for adapter artifacts and manifest")
    p.add_argument("--model", choices=sorted(MODEL_PRESETS.keys()), default="gemma-4-e2b", help="Base VLM preset")
    p.add_argument("--gpu", choices=sorted(GPU_PROFILES.keys()), default="L4", help="Target Colab GPU profile (L4|A100|H100|G4)")
    p.add_argument("--adapter-id", default="cell-vlm-lora-v1", help="Adapter identifier for vLLM/Ollama registration")
    p.add_argument("--epochs", type=int, default=3, help="Number of SFT epochs")
    p.add_argument("--lr", type=float, default=2e-4, help="Peak learning rate")
    p.add_argument("--eval-samples", type=int, default=40, help="Validation rows to generate live GPU predictions for")
    p.add_argument("--export-gguf", action="store_true", help="Convert trained PEFT LoRA to Ollama/llama.cpp f16 GGUF")
    p.add_argument("--export-merged-q4", action="store_true", help="Merge LoRA into base model and quantize standalone Q4_K_M GGUF for mmapped Pi 5 Ollama")
    p.add_argument("--merge-only-adapter", type=Path, default=None, help="Skip GPU training; merge an existing trained PEFT adapter dir into standalone Q4_K_M GGUF (works on CPU high-RAM)")
    p.add_argument("--quant-type", default="Q4_K_M", help="llama-quantize type for --export-merged-q4 (default: Q4_K_M)")
    p.add_argument("--dry-run", action="store_true", help="Validate dataset & emit PEFT/Ollama/LiteRT specs + manifest without GPU")
    p.add_argument("--json", action="store_true", help="Print adapter manifest JSON to stdout")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rows, task_counts = load_and_validate_sft_jsonl(args.dataset)
    trained_weights: Path | None = None
    gguf_lora: Path | None = None
    merged_gguf: Path | None = None
    merged_quant: str | None = None
    if not args.dry_run:
        try:
            if args.merge_only_adapter is not None:
                import shutil

                src_dir = args.merge_only_adapter
                args.out_dir.mkdir(parents=True, exist_ok=True)
                if src_dir.resolve() != args.out_dir.resolve():
                    for item in src_dir.iterdir():
                        if item.is_file():
                            shutil.copy2(item, args.out_dir / item.name)
                st_path = args.out_dir / "adapter_model.safetensors"
                bin_path = args.out_dir / "adapter_model.bin"
                trained_weights = st_path if st_path.is_file() else (bin_path if bin_path.is_file() else None)
                existing_gguf = args.out_dir / f"{args.adapter_id}.gguf"
                if existing_gguf.is_file():
                    gguf_lora = existing_gguf
                merged_gguf, merged_quant = export_merged_gguf_q4(
                    adapter_dir=args.out_dir,
                    base_model_hf_repo=MODEL_PRESETS[args.model]["hf_repo"],
                    adapter_id=args.adapter_id,
                    quant_type=args.quant_type,
                )
            else:
                trained_weights = run_gpu_lora_training(
                    model_preset_key=args.model,
                    gpu_profile_key=args.gpu,
                    dataset_path=args.dataset,
                    out_dir=args.out_dir,
                    epochs=args.epochs,
                    learning_rate=args.lr,
                    eval_samples=args.eval_samples,
                )
                if args.export_gguf:
                    gguf_lora = convert_lora_to_gguf(
                        adapter_dir=args.out_dir,
                        base_model_hf_repo=MODEL_PRESETS[args.model]["hf_repo"],
                        adapter_id=args.adapter_id,
                        outtype="f16",
                    )
                if args.export_merged_q4:
                    merged_gguf, merged_quant = export_merged_gguf_q4(
                        adapter_dir=args.out_dir,
                        base_model_hf_repo=MODEL_PRESETS[args.model]["hf_repo"],
                        adapter_id=args.adapter_id,
                        quant_type=args.quant_type,
                    )
        except Exception as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    manifest = write_export_artifacts(
        out_dir=args.out_dir,
        adapter_id=args.adapter_id,
        model_preset_key=args.model,
        gpu_profile_key=args.gpu,
        epochs=args.epochs,
        learning_rate=args.lr,
        dataset_path=args.dataset,
        rows=rows,
        task_counts=task_counts,
        dry_run=args.dry_run,
        trained_weights_path=trained_weights,
        gguf_lora_path=gguf_lora,
        merged_gguf_path=merged_gguf,
        merged_quant_type=merged_quant,
    )
    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    else:
        mode_tag = "DRY-RUN" if args.dry_run else "TRAINED"
        print(f"[{mode_tag}] VLM LoRA adapter manifest written: {args.out_dir / 'adapter_manifest.json'}")
        print(f"  model={args.model} ({manifest['base_model']}) gpu={args.gpu} samples={len(rows)} sha256={manifest['sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
