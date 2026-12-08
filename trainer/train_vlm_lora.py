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
            "2. **Ollama / llama.cpp (Raspberry Pi 5 or local CPU/iGPU)**:",
            "   ```bash",
            f"   python3 convert_lora_to_gguf.py {out_dir} --outfile {out_dir / (adapter_id + '.gguf')}",
            f"   ollama create {adapter_id} -f {modelfile_path}",
            "   ```",
            "3. **LiteRT-LM (on-device mobile / edge NPU)**:",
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
        "fp16": not use_bf16,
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
    p.add_argument("--dry-run", action="store_true", help="Validate dataset & emit PEFT/Ollama/LiteRT specs + manifest without GPU")
    p.add_argument("--json", action="store_true", help="Print adapter manifest JSON to stdout")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    rows, task_counts = load_and_validate_sft_jsonl(args.dataset)
    trained_weights: Path | None = None
    gguf_lora: Path | None = None
    if not args.dry_run:
        try:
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
