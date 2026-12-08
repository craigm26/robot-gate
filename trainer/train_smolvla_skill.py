#!/usr/bin/env python3
"""Graft Robotics Phase-2 Opt-In LeRobot + SmolVLA (~450M) Skill Trainer (`train_smolvla_skill.py`).

Generates and runs a reproducible LeRobot + SmolVLA (~450M parameters) skill fine-tuning
recipe for the 6-DOF SO-ARM101 tabletop arm (STS3215 servos).

ARCHITECTURAL SAFETY INVARIANTS (NON-NEGOTIABLE):
  1. Single-Bus-Owner Gating: SmolVLA NEVER opens `/dev/ttyACM*` or writes directly to the
     STS3215 serial bus. Every predicted joint-action chunk MUST be submitted through the
     `robot-gate` daemon (`http://127.0.0.1:8785`), which remains the sole bus owner and
     enforces ROBOT.md + Envelope 0.2 + `graft-core` swept-path checks before actuation.
  2. 0 PL/SIL Safety Credit: SmolVLA is a software skill policy with 0 PL/SIL safety credit.
     It never replaces hardware safety controllers, safety relays, or hardwired ISO 13850 E-stops.
  3. Opt-In Phase-2: Disabled by default in Layer 1 Core; intended for narrow repeatable pick/place
     skills after T0/T1/T2 cascade validation.

Supports `--dry-run` for offline validation and manifest emission with zero GPU.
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
    "Phase-2 opt-in SmolVLA skill recipe only (0 PL/SIL credit). "
    "All action chunks MUST be gated through robot-gate (http://127.0.0.1:8785) as single bus owner. "
    "Never replaces hardware safety controllers or hardwired ISO 13850 emergency stops."
)

SO_ARM101_JOINTS = (
    "shoulder_pan",
    "shoulder_lift",
    "elbow_flex",
    "wrist_flex",
    "wrist_roll",
    "gripper",
)

SMOLVLA_BASE_REPO = "lerobot/smolvla_base"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def build_smolvla_recipe(
    *,
    skill_id: str,
    dataset_repo_or_dir: str,
    gpu_profile: str,
    steps: int,
    batch_size: int,
    chunk_size: int,
    gate_url: str,
    camera_keys: list[str],
) -> dict[str, Any]:
    if not gate_url.startswith(("http://127.0.0.1", "http://localhost")):
        raise ValueError(f"robot-gate single-bus-owner endpoint must stay on loopback, got {gate_url!r}")
    if chunk_size < 1 or chunk_size > 50:
        raise ValueError(f"chunk_size must be in 1..50 for bounded SO-ARM101 execution, got {chunk_size}")
    return {
        "schema": "graft.smolvla_skill_recipe/0.1",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "skill_id": skill_id,
        "policy": {
            "type": "smolvla",
            "pretrained_path": SMOLVLA_BASE_REPO,
            "approx_params_m": 450,
            "chunk_size": chunk_size,
            "n_action_steps": min(chunk_size, 10),
        },
        "robot": {
            "preset_id": "so-arm101",
            "dof": len(SO_ARM101_JOINTS),
            "joint_names": list(SO_ARM101_JOINTS),
            "servo_bus": "STS3215",
            "direct_serial_access_forbidden": True,
        },
        "bus_owner_gate": {
            "single_bus_owner": "robot-gate",
            "endpoint": gate_url,
            "enforce_envelope_0_2": True,
            "enforce_swept_path_graft_core": True,
            "max_velocity_mps": 0.12,
            "max_force_n": 6.0,
            "hardware_pl_sil_credit": 0,
        },
        "dataset": {
            "repo_or_dir": dataset_repo_or_dir,
            "camera_keys": camera_keys,
            "fps": 30,
        },
        "training": {
            "gpu_profile": gpu_profile,
            "steps": steps,
            "batch_size": batch_size,
            "optimizer": "adamw",
            "lr": 1e-4,
            "precision": "bf16",
            "lerobot_cli_command": [
                "lerobot-train",
                f"--policy.path={SMOLVLA_BASE_REPO}",
                f"--dataset.repo_id={dataset_repo_or_dir}",
                f"--steps={steps}",
                f"--batch_size={batch_size}",
                f"--policy.chunk_size={chunk_size}",
                "--policy.device=cuda",
            ],
        },
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }


def run_smolvla_training(recipe: dict[str, Any], out_dir: Path) -> Path:
    try:
        import lerobot  # type: ignore[import-not-found]  # noqa: F401
        import torch  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "LeRobot / PyTorch not installed on this host. Pass --dry-run offline, "
            "or run on Colab GPU via trainer/colab_consolidate.sh --mode smolvla --gpu H100."
        ) from exc
    if not torch.cuda.is_available():
        raise RuntimeError("No CUDA GPU detected for SmolVLA fine-tuning. Pass --dry-run on CPU hosts.")

    import subprocess

    cmd = list(recipe["training"]["lerobot_cli_command"]) + [f"--output_dir={out_dir / 'lerobot_run'}"]
    res = subprocess.run(cmd, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"lerobot-train exited with status {res.returncode}")
    ckpt = out_dir / "lerobot_run" / "checkpoints" / "last" / "pretrained_model" / "model.safetensors"
    if not ckpt.is_file():
        raise RuntimeError(f"Expected SmolVLA checkpoint not found at {ckpt}")
    return ckpt


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Phase-2 opt-in LeRobot + SmolVLA (~450M) skill trainer for SO-ARM101.")
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for recipe and adapter manifest")
    p.add_argument("--skill-id", default="so101-smolvla-tidy-v1", help="Skill adapter identifier")
    p.add_argument("--dataset", default="local/so101_bench_episodes", help="LeRobot dataset repo ID or local path")
    p.add_argument("--gpu", choices=["L4", "A100", "H100", "G4"], default="H100", help="Target Colab GPU profile")
    p.add_argument("--steps", type=int, default=2000, help="Training optimization steps")
    p.add_argument("--batch-size", type=int, default=16, help="Batch size")
    p.add_argument("--chunk-size", type=int, default=16, help="Action chunk horizon (bounded <= 50)")
    p.add_argument("--gate-url", default="http://127.0.0.1:8785", help="Loopback robot-gate single-bus-owner daemon URL")
    p.add_argument(
        "--camera-key",
        action="append",
        dest="camera_keys",
        default=None,
        help="Camera observation key(s) (default: observation.images.oakd_top, observation.images.wrist)",
    )
    p.add_argument("--dry-run", action="store_true", help="Validate config and emit recipe + SHA-256 manifest without GPU")
    p.add_argument("--json", action="store_true", help="Print manifest JSON to stdout")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    cam_keys = args.camera_keys or ["observation.images.oakd_top", "observation.images.wrist"]
    recipe = build_smolvla_recipe(
        skill_id=args.skill_id,
        dataset_repo_or_dir=args.dataset,
        gpu_profile=args.gpu,
        steps=args.steps,
        batch_size=args.batch_size,
        chunk_size=args.chunk_size,
        gate_url=args.gate_url,
        camera_keys=cam_keys,
    )
    recipe_path = args.out_dir / "smolvla_recipe.json"
    recipe_path.write_text(json.dumps(recipe, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    ckpt_path: Path | None = None
    if not args.dry_run:
        try:
            ckpt_path = run_smolvla_training(recipe, args.out_dir)
        except RuntimeError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 2

    primary = ckpt_path if (ckpt_path and ckpt_path.is_file()) else recipe_path
    manifest = {
        "schema": "graft.adapter_manifest/0.1",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "dry_run": args.dry_run,
        "id": args.skill_id,
        "kind": "micro_vla",
        "base_model": SMOLVLA_BASE_REPO,
        "backend": "onnxruntime",
        "path_or_ref": str(primary),
        "sha256": sha256_file(primary),
        "size_mb": round(primary.stat().st_size / (1024 * 1024), 6),
        "bus_owner_gate": recipe["bus_owner_gate"],
        "recipe_sha256": sha256_file(recipe_path),
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }
    manifest_path = args.out_dir / "adapter_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    else:
        tag = "DRY-RUN" if args.dry_run else "TRAINED"
        print(f"[{tag}] SmolVLA skill manifest written: {manifest_path}")
        print(f"  skill={args.skill_id} base={SMOLVLA_BASE_REPO} gate={args.gate_url} (single bus owner, 0 PL/SIL)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
