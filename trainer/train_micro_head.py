#!/usr/bin/env python3
"""Graft Robotics Tier-1 Grasp/Contact/Residual-Delta Micro-Head Trainer (`train_micro_head.py`).

Trains an ultra-small (<5 MB; typically <40 KB quantized) 2-layer MLP micro-head conditioned on
the canonical 37-float feature vector:
  `[visual_embedding(16) + size_mm(3) + joints_rad(6) + sts3215_load_pct(6) + sts3215_following_error_deg(6)]`

Outputs three synchronized heads:
  1. `grasp_prob` (binary sigmoid): predicted probability of a clean grasp
  2. `contact_class` (4-way softmax): `no_contact`, `stable_grasp`, `slip`, `overload_collision`
  3. `residual_delta` (4 bounded tanh outputs): `[dx_m, dy_m, dz_m, dyaw_deg]` strictly clamped to
     `[-0.015, +0.015] m` and `[-10.0, +10.0] deg` (never widens ROBOT.md bounds)

Dual backend design:
  - Uses PyTorch + ONNX export (`graft_micro_head.onnx`) automatically when `torch` and `onnx`
    are installed (e.g., on Colab GPU or workstation).
  - Always emits a portable int8-quantized NumPy weight bundle (`graft_micro_head.json`, <50 KB)
    and trains natively in pure NumPy on Raspberry Pi 5 CPU in ~1 second when PyTorch is absent!

Hardware Safety Boundary: 0 PL/SIL software perception head only. Never replaces hardware safety
controllers or hardwired ISO 13850 emergency stops, and never overrides deterministic DENY verdicts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

try:
    from trainer.dataset_builder import (
        CONTACT_CLASSES,
        FEATURE_DIM,
        MAX_RESIDUAL_M,
        MAX_RESIDUAL_YAW_DEG,
        generate_synthetic_micro_head_dataset,
    )
except ImportError:  # direct script execution from trainer/
    from dataset_builder import (  # type: ignore[no-redef]
        CONTACT_CLASSES,
        FEATURE_DIM,
        MAX_RESIDUAL_M,
        MAX_RESIDUAL_YAW_DEG,
        generate_synthetic_micro_head_dataset,
    )

SAFETY_NOTICE = (
    "Software T1 Grasp/Contact/Residual-Delta Micro-Head only (0 PL/SIL credit). "
    "Never replaces hardware safety controllers or hardwired ISO 13850 emergency stops, "
    "and can never widen ROBOT.md / Envelope 0.2 bounds or override deterministic DENY verdicts."
)

MICRO_HEAD_SCHEMA = "graft.micro_head_weights/0.1"
RESIDUAL_SCALES = np.array(
    [MAX_RESIDUAL_M, MAX_RESIDUAL_M, MAX_RESIDUAL_M, MAX_RESIDUAL_YAW_DEG],
    dtype=np.float32,
)
MAX_ARTIFACT_SIZE_MB = 5.0


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _sigmoid(x: np.ndarray) -> np.ndarray:
    x_clip = np.clip(x, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-x_clip))


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    ex = np.exp(np.clip(shifted, -30.0, 30.0))
    return ex / np.sum(ex, axis=-1, keepdims=True)


def _quantize_int8(arr: np.ndarray) -> dict[str, Any]:
    arr32 = np.asarray(arr, dtype=np.float32)
    max_abs = float(np.max(np.abs(arr32))) if arr32.size else 0.0
    scale = (max_abs / 127.0) if max_abs > 1e-12 else 1.0
    q = np.clip(np.round(arr32 / scale), -127, 127).astype(np.int8)
    return {
        "shape": list(arr32.shape),
        "scale": round(scale, 10),
        "q_int8": q.flatten().tolist(),
    }


def _dequantize_int8(spec: dict[str, Any]) -> np.ndarray:
    q = np.array(spec["q_int8"], dtype=np.float32).reshape(tuple(spec["shape"]))
    return (q * float(spec["scale"])).astype(np.float32)


def load_micro_head_dataset(
    path: Path,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Load micro_head_dataset.jsonl into (X, y_grasp, y_contact, y_residual, is_val)."""
    rows: list[dict[str, Any]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            rows.append(json.loads(raw))
    if not rows:
        raise ValueError(f"Empty micro-head dataset: {path}")
    X = np.array([r["features"] for r in rows], dtype=np.float32)
    if X.ndim != 2 or X.shape[1] != FEATURE_DIM:
        raise ValueError(f"Expected feature dim {FEATURE_DIM}, got shape {X.shape}")
    y_grasp = np.array([int(r["grasp_success"]) for r in rows], dtype=np.float32)
    y_contact = np.array([int(r["contact_class"]) for r in rows], dtype=np.int64)
    y_res = np.array([r["residual_delta"] for r in rows], dtype=np.float32)
    is_val = np.array([str(r.get("split", "train")) == "val" for r in rows], dtype=bool)
    if not np.any(is_val):
        is_val[-max(1, len(rows) // 5) :] = True
    if not np.any(~is_val):
        is_val[: max(1, len(rows) - 1)] = False
    return X, y_grasp, y_contact, y_res, is_val


class PortableMicroHead:
    """Zero-PyTorch, fast NumPy T1 Grasp/Contact/Residual-Delta Micro-Head runtime (<0.2 ms on Pi 5)."""

    def __init__(
        self,
        *,
        x_mean: np.ndarray,
        x_std: np.ndarray,
        w1: np.ndarray,
        b1: np.ndarray,
        w2: np.ndarray,
        b2: np.ndarray,
        w_out: np.ndarray,
        b_out: np.ndarray,
        metadata: dict[str, Any] | None = None,
    ):
        self.x_mean = np.asarray(x_mean, dtype=np.float32)
        self.x_std = np.maximum(np.asarray(x_std, dtype=np.float32), 1e-4)
        self.w1 = np.asarray(w1, dtype=np.float32)
        self.b1 = np.asarray(b1, dtype=np.float32)
        self.w2 = np.asarray(w2, dtype=np.float32)
        self.b2 = np.asarray(b2, dtype=np.float32)
        self.w_out = np.asarray(w_out, dtype=np.float32)
        self.b_out = np.asarray(b_out, dtype=np.float32)
        self.metadata = metadata or {}

    def forward_batch(self, x: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        x_norm = (np.asarray(x, dtype=np.float32) - self.x_mean) / self.x_std
        h1 = np.maximum(0.0, x_norm @ self.w1 + self.b1)
        h2 = np.maximum(0.0, h1 @ self.w2 + self.b2)
        out = h2 @ self.w_out + self.b_out
        grasp_prob = _sigmoid(out[:, 0])
        contact_probs = _softmax(out[:, 1:5])
        residual = np.tanh(out[:, 5:9]) * RESIDUAL_SCALES
        return grasp_prob, contact_probs, residual

    def predict_one(self, features: list[float] | np.ndarray) -> dict[str, Any]:
        t0 = time.perf_counter_ns()
        vec = np.asarray(features, dtype=np.float32).reshape(1, FEATURE_DIM)
        grasp_prob, contact_probs, residual = self.forward_batch(vec)
        latency_ms = (time.perf_counter_ns() - t0) / 1e6
        gp = float(grasp_prob[0])
        cp = contact_probs[0]
        cls_idx = int(np.argmax(cp))
        res = residual[0]
        return {
            "grasp_prob": round(gp, 5),
            "grasp_pred": int(gp >= 0.5),
            "contact_class": CONTACT_CLASSES[cls_idx],
            "contact_class_index": cls_idx,
            "contact_probs": {name: round(float(cp[i]), 5) for i, name in enumerate(CONTACT_CLASSES)},
            "residual_delta": {
                "dx_m": round(float(res[0]), 5),
                "dy_m": round(float(res[1]), 5),
                "dz_m": round(float(res[2]), 5),
                "dyaw_deg": round(float(res[3]), 4),
            },
            "latency_ms": round(latency_ms, 4),
            "safety_credit": "0_PL_SIL",
        }

    def evaluate(
        self,
        X: np.ndarray,
        y_grasp: np.ndarray,
        y_contact: np.ndarray,
        y_res: np.ndarray,
    ) -> dict[str, float]:
        grasp_prob, contact_probs, residual = self.forward_batch(X)
        grasp_acc = float(np.mean((grasp_prob >= 0.5).astype(np.float32) == y_grasp))
        contact_pred = np.argmax(contact_probs, axis=1)
        contact_acc = float(np.mean(contact_pred == y_contact))
        xyz_rmse_mm = float(np.sqrt(np.mean((residual[:, :3] - y_res[:, :3]) ** 2)) * 1000.0)
        yaw_rmse_deg = float(np.sqrt(np.mean((residual[:, 3] - y_res[:, 3]) ** 2)))
        return {
            "sample_count": int(X.shape[0]),
            "grasp_accuracy": round(grasp_acc, 4),
            "contact_accuracy": round(contact_acc, 4),
            "residual_xyz_rmse_mm": round(xyz_rmse_mm, 3),
            "residual_yaw_rmse_deg": round(yaw_rmse_deg, 3),
        }

    def save_quantized_json(self, path: Path) -> None:
        doc = {
            "schema": MICRO_HEAD_SCHEMA,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "safety_credit": "0_PL_SIL",
            "safety_notice": SAFETY_NOTICE,
            "feature_dim": FEATURE_DIM,
            "contact_classes": list(CONTACT_CLASSES),
            "residual_scales": RESIDUAL_SCALES.tolist(),
            "norm": {
                "mean": [round(float(v), 6) for v in self.x_mean.tolist()],
                "std": [round(float(v), 6) for v in self.x_std.tolist()],
            },
            "layers": {
                "w1": _quantize_int8(self.w1),
                "b1": [round(float(v), 6) for v in self.b1.tolist()],
                "w2": _quantize_int8(self.w2),
                "b2": [round(float(v), 6) for v in self.b2.tolist()],
                "w_out": _quantize_int8(self.w_out),
                "b_out": [round(float(v), 6) for v in self.b_out.tolist()],
            },
            "metadata": self.metadata,
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> "PortableMicroHead":
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("schema") != MICRO_HEAD_SCHEMA:
            raise ValueError(f"Unsupported micro-head weights schema: {doc.get('schema')!r}")
        layers = doc["layers"]
        return cls(
            x_mean=np.array(doc["norm"]["mean"], dtype=np.float32),
            x_std=np.array(doc["norm"]["std"], dtype=np.float32),
            w1=_dequantize_int8(layers["w1"]),
            b1=np.array(layers["b1"], dtype=np.float32),
            w2=_dequantize_int8(layers["w2"]),
            b2=np.array(layers["b2"], dtype=np.float32),
            w_out=_dequantize_int8(layers["w_out"]),
            b_out=np.array(layers["b_out"], dtype=np.float32),
            metadata=doc.get("metadata") or {},
        )


def train_numpy_micro_head(
    X_train: np.ndarray,
    yg_train: np.ndarray,
    yc_train: np.ndarray,
    yr_train: np.ndarray,
    *,
    hidden1: int = 64,
    hidden2: int = 32,
    epochs: int = 120,
    batch_size: int = 32,
    lr: float = 4e-3,
    weight_decay: float = 1e-4,
    seed: int = 42,
) -> PortableMicroHead:
    """Train the 37 -> 64 -> 32 -> 9 multi-task MLP with Adam in pure NumPy."""
    rng = np.random.default_rng(seed)
    x_mean = np.mean(X_train, axis=0).astype(np.float32)
    x_std = np.maximum(np.std(X_train, axis=0), 1e-3).astype(np.float32)
    Xn = (X_train - x_mean) / x_std
    yr_scaled = yr_train / RESIDUAL_SCALES

    params: dict[str, np.ndarray] = {
        "w1": (rng.standard_normal((FEATURE_DIM, hidden1)) * np.sqrt(2.0 / FEATURE_DIM)).astype(np.float32),
        "b1": np.zeros(hidden1, dtype=np.float32),
        "w2": (rng.standard_normal((hidden1, hidden2)) * np.sqrt(2.0 / hidden1)).astype(np.float32),
        "b2": np.zeros(hidden2, dtype=np.float32),
        "w_out": (rng.standard_normal((hidden2, 9)) * np.sqrt(1.0 / hidden2)).astype(np.float32),
        "b_out": np.zeros(9, dtype=np.float32),
    }
    m = {k: np.zeros_like(v) for k, v in params.items()}
    v = {k: np.zeros_like(v) for k, v in params.items()}
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    step = 0
    n = Xn.shape[0]
    eye4 = np.eye(4, dtype=np.float32)

    for epoch in range(epochs):
        perm = rng.permutation(n)
        lr_cur = lr * (0.5 * (1.0 + np.cos(np.pi * epoch / max(1, epochs))))
        lr_cur = max(lr_cur, lr * 0.08)
        for start in range(0, n, batch_size):
            idx = perm[start : start + batch_size]
            xb = Xn[idx]
            yg = yg_train[idx]
            yc = yc_train[idx]
            yr = yr_scaled[idx]
            bs = float(xb.shape[0])

            # Forward
            z1 = xb @ params["w1"] + params["b1"]
            h1 = np.maximum(0.0, z1)
            z2 = h1 @ params["w2"] + params["b2"]
            h2 = np.maximum(0.0, z2)
            out = h2 @ params["w_out"] + params["b_out"]

            gp = _sigmoid(out[:, 0])
            cp = _softmax(out[:, 1:5])
            rt = np.tanh(out[:, 5:9])

            # Gradients at output logits
            d_out = np.zeros_like(out)
            d_out[:, 0] = (gp - yg) / bs
            d_out[:, 1:5] = (cp - eye4[yc]) / bs
            d_out[:, 5:9] = (2.0 * (rt - yr) * (1.0 - rt * rt)) * (1.5 / bs)

            grads: dict[str, np.ndarray] = {}
            grads["w_out"] = h2.T @ d_out + weight_decay * params["w_out"]
            grads["b_out"] = np.sum(d_out, axis=0)

            dh2 = d_out @ params["w_out"].T
            dz2 = dh2 * (z2 > 0.0)
            grads["w2"] = h1.T @ dz2 + weight_decay * params["w2"]
            grads["b2"] = np.sum(dz2, axis=0)

            dh1 = dz2 @ params["w2"].T
            dz1 = dh1 * (z1 > 0.0)
            grads["w1"] = xb.T @ dz1 + weight_decay * params["w1"]
            grads["b1"] = np.sum(dz1, axis=0)

            step += 1
            bc1 = 1.0 - beta1**step
            bc2 = 1.0 - beta2**step
            for k in params:
                g = np.clip(grads[k], -5.0, 5.0)
                m[k] = beta1 * m[k] + (1.0 - beta1) * g
                v[k] = beta2 * v[k] + (1.0 - beta2) * (g * g)
                m_hat = m[k] / bc1
                v_hat = v[k] / bc2
                params[k] -= (lr_cur * m_hat / (np.sqrt(v_hat) + eps)).astype(np.float32)

    return PortableMicroHead(
        x_mean=x_mean,
        x_std=x_std,
        w1=params["w1"],
        b1=params["b1"],
        w2=params["w2"],
        b2=params["b2"],
        w_out=params["w_out"],
        b_out=params["b_out"],
        metadata={"trainer_backend": "numpy_adam_int8", "hidden": [hidden1, hidden2], "epochs": epochs},
    )


def maybe_export_torch_onnx(head: PortableMicroHead, onnx_path: Path) -> bool:
    """Export the exact trained MLP weights to ONNX if torch and onnx are installed."""
    try:
        import onnx  # type: ignore[import-not-found]  # noqa: F401
        import torch  # type: ignore[import-not-found]
        import torch.nn as nn  # type: ignore[import-not-found]
    except ImportError:
        return False

    class GraftMicroHeadModule(nn.Module):
        def __init__(self, h: PortableMicroHead):
            super().__init__()
            self.register_buffer("x_mean", torch.tensor(h.x_mean, dtype=torch.float32))
            self.register_buffer("x_std", torch.tensor(h.x_std, dtype=torch.float32))
            self.register_buffer("res_scales", torch.tensor(RESIDUAL_SCALES, dtype=torch.float32))
            self.fc1 = nn.Linear(h.w1.shape[0], h.w1.shape[1])
            self.fc2 = nn.Linear(h.w2.shape[0], h.w2.shape[1])
            self.fc_out = nn.Linear(h.w_out.shape[0], h.w_out.shape[1])
            with torch.no_grad():
                self.fc1.weight.copy_(torch.tensor(h.w1.T, dtype=torch.float32))
                self.fc1.bias.copy_(torch.tensor(h.b1, dtype=torch.float32))
                self.fc2.weight.copy_(torch.tensor(h.w2.T, dtype=torch.float32))
                self.fc2.bias.copy_(torch.tensor(h.b2, dtype=torch.float32))
                self.fc_out.weight.copy_(torch.tensor(h.w_out.T, dtype=torch.float32))
                self.fc_out.bias.copy_(torch.tensor(h.b_out, dtype=torch.float32))

        def forward(self, x: Any) -> tuple[Any, Any, Any]:
            xn = (x - self.x_mean) / self.x_std
            h1 = torch.relu(self.fc1(xn))
            h2 = torch.relu(self.fc2(h1))
            out = self.fc_out(h2)
            grasp_prob = torch.sigmoid(out[:, 0:1])
            contact_probs = torch.softmax(out[:, 1:5], dim=-1)
            residual = torch.tanh(out[:, 5:9]) * self.res_scales
            return grasp_prob, contact_probs, residual

    mod = GraftMicroHeadModule(head).eval()
    dummy = torch.zeros(1, FEATURE_DIM, dtype=torch.float32)
    torch.onnx.export(
        mod,
        dummy,
        str(onnx_path),
        input_names=["features_37"],
        output_names=["grasp_prob", "contact_probs", "residual_delta"],
        dynamic_axes={"features_37": {0: "batch"}},
        opset_version=17,
    )
    return onnx_path.is_file()


def train_and_export(
    *,
    dataset_path: Path | None,
    out_dir: Path,
    adapter_id: str = "cell-micro-head-v1",
    epochs: int = 120,
    seed: int = 42,
    synthetic_fallback_count: int = 480,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    if dataset_path is not None and dataset_path.is_file():
        X, yg, yc, yr, is_val = load_micro_head_dataset(dataset_path)
        source_desc = str(dataset_path)
    else:
        rows = generate_synthetic_micro_head_dataset(synthetic_fallback_count, seed=seed)
        X = np.array([r["features"] for r in rows], dtype=np.float32)
        yg = np.array([int(r["grasp_success"]) for r in rows], dtype=np.float32)
        yc = np.array([int(r["contact_class"]) for r in rows], dtype=np.int64)
        yr = np.array([r["residual_delta"] for r in rows], dtype=np.float32)
        is_val = np.zeros(len(rows), dtype=bool)
        is_val[::5] = True
        source_desc = f"inline_synthetic({synthetic_fallback_count})"

    t0 = time.perf_counter()
    head = train_numpy_micro_head(
        X[~is_val],
        yg[~is_val],
        yc[~is_val],
        yr[~is_val],
        epochs=epochs,
        seed=seed,
    )
    train_seconds = round(time.perf_counter() - t0, 3)

    weights_json_path = out_dir / "graft_micro_head.json"
    head.save_quantized_json(weights_json_path)

    # Reload from quantized file to verify post-quantization accuracy honestly!
    reloaded = PortableMicroHead.load(weights_json_path)
    train_metrics = reloaded.evaluate(X[~is_val], yg[~is_val], yc[~is_val], yr[~is_val])
    val_metrics = reloaded.evaluate(X[is_val], yg[is_val], yc[is_val], yr[is_val])

    onnx_path = out_dir / "graft_micro_head.onnx"
    onnx_exported = maybe_export_torch_onnx(reloaded, onnx_path)

    primary = onnx_path if onnx_exported else weights_json_path
    size_bytes = primary.stat().st_size
    size_mb = round(size_bytes / (1024 * 1024), 6)
    if size_mb >= MAX_ARTIFACT_SIZE_MB:
        raise RuntimeError(f"Micro-head artifact {size_mb} MB exceeds {MAX_ARTIFACT_SIZE_MB} MB limit")

    manifest = {
        "schema": "graft.adapter_manifest/0.1",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "id": adapter_id,
        "kind": "onnx_grasp_head",
        "base_model": "graft-micro-head-mlp-37x64x32",
        "backend": "onnxruntime" if onnx_exported else "numpy_portable_int8",
        "onnx_exported": onnx_exported,
        "path_or_ref": str(primary),
        "weights_json_path": str(weights_json_path),
        "weights_json_sha256": sha256_file(weights_json_path),
        "sha256": sha256_file(primary),
        "size_bytes": size_bytes,
        "size_mb": size_mb,
        "dataset_source": source_desc,
        "train_seconds": train_seconds,
        "eval_metrics": {
            "train": train_metrics,
            "val": val_metrics,
        },
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }
    if onnx_exported:
        manifest["onnx_path"] = str(onnx_path)
        manifest["onnx_sha256"] = sha256_file(onnx_path)

    manifest_path = out_dir / "adapter_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Train ultra-small (<5 MB) T1 Grasp/Contact/Residual-Delta Micro-Head.")
    p.add_argument("--dataset", type=Path, default=None, help="Path to micro_head_dataset.jsonl (generates synthetic if omitted)")
    p.add_argument("--out-dir", type=Path, required=True, help="Output directory for graft_micro_head.json/.onnx and manifest")
    p.add_argument("--adapter-id", default="cell-micro-head-v1", help="Adapter identifier")
    p.add_argument("--epochs", type=int, default=120, help="Training epochs (default 120)")
    p.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    p.add_argument("--json", action="store_true", help="Print adapter manifest JSON to stdout")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    manifest = train_and_export(
        dataset_path=args.dataset,
        out_dir=args.out_dir,
        adapter_id=args.adapter_id,
        epochs=args.epochs,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps(manifest, indent=2, sort_keys=True))
    else:
        val = manifest["eval_metrics"]["val"]
        print(f"T1 Micro-Head trained in {manifest['train_seconds']}s -> {manifest['path_or_ref']}")
        print(
            f"  size={manifest['size_bytes']} bytes ({manifest['size_mb']:.4f} MB) "
            f"val_grasp_acc={val['grasp_accuracy']*100:.1f}% "
            f"val_contact_acc={val['contact_accuracy']*100:.1f}% "
            f"xyz_rmse={val['residual_xyz_rmse_mm']}mm"
        )
        print(f"  sha256={manifest['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
