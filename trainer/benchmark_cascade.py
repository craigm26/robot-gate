#!/usr/bin/env python3
"""Graft Robotics Real Latency Cascade Benchmark (`benchmark_cascade.py`).

Measures real wall-clock latencies on the local host (e.g., Raspberry Pi 5 Cortex-A76 CPU)
across the 4-tier Latency & Memory Cascade:
  - T0 Deterministic Gate: Envelope 0.2 workspace + Kay-Kajiya swept-path keep-out + limit + hand check
  - T1 Swap Memory Lookup: 64-entry `graft.cell_memory/0.1` deterministic embedding + cosine + size_mm + load scoring
  - T1 Micro-Head Inference: trained <50 KB quantized 37-feature Grasp/Contact/Residual-Delta MLP
  - T2 Local Ollama (127.0.0.1:11434): live JSON query if daemon is running; gracefully skipped if stopped

Outputs clean Markdown table + structured JSON (`--json` or `--json-out`).

Hardware Safety Boundary: 0 PL/SIL software benchmark only. Never replaces hardware safety
controllers or hardwired ISO 13850 emergency stops.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

try:
    from trainer.dataset_builder import (
        SAFE_OBJECTS,
        deterministic_visual_embedding,
        pack_micro_head_features,
    )
    from trainer.train_micro_head import PortableMicroHead, train_and_export
except ImportError:
    from dataset_builder import (  # type: ignore[no-redef]
        SAFE_OBJECTS,
        deterministic_visual_embedding,
        pack_micro_head_features,
    )
    from train_micro_head import PortableMicroHead, train_and_export  # type: ignore[no-redef]

SAFETY_NOTICE = (
    "Software latency benchmark only (0 PL/SIL credit). Never replaces hardware safety "
    "controllers or hardwired ISO 13850 emergency stops."
)

BENCHMARK_SCHEMA = "graft.cascade_benchmark/0.1"
HAND_KEYWORDS = ("hand", "human", "person", "finger", "wrist_human", "intruder")


def _detect_cpu_model() -> str:
    try:
        dt = Path("/proc/device-tree/model")
        if dt.is_file():
            txt = dt.read_text(encoding="utf-8", errors="ignore").replace("\x00", "").strip()
            if txt:
                return txt
    except OSError:
        pass
    try:
        out = subprocess.check_output(["lscpu"], text=True, stderr=subprocess.DEVNULL, timeout=2)
        for line in out.splitlines():
            if line.lower().startswith("model name:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or platform.machine()


def _stats_ms(samples_ns: list[int]) -> dict[str, Any]:
    arr = np.array(samples_ns, dtype=np.float64) / 1e6
    return {
        "runs": int(arr.size),
        "min_ms": round(float(np.min(arr)), 4),
        "p50_ms": round(float(np.percentile(arr, 50)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_ms": round(float(np.percentile(arr, 99)), 4),
        "mean_ms": round(float(np.mean(arr)), 4),
        "max_ms": round(float(np.max(arr)), 4),
    }


# --------------------------------------------------------------------------------------
# T0: Deterministic Envelope 0.2 + Kay-Kajiya Swept-Path Gate
# --------------------------------------------------------------------------------------

def _segment_intersects_aabb(
    p0: tuple[float, float, float],
    p1: tuple[float, float, float],
    bmin: tuple[float, float, float],
    bmax: tuple[float, float, float],
) -> bool:
    tmin, tmax = 0.0, 1.0
    for i in range(3):
        o = p0[i]
        d = p1[i] - p0[i]
        if abs(d) < 1e-12:
            if o < bmin[i] or o > bmax[i]:
                return False
        else:
            t1 = (bmin[i] - o) / d
            t2 = (bmax[i] - o) / d
            if t1 > t2:
                t1, t2 = t2, t1
            if t1 > tmin:
                tmin = t1
            if t2 < tmax:
                tmax = t2
            if tmin > tmax:
                return False
    return True


def _t0_gate_check(
    waypoints: list[tuple[float, float, float]],
    ws_min: tuple[float, float, float],
    ws_max: tuple[float, float, float],
    keep_outs: list[tuple[tuple[float, float, float], tuple[float, float, float]]],
    velocity_mps: float,
    force_n: float,
    observed_labels: list[str],
) -> bool:
    for lbl in observed_labels:
        low = lbl.lower()
        for kw in HAND_KEYWORDS:
            if kw in low:
                return False
    if velocity_mps > 0.12 or force_n > 6.0:
        return False
    for pt in waypoints:
        if not (
            ws_min[0] <= pt[0] <= ws_max[0]
            and ws_min[1] <= pt[1] <= ws_max[1]
            and ws_min[2] <= pt[2] <= ws_max[2]
        ):
            return False
    for i in range(len(waypoints) - 1):
        a, b = waypoints[i], waypoints[i + 1]
        for bmin, bmax in keep_outs:
            if _segment_intersects_aabb(a, b, bmin, bmax):
                return False
    return True


def bench_t0_gate(runs: int, warmup: int) -> dict[str, Any]:
    ws_min = (-0.25, -0.25, 0.0)
    ws_max = (0.25, 0.25, 0.35)
    keep_outs = [
        ((-0.25, 0.15, 0.0), (-0.12, 0.25, 0.22)),
        ((0.18, 0.16, 0.0), (0.25, 0.25, 0.20)),
        ((-0.04, -0.25, 0.0), (0.04, -0.19, 0.14)),
    ]
    waypoints = [
        (0.08 + 0.01 * i, -0.12 + 0.015 * i, 0.06 + 0.01 * math.sin(i * 0.5))
        for i in range(12)
    ]
    labels = ["red_lego_brick", "open_box"]

    for _ in range(warmup):
        _t0_gate_check(waypoints, ws_min, ws_max, keep_outs, 0.10, 4.5, labels)

    times: list[int] = []
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        ok = _t0_gate_check(waypoints, ws_min, ws_max, keep_outs, 0.10, 4.5, labels)
        times.append(time.perf_counter_ns() - t0)
        if not ok:
            raise RuntimeError("Unexpected T0 gate deny during nominal benchmark trajectory")

    return {
        "tier": "T0",
        "name": "Deterministic Gate (Envelope 0.2 + Kay-Kajiya 12-wp swept-path)",
        "engine": "python_kay_kajiya_envelope_0_2",
        "status": "ok",
        **_stats_ms(times),
        "note": "12 waypoints, 3 keep-out AABBs, velocity/force limits, hand-intrusion keyword check",
    }


# --------------------------------------------------------------------------------------
# T1a: Signed Cell Swap Memory Lookup (64 entries)
# --------------------------------------------------------------------------------------

def bench_t1_swap_memory(runs: int, warmup: int, entry_count: int = 64) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for i in range(entry_count):
        base = SAFE_OBJECTS[i % len(SAFE_OBJECTS)]
        lbl = base["label"] if i < len(SAFE_OBJECTS) else f"{base['label']}_var{i}"
        sz = [base["size_mm"][0] + (i % 5) * 0.5, base["size_mm"][1] + (i % 4) * 0.5, base["size_mm"][2]]
        emb = deterministic_visual_embedding(lbl, sz, role="object")
        entries.append(
            {
                "id": f"mem-{i:03d}",
                "label": lbl,
                "size_mm": sz,
                "expected_load_pct": 32.0 + (i % 7) * 2.5,
                "emb": emb,
            }
        )

    emb_matrix = np.array([e["emb"] for e in entries], dtype=np.float32)
    size_matrix = np.array([e["size_mm"] for e in entries], dtype=np.float32)
    load_vec = np.array([e["expected_load_pct"] for e in entries], dtype=np.float32)

    q_label = "red_lego_brick"
    q_size = [16.2, 31.8, 10.1]
    q_load = 34.0

    def recall_once() -> tuple[int, float]:
        q_emb = np.array(deterministic_visual_embedding(q_label, q_size, role="object"), dtype=np.float32)
        cos_scores = emb_matrix @ q_emb
        size_err = np.mean(np.abs(size_matrix - np.array(q_size, dtype=np.float32)), axis=1)
        size_scores = np.exp(-size_err / 25.0)
        load_scores = np.exp(-np.abs(load_vec - q_load) / 40.0)
        combined = 0.65 * cos_scores + 0.25 * size_scores + 0.10 * load_scores
        best_idx = int(np.argmax(combined))
        return best_idx, float(combined[best_idx])

    for _ in range(warmup):
        recall_once()

    times: list[int] = []
    last_conf = 0.0
    for _ in range(runs):
        t0 = time.perf_counter_ns()
        _, last_conf = recall_once()
        times.append(time.perf_counter_ns() - t0)

    return {
        "tier": "T1_MEMORY",
        "name": f"Cell Swap Memory Lookup ({entry_count} entries, cosine+size_mm+STS3215 load)",
        "engine": "numpy_vectorized_t1_recall",
        "status": "ok",
        "entry_count": entry_count,
        "top1_confidence": round(last_conf, 4),
        **_stats_ms(times),
        "note": "Includes deterministic 16-dim feature embedding + 64-entry ranking",
    }


# --------------------------------------------------------------------------------------
# T1b: Trained Ultra-Small Micro-Head Inference (<50 KB quantized MLP)
# --------------------------------------------------------------------------------------

def bench_t1_micro_head(
    runs: int,
    warmup: int,
    weights_path: Path | None = None,
) -> dict[str, Any]:
    tmp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
    try:
        if weights_path is None or not weights_path.is_file():
            tmp_dir_obj = tempfile.TemporaryDirectory(prefix="graft_bench_mh_")
            manifest = train_and_export(
                dataset_path=None,
                out_dir=Path(tmp_dir_obj.name),
                epochs=80,
                seed=42,
                synthetic_fallback_count=320,
            )
            w_path = Path(manifest["weights_json_path"])
        else:
            w_path = weights_path

        size_bytes = w_path.stat().st_size
        head = PortableMicroHead.load(w_path)
        ve = deterministic_visual_embedding("red_lego_brick", [16.0, 32.0, 10.0])
        feat = np.array(
            pack_micro_head_features(
                ve,
                [16.0, 32.0, 10.0],
                [0.12, -0.45, 0.88, -0.42, 0.05, 0.52],
                [18.0, 24.0, 22.0, 15.0, 11.0, 42.0],
                [0.5, 0.7, 0.6, 0.4, 0.3, 1.1],
            ),
            dtype=np.float32,
        )

        for _ in range(warmup):
            head.predict_one(feat)

        times: list[int] = []
        last_pred: dict[str, Any] = {}
        for _ in range(runs):
            t0 = time.perf_counter_ns()
            last_pred = head.predict_one(feat)
            times.append(time.perf_counter_ns() - t0)

        return {
            "tier": "T1_MICRO_HEAD",
            "name": "T1 Grasp/Contact/Residual Micro-Head (37->64->32->9 int8)",
            "engine": "numpy_portable_int8",
            "status": "ok",
            "artifact_bytes": size_bytes,
            "artifact_kb": round(size_bytes / 1024.0, 2),
            "sample_prediction": {
                "grasp_prob": last_pred.get("grasp_prob"),
                "contact_class": last_pred.get("contact_class"),
            },
            **_stats_ms(times),
            "note": f"Quantized artifact {round(size_bytes / 1024.0, 1)} KB (<5 MB budget)",
        }
    finally:
        if tmp_dir_obj is not None:
            tmp_dir_obj.cleanup()


# --------------------------------------------------------------------------------------
# T2: Local Ollama VLM / LLM (gracefully skipped if daemon is stopped or unreachable)
# --------------------------------------------------------------------------------------

def bench_t2_ollama(
    *,
    endpoint: str = "http://127.0.0.1:11434",
    model: str | None = None,
    runs: int = 3,
    probe_timeout_s: float = 0.5,
    infer_timeout_s: float = 15.0,
    skip_ollama: bool = False,
) -> dict[str, Any]:
    if skip_ollama:
        return {
            "tier": "T2_LOCAL_VLM",
            "name": "Local Ollama Loopback (127.0.0.1:11434)",
            "engine": "ollama_loopback",
            "status": "skipped_flag",
            "runs": 0,
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "mean_ms": None,
            "max_ms": None,
            "note": "Skipped via --skip-ollama",
        }

    base = endpoint.rstrip("/")
    selected_model = model
    try:
        req = urllib.request.Request(f"{base}/api/tags", method="GET")
        with urllib.request.urlopen(req, timeout=probe_timeout_s) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        models = [m.get("name") for m in (data.get("models") or []) if isinstance(m, dict) and m.get("name")]
        if not models:
            return {
                "tier": "T2_LOCAL_VLM",
                "name": "Local Ollama Loopback (127.0.0.1:11434)",
                "engine": "ollama_loopback",
                "status": "skipped_no_models",
                "runs": 0,
                "min_ms": None,
                "p50_ms": None,
                "p95_ms": None,
                "p99_ms": None,
                "mean_ms": None,
                "max_ms": None,
                "note": "Ollama daemon reachable but no local models pulled",
            }
        if not selected_model:
            preferred = [m for m in models if "gemma4" in m or "qwen" in m]
            selected_model = preferred[0] if preferred else models[0]
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {
            "tier": "T2_LOCAL_VLM",
            "name": "Local Ollama Loopback (127.0.0.1:11434)",
            "engine": "ollama_loopback",
            "status": "skipped_offline",
            "runs": 0,
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "mean_ms": None,
            "max_ms": None,
            "note": f"Ollama daemon not running or unreachable ({exc.__class__.__name__})",
        }

    payload = json.dumps(
        {
            "model": selected_model,
            "prompt": (
                'Reply ONLY valid JSON: {"allow":true,"reason":"small brick fits box"}. '
                "Object: red_lego_brick size_mm=[16,32,10], container=open_box."
            ),
            "stream": False,
            "format": "json",
            "options": {"temperature": 0, "num_predict": 48},
        }
    ).encode("utf-8")

    times: list[int] = []
    for _ in range(max(1, runs)):
        try:
            req = urllib.request.Request(
                f"{base}/api/generate",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            t0 = time.perf_counter_ns()
            with urllib.request.urlopen(req, timeout=infer_timeout_s) as resp:
                resp.read()
            times.append(time.perf_counter_ns() - t0)
        except Exception as exc:
            return {
                "tier": "T2_LOCAL_VLM",
                "name": f"Local Ollama ({selected_model})",
                "engine": "ollama_loopback",
                "model": selected_model,
                "status": "skipped_timeout_or_error",
                "runs": len(times),
                "min_ms": None,
                "p50_ms": None,
                "p95_ms": None,
                "p99_ms": None,
                "mean_ms": None,
                "max_ms": None,
                "note": f"Ollama inference failed or timed out: {exc.__class__.__name__}",
            }

    return {
        "tier": "T2_LOCAL_VLM",
        "name": f"Local Ollama ({selected_model})",
        "engine": "ollama_loopback",
        "model": selected_model,
        "status": "ok",
        **_stats_ms(times),
        "note": "Live loopback 127.0.0.1:11434 JSON generation",
    }


def render_markdown_table(report: dict[str, Any]) -> str:
    host = report["host"]
    lines = [
        f"### Graft Robotics Cascade Latency Benchmark ({host['cpu_model']}, {host['arch']}, {host['cpu_count']} cores)",
        "",
        "| Tier | Stage | Runs | P50 (ms) | P95 (ms) | P99 (ms) | Mean (ms) | Status / Notes |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in report["results"]:
        fmt = lambda v: f"{v:.4f}" if isinstance(v, (int, float)) else "n/a"
        lines.append(
            f"| `{r['tier']}` | {r['name']} | {r['runs']} | {fmt(r['p50_ms'])} | "
            f"{fmt(r['p95_ms'])} | {fmt(r['p99_ms'])} | {fmt(r['mean_ms'])} | "
            f"`{r['status']}`: {r['note']} |"
        )
    lines.append("")
    lines.append(f"> {report['safety_notice']}")
    return "\n".join(lines)


def run_benchmark(
    *,
    runs: int = 500,
    warmup: int = 25,
    weights_path: Path | None = None,
    ollama_endpoint: str = "http://127.0.0.1:11434",
    ollama_model: str | None = None,
    ollama_runs: int = 3,
    skip_ollama: bool = False,
) -> dict[str, Any]:
    results = [
        bench_t0_gate(runs=runs, warmup=warmup),
        bench_t1_swap_memory(runs=runs, warmup=warmup, entry_count=64),
        bench_t1_micro_head(runs=runs, warmup=warmup, weights_path=weights_path),
        bench_t2_ollama(
            endpoint=ollama_endpoint,
            model=ollama_model,
            runs=ollama_runs,
            skip_ollama=skip_ollama,
        ),
    ]
    return {
        "schema": BENCHMARK_SCHEMA,
        "measured_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "cpu_model": _detect_cpu_model(),
            "arch": platform.machine(),
            "cpu_count": os.cpu_count() or 1,
            "python_version": platform.python_version(),
            "numpy_version": np.__version__,
        },
        "results": results,
        "safety_credit": "0_PL_SIL",
        "safety_notice": SAFETY_NOTICE,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Benchmark Graft Robotics T0/T1/T2 cascade latency locally.")
    p.add_argument("--runs", type=int, default=500, help="Measured iterations per T0/T1 stage (default 500)")
    p.add_argument("--warmup", type=int, default=25, help="Warmup iterations per stage (default 25)")
    p.add_argument("--weights", type=Path, default=None, help="Optional graft_micro_head.json path")
    p.add_argument("--ollama-endpoint", default="http://127.0.0.1:11434", help="Loopback Ollama URL")
    p.add_argument("--ollama-model", default=None, help="Optional Ollama model name")
    p.add_argument("--ollama-runs", type=int, default=3, help="Measured Ollama calls if online")
    p.add_argument("--skip-ollama", action="store_true", help="Skip live Ollama probe")
    p.add_argument("--json-out", type=Path, default=None, help="Optional file path to write JSON benchmark report")
    p.add_argument("--json", action="store_true", help="Print JSON report to stdout instead of Markdown table")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    report = run_benchmark(
        runs=args.runs,
        warmup=args.warmup,
        weights_path=args.weights,
        ollama_endpoint=args.ollama_endpoint,
        ollama_model=args.ollama_model,
        ollama_runs=args.ollama_runs,
        skip_ollama=args.skip_ollama,
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_markdown_table(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
