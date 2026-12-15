"""Signed Cell Swap Memory (`graft.cell_memory/0.1`) and Tier-1 Micro-Head Engine.

Implements Tier 1 of Graft Robotics' 4-tier Latency & Memory Cascade:
  T0: Deterministic geometry / policy / E-stop gate (`ROBOT.md`, Envelope 0.2, `graft-core`)
  T1: Signed Cell Swap Memory (`.robot-gate/memory/cell_memory.graftmem.json`) +
      zero-dependency local visual/spatial feature embedder (<2 ms on Pi 5 CPU) +
      optional ONNX Runtime vision embedder & ultra-small grasp/contact micro-head
  T2: Opt-in local VLM + adjustable LoRA adapter (Ollama / vLLM multi-LoRA / llama.cpp)
  T3: Opt-in frontier escalation

Cryptographic parity (`pqc-hybrid-v1` + RFC 8785 JCS):
  - `pack_sha256`: 64-char lowercase hex SHA-256 over RFC 8785 JCS of the document
    WITHOUT `pack_sha256` and WITHOUT `signature`.
  - `signature`: `pqc-hybrid-v1` (ML-DSA-65 + Ed25519) over UTF-8 RFC 8785 JCS bytes
    of the document WITHOUT `signature` (so `pack_sha256` IS covered by the signature).

Safety invariant (0 PL/SIL credit):
  - Cell Swap Memory and model adapters carry 0 PL/SIL credit and never replace
    hardwired ISO 13850 emergency stops, ISO 13849-1 safety relays, or deterministic
    ROBOT.md / Envelope 0.2 bounds.
  - Monotonic rule: memory hits and adapters can NEVER widen ROBOT.md/Envelope 0.2
    bounds or override a deterministic DENY or ESCALATE_L1_HUMAN verdict.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import os
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from . import pqsig
from .bounded_bridge import canonical_json_bytes
from .secret_modes import make_private_dir
from .fingerprint import sha256_file
from .gate import resolve_key_file

CELL_MEMORY_SCHEMA = "graft.cell_memory/0.1"
MEMORY_DIR_REL = ".robot-gate/memory"
ACTIVE_MEMORY_REL = ".robot-gate/memory/cell_memory.graftmem.json"
MEMORY_PACKS_DIR_REL = ".robot-gate/memory/packs"
MEMORY_ADAPTERS_DIR_REL = ".robot-gate/memory/adapters"

EMBEDDING_METHOD_DETERMINISTIC = "graft-spatial-color-v1"
EMBEDDING_DIM = 32
DEFAULT_T1_THRESHOLD = 0.82
DEFAULT_LOCAL_VLM_MODEL = "gemma4:e2b"
DEFAULT_LOCAL_VLM_ENDPOINT = "http://127.0.0.1:11434"
SAFETY_CREDIT_VALUE = "0_PL_SIL"

CELL_MEMORY_SAFETY_NOTICE = (
    "Software perception memory and adjustable model weights carry 0 PL/SIL credit. "
    "They never replace hardwired ISO 13850 emergency stops, ISO 13849-1 safety relays, "
    "or deterministic ROBOT.md / Envelope 0.2 bounds, and can never override a deterministic DENY."
)

VALID_ENTRY_POLICIES: frozenset[str] = frozenset({"allow", "escalate_l1", "veto_hazard"})
VALID_ADAPTER_KINDS: frozenset[str] = frozenset(
    {"lora_vlm", "onnx_grasp_head", "onnx_embedder", "micro_vla", "jepa_world_model", "jepa_360_encoder"}
)
VALID_ADAPTER_BACKENDS: frozenset[str] = frozenset(
    {"ollama", "vllm", "llama_cpp", "onnxruntime", "jepa_sidecar"}
)
VALID_VLM_BACKENDS: frozenset[str] = frozenset({"ollama", "vllm", "llama_cpp"})
VALID_TIERS: tuple[str, ...] = ("T0", "T1", "T2", "T3")

_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_safe_id(raw: str, field_name: str = "id") -> str:
    val = str(raw or "").strip()
    if not _SAFE_ID_RE.fullmatch(val):
        raise ValueError(
            f"Invalid {field_name} {raw!r}: expected 1-64 characters matching [a-zA-Z0-9_.-] starting with alphanumeric"
        )
    if ".." in val:
        raise ValueError(f"Invalid {field_name} {raw!r}: path traversal segments are forbidden")
    return val


def _normalize_sha256_hex(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    clean = raw.strip().lower()
    if clean.startswith("sha256:"):
        clean = clean[7:]
    if _HEX64_RE.fullmatch(clean):
        return clean
    return None


def _ensure_memory_parent(path: Path) -> None:
    """Create ``path``'s folder; a ``.robot-gate/memory`` folder the gate creates is 0700."""
    for anc in (path.parent, *path.parent.parents):
        if anc.name == "memory" and anc.parent.name == ".robot-gate":
            make_private_dir(anc)
            break
    path.parent.mkdir(parents=True, exist_ok=True)


def _atomic_write_json(path: Path, doc: Mapping[str, Any]) -> None:
    _ensure_memory_parent(path)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    payload = json.dumps(doc, indent=2) + "\n"
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, path)


def memory_dir(workspace_dir: Path | str) -> Path:
    return Path(workspace_dir).resolve() / MEMORY_DIR_REL


def active_memory_path(workspace_dir: Path | str) -> Path:
    return Path(workspace_dir).resolve() / ACTIVE_MEMORY_REL


def packs_dir(workspace_dir: Path | str) -> Path:
    return Path(workspace_dir).resolve() / MEMORY_PACKS_DIR_REL


def pack_path(workspace_dir: Path | str, pack_id: str) -> Path:
    safe = _validate_safe_id(pack_id, "pack_id")
    return packs_dir(workspace_dir) / f"{safe}.graftmem.json"


def adapters_dir(workspace_dir: Path | str) -> Path:
    return Path(workspace_dir).resolve() / MEMORY_ADAPTERS_DIR_REL


def _read_gate_yaml_raw(root: Path) -> dict[str, Any]:
    gate_yaml = root / "gate.yaml"
    if not gate_yaml.is_file():
        return {}
    try:
        parsed = yaml.safe_load(gate_yaml.read_text(encoding="utf-8")) or {}
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _resolve_cell_keys(
    workspace_dir: Path | str,
    *,
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
) -> tuple[Path | None, Path | None]:
    """Locate cell signing/verification keys across gate.yaml and standard key slots."""
    root = Path(workspace_dir).resolve()
    raw_cfg = _read_gate_yaml_raw(root)

    priv: Path | None = None
    if private_key_path is not None:
        priv = resolve_key_file(Path(private_key_path).expanduser().resolve())
    else:
        env_key = (os.environ.get("GRAFT_SIGNING_KEY_PATH") or "").strip()
        if env_key:
            priv = resolve_key_file(Path(env_key).expanduser().resolve())
        else:
            candidates_priv: list[Path] = []
            if isinstance(raw_cfg.get("private_key_path"), str) and raw_cfg["private_key_path"].strip():
                candidates_priv.append(root / raw_cfg["private_key_path"].strip())
            candidates_priv.extend(
                [
                    root / ".robot-gate" / "keys" / "robot_gate.key.json",
                    root / ".robot-gate" / "keys" / "cell.key",
                    root / ".robot-gate" / "keys" / "robot_gate.key.pem",
                ]
            )
            for cand in candidates_priv:
                resolved = resolve_key_file(cand)
                if resolved is not None and resolved.is_file():
                    priv = resolved
                    break

    pub: Path | None = None
    if public_key_path is not None:
        pub = resolve_key_file(Path(public_key_path).expanduser().resolve())
    else:
        candidates_pub: list[Path] = []
        if isinstance(raw_cfg.get("public_key_path"), str) and raw_cfg["public_key_path"].strip():
            candidates_pub.append(root / raw_cfg["public_key_path"].strip())
        candidates_pub.extend(
            [
                root / ".robot-gate" / "keys" / "robot_gate.pub.json",
                root / ".robot-gate" / "keys" / "cell.pub",
                root / ".robot-gate" / "keys" / "robot_gate.pub.pem",
            ]
        )
        for cand in candidates_pub:
            resolved = resolve_key_file(cand)
            if resolved is not None and resolved.is_file():
                pub = resolved
                break
        if pub is None and priv is not None and priv.is_file():
            pub = priv

    return priv, pub


def _robot_md_sha256(workspace_dir: Path) -> str | None:
    raw_cfg = _read_gate_yaml_raw(workspace_dir)
    manifest_rel = str(raw_cfg.get("manifest_path") or "ROBOT.md")
    mpath = workspace_dir / manifest_rel
    if mpath.is_file():
        return sha256_file(mpath)
    return None


def _default_cascade_policy() -> dict[str, Any]:
    return {
        "t1_confidence_threshold": DEFAULT_T1_THRESHOLD,
        "t2_local_vlm": {
            "enabled": False,
            "backend": "ollama",
            "endpoint": DEFAULT_LOCAL_VLM_ENDPOINT,
            "model": DEFAULT_LOCAL_VLM_MODEL,
            "adapter": None,
        },
        "t3_escalation_enabled": False,
    }


def _default_cascade_stats() -> dict[str, dict[str, Any]]:
    return {
        tier: {"count": 0, "avg_latency_ms": 0.0, "last_latency_ms": 0.0}
        for tier in VALID_TIERS
    }


def _normalize_vec3(raw: Sequence[Any] | None, name: str) -> list[float] | None:
    if raw is None:
        return None
    if not isinstance(raw, (list, tuple)) or len(raw) != 3:
        raise ValueError(f"{name} must be a 3-element numeric sequence")
    out: list[float] = []
    for idx, val in enumerate(raw):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise ValueError(f"{name}[{idx}] must be a finite number")
        f = float(val)
        if not math.isfinite(f):
            raise ValueError(f"{name}[{idx}] must be finite")
        out.append(round(f, 6))
    return out


def _normalize_grasp_prior(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    src = dict(raw) if isinstance(raw, Mapping) else {}

    def _flt(key: str, default: float) -> float:
        val = src.get(key, default)
        if val is None or isinstance(val, bool):
            return default
        f = float(val)
        return round(f, 5) if math.isfinite(f) else default

    def _cnt(key: str, default: int) -> int:
        val = src.get(key, default)
        if val is None or isinstance(val, bool):
            return default
        return max(0, int(val))

    return {
        "dx_m": _flt("dx_m", 0.0),
        "dy_m": _flt("dy_m", 0.0),
        "dz_m": _flt("dz_m", 0.0),
        "yaw_deg": _flt("yaw_deg", 0.0),
        "gripper_pct": max(0.0, min(100.0, _flt("gripper_pct", 35.0))),
        "expected_load_pct": max(0.0, min(100.0, _flt("expected_load_pct", 22.0))),
        "success_count": _cnt("success_count", 0),
        "failure_count": _cnt("failure_count", 0),
    }


# --------------------------------------------------------------------------------------
# Zero-dependency deterministic visual/spatial embedder (<2 ms on Pi 5 CPU)
# --------------------------------------------------------------------------------------


def _fnv1a_32(text: str) -> int:
    h = 0x811C9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _l2_normalize(vec: list[float]) -> list[float]:
    norm_sq = sum(v * v for v in vec)
    if norm_sq <= 1e-18:
        out = [0.0] * len(vec)
        if out:
            out[0] = 1.0
        return out
    inv = 1.0 / math.sqrt(norm_sq)
    return [round(v * inv, 6) for v in vec]


def compute_deterministic_embedding(
    *,
    label: str = "",
    role: str = "",
    hazard_tags: Sequence[str] = (),
    size_mm: Sequence[float] | None = None,
    xyz_m: Sequence[float] | None = None,
    image_bytes: bytes | None = None,
    color_rgb: Sequence[float] | None = None,
    expected_load_pct: float | None = None,
    dim: int = EMBEDDING_DIM,
) -> list[float]:
    """Compute a fast, deterministic L2-normalized visual/spatial feature vector.

    Runs in sub-millisecond time on Raspberry Pi 5 CPU with zero external dependencies.
    Layout (default 32 dims):
      - [0..15]  : Signed feature-hashed semantic tokens + character 3-grams (label, role, hazard_tags)
      - [16..23] : Metric size_mm (log-scaled dims, volume, aspect ratios), xyz_m, load_pct
      - [24..31] : Visual/color cues (subsampled image byte stats, RGB/chroma, or deterministic color cue)
    """
    d = max(16, int(dim))
    vec = [0.0] * d
    lex_bins = max(8, d // 2)
    geo_start = lex_bins
    vis_start = min(d - 4, lex_bins + 8)

    # 1. Semantic lexical hashing
    tokens: list[tuple[str, float]] = []
    for tok in _TOKEN_RE.findall(str(label or "").lower()):
        tokens.append((f"lbl:{tok}", 2.0))
        if len(tok) >= 3:
            for i in range(len(tok) - 2):
                tokens.append((f"tri:{tok[i : i + 3]}", 0.55))
    if role:
        for tok in _TOKEN_RE.findall(str(role).lower()):
            tokens.append((f"role:{tok}", 1.1))
    for tag in hazard_tags or ():
        for tok in _TOKEN_RE.findall(str(tag).lower()):
            tokens.append((f"haz:{tok}", 1.6))

    for feat, weight in tokens:
        h = _fnv1a_32(feat)
        idx = h % lex_bins
        sign = 1.0 if ((h >> 16) & 1) == 0 else -1.0
        vec[idx] += sign * weight

    # 2. Spatial / metric geometry features
    if size_mm is not None and len(size_mm) == 3:
        sx, sy, sz = (max(0.1, float(size_mm[0])), max(0.1, float(size_mm[1])), max(0.1, float(size_mm[2])))
        ordered = sorted((sx, sy, sz))
        vec[geo_start + 0] += math.log1p(ordered[0]) / 6.0
        vec[geo_start + 1] += math.log1p(ordered[1]) / 6.0
        vec[geo_start + 2] += math.log1p(ordered[2]) / 6.0
        vec[geo_start + 3] += (ordered[0] / ordered[2]) * 1.2
        vec[geo_start + 4] += (ordered[1] / ordered[2]) * 1.2
    if xyz_m is not None and len(xyz_m) == 3:
        vec[geo_start + 5] += max(-1.5, min(1.5, float(xyz_m[0])))
        vec[geo_start + 6] += max(-1.5, min(1.5, float(xyz_m[1])))
        if geo_start + 7 < vis_start:
            vec[geo_start + 7] += max(-1.5, min(1.5, float(xyz_m[2])))
    elif expected_load_pct is not None and geo_start + 7 < vis_start:
        vec[geo_start + 7] += max(0.0, min(1.0, float(expected_load_pct) / 100.0))

    # 3. Visual / color features
    vis_span = d - vis_start
    if image_bytes:
        raw = bytes(image_bytes)
        n = len(raw)
        step = max(1, n // 256)
        hist = [0] * vis_span
        prev_b = raw[0] if n else 0
        edge_sum = 0
        sample_count = 0
        for i in range(0, n, step):
            b = raw[i]
            hist[(b * vis_span) // 256] += 1
            edge_sum += abs(b - prev_b)
            prev_b = b
            sample_count += 1
        denom = max(1.0, float(sample_count))
        for j in range(vis_span):
            vec[vis_start + j] += (hist[j] / denom) * 2.0
        vec[vis_start] += min(2.0, (edge_sum / denom) / 64.0)
    elif color_rgb is not None and len(color_rgb) == 3:
        r, g, b = (float(color_rgb[0]), float(color_rgb[1]), float(color_rgb[2]))
        scale = 255.0 if max(r, g, b) > 1.0 else 1.0
        rn, gn, bn = r / scale, g / scale, b / scale
        luma = 0.299 * rn + 0.587 * gn + 0.114 * bn
        chroma = max(rn, gn, bn) - min(rn, gn, bn)
        vals = (rn, gn, bn, luma, chroma, rn - gn, gn - bn, bn - rn)
        for j in range(min(vis_span, len(vals))):
            vec[vis_start + j] += vals[j] * 1.4
    else:
        # Color words in label provide a deterministic visual prior even without raw pixels
        _color_map: dict[str, tuple[float, float, float]] = {
            "red": (0.95, 0.15, 0.15),
            "blue": (0.15, 0.35, 0.95),
            "green": (0.15, 0.80, 0.25),
            "yellow": (0.95, 0.88, 0.15),
            "orange": (0.95, 0.50, 0.10),
            "black": (0.10, 0.10, 0.10),
            "white": (0.92, 0.92, 0.92),
            "silver": (0.75, 0.78, 0.80),
            "gray": (0.50, 0.50, 0.50),
            "grey": (0.50, 0.50, 0.50),
            "brass": (0.82, 0.68, 0.28),
            "copper": (0.80, 0.45, 0.25),
            "clear": (0.85, 0.90, 0.92),
        }
        low_label = str(label or "").lower()
        for cname, (rn, gn, bn) in _color_map.items():
            if cname in low_label:
                luma = 0.299 * rn + 0.587 * gn + 0.114 * bn
                chroma = max(rn, gn, bn) - min(rn, gn, bn)
                vals = (rn, gn, bn, luma, chroma, rn - gn, gn - bn, bn - rn)
                for j in range(min(vis_span, len(vals))):
                    vec[vis_start + j] += vals[j] * 1.1
                break

    return _l2_normalize(vec)


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = 0.0
    na = 0.0
    nb = 0.0
    for x, y in zip(a, b):
        fx = float(x)
        fy = float(y)
        dot += fx * fy
        na += fx * fx
        nb += fy * fy
    if na <= 1e-18 or nb <= 1e-18:
        return 0.0
    return max(-1.0, min(1.0, dot / math.sqrt(na * nb)))


class OnnxVisionEmbedder:
    """Optional ONNX Runtime vision embedder (strictly lazy-imported when onnxruntime is installed)."""

    def __init__(self, model_path: Path | str) -> None:
        self.model_path = Path(model_path).expanduser().resolve()
        try:
            import onnxruntime as ort  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ImportError(
                'onnxruntime is not installed. Install optional extra: uv pip install "robot-gate[memory]"'
            ) from exc
        if not self.model_path.is_file():
            raise FileNotFoundError(f"ONNX embedder model not found: {self.model_path}")
        self._session = ort.InferenceSession(str(self.model_path), providers=["CPUExecutionProvider"])
        self._input_name = self._session.get_inputs()[0].name

    def embed_tensor(self, tensor: Any) -> list[float]:
        outputs = self._session.run(None, {self._input_name: tensor})
        flat = [float(v) for v in outputs[0].reshape(-1).tolist()]
        return _l2_normalize(flat)


# --------------------------------------------------------------------------------------
# Cryptographic hashing, pqc-hybrid-v1 signing & verification (3-way parity)
# --------------------------------------------------------------------------------------


def compute_pack_sha256(doc: Mapping[str, Any]) -> str:
    """Compute 64-char lowercase hex SHA-256 of RFC 8785 JCS of doc without pack_sha256 and signature."""
    stripped = {k: v for k, v in doc.items() if k not in ("pack_sha256", "signature")}
    return hashlib.sha256(canonical_json_bytes(stripped)).hexdigest()


def pack_signing_input(doc: Mapping[str, Any]) -> bytes:
    """Exact UTF-8 RFC 8785 JCS bytes signed by pqc-hybrid-v1 (doc without signature)."""
    stripped = {k: v for k, v in doc.items() if k != "signature"}
    return canonical_json_bytes(stripped)


def _ensure_signing_key(
    workspace_dir: Path,
    *,
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    generate_if_missing: bool = False,
) -> tuple[Path, Path | None]:
    priv, pub = _resolve_cell_keys(
        workspace_dir,
        private_key_path=private_key_path,
        public_key_path=public_key_path,
    )
    if priv is not None and priv.is_file():
        return priv, pub
    if not generate_if_missing:
        raise FileNotFoundError(
            f"No pqc-hybrid-v1 signing key found in {workspace_dir}. "
            "Run `robot-gate init --sign` or `robot-gate keys new` first."
        )
    target_priv = Path(private_key_path).expanduser().resolve() if private_key_path else (
        workspace_dir / ".robot-gate" / "keys" / "robot_gate.key.json"
    )
    target_pub = Path(public_key_path).expanduser().resolve() if public_key_path else (
        workspace_dir / ".robot-gate" / "keys" / "robot_gate.pub.json"
    )
    pqsig.generate_keypair_files(target_priv, target_pub)
    return target_priv, target_pub


def sign_cell_memory_doc(
    doc: Mapping[str, Any],
    key: pqsig.SigningKey,
    *,
    kid: str | None = None,
) -> dict[str, Any]:
    """Return a deep copy of `doc` with `pack_sha256` and `pqc-hybrid-v1` `signature` populated."""
    signed = copy.deepcopy(dict(doc))
    signed["schema"] = CELL_MEMORY_SCHEMA
    if not signed.get("safety_notice"):
        signed["safety_notice"] = CELL_MEMORY_SAFETY_NOTICE
    signed["updated_at"] = _utc_now()
    signed.pop("signature", None)
    signed["pack_sha256"] = compute_pack_sha256(signed)

    msg = pack_signing_input(signed)
    msg_sha256 = hashlib.sha256(msg).hexdigest()
    pub = key.public
    resolved_kid = (kid or "").strip() or pqsig.jwk_thumbprint(pqsig.b64url(pub.ed25519_raw))
    sig_val = key.sign(msg)

    signed["signature"] = {
        "alg": pqsig.PROFILE_HYBRID,
        "canonicalization": "RFC8785-JCS",
        "kid": resolved_kid,
        "pq_kid": pub.pq_kid,
        "sha256": msg_sha256,
        "sig": sig_val,
        "signed_at": _utc_now(),
    }
    return signed


def save_and_sign_cell_memory(
    workspace_dir: Path | str,
    doc: Mapping[str, Any],
    *,
    private_key_path: Path | str | None = None,
    kid: str | None = None,
    path: Path | str | None = None,
    sync_pack_copy: bool = True,
    generate_key_if_missing: bool = False,
) -> dict[str, Any]:
    """Compute `pack_sha256`, sign with `pqc-hybrid-v1`, and atomically persist the pack."""
    root = Path(workspace_dir).resolve()
    priv_path, _ = _ensure_signing_key(
        root,
        private_key_path=private_key_path,
        generate_if_missing=generate_key_if_missing,
    )
    key = pqsig.load_signing_key(priv_path)
    signed = sign_cell_memory_doc(doc, key, kid=kid)

    target = Path(path).resolve() if path is not None else active_memory_path(root)
    _atomic_write_json(target, signed)
    if sync_pack_copy and signed.get("pack_id"):
        p_copy = pack_path(root, str(signed["pack_id"]))
        if p_copy.resolve() != target.resolve():
            _atomic_write_json(p_copy, signed)
    return signed


def _extract_sig_entries(sig_field: Any) -> list[Mapping[str, Any]]:
    if isinstance(sig_field, Mapping):
        return [sig_field]
    if isinstance(sig_field, list):
        return [s for s in sig_field if isinstance(s, Mapping)]
    return []


def verify_cell_memory_doc(
    doc: Mapping[str, Any],
    public_key: pqsig.PublicKeys | Path | str | Mapping[str, Any] | None,
    *,
    workspace_dir: Path | str | None = None,
    require_pq: bool = False,
    check_adapters: bool = True,
) -> dict[str, Any]:
    """Offline cryptographic & schema verifier for a `graft.cell_memory/0.1` document."""
    errors: list[str] = []
    warnings: list[str] = []

    if not isinstance(doc, Mapping):
        return {
            "valid": False,
            "schema_ok": False,
            "pack_sha256_ok": False,
            "signature_ok": False,
            "adapters_ok": False,
            "profile": None,
            "pack_id": None,
            "pack_sha256": None,
            "errors": ["cell memory document must be a JSON object"],
            "warnings": [],
            "safety_credit": SAFETY_CREDIT_VALUE,
        }

    schema = doc.get("schema")
    schema_ok = schema == CELL_MEMORY_SCHEMA
    if not schema_ok:
        errors.append(f"schema must be {CELL_MEMORY_SCHEMA!r} (got {schema!r})")

    if pqsig.looks_like_private_key_json(doc):
        errors.append("private key material found inside cell memory pack; refusing")

    safety_notice = str(doc.get("safety_notice") or "")
    if "0 pl/sil" not in safety_notice.lower() or "13850" not in safety_notice:
        errors.append("safety_notice must explicitly state 0 PL/SIL credit and ISO 13850 boundary")

    pack_id = doc.get("pack_id")
    if not isinstance(pack_id, str) or not _SAFE_ID_RE.fullmatch(pack_id):
        errors.append(f"pack_id missing or invalid: {pack_id!r}")

    # 1. Verify pack_sha256 over RFC 8785 JCS without pack_sha256 and signature
    computed_pack_hex = compute_pack_sha256(doc)
    claimed_pack_hex = _normalize_sha256_hex(doc.get("pack_sha256"))
    pack_sha256_ok = False
    if claimed_pack_hex is None:
        errors.append("pack_sha256 missing or malformed (expected 64-char lowercase hex)")
    elif claimed_pack_hex != computed_pack_hex:
        errors.append(
            f"pack_sha256 mismatch (expected {computed_pack_hex[:12]}..., got {claimed_pack_hex[:12]}...)"
        )
    else:
        pack_sha256_ok = True

    # 2. Verify pqc-hybrid-v1 signature over RFC 8785 JCS without signature
    sig_entries = _extract_sig_entries(doc.get("signature"))
    sig_ok = False
    verified_profile: str | None = None
    verified_kid: str | None = None
    verified_pq_kid: str | None = None

    if not sig_entries:
        errors.append("cell memory pack is unsigned (missing signature)")
    else:
        pub: pqsig.PublicKeys | None
        problem: str | None = None
        if isinstance(public_key, pqsig.PublicKeys):
            pub = public_key
        else:
            pub, problem = pqsig.try_load_public_keys(public_key)
        if pub is None:
            errors.append(problem or "public key missing or unreadable")
        else:
            msg = pack_signing_input(doc)
            msg_sha_hex = hashlib.sha256(msg).hexdigest()
            expected_thumbprint = pqsig.jwk_thumbprint(pqsig.b64url(pub.ed25519_raw))
            for idx, entry in enumerate(sig_entries):
                declared_msg_sha = entry.get("sha256")
                if declared_msg_sha is not None:
                    norm_msg_sha = _normalize_sha256_hex(declared_msg_sha)
                    if norm_msg_sha != msg_sha_hex:
                        errors.append(
                            f"signature[{idx}].sha256 mismatch (expected {msg_sha_hex[:12]}..., got {str(declared_msg_sha)[:12]}...)"
                        )
                        continue
                alg = entry.get("alg")
                sig_val = entry.get("sig") if isinstance(entry.get("sig"), str) else None
                pq_kid = entry.get("pq_kid") if isinstance(entry.get("pq_kid"), str) and entry.get("pq_kid") else None
                res = pqsig.verify(
                    pub,
                    msg,
                    sig_val,
                    alg=str(alg) if alg is not None else None,
                    require_pq=require_pq,
                    pq_kid=pq_kid,
                )
                if res.ok:
                    sig_ok = True
                    verified_profile = res.profile
                    verified_kid = str(entry.get("kid") or expected_thumbprint)
                    verified_pq_kid = pub.pq_kid
                    break
                errors.append(f"signature[{idx}] rejected: {res.reason}")

    # 3. Validate adapters[] metadata, safety_credit, and local file SHA-256 digests
    adapters_ok = True
    raw_adapters = doc.get("adapters")
    if not isinstance(raw_adapters, list):
        adapters_ok = False
        errors.append("adapters must be a list")
        raw_adapters = []

    root = Path(workspace_dir).resolve() if workspace_dir is not None else None
    adapter_checks: list[dict[str, Any]] = []
    for idx, ad in enumerate(raw_adapters):
        if not isinstance(ad, Mapping):
            adapters_ok = False
            errors.append(f"adapters[{idx}] must be an object")
            continue
        ad_id = str(ad.get("id") or f"adapter_{idx}")
        if ad.get("safety_credit") != SAFETY_CREDIT_VALUE:
            adapters_ok = False
            errors.append(f"adapter '{ad_id}' must declare safety_credit={SAFETY_CREDIT_VALUE!r}")
        if ad.get("kind") not in VALID_ADAPTER_KINDS:
            adapters_ok = False
            errors.append(f"adapter '{ad_id}' has unsupported kind {ad.get('kind')!r}")
        if ad.get("backend") not in VALID_ADAPTER_BACKENDS:
            adapters_ok = False
            errors.append(f"adapter '{ad_id}' has unsupported backend {ad.get('backend')!r}")
        declared_hex = _normalize_sha256_hex(ad.get("sha256"))
        if declared_hex is None:
            adapters_ok = False
            errors.append(f"adapter '{ad_id}' missing valid 64-hex sha256 digest")
            adapter_checks.append({"id": ad_id, "ok": False, "reason": "malformed sha256"})
            continue

        file_checked = False
        if check_adapters and root is not None and isinstance(ad.get("path_or_ref"), str):
            ref = ad["path_or_ref"].strip()
            candidate = Path(ref)
            if not candidate.is_absolute():
                candidate = (root / ref).resolve()
            if candidate.is_file():
                file_checked = True
                actual_hex = sha256_file(candidate)
                if actual_hex != declared_hex:
                    adapters_ok = False
                    errors.append(
                        f"adapter '{ad_id}' file SHA-256 mismatch at {ref} "
                        f"(expected {declared_hex[:12]}..., got {actual_hex[:12]}...)"
                    )
                    adapter_checks.append({"id": ad_id, "ok": False, "file_checked": True, "reason": "sha256 mismatch"})
                    continue
        adapter_checks.append({"id": ad_id, "ok": True, "file_checked": file_checked, "sha256": declared_hex})

    valid = schema_ok and pack_sha256_ok and sig_ok and adapters_ok and len(errors) == 0
    return {
        "valid": valid,
        "schema_ok": schema_ok,
        "pack_sha256_ok": pack_sha256_ok,
        "signature_ok": sig_ok,
        "adapters_ok": adapters_ok,
        "profile": verified_profile,
        "profile_label": pqsig.describe(verified_profile),
        "kid": verified_kid,
        "pq_kid": verified_pq_kid,
        "pack_id": pack_id if isinstance(pack_id, str) else None,
        "pack_sha256": computed_pack_hex,
        "entry_count": len(doc.get("entries", [])) if isinstance(doc.get("entries"), list) else 0,
        "adapter_count": len(raw_adapters),
        "adapter_checks": adapter_checks,
        "errors": errors,
        "warnings": warnings,
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def verify_cell_memory(
    workspace_dir_or_path: Path | str | Mapping[str, Any],
    *,
    public_key_path: Path | str | None = None,
    pack_id: str | None = None,
    require_pq: bool = False,
    check_adapters: bool = True,
) -> dict[str, Any]:
    """Verify an active or named `.graftmem.json` file (or in-memory dict) offline."""
    if isinstance(workspace_dir_or_path, Mapping):
        return verify_cell_memory_doc(
            workspace_dir_or_path,
            public_key_path,
            require_pq=require_pq,
            check_adapters=check_adapters,
        )

    target = Path(workspace_dir_or_path).expanduser().resolve()
    if target.is_file():
        mem_file = target
        # Infer workspace root when inside .robot-gate/memory[/packs]/
        if mem_file.parent.name == "packs" and mem_file.parent.parent.name == "memory":
            root = mem_file.parent.parent.parent.parent
        elif mem_file.parent.name == "memory" and mem_file.parent.parent.name == ".robot-gate":
            root = mem_file.parent.parent.parent
        else:
            root = mem_file.parent
    else:
        root = target
        mem_file = pack_path(root, pack_id) if pack_id else active_memory_path(root)

    if not mem_file.is_file():
        return {
            "valid": False,
            "schema_ok": False,
            "pack_sha256_ok": False,
            "signature_ok": False,
            "adapters_ok": False,
            "profile": None,
            "pack_id": pack_id,
            "pack_sha256": None,
            "path": str(mem_file),
            "errors": [f"cell memory pack not found: {mem_file}"],
            "warnings": [],
            "safety_credit": SAFETY_CREDIT_VALUE,
        }

    try:
        doc = json.loads(mem_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "valid": False,
            "schema_ok": False,
            "pack_sha256_ok": False,
            "signature_ok": False,
            "adapters_ok": False,
            "profile": None,
            "pack_id": pack_id,
            "pack_sha256": None,
            "path": str(mem_file),
            "errors": [f"failed to parse cell memory JSON: {exc}"],
            "warnings": [],
            "safety_credit": SAFETY_CREDIT_VALUE,
        }

    _, pub_path = _resolve_cell_keys(root, public_key_path=public_key_path)
    res = verify_cell_memory_doc(
        doc,
        pub_path,
        workspace_dir=root,
        require_pq=require_pq,
        check_adapters=check_adapters,
    )
    res["path"] = str(mem_file)
    return res


# --------------------------------------------------------------------------------------
# Core CRUD, Swappable Packs, Fast Recall, Adapters, Export & Micro-Head
# --------------------------------------------------------------------------------------


def init_cell_memory(
    workspace_dir: Path | str,
    *,
    pack_id: str = "default",
    cell_id: str | None = None,
    preset_id: str | None = None,
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    kid: str | None = None,
    overwrite: bool = False,
    generate_key_if_missing: bool = True,
) -> dict[str, Any]:
    """Initialize and sign a new `graft.cell_memory/0.1` pack at `.robot-gate/memory/`."""
    root = Path(workspace_dir).resolve()
    safe_pack_id = _validate_safe_id(pack_id, "pack_id")
    active_p = active_memory_path(root)
    named_p = pack_path(root, safe_pack_id)
    make_private_dir(memory_dir(root))
    adapters_dir(root).mkdir(parents=True, exist_ok=True)
    packs_dir(root).mkdir(parents=True, exist_ok=True)

    if active_p.is_file() and not overwrite:
        return load_cell_memory(root)

    raw_cfg = _read_gate_yaml_raw(root)
    resolved_cell_id = str(cell_id or raw_cfg.get("embodiment") or root.name or "robot_cell")
    resolved_preset = str(preset_id or raw_cfg.get("embodiment") or "so-arm101")

    doc: dict[str, Any] = {
        "schema": CELL_MEMORY_SCHEMA,
        "pack_id": safe_pack_id,
        "cell_id": resolved_cell_id,
        "preset_id": resolved_preset,
        "robot_md_sha256": _robot_md_sha256(root),
        "updated_at": _utc_now(),
        "safety_notice": CELL_MEMORY_SAFETY_NOTICE,
        "embedding_spec": {
            "method": EMBEDDING_METHOD_DETERMINISTIC,
            "dim": EMBEDDING_DIM,
            "metric": "cosine+size_mm+load_pct",
        },
        "entries": [],
        "adapters": [],
        "cascade_policy": _default_cascade_policy(),
        "cascade_stats": _default_cascade_stats(),
    }

    signed = save_and_sign_cell_memory(
        root,
        doc,
        private_key_path=private_key_path,
        kid=kid,
        path=active_p,
        sync_pack_copy=True,
        generate_key_if_missing=generate_key_if_missing,
    )
    if not named_p.is_file():
        _atomic_write_json(named_p, signed)
    return signed


def load_cell_memory(
    workspace_dir: Path | str,
    *,
    pack_id: str | None = None,
) -> dict[str, Any]:
    """Load the active cell memory pack (or a named pack under `.robot-gate/memory/packs/`)."""
    root = Path(workspace_dir).resolve()
    target = pack_path(root, pack_id) if pack_id else active_memory_path(root)
    if not target.is_file():
        raise FileNotFoundError(f"Cell memory pack not found: {target}")
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Cell memory pack at {target} is not a JSON object")
    return raw


def record_cascade_latency(doc: dict[str, Any], tier: str, latency_ms: float) -> dict[str, Any]:
    """Update running count, avg_latency_ms, and last_latency_ms for a cascade tier (T0..T3)."""
    t = str(tier).upper()
    if t not in VALID_TIERS:
        raise ValueError(f"Unknown cascade tier {tier!r}; expected one of {VALID_TIERS}")
    stats = doc.setdefault("cascade_stats", _default_cascade_stats())
    bucket = stats.setdefault(t, {"count": 0, "avg_latency_ms": 0.0, "last_latency_ms": 0.0})
    prev_n = int(bucket.get("count", 0))
    prev_avg = float(bucket.get("avg_latency_ms", 0.0))
    lat = round(max(0.0, float(latency_ms)), 4)
    new_n = prev_n + 1
    new_avg = ((prev_avg * prev_n) + lat) / new_n
    bucket["count"] = new_n
    bucket["avg_latency_ms"] = round(new_avg, 4)
    bucket["last_latency_ms"] = lat
    return bucket


def remember_entry(
    workspace_dir: Path | str,
    *,
    label: str,
    entry_id: str | None = None,
    role: str = "object",
    policy: str = "allow",
    hazard_tags: Sequence[str] = (),
    size_mm: Sequence[float] | None = None,
    xyz_m: Sequence[float] | None = None,
    visual_embedding: Sequence[float] | None = None,
    image_bytes: bytes | None = None,
    color_rgb: Sequence[float] | None = None,
    grasp_prior: Mapping[str, Any] | None = None,
    source_tier: str = "T2",
    confidence: float = 0.90,
    receipt_sha256: str | None = None,
    private_key_path: Path | str | None = None,
    pack_id: str | None = None,
    auto_init: bool = True,
) -> dict[str, Any]:
    """Insert or ratchet an entry into the signed cell memory pack and re-sign."""
    root = Path(workspace_dir).resolve()
    clean_label = str(label or "").strip()
    if not clean_label:
        raise ValueError("label must be a non-empty string")
    clean_policy = str(policy or "allow").strip().lower()
    if clean_policy not in VALID_ENTRY_POLICIES:
        raise ValueError(f"policy must be one of {sorted(VALID_ENTRY_POLICIES)} (got {policy!r})")

    try:
        doc = load_cell_memory(root, pack_id=pack_id)
    except FileNotFoundError:
        if not auto_init:
            raise
        doc = init_cell_memory(root, pack_id=pack_id or "default", private_key_path=private_key_path)

    norm_size = _normalize_vec3(size_mm, "size_mm")
    norm_xyz = _normalize_vec3(xyz_m, "xyz_m")
    norm_tags = sorted({str(t).strip() for t in (hazard_tags or ()) if str(t).strip()})
    prior = _normalize_grasp_prior(grasp_prior)

    if visual_embedding is not None:
        emb_vec = _l2_normalize([float(v) for v in visual_embedding])
    else:
        emb_dim = int((doc.get("embedding_spec") or {}).get("dim", EMBEDDING_DIM))
        emb_vec = compute_deterministic_embedding(
            label=clean_label,
            role=role,
            hazard_tags=norm_tags,
            size_mm=norm_size,
            xyz_m=norm_xyz,
            image_bytes=image_bytes,
            color_rgb=color_rgb,
            expected_load_pct=prior["expected_load_pct"],
            dim=emb_dim,
        )

    if entry_id:
        eid = _validate_safe_id(entry_id, "entry_id")
    else:
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", clean_label.lower()).strip("_")[:36] or "item"
        short = hashlib.sha256(f"{clean_label}:{role}".encode("utf-8")).hexdigest()[:6]
        eid = f"{slug}_{short}"

    entries: list[dict[str, Any]] = list(doc.get("entries") or [])
    existing_idx = next((i for i, e in enumerate(entries) if isinstance(e, dict) and e.get("id") == eid), None)

    # Monotonic policy ratchet on update: never downgrade veto_hazard -> escalate_l1 -> allow automatically
    policy_rank = {"allow": 0, "escalate_l1": 1, "veto_hazard": 2}
    if existing_idx is not None:
        prev = entries[existing_idx]
        prev_pol = str(prev.get("policy") or "allow")
        if policy_rank.get(prev_pol, 0) > policy_rank.get(clean_policy, 0):
            clean_policy = prev_pol
        norm_tags = sorted(set(norm_tags) | {str(t) for t in prev.get("hazard_tags") or []})

    entry_obj: dict[str, Any] = {
        "id": eid,
        "label": clean_label,
        "role": str(role or "object").strip(),
        "policy": clean_policy,
        "hazard_tags": norm_tags,
        "size_mm": norm_size,
        "xyz_m": norm_xyz,
        "visual_embedding": emb_vec,
        "grasp_prior": prior,
        "provenance": {
            "source_tier": str(source_tier or "T2"),
            "ratcheted_at": _utc_now(),
            "confidence": round(max(0.0, min(1.0, float(confidence))), 4),
            "receipt_sha256": receipt_sha256,
        },
    }

    if existing_idx is not None:
        entries[existing_idx] = entry_obj
    else:
        entries.append(entry_obj)
    doc["entries"] = entries

    target_path = pack_path(root, pack_id) if pack_id else active_memory_path(root)
    signed = save_and_sign_cell_memory(
        root,
        doc,
        private_key_path=private_key_path,
        path=target_path,
        sync_pack_copy=(pack_id is None),
        generate_key_if_missing=True,
    )
    return {
        "ok": True,
        "entry": entry_obj,
        "pack_id": signed["pack_id"],
        "pack_sha256": signed["pack_sha256"],
        "entry_count": len(signed["entries"]),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def _score_entry(
    entry: Mapping[str, Any],
    *,
    query_id: str | None,
    query_label_low: str,
    query_vec: Sequence[float],
    query_size_mm: Sequence[float] | None,
    servo_load_pct: float | None,
) -> tuple[float, dict[str, float]]:
    if query_id and str(entry.get("id") or "") == query_id:
        return 1.0, {"id_exact": 1.0, "cosine": 1.0}

    entry_vec = entry.get("visual_embedding")
    cos = _cosine_similarity(query_vec, entry_vec) if isinstance(entry_vec, list) else 0.0
    cos_norm = max(0.0, min(1.0, cos))

    weighted_sum = 0.65 * cos_norm
    weight_total = 0.65
    breakdown: dict[str, float] = {"cosine": round(cos_norm, 4)}

    entry_size = entry.get("size_mm")
    if query_size_mm is not None and isinstance(entry_size, list) and len(entry_size) == 3:
        rel_errs = [
            abs(float(q) - float(e)) / max(1.0, abs(float(e)))
            for q, e in zip(query_size_mm, entry_size)
        ]
        size_sim = math.exp(-1.5 * (sum(rel_errs) / 3.0))
        weighted_sum += 0.20 * size_sim
        weight_total += 0.20
        breakdown["size_mm"] = round(size_sim, 4)

    gp = entry.get("grasp_prior") if isinstance(entry.get("grasp_prior"), Mapping) else {}
    exp_load = gp.get("expected_load_pct")
    if servo_load_pct is not None and isinstance(exp_load, (int, float)):
        load_sim = math.exp(-abs(float(servo_load_pct) - float(exp_load)) / 35.0)
        weighted_sum += 0.15 * load_sim
        weight_total += 0.15
        breakdown["load_pct"] = round(load_sim, 4)

    score = weighted_sum / max(1e-9, weight_total)

    # Exact normalized label match guarantees strong lexical grounding if metric dims agree
    entry_label_low = str(entry.get("label") or "").strip().lower()
    if query_label_low and entry_label_low == query_label_low:
        score = max(score, 0.94 if breakdown.get("size_mm", 1.0) >= 0.7 else 0.85)
        breakdown["label_exact"] = 1.0

    return round(max(0.0, min(1.0, score)), 4), breakdown


def recall_entry(
    workspace_dir: Path | str | None = None,
    *,
    query_id: str | None = None,
    query_label: str = "",
    query_role: str = "",
    query_hazard_tags: Sequence[str] = (),
    query_embedding: Sequence[float] | None = None,
    image_bytes: bytes | None = None,
    color_rgb: Sequence[float] | None = None,
    size_mm: Sequence[float] | None = None,
    xyz_m: Sequence[float] | None = None,
    servo_load_pct: float | None = None,
    threshold: float | None = None,
    top_k: int = 3,
    pack_id: str | None = None,
    doc: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Fast Tier-1 Cell Swap Memory recall using cosine + metric size_mm + STS3215 load scoring."""
    t0 = time.perf_counter()
    if doc is None:
        if workspace_dir is None:
            raise ValueError("Either workspace_dir or doc must be provided to recall_entry")
        try:
            loaded_doc: Mapping[str, Any] = load_cell_memory(workspace_dir, pack_id=pack_id)
        except FileNotFoundError:
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return {
                "ok": True,
                "hit": False,
                "tier_used": "T1_MISS",
                "confidence": 0.0,
                "threshold": float(threshold if threshold is not None else DEFAULT_T1_THRESHOLD),
                "latency_ms": elapsed_ms,
                "matched_entry": None,
                "grasp_prior": None,
                "policy": None,
                "hazard_tags": [],
                "candidates": [],
                "pack_id": pack_id,
                "pack_sha256": None,
                "safety_credit": SAFETY_CREDIT_VALUE,
            }
    else:
        loaded_doc = doc

    policy_cfg = loaded_doc.get("cascade_policy") if isinstance(loaded_doc.get("cascade_policy"), Mapping) else {}
    eff_threshold = float(
        threshold
        if threshold is not None
        else policy_cfg.get("t1_confidence_threshold", DEFAULT_T1_THRESHOLD)
    )
    emb_dim = int((loaded_doc.get("embedding_spec") or {}).get("dim", EMBEDDING_DIM))
    norm_size = _normalize_vec3(size_mm, "size_mm")
    norm_xyz = _normalize_vec3(xyz_m, "xyz_m")

    if query_embedding is not None:
        q_vec = _l2_normalize([float(v) for v in query_embedding])
    else:
        q_vec = compute_deterministic_embedding(
            label=query_label,
            role=query_role,
            hazard_tags=query_hazard_tags,
            size_mm=norm_size,
            xyz_m=norm_xyz,
            image_bytes=image_bytes,
            color_rgb=color_rgb,
            expected_load_pct=servo_load_pct,
            dim=emb_dim,
        )

    q_label_low = str(query_label or "").strip().lower()
    scored: list[tuple[float, dict[str, float], dict[str, Any]]] = []
    for entry in loaded_doc.get("entries") or []:
        if not isinstance(entry, Mapping):
            continue
        score, breakdown = _score_entry(
            entry,
            query_id=query_id,
            query_label_low=q_label_low,
            query_vec=q_vec,
            query_size_mm=norm_size,
            servo_load_pct=servo_load_pct,
        )
        scored.append((score, breakdown, dict(entry)))

    scored.sort(key=lambda item: item[0], reverse=True)
    top_items = scored[: max(1, int(top_k))]
    best_score = top_items[0][0] if top_items else 0.0
    best_entry = top_items[0][2] if top_items else None
    hit = best_entry is not None and best_score >= eff_threshold
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)

    return {
        "ok": True,
        "hit": hit,
        "tier_used": "T1_MEMORY" if hit else "T1_MISS",
        "confidence": best_score,
        "threshold": eff_threshold,
        "latency_ms": elapsed_ms,
        "matched_entry": best_entry if hit else None,
        "grasp_prior": (best_entry.get("grasp_prior") if hit and best_entry else None),
        "policy": (best_entry.get("policy") if hit and best_entry else None),
        "hazard_tags": (list(best_entry.get("hazard_tags") or []) if hit and best_entry else []),
        "candidates": [
            {
                "id": e.get("id"),
                "label": e.get("label"),
                "policy": e.get("policy"),
                "score": sc,
                "breakdown": bd,
            }
            for sc, bd, e in top_items
        ],
        "pack_id": loaded_doc.get("pack_id"),
        "pack_sha256": loaded_doc.get("pack_sha256"),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def list_memory_packs(
    workspace_dir: Path | str,
    *,
    public_key_path: Path | str | None = None,
) -> dict[str, Any]:
    """List all swappable `.graftmem.json` packs and report which pack is currently active."""
    root = Path(workspace_dir).resolve()
    active_p = active_memory_path(root)
    active_pack_id: str | None = None
    active_sha: str | None = None
    if active_p.is_file():
        try:
            active_doc = json.loads(active_p.read_text(encoding="utf-8"))
            active_pack_id = active_doc.get("pack_id")
            active_sha = active_doc.get("pack_sha256")
        except Exception:
            pass

    pdir = packs_dir(root)
    packs: list[dict[str, Any]] = []
    if pdir.is_dir():
        for p in sorted(pdir.glob("*.graftmem.json")):
            ver = verify_cell_memory(p, public_key_path=public_key_path, check_adapters=False)
            packs.append(
                {
                    "pack_id": ver.get("pack_id") or p.name.removesuffix(".graftmem.json"),
                    "path": str(p),
                    "active": (ver.get("pack_id") == active_pack_id and active_pack_id is not None),
                    "pack_sha256": ver.get("pack_sha256"),
                    "entry_count": ver.get("entry_count", 0),
                    "adapter_count": ver.get("adapter_count", 0),
                    "signature_valid": ver.get("valid", False),
                    "signature_profile": ver.get("profile"),
                }
            )

    return {
        "ok": True,
        "active_pack_id": active_pack_id,
        "active_pack_sha256": active_sha,
        "packs": packs,
        "count": len(packs),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def swap_memory_pack(
    workspace_dir: Path | str,
    pack_id: str,
    *,
    create_if_missing: bool = False,
    private_key_path: Path | str | None = None,
    public_key_path: Path | str | None = None,
    verify_before_swap: bool = True,
    require_pq: bool = False,
) -> dict[str, Any]:
    """Atomically swap the active cell memory pack to `.robot-gate/memory/packs/<pack_id>.graftmem.json`.

    Verifies the target pack's `pqc-hybrid-v1` signature before activating it (fail-closed).
    """
    root = Path(workspace_dir).resolve()
    safe_id = _validate_safe_id(pack_id, "pack_id")
    target = pack_path(root, safe_id)
    active_p = active_memory_path(root)

    # Snapshot current active pack into packs/ before switching so nothing is lost
    if active_p.is_file():
        try:
            cur = json.loads(active_p.read_text(encoding="utf-8"))
            cur_id = cur.get("pack_id")
            if isinstance(cur_id, str) and _SAFE_ID_RE.fullmatch(cur_id):
                _atomic_write_json(pack_path(root, cur_id), cur)
        except Exception:
            pass

    if not target.is_file():
        if not create_if_missing:
            raise FileNotFoundError(
                f"Memory pack '{safe_id}' not found at {target}. Pass create_if_missing=True to create it."
            )
        doc = init_cell_memory(
            root,
            pack_id=safe_id,
            private_key_path=private_key_path,
            public_key_path=public_key_path,
            overwrite=True,
        )
        return {
            "ok": True,
            "swapped": True,
            "created": True,
            "pack_id": doc["pack_id"],
            "pack_sha256": doc["pack_sha256"],
            "entry_count": len(doc.get("entries", [])),
            "adapter_count": len(doc.get("adapters", [])),
            "safety_credit": SAFETY_CREDIT_VALUE,
        }

    if verify_before_swap:
        ver = verify_cell_memory(target, public_key_path=public_key_path, require_pq=require_pq)
        if not ver["valid"]:
            raise ValueError(
                f"Refusing to swap to unverified/tampered memory pack '{safe_id}': {'; '.join(ver['errors'])}"
            )

    doc = json.loads(target.read_text(encoding="utf-8"))
    _atomic_write_json(active_p, doc)
    return {
        "ok": True,
        "swapped": True,
        "created": False,
        "pack_id": doc["pack_id"],
        "pack_sha256": doc["pack_sha256"],
        "entry_count": len(doc.get("entries", [])),
        "adapter_count": len(doc.get("adapters", [])),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def register_adapter(
    workspace_dir: Path | str,
    *,
    adapter_id: str,
    kind: str,
    base_model: str,
    backend: str,
    path_or_ref: str,
    sha256: str | None = None,
    size_mb: float | None = None,
    eval_metrics: Mapping[str, Any] | None = None,
    active: bool = False,
    private_key_path: Path | str | None = None,
    auto_init: bool = True,
) -> dict[str, Any]:
    """Pin an adjustable weight adapter (LoRA / ONNX micro-head / embedder / micro-VLA) with SHA-256."""
    root = Path(workspace_dir).resolve()
    safe_id = _validate_safe_id(adapter_id, "adapter_id")
    clean_kind = str(kind or "").strip()
    if clean_kind not in VALID_ADAPTER_KINDS:
        raise ValueError(f"Unsupported adapter kind {kind!r}; expected one of {sorted(VALID_ADAPTER_KINDS)}")
    clean_backend = str(backend or "").strip()
    if clean_backend not in VALID_ADAPTER_BACKENDS:
        raise ValueError(
            f"Unsupported adapter backend {backend!r}; expected one of {sorted(VALID_ADAPTER_BACKENDS)}"
        )
    clean_ref = str(path_or_ref or "").strip()
    if not clean_ref:
        raise ValueError("path_or_ref must be a non-empty file path or model reference")

    try:
        doc = load_cell_memory(root)
    except FileNotFoundError:
        if not auto_init:
            raise
        doc = init_cell_memory(root, private_key_path=private_key_path)

    candidate = Path(clean_ref)
    if not candidate.is_absolute():
        candidate = (root / clean_ref).resolve()

    resolved_sha: str | None = _normalize_sha256_hex(sha256)
    resolved_size_mb: float = float(size_mb) if size_mb is not None else 0.0
    if candidate.is_file():
        actual_sha = sha256_file(candidate)
        if resolved_sha is not None and resolved_sha != actual_sha:
            raise ValueError(
                f"Provided sha256 ({resolved_sha[:12]}...) does not match file {clean_ref} ({actual_sha[:12]}...)"
            )
        resolved_sha = actual_sha
        if size_mb is None:
            resolved_size_mb = round(candidate.stat().st_size / (1024.0 * 1024.0), 4)
    elif resolved_sha is None:
        # Deterministic digest of model reference when referencing an external Ollama/vLLM tag
        resolved_sha = hashlib.sha256(f"{clean_backend}:{base_model}:{clean_ref}".encode("utf-8")).hexdigest()

    adapter_obj: dict[str, Any] = {
        "id": safe_id,
        "kind": clean_kind,
        "base_model": str(base_model or "").strip() or DEFAULT_LOCAL_VLM_MODEL,
        "backend": clean_backend,
        "path_or_ref": clean_ref,
        "sha256": resolved_sha,
        "size_mb": round(max(0.0, resolved_size_mb), 4),
        "eval_metrics": dict(eval_metrics) if isinstance(eval_metrics, Mapping) else {},
        "active": bool(active),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }

    adapters: list[dict[str, Any]] = [
        dict(a) for a in (doc.get("adapters") or []) if isinstance(a, Mapping)
    ]
    if active:
        for a in adapters:
            if a.get("kind") == clean_kind:
                a["active"] = False

    idx = next((i for i, a in enumerate(adapters) if a.get("id") == safe_id), None)
    if idx is not None:
        adapters[idx] = adapter_obj
    else:
        adapters.append(adapter_obj)
    doc["adapters"] = adapters

    if active and clean_kind == "lora_vlm":
        pol = doc.setdefault("cascade_policy", _default_cascade_policy())
        t2 = pol.setdefault("t2_local_vlm", _default_cascade_policy()["t2_local_vlm"])
        t2["backend"] = clean_backend if clean_backend in VALID_VLM_BACKENDS else t2.get("backend", "ollama")
        t2["adapter"] = safe_id

    signed = save_and_sign_cell_memory(
        root,
        doc,
        private_key_path=private_key_path,
        generate_key_if_missing=True,
    )
    return {
        "ok": True,
        "adapter": adapter_obj,
        "pack_id": signed["pack_id"],
        "pack_sha256": signed["pack_sha256"],
        "adapter_count": len(signed["adapters"]),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def activate_adapter(
    workspace_dir: Path | str,
    adapter_id: str,
    *,
    active: bool = True,
    private_key_path: Path | str | None = None,
) -> dict[str, Any]:
    """Activate (or deactivate) a pinned adapter by id, verifying its local SHA-256 before enabling."""
    root = Path(workspace_dir).resolve()
    safe_id = _validate_safe_id(adapter_id, "adapter_id")
    doc = load_cell_memory(root)
    adapters: list[dict[str, Any]] = [
        dict(a) for a in (doc.get("adapters") or []) if isinstance(a, Mapping)
    ]
    target = next((a for a in adapters if a.get("id") == safe_id), None)
    if target is None:
        raise KeyError(f"Adapter '{safe_id}' is not registered in active cell memory pack")

    if active:
        # Fail-closed digest check if the adapter file exists locally
        ref = str(target.get("path_or_ref") or "").strip()
        cand = Path(ref) if Path(ref).is_absolute() else (root / ref).resolve()
        if cand.is_file():
            actual = sha256_file(cand)
            expected = _normalize_sha256_hex(target.get("sha256"))
            if expected != actual:
                raise ValueError(
                    f"Refusing to activate tampered adapter '{safe_id}': SHA-256 mismatch "
                    f"(expected {str(expected)[:12]}..., got {actual[:12]}...)"
                )
        kind = target.get("kind")
        for a in adapters:
            if a.get("kind") == kind:
                a["active"] = a.get("id") == safe_id
        if kind == "lora_vlm":
            pol = doc.setdefault("cascade_policy", _default_cascade_policy())
            t2 = pol.setdefault("t2_local_vlm", _default_cascade_policy()["t2_local_vlm"])
            if target.get("backend") in VALID_VLM_BACKENDS:
                t2["backend"] = target["backend"]
            t2["adapter"] = safe_id
    else:
        target["active"] = False
        pol = doc.setdefault("cascade_policy", _default_cascade_policy())
        t2 = pol.setdefault("t2_local_vlm", _default_cascade_policy()["t2_local_vlm"])
        if t2.get("adapter") == safe_id:
            t2["adapter"] = None

    doc["adapters"] = adapters
    signed = save_and_sign_cell_memory(root, doc, private_key_path=private_key_path)
    return {
        "ok": True,
        "adapter": target,
        "active": bool(active),
        "pack_id": signed["pack_id"],
        "pack_sha256": signed["pack_sha256"],
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def export_dir(workspace_dir: Path | str) -> Path:
    """The cell's memory export folder: the only place an export asked for over HTTP is written."""
    return memory_dir(workspace_dir) / "exports"


def _open_new_export_file(folder: Path) -> tuple[Path, Any]:
    """A new file with a generated name directly in ``folder`` (a real folder, never a link),
    created exclusively and owner-only, without following a link."""
    for _attempt in range(5):
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = folder / f"export-{stamp}-{os.urandom(4).hex()}.jsonl"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(target), flags, 0o600)
        except FileExistsError:
            continue
        return target, os.fdopen(fd, "w", encoding="utf-8")
    raise OSError("could not create a new export file")


def export_training_jsonl_in_cell(
    workspace_dir: Path | str,
    *,
    include_audit_log: bool = True,
    include_bench_record: bool = True,
) -> dict[str, Any]:
    """The export for callers who may not choose a path (the gate's HTTP route): it is written
    only under ``.robot-gate/memory/exports/``, with a generated name. A folder on that path
    that is a link is refused."""
    root = Path(workspace_dir).resolve()
    mem = memory_dir(root)
    folder = export_dir(root)
    make_private_dir(mem)
    make_private_dir(folder)
    for p in (root / ".robot-gate", mem, folder):
        if p.is_symlink() or not p.is_dir():
            raise ValueError(f"EXPORT_FOLDER_NOT_PRIVATE: {p} must be a real folder, not a link")
    return _write_training_jsonl(
        root,
        None,
        include_audit_log=include_audit_log,
        include_bench_record=include_bench_record,
        new_file_in=folder,
    )


def export_training_jsonl(
    workspace_dir: Path | str,
    out_path: Path | str | None = None,
    *,
    include_audit_log: bool = True,
    include_bench_record: bool = True,
) -> dict[str, Any]:
    """Export signed cell memory entries + optional audit/bench records to SFT & micro-head JSONL.

    ``out_path`` is for the person at the console (the CLI). The gate's HTTP route uses
    :func:`export_training_jsonl_in_cell`, which takes no path."""
    root = Path(workspace_dir).resolve()
    return _write_training_jsonl(
        root,
        out_path,
        include_audit_log=include_audit_log,
        include_bench_record=include_bench_record,
    )


def _write_training_jsonl(
    root: Path,
    out_path: Path | str | None,
    *,
    include_audit_log: bool,
    include_bench_record: bool,
    new_file_in: Path | None = None,
) -> dict[str, Any]:
    doc = load_cell_memory(root)
    target: Path | None = None
    if new_file_in is None:
        target = (
            Path(out_path).expanduser().resolve()
            if out_path is not None
            else (memory_dir(root) / f"consolidation_{doc.get('pack_id', 'default')}.jsonl")
        )
        _ensure_memory_parent(target)

    records: list[dict[str, Any]] = []
    for entry in doc.get("entries") or []:
        if not isinstance(entry, Mapping):
            continue
        policy = str(entry.get("policy") or "allow")
        decision = (
            "VETO_HAZARD"
            if policy == "veto_hazard"
            else ("ESCALATE_L1_HUMAN" if policy == "escalate_l1" else "PASS")
        )
        records.append(
            {
                "kind": "cell_memory_entry",
                "pack_id": doc.get("pack_id"),
                "pack_sha256": doc.get("pack_sha256"),
                "cell_id": doc.get("cell_id"),
                "preset_id": doc.get("preset_id"),
                "entry_id": entry.get("id"),
                "label": entry.get("label"),
                "role": entry.get("role"),
                "policy": policy,
                "hazard_tags": list(entry.get("hazard_tags") or []),
                "size_mm": entry.get("size_mm"),
                "xyz_m": entry.get("xyz_m"),
                "visual_embedding": entry.get("visual_embedding"),
                "grasp_prior": entry.get("grasp_prior"),
                "provenance": entry.get("provenance"),
                "vlm_sft": {
                    "instruction": (
                        "Return strict JSON safety and perception classification for this workcell object."
                    ),
                    "input": {
                        "label": entry.get("label"),
                        "role": entry.get("role"),
                        "size_mm": entry.get("size_mm"),
                        "xyz_m": entry.get("xyz_m"),
                    },
                    "output": {
                        "decision": decision,
                        "policy": policy,
                        "hazard_tags": list(entry.get("hazard_tags") or []),
                        "grasp_prior": entry.get("grasp_prior"),
                    },
                },
                "safety_credit": SAFETY_CREDIT_VALUE,
            }
        )

    if include_audit_log:
        audit_p = root / ".robot-gate" / "audit_log.jsonl"
        if audit_p.is_file():
            for line in audit_p.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if not s:
                    continue
                try:
                    ev = json.loads(s)
                    records.append(
                        {
                            "kind": "audit_event",
                            "event": ev.get("event"),
                            "decision": ev.get("decision"),
                            "details": ev.get("details"),
                            "record_hash": ev.get("record_hash"),
                            "safety_credit": SAFETY_CREDIT_VALUE,
                        }
                    )
                except json.JSONDecodeError:
                    continue

    if include_bench_record:
        for cand in (root / "bench-record.json", root / ".robot-gate" / "bench-record.json"):
            if cand.is_file():
                try:
                    bench = json.loads(cand.read_text(encoding="utf-8"))
                    records.append(
                        {
                            "kind": "bench_record",
                            "source": cand.name,
                            "data": bench,
                            "safety_credit": SAFETY_CREDIT_VALUE,
                        }
                    )
                except (OSError, json.JSONDecodeError):
                    pass

    if new_file_in is not None:
        target, fh_new = _open_new_export_file(new_file_in)
    else:
        assert target is not None
        fh_new = target.open("w", encoding="utf-8")
    with fh_new as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")

    out_sha = sha256_file(target)
    return {
        "ok": True,
        "output_path": str(target),
        "record_count": len(records),
        "entry_records": sum(1 for r in records if r["kind"] == "cell_memory_entry"),
        "sha256": out_sha,
        "pack_id": doc.get("pack_id"),
        "pack_sha256": doc.get("pack_sha256"),
        "colab_command": (
            f"./trainer/colab_consolidate.sh --dataset {target} --mode all --gpu G4"
        ),
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


def _sigmoid(x: float) -> float:
    if x >= 0.0:
        z = math.exp(-min(60.0, x))
        return 1.0 / (1.0 + z)
    z = math.exp(max(-60.0, x))
    return z / (1.0 + z)


def _build_micro_head_feature_vector(
    *,
    visual_embedding: Sequence[float] | None,
    size_mm: Sequence[float] | None,
    joints_deg: Sequence[float] | None,
    servo_load_pct: float | None,
    following_error_deg: float | None,
    dim: int = EMBEDDING_DIM,
) -> list[float]:
    emb = [float(v) for v in (visual_embedding or [])][:dim]
    if len(emb) < dim:
        emb.extend([0.0] * (dim - len(emb)))
    sz = [float(v) / 100.0 for v in (size_mm or (30.0, 30.0, 30.0))][:3]
    if len(sz) < 3:
        sz.extend([0.3] * (3 - len(sz)))
    jts = [float(v) / 180.0 for v in (joints_deg or (0.0, -25.0, 30.0, 0.0, 0.0, 50.0))][:6]
    if len(jts) < 6:
        jts.extend([0.0] * (6 - len(jts)))
    load_n = max(0.0, min(1.0, float(servo_load_pct if servo_load_pct is not None else 20.0) / 100.0))
    ferr_n = max(0.0, min(1.0, float(following_error_deg if following_error_deg is not None else 0.5) / 15.0))
    return emb + sz + jts + [load_n, ferr_n]


def _dequantize_int8_matrix(spec: Mapping[str, Any]) -> tuple[list[float], int, int]:
    shape = spec.get("shape") or [0, 0]
    rows, cols = int(shape[0]), int(shape[1])
    scale = float(spec.get("scale", 1.0))
    raw = spec.get("q_int8") or []
    return [float(v) * scale for v in raw], rows, cols


def _run_quantized_int8_micro_head(weights: Mapping[str, Any], features: Sequence[float]) -> dict[str, Any]:
    """Pure-Python forward pass for `trainer/train_micro_head.py` int8 quantized `graft_micro_head.json`."""
    layers = weights["layers"]
    norm = weights.get("norm") or {}
    mean = [float(v) for v in (norm.get("mean") or [])]
    std = [max(1e-4, float(v)) for v in (norm.get("std") or [])]
    fdim = int(weights.get("feature_dim", len(mean) or len(features)))
    x = [float(v) for v in features[:fdim]] + [0.0] * max(0, fdim - len(features))
    if len(mean) == fdim and len(std) == fdim:
        x = [(x[i] - mean[i]) / std[i] for i in range(fdim)]

    def _matmul_bias(vec: list[float], w_spec: Mapping[str, Any], b: Sequence[Any], relu: bool) -> list[float]:
        mat, rows, cols = _dequantize_int8_matrix(w_spec)
        out = [float(b[j]) for j in range(cols)]
        for i in range(min(rows, len(vec))):
            vi = vec[i]
            if vi == 0.0:
                continue
            row_off = i * cols
            for j in range(cols):
                out[j] += vi * mat[row_off + j]
        if relu:
            return [v if v > 0.0 else 0.0 for v in out]
        return out

    h1 = _matmul_bias(x, layers["w1"], layers["b1"], relu=True)
    h2 = _matmul_bias(h1, layers["w2"], layers["b2"], relu=True)
    out = _matmul_bias(h2, layers["w_out"], layers["b_out"], relu=False)
    while len(out) < 9:
        out.append(0.0)

    grasp_prob = _sigmoid(out[0])
    # Softmax over 4 contact classes (index 0 = no_contact, 1..3 = contact/slip/jam)
    c_logits = out[1:5]
    c_max = max(c_logits)
    c_exps = [math.exp(max(-60.0, v - c_max)) for v in c_logits]
    c_sum = sum(c_exps) or 1.0
    c_probs = [v / c_sum for v in c_exps]
    contact_prob = max(0.0, min(1.0, 1.0 - c_probs[0]))

    scales = [float(v) for v in (weights.get("residual_scales") or [0.02, 0.02, 0.02, 15.0])]
    while len(scales) < 4:
        scales.append(0.02)
    dx = math.tanh(out[5]) * scales[0]
    dy = math.tanh(out[6]) * scales[1]
    dz = math.tanh(out[7]) * scales[2]
    classes = list(weights.get("contact_classes") or ["no_contact", "soft_contact", "firm_grasp", "jam_or_slip"])
    best_idx = max(range(len(c_probs)), key=lambda i: c_probs[i])
    return {
        "grasp_success_prob": round(grasp_prob, 4),
        "contact_detected_prob": round(contact_prob, 4),
        "contact_class": classes[best_idx] if best_idx < len(classes) else "unknown",
        "residual_delta_m": [
            round(max(-0.03, min(0.03, dx)), 5),
            round(max(-0.03, min(0.03, dy)), 5),
            round(max(-0.03, min(0.03, dz)), 5),
        ],
        "recommended_gripper_pct": 38.0,
    }


def _run_portable_mlp_json(weights: Mapping[str, Any], features: Sequence[float]) -> dict[str, Any]:
    w1 = weights["W1"]
    b1 = weights["b1"]
    w2 = weights["W2"]
    b2 = weights["b2"]
    in_dim = len(w1[0]) if w1 else len(features)
    x = list(features[:in_dim]) + [0.0] * max(0, in_dim - len(features))

    hidden: list[float] = []
    for row, bias in zip(w1, b1):
        acc = float(bias)
        for xi, wi in zip(x, row):
            acc += xi * float(wi)
        hidden.append(acc if acc > 0.0 else 0.0)

    out: list[float] = []
    for row, bias in zip(w2, b2):
        acc = float(bias)
        for hi, wi in zip(hidden, row):
            acc += hi * float(wi)
        out.append(acc)

    # Expected 6 outputs: [grasp_logit, contact_logit, dx_m, dy_m, dz_m, gripper_pct_norm]
    while len(out) < 6:
        out.append(0.0)
    return {
        "grasp_success_prob": round(_sigmoid(out[0]), 4),
        "contact_detected_prob": round(_sigmoid(out[1]), 4),
        "residual_delta_m": [
            round(max(-0.03, min(0.03, out[2])), 5),
            round(max(-0.03, min(0.03, out[3])), 5),
            round(max(-0.03, min(0.03, out[4])), 5),
        ],
        "recommended_gripper_pct": round(max(0.0, min(100.0, _sigmoid(out[5]) * 100.0)), 1),
    }


def evaluate_micro_head(
    workspace_dir: Path | str | None = None,
    *,
    visual_embedding: Sequence[float] | None = None,
    size_mm: Sequence[float] | None = None,
    joints_deg: Sequence[float] | None = None,
    servo_load_pct: float | None = None,
    following_error_deg: float | None = None,
    grasp_prior: Mapping[str, Any] | None = None,
    adapter_id: str | None = None,
    model_path: Path | str | None = None,
) -> dict[str, Any]:
    """Evaluate Tier-1 Grasp/Contact/Residual-Delta Micro-Head (<2 ms on Pi 5 CPU).

    Dispatches in priority order:
      1. `.onnx` model via optional `onnxruntime` (when installed)
      2. Portable quantized/JSON MLP weights (`graft_micro_head.json`)
      3. Zero-dependency deterministic physics/prior estimator
    Always bounded to tiny residual deltas (<= 30 mm) and 0 PL/SIL credit; NEVER overrides T0 bounds.
    """
    t0 = time.perf_counter()
    features = _build_micro_head_feature_vector(
        visual_embedding=visual_embedding,
        size_mm=size_mm,
        joints_deg=joints_deg,
        servo_load_pct=servo_load_pct,
        following_error_deg=following_error_deg,
    )

    resolved_adapter_id = adapter_id
    resolved_model_path: Path | None = Path(model_path).expanduser().resolve() if model_path else None

    if resolved_model_path is None and workspace_dir is not None:
        root = Path(workspace_dir).resolve()
        try:
            doc = load_cell_memory(root)
            for ad in doc.get("adapters") or []:
                if not isinstance(ad, Mapping):
                    continue
                if ad.get("kind") != "onnx_grasp_head":
                    continue
                if adapter_id is not None and ad.get("id") != adapter_id:
                    continue
                if adapter_id is None and not ad.get("active"):
                    continue
                ref = str(ad.get("path_or_ref") or "").strip()
                cand = Path(ref) if Path(ref).is_absolute() else (root / ref).resolve()
                if cand.is_file():
                    resolved_model_path = cand
                    resolved_adapter_id = str(ad.get("id"))
                    break
        except FileNotFoundError:
            pass

    backend_used = "deterministic_prior"
    pred: dict[str, Any] | None = None

    if resolved_model_path is not None and resolved_model_path.is_file():
        suffix = resolved_model_path.suffix.lower()
        if suffix == ".onnx":
            try:
                import onnxruntime as ort  # type: ignore[import-not-found]

                sess = ort.InferenceSession(str(resolved_model_path), providers=["CPUExecutionProvider"])
                inp_name = sess.get_inputs()[0].name
                outputs = sess.run(None, {inp_name: [features]})
                flat = [float(v) for v in outputs[0].reshape(-1).tolist()]
                while len(flat) < 6:
                    flat.append(0.0)
                pred = {
                    "grasp_success_prob": round(_sigmoid(flat[0]), 4),
                    "contact_detected_prob": round(_sigmoid(flat[1]), 4),
                    "residual_delta_m": [
                        round(max(-0.03, min(0.03, flat[2])), 5),
                        round(max(-0.03, min(0.03, flat[3])), 5),
                        round(max(-0.03, min(0.03, flat[4])), 5),
                    ],
                    "recommended_gripper_pct": round(max(0.0, min(100.0, _sigmoid(flat[5]) * 100.0)), 1),
                }
                backend_used = "onnxruntime"
            except ImportError:
                # Fall back cleanly when optional onnxruntime is absent
                pred = None
        elif suffix == ".json":
            weights = json.loads(resolved_model_path.read_text(encoding="utf-8"))
            if isinstance(weights, Mapping) and isinstance(weights.get("layers"), Mapping) and all(
                k in weights["layers"] for k in ("w1", "b1", "w2", "b2", "w_out", "b_out")
            ):
                pred = _run_quantized_int8_micro_head(weights, features)
                backend_used = "portable_int8_mlp_json"
            elif isinstance(weights, Mapping) and all(k in weights for k in ("W1", "b1", "W2", "b2")):
                pred = _run_portable_mlp_json(weights, features)
                backend_used = "portable_mlp_json"

    if pred is None:
        gp = _normalize_grasp_prior(grasp_prior)
        load_obs = float(servo_load_pct) if servo_load_pct is not None else gp["expected_load_pct"]
        ferr = float(following_error_deg) if following_error_deg is not None else 0.5
        total_trials = gp["success_count"] + gp["failure_count"]
        prior_rate = (gp["success_count"] + 2.0) / (total_trials + 2.5)
        load_delta = abs(load_obs - gp["expected_load_pct"]) / 50.0
        grasp_prob = max(0.05, min(0.99, prior_rate * math.exp(-0.5 * load_delta) * (0.75 if ferr > 8.0 else 1.0)))
        contact_logit = ((load_obs - 20.0) / 8.0) + ((ferr - 4.0) / 3.0)
        contact_prob = _sigmoid(contact_logit)
        rec_grip = gp["gripper_pct"]
        if size_mm is not None and len(size_mm) == 3:
            min_dim_mm = min(float(v) for v in size_mm)
            rec_grip = max(10.0, min(95.0, min_dim_mm * 1.15))
        pred = {
            "grasp_success_prob": round(grasp_prob, 4),
            "contact_detected_prob": round(contact_prob, 4),
            "residual_delta_m": [
                round(max(-0.03, min(0.03, gp["dx_m"])), 5),
                round(max(-0.03, min(0.03, gp["dy_m"])), 5),
                round(max(-0.03, min(0.03, gp["dz_m"])), 5),
            ],
            "recommended_gripper_pct": round(rec_grip, 1),
        }

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
    return {
        "ok": True,
        "backend": backend_used,
        "adapter_id": resolved_adapter_id,
        "feature_dim": len(features),
        "latency_ms": elapsed_ms,
        **pred,
        "safety_credit": SAFETY_CREDIT_VALUE,
        "safety_notice": CELL_MEMORY_SAFETY_NOTICE,
    }


def get_active_memory_summary(
    workspace_dir: Path | str,
    *,
    verify: bool = False,
    public_key_path: Path | str | None = None,
) -> dict[str, Any]:
    """Return a compact status summary of active Cell Swap Memory and pinned adapters."""
    root = Path(workspace_dir).resolve()
    active_p = active_memory_path(root)
    if not active_p.is_file():
        return {
            "present": False,
            "path": str(active_p),
            "pack_id": None,
            "pack_sha256": None,
            "entry_count": 0,
            "adapter_count": 0,
            "active_adapters": [],
            "active_adapter_id": None,
            "active_adapter_sha256": None,
            "signature_valid": None,
            "cascade_policy": _default_cascade_policy(),
            "cascade_stats": _default_cascade_stats(),
            "safety_credit": SAFETY_CREDIT_VALUE,
        }

    try:
        doc = json.loads(active_p.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "present": True,
            "path": str(active_p),
            "error": str(exc),
            "pack_id": None,
            "pack_sha256": None,
            "entry_count": 0,
            "adapter_count": 0,
            "active_adapters": [],
            "active_adapter_id": None,
            "active_adapter_sha256": None,
            "signature_valid": False,
            "safety_credit": SAFETY_CREDIT_VALUE,
        }

    adapters = [a for a in (doc.get("adapters") or []) if isinstance(a, Mapping)]
    active_adapters = [
        {
            "id": a.get("id"),
            "kind": a.get("kind"),
            "backend": a.get("backend"),
            "base_model": a.get("base_model"),
            "sha256": a.get("sha256"),
        }
        for a in adapters
        if a.get("active")
    ]
    primary_adapter = active_adapters[0] if active_adapters else None
    sig_valid: bool | None = None
    sig_profile: str | None = None
    if verify:
        ver = verify_cell_memory(root, public_key_path=public_key_path)
        sig_valid = bool(ver["valid"])
        sig_profile = ver.get("profile")

    return {
        "present": True,
        "path": str(active_p),
        "schema": doc.get("schema"),
        "pack_id": doc.get("pack_id"),
        "cell_id": doc.get("cell_id"),
        "preset_id": doc.get("preset_id"),
        "pack_sha256": doc.get("pack_sha256"),
        "entry_count": len(doc.get("entries") or []),
        "adapter_count": len(adapters),
        "active_adapters": active_adapters,
        "active_adapter_id": primary_adapter["id"] if primary_adapter else None,
        "active_adapter_sha256": primary_adapter["sha256"] if primary_adapter else None,
        "signature_valid": sig_valid,
        "signature_profile": sig_profile,
        "cascade_policy": doc.get("cascade_policy") or _default_cascade_policy(),
        "cascade_stats": doc.get("cascade_stats") or _default_cascade_stats(),
        "safety_notice": doc.get("safety_notice") or CELL_MEMORY_SAFETY_NOTICE,
        "safety_credit": SAFETY_CREDIT_VALUE,
    }


@dataclass
class CellMemoryStore:
    """Workspace-backed Tier-1 Cell Swap Memory helper for `semantic_guard.py` and runtime loops."""

    workspace_dir: Path
    private_key_path: Path | None = None
    public_key_path: Path | None = None
    auto_init: bool = True

    def __init__(
        self,
        workspace_dir: Path | str,
        *,
        private_key_path: Path | str | None = None,
        public_key_path: Path | str | None = None,
        auto_init: bool = True,
    ) -> None:
        self.workspace_dir = Path(workspace_dir).resolve()
        self.private_key_path = Path(private_key_path).resolve() if private_key_path else None
        self.public_key_path = Path(public_key_path).resolve() if public_key_path else None
        self.auto_init = auto_init

    def exists(self) -> bool:
        return active_memory_path(self.workspace_dir).is_file()

    def load(self) -> dict[str, Any]:
        return load_cell_memory(self.workspace_dir)

    def recall(
        self,
        *,
        query_id: str | None = None,
        query_label: str = "",
        query_role: str = "",
        query_hazard_tags: Sequence[str] = (),
        size_mm: Sequence[float] | None = None,
        xyz_m: Sequence[float] | None = None,
        servo_load_pct: float | None = None,
        threshold: float | None = None,
    ) -> dict[str, Any]:
        return recall_entry(
            self.workspace_dir,
            query_id=query_id,
            query_label=query_label,
            query_role=query_role,
            query_hazard_tags=query_hazard_tags,
            size_mm=size_mm,
            xyz_m=xyz_m,
            servo_load_pct=servo_load_pct,
            threshold=threshold,
        )

    def ratchet_hazard(
        self,
        *,
        entry_id: str,
        label: str,
        hazard_tags: Sequence[str],
        policy: str = "veto_hazard",
        source_tier: str = "T2",
        confidence: float = 0.92,
        receipt_sha256: str | None = None,
    ) -> dict[str, Any]:
        return remember_entry(
            self.workspace_dir,
            entry_id=entry_id,
            label=label,
            role="hazard",
            policy=policy,
            hazard_tags=hazard_tags,
            source_tier=source_tier,
            confidence=confidence,
            receipt_sha256=receipt_sha256,
            private_key_path=self.private_key_path,
            auto_init=self.auto_init,
        )

    def verify(self, *, require_pq: bool = False) -> dict[str, Any]:
        return verify_cell_memory(
            self.workspace_dir,
            public_key_path=self.public_key_path,
            require_pq=require_pq,
        )


__all__ = [
    "ACTIVE_MEMORY_REL",
    "export_dir",
    "export_training_jsonl_in_cell",
    "CELL_MEMORY_SAFETY_NOTICE",
    "CELL_MEMORY_SCHEMA",
    "CellMemoryStore",
    "DEFAULT_LOCAL_VLM_ENDPOINT",
    "DEFAULT_LOCAL_VLM_MODEL",
    "DEFAULT_T1_THRESHOLD",
    "EMBEDDING_DIM",
    "EMBEDDING_METHOD_DETERMINISTIC",
    "MEMORY_ADAPTERS_DIR_REL",
    "MEMORY_DIR_REL",
    "MEMORY_PACKS_DIR_REL",
    "OnnxVisionEmbedder",
    "SAFETY_CREDIT_VALUE",
    "VALID_ADAPTER_BACKENDS",
    "VALID_ADAPTER_KINDS",
    "VALID_ENTRY_POLICIES",
    "VALID_TIERS",
    "VALID_VLM_BACKENDS",
    "activate_adapter",
    "active_memory_path",
    "adapters_dir",
    "compute_deterministic_embedding",
    "compute_pack_sha256",
    "evaluate_micro_head",
    "export_training_jsonl",
    "get_active_memory_summary",
    "init_cell_memory",
    "list_memory_packs",
    "load_cell_memory",
    "memory_dir",
    "pack_path",
    "pack_signing_input",
    "packs_dir",
    "recall_entry",
    "record_cascade_latency",
    "register_adapter",
    "remember_entry",
    "save_and_sign_cell_memory",
    "sign_cell_memory_doc",
    "swap_memory_pack",
    "verify_cell_memory",
    "verify_cell_memory_doc",
]
