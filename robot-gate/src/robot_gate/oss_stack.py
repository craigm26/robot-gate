"""Deterministic, offline-only Open-Source Robotics Stack inspector.

Reports the active offline open-source core (`bounded-embodiment`, `ROBOT.md/1.1`,
`graft-core`) alongside strictly opt-in ecosystem integrations (`robot-md-gateway`,
`robot-md`, `rcan`, `rrf`, `castor-hal`).

Design invariants:
  - Zero outbound network calls during inspection.
  - Zero forced installs or imports of optional packages.
  - All opt-in layers default to `enabled: False` unless explicitly enabled in
    `gate.yaml` (`integrations:`) or an explicit opt-in environment variable.
"""

from __future__ import annotations

import importlib.metadata
import os
import shutil
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from .bounded_bridge import (
    bounded_embodiment_version,
    graft_core_version,
    rust_kernel_active,
)

OSS_STACK_SCHEMA = "graft.oss_stack/0.1"
ROBOT_MD_SPEC_VERSION = "1.1"
OSS_STACK_SAFETY_BOUNDARY = (
    "Software pre-flight enforcement and cryptographic audit layer only (0 PL/SIL credit). "
    "Pair with hardwired ISO 13850 emergency stops and ISO 13849-1 safety relays."
)

_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

_OPT_IN_SPECS: tuple[dict[str, Any], ...] = (
    {
        "key": "robot_md_gateway",
        "distributions": ("robot-md-gateway",),
        "binaries": ("robot-md-gateway",),
        "extra": "gateway",
        "env_flag": "ROBOT_GATE_ENABLE_GATEWAY",
        "opt_in_install": 'uv tool install "robot-gate[gateway]"',
        "purpose": "Loopback HTTP/MCP action gateway (:8080) for ROBOT.md charter enforcement",
    },
    {
        "key": "robot_md",
        "distributions": ("robot-md",),
        "binaries": ("robot-md",),
        "extra": "robot-md",
        "env_flag": "ROBOT_GATE_ENABLE_ROBOT_MD",
        "opt_in_install": 'uv tool install "robot-gate[robot-md]"',
        "purpose": "ROBOT.md CLI and authoring toolkit (paired with robot-md-gateway)",
    },
    {
        "key": "rcan",
        "distributions": ("rcan",),
        "binaries": ("rcan",),
        "extra": "rcan",
        "env_flag": "ROBOT_GATE_ENABLE_RCAN",
        "opt_in_install": 'uv tool install "robot-gate[rcan]"',
        "purpose": "RCAN key-set (rcan-keys.json) and robot identity verification",
    },
    {
        "key": "rrf",
        "distributions": ("rrf", "robot-registry-foundation"),
        "binaries": ("rrf",),
        "extra": None,
        "env_flag": "ROBOT_GATE_ENABLE_RRF",
        "env_url": "ROBOT_GATE_RRF_URL",
        "opt_in_install": "robot-gate init --rrf-url https://robotregistryfoundation.org",
        "purpose": "Robot Registry Foundation (RRF) key resolver (0 outbound calls unless URL configured)",
    },
    {
        "key": "castor_hal",
        "distributions": ("castor-hal",),
        "binaries": ("castor-hal",),
        "extra": "hal",
        "env_flag": "ROBOT_GATE_ENABLE_HAL",
        "opt_in_install": 'uv tool install "robot-gate[hal]"',
        "purpose": "Hardware abstraction drivers (Serial, CAN/J1939, ROS 2) for physical actuators",
    },
    {
        "key": "cell_memory",
        "distributions": ("onnxruntime",),
        "binaries": (),
        "extra": "memory",
        "env_flag": "ROBOT_GATE_ENABLE_CELL_MEMORY",
        "opt_in_install": 'uv tool install "robot-gate[memory]"',
        "purpose": "Tier-1 signed Cell Swap Memory (.graftmem.json) and optional ONNX vision embedder (0 PL/SIL)",
    },
    {
        "key": "local_vlm",
        "distributions": ("httpx",),
        "binaries": ("ollama", "vllm", "llama-server"),
        "extra": "vlm",
        "env_flag": "ROBOT_GATE_ENABLE_LOCAL_VLM",
        "opt_in_install": 'uv tool install "robot-gate[vlm]"',
        "purpose": "Tier-2 local loopback VLM critic + adjustable LoRA (Ollama, vLLM multi-LoRA, llama.cpp; 0 PL/SIL)",
    },
    {
        "key": "micro_head",
        "distributions": ("onnxruntime",),
        "binaries": (),
        "extra": "memory",
        "env_flag": "ROBOT_GATE_ENABLE_MICRO_HEAD",
        "opt_in_install": 'uv tool install "robot-gate[memory]"',
        "purpose": "Tier-1 ultra-small (<5 MB) ONNX or portable grasp-contact residual micro-head (0 PL/SIL)",
    },
)


def default_integrations_config() -> dict[str, dict[str, Any]]:
    """Return the default strictly opt-in `integrations:` mapping (all OFF)."""
    return {
        "robot_md_gateway": {"enabled": False},
        "robot_md": {"enabled": False},
        "rcan": {"enabled": False},
        "rrf": {"enabled": False, "url": None},
        "castor_hal": {"enabled": False},
        "cell_memory": {"enabled": False},
        "local_vlm": {"enabled": False},
        "micro_head": {"enabled": False},
    }


def build_integrations_config(
    *,
    with_gateway: bool = False,
    with_robot_md: bool = False,
    with_rcan: bool = False,
    rrf_url: str | None = None,
    with_hal: bool = False,
    with_cell_memory: bool = False,
    with_local_vlm: bool = False,
    with_micro_head: bool = False,
) -> dict[str, dict[str, Any]]:
    """Build a normalized `integrations:` mapping from explicit opt-in flags."""
    clean_rrf_url = (rrf_url or "").strip() or None
    return {
        "robot_md_gateway": {"enabled": bool(with_gateway)},
        "robot_md": {"enabled": bool(with_robot_md)},
        "rcan": {"enabled": bool(with_rcan)},
        "rrf": {"enabled": bool(clean_rrf_url), "url": clean_rrf_url},
        "castor_hal": {"enabled": bool(with_hal)},
        "cell_memory": {"enabled": bool(with_cell_memory)},
        "local_vlm": {"enabled": bool(with_local_vlm)},
        "micro_head": {"enabled": bool(with_micro_head)},
    }


def normalize_integrations(raw: Any) -> dict[str, dict[str, Any]]:
    """Normalize a raw `integrations:` YAML mapping with default-OFF fail-closed semantics."""
    result = default_integrations_config()
    if not isinstance(raw, Mapping):
        return result

    for spec in _OPT_IN_SPECS:
        key = spec["key"]
        val = raw.get(key)
        if isinstance(val, bool):
            result[key]["enabled"] = val
        elif isinstance(val, Mapping):
            enabled_raw = val.get("enabled")
            if key == "rrf":
                raw_url = val.get("url")
                clean_url = str(raw_url).strip() if isinstance(raw_url, str) and raw_url.strip() else None
                result[key]["url"] = clean_url
                if isinstance(enabled_raw, bool):
                    result[key]["enabled"] = enabled_raw
                else:
                    result[key]["enabled"] = bool(clean_url)
            else:
                result[key]["enabled"] = bool(enabled_raw) if isinstance(enabled_raw, bool) else False
                if key == "local_vlm":
                    for opt_field in ("backend", "endpoint", "model", "adapter"):
                        if opt_field in val and val[opt_field] is not None:
                            result[key][opt_field] = str(val[opt_field]).strip()
                elif key == "cell_memory":
                    if isinstance(val.get("pack_id"), str) and val["pack_id"].strip():
                        result[key]["pack_id"] = val["pack_id"].strip()
    return result


def _is_env_enabled(env_map: Mapping[str, str], var_name: str) -> bool:
    raw = (env_map.get(var_name) or "").strip().lower()
    return raw in _TRUTHY_ENV_VALUES


def _detect_distribution(
    distributions: tuple[str, ...],
    binaries: tuple[str, ...],
) -> tuple[bool, str | None]:
    """Check whether a package or CLI is installed locally using metadata/PATH only."""
    for dist_name in distributions:
        try:
            ver = importlib.metadata.version(dist_name)
            return True, str(ver)
        except importlib.metadata.PackageNotFoundError:
            continue
    for binary in binaries:
        if shutil.which(binary) is not None:
            return True, None
    return False, None


def _read_integrations_from_gate_yaml(gate_yaml_path: Path) -> dict[str, dict[str, Any]]:
    try:
        raw = yaml.safe_load(gate_yaml_path.read_text(encoding="utf-8")) or {}
    except Exception:
        return default_integrations_config()
    if not isinstance(raw, Mapping):
        return default_integrations_config()
    return normalize_integrations(raw.get("integrations"))


def inspect_oss_stack(
    workspace_dir: Path | str | None = None,
    *,
    config: Any = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Inspect core open-source specs and opt-in integrations completely offline."""
    env_map: Mapping[str, str] = os.environ if env is None else env
    root = Path(workspace_dir).resolve() if workspace_dir is not None else None
    gate_yaml_path = (root / "gate.yaml") if root is not None else None
    gate_yaml_present = bool(gate_yaml_path is not None and gate_yaml_path.is_file())

    if config is not None and hasattr(config, "integrations"):
        integrations = normalize_integrations(getattr(config, "integrations"))
    elif gate_yaml_present and gate_yaml_path is not None:
        integrations = _read_integrations_from_gate_yaml(gate_yaml_path)
    else:
        integrations = default_integrations_config()

    opt_in: dict[str, dict[str, Any]] = {}
    for spec in _OPT_IN_SPECS:
        key = spec["key"]
        cfg_entry = integrations.get(key, {"enabled": False})
        enabled = bool(cfg_entry.get("enabled", False))
        if _is_env_enabled(env_map, spec["env_flag"]):
            enabled = True

        url_val: str | None = None
        if key == "rrf":
            raw_cfg_url = cfg_entry.get("url")
            url_val = str(raw_cfg_url).strip() if isinstance(raw_cfg_url, str) and raw_cfg_url.strip() else None
            env_url = (env_map.get(spec["env_url"]) or "").strip()
            if env_url:
                url_val = env_url
                enabled = True

        installed, version = _detect_distribution(spec["distributions"], spec["binaries"])

        entry: dict[str, Any] = {
            "enabled": enabled,
            "installed": installed,
            "version": version,
            "opt_in_install": spec["opt_in_install"],
            "purpose": spec["purpose"],
        }
        if spec["extra"] is not None:
            entry["extra"] = spec["extra"]
        if key == "rrf":
            entry["url"] = url_val
        opt_in[key] = entry

    return {
        "schema": OSS_STACK_SCHEMA,
        "offline_core_only_by_default": True,
        "network_calls_made": 0,
        "workspace": str(root) if root is not None else None,
        "gate_yaml_present": gate_yaml_present,
        "core": {
            "bounded_embodiment": {
                "package": "bounded-embodiment",
                "spec": "graft.envelope/0.2",
                "canonical": "RFC8785-JCS",
                "signing": "pqc-hybrid-v1 (ML-DSA-65 + Ed25519)",
                "version": bounded_embodiment_version(),
                "active": True,
            },
            "robot_md_spec": ROBOT_MD_SPEC_VERSION,
            "graft_core": {
                "package": "graft-core",
                "version": graft_core_version(),
                "rust_kernel_active": rust_kernel_active(),
            },
        },
        "opt_in": opt_in,
        "safety_boundary": OSS_STACK_SAFETY_BOUNDARY,
    }


def format_oss_stack_text(stack: Mapping[str, Any]) -> str:
    """Render a concise, human-readable CLI report for `robot-gate stack`."""
    core = stack.get("core", {})
    be = core.get("bounded_embodiment", {})
    gc = core.get("graft_core", {})
    opt_in = stack.get("opt_in", {})

    lines: list[str] = [
        "Open-Source Robotics Stack (Offline Core + Strictly Opt-In Layers)",
    ]
    if stack.get("workspace"):
        ws_note = "gate.yaml found" if stack.get("gate_yaml_present") else "no gate.yaml (defaults OFF)"
        lines.append(f"  Workspace         : {stack['workspace']} ({ws_note})")
    lines.append("")
    lines.append("Core Open-Source Foundation (Active, Offline, 0 Network Calls):")
    lines.append(
        f"  bounded-embodiment: v{be.get('version', 'unknown')} "
        f"[ACTIVE | Envelope 0.2 + {be.get('canonical', 'RFC8785-JCS')} + {be.get('signing', 'pqc-hybrid-v1 (ML-DSA-65 + Ed25519)')}]"
    )
    lines.append(f"  ROBOT.md spec     : v{core.get('robot_md_spec', ROBOT_MD_SPEC_VERSION)} [ACTIVE]")
    gc_state = (
        f"v{gc.get('version')} [RUST KERNEL ACTIVE]"
        if gc.get("rust_kernel_active")
        else "Python fallback active (graft-core not loaded)"
    )
    lines.append(f"  graft-core        : {gc_state}")
    lines.append("")
    lines.append("Strictly Opt-In Ecosystem Layers (OFF by default):")
    for key, info in opt_in.items():
        enabled = bool(info.get("enabled"))
        installed = bool(info.get("installed"))
        ver = info.get("version")
        if enabled and installed:
            badge = f"OPT-IN ON (installed v{ver})" if ver else "OPT-IN ON (installed)"
        elif enabled:
            badge = "OPT-IN ON (not installed)"
        elif installed:
            badge = f"OPT-IN OFF (installed v{ver})" if ver else "OPT-IN OFF (installed)"
        else:
            badge = "OPT-IN OFF (not installed)"
        url_suffix = f" url={info['url']}" if info.get("url") else ""
        lines.append(f"  {key:<18}: {badge}{url_suffix}")
        lines.append(f"    Purpose         : {info.get('purpose', '')}")
        lines.append(f"    Opt-in command  : {info.get('opt_in_install', '')}")
    lines.append("")
    lines.append(f"Safety Boundary: {stack.get('safety_boundary', OSS_STACK_SAFETY_BOUNDARY)}")
    return "\n".join(lines)


__all__ = [
    "OSS_STACK_SAFETY_BOUNDARY",
    "OSS_STACK_SCHEMA",
    "ROBOT_MD_SPEC_VERSION",
    "build_integrations_config",
    "default_integrations_config",
    "format_oss_stack_text",
    "inspect_oss_stack",
    "normalize_integrations",
]
