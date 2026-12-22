"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server (`robot-gate mcp`).

Plug Claude Code, Antigravity, Gemini CLI, Cursor, or Codex directly into any robot governed by
`ROBOT.md` with zero prior workspace setup (`uvx robot-gate mcp --dir .`). Exposes 29 structured
tools, 3 guided authoring prompts, and 1 resource:
  - robot_get_status
  - robot_scaffold_cell
  - robot_run_gate_check
  - robot_dry_run_plan
  - robot_execute_plan
  - robot_freeze_skill
  - robot_estop
  - robot_verify_audit
  - compliance_pack
  - ros2_generate_bundle
  - vault_status
  - connect_agent
  - sensor_fabric_status
  - interop_lease_status
  - graft_passport_verify
  - graft_registry_check
  - change_status
  - eu_compliance_pack
  - cra_hardening_check
  - spoc_status
  - annex_m_check
  - pld_evidence_export
  - eu_shadow_report

Prompts:
  - setup-robot-cell
  - author-robot-md
  - preflight-move-check

Resources:
  - graft://sensors/context
"""

from __future__ import annotations

import json
import math
import re
import secrets
import sys
from pathlib import Path
from typing import Any, TextIO

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from . import foreseen as _foreseen
from . import microduck_facts
from .audit import verify_audit_chain
from .bounded_bridge import (
    build_envelope_doc,
    sign_envelope_doc,
    validate_envelope_doc,
    verify_envelope_signature,
)
from .changes import capture_state as _capture_change_state
from .compliance_pack import (
    ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
    generate_compliance_pack,
    verify_compliance_pack,
)
from .eu_compliance import (
    HARDWARE_BOUNDARY_FILENAME,
    build_hardware_safety_boundary_template,
    validate_hardware_safety_boundary,
)
from .fingerprint import sha256_file
from .gate import (
    CheckBusy,
    CheckLockUnavailable,
    GateConfig,
    run_gate_check,
    serving_gate_info,
    serving_refusal_sentence,
)
from .intent import (
    DryRunResult,
    IntentPlan,
    PlanExecutionResult,
    dry_run_plan,
    execute_verified_plan,
)
from .hitl import CODE_SKILL_FREEZE_REQUIRED
from .manifest import (
    PRESET_EMBODIMENTS,
    EmbodimentSpec,
    generate_ed25519_keypair,
    load_manifest,
    manifest_lock,
    sign_manifest,
    verify_manifest_signature,
)
from .onboard import build_end_effector_dict
from .oss_stack import inspect_oss_stack
from .ros2_adapter import generate_ros2_launch_bundle
from .server import RobotGateRuntime
from .telemetry import StaticBaselineProvider
from .vault_client import fetch_vault_status

# MCP protocol versions this server speaks, newest first.
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MCP_PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0]
PLUGIN_ECOSYSTEM_VERSION = "0.6.1"

UNINITIALIZED_NEXT_STEP = (
    "Call robot_scaffold_cell to create ROBOT.md, envelope.json, gate.yaml, "
    "foreseen_changes.yaml, hardware_safety_boundary.json, and gateway/bearers.yaml."
)

SCAFFOLD_BOUNDARY_STATEMENT = (
    "Graft Robotics (Craig Merry, sole proprietor, Carmichael, California) supplies "
    "deterministic software pre-flight boundary checks and signed record tooling. "
    "This software claims 0 PL and 0 SIL credit and is not an ISO 13850 hardware "
    "emergency stop. Always pair with hardwired emergency stops, ISO 13849-1 safety "
    "relays or a safety PLC, physical guarding, and a formal risk assessment."
)

ITAR_EAR_BOUNDARY_STATEMENT = (
    "ITAR / EAR EXPORT-CONTROL BOUNDARY (22 CFR Parts 120-130 & 15 CFR Parts 730-774): "
    "Do NOT transmit export-controlled technical data, defense-article CAD/trajectories, or "
    "restricted facility layouts to cloud LLMs or the opt-in Hosted Fleet Vault. For ITAR/EAR "
    "or air-gapped workcells, run 100% locally with Apple Silicon MLX or Google Gemma 4 / Ollama "
    "and keep GRAFT_VAULT_API_KEY unset (guaranteed zero phone-home)."
)

_CONNECT_CLIENT_ALIASES: dict[str, str] = {
    "claude": "claude",
    "claude-code": "claude",
    "claude_code": "claude",
    "anthropic": "claude",
    "antigravity": "antigravity",
    "agy": "antigravity",
    "codex": "codex",
    "codex-cli": "codex",
    "codex_cli": "codex",
    "openai": "codex",
    "gemini": "gemini",
    "gemini-cli": "gemini",
    "gemini_cli": "gemini",
    "cursor": "cursor",
    "cursor-ide": "cursor",
    "cursor_ide": "cursor",
    "apple_mlx": "apple_mlx",
    "apple-mlx": "apple_mlx",
    "mlx": "apple_mlx",
    "apple": "apple_mlx",
    "mac": "apple_mlx",
    "google_gemma4": "google_gemma4",
    "google-gemma4": "google_gemma4",
    "gemma4": "google_gemma4",
    "gemma": "google_gemma4",
    "ollama": "google_gemma4",
    "local": "google_gemma4",
    "onprem": "google_gemma4",
}

_CONNECT_ROBOT_PROFILES: dict[str, dict[str, Any]] = {
    "ur5e": {
        "label": "Universal Robots UR5e (6-DoF Cobot)",
        "preset": "ur5e",
        "ros2_stack": "ur_rtde",
        "frame_id": "base_link",
        "hand_family": "parallel_2f",
    },
    "ros2": {
        "label": "ROS 2 / MoveIt 2 Arm",
        "preset": "ur5e",
        "ros2_stack": "moveit2",
        "frame_id": "base_link",
        "hand_family": "parallel_2f",
    },
    "fr5": {
        "label": "FAIRINO FR5 (6-DoF Industrial Cobot)",
        "preset": "fairino-fr5",
        "ros2_stack": "fairino_fr5",
        "frame_id": "base_link",
        "hand_family": "parallel_2f",
    },
    "fairino_fr5": {
        "label": "FAIRINO FR5 (6-DoF Industrial Cobot)",
        "preset": "fairino-fr5",
        "ros2_stack": "fairino_fr5",
        "frame_id": "base_link",
        "hand_family": "parallel_2f",
    },
    "xarm6": {
        "label": "uFactory xArm 6",
        "preset": "ur5e",
        "ros2_stack": "xarm6",
        "frame_id": "link_base",
        "hand_family": "parallel_2f",
    },
    "soarm101": {
        "label": "LeRobot SO-ARM101 ('Bob' Benchtop 6-DoF)",
        "preset": "so-arm101",
        "ros2_stack": "moveit2",
        "frame_id": "base_link",
        "hand_family": "parallel_2f",
    },
    "so_arm101": {
        "label": "LeRobot SO-ARM101 ('Bob' Benchtop 6-DoF)",
        "preset": "so-arm101",
        "ros2_stack": "moveit2",
        "frame_id": "base_link",
        "hand_family": "parallel_2f",
    },
    "asimov1": {
        "label": "Asimov 1 Dual-Arm Humanoid",
        "preset": "asimov-1",
        "ros2_stack": "moveit2",
        "frame_id": "pelvis_link",
        "hand_family": "bimanual_coordinated",
    },
    "microduck": {
        "label": microduck_facts.CONNECT_LABEL,
        "preset": "microduck",
        "ros2_stack": None,
        "frame_id": "base_link",
        "hand_family": "none",
    },
}

_CONNECT_ENVIRONMENTS: dict[str, dict[str, Any]] = {
    "industrial": {
        "label": "Industrial CNC / Workcell",
        "speed_cap_l1_pct": 30,
        "coolant_wet_guard": True,
        "key_keepouts": ["cnc_door_and_spindle_sweep", "operator_pendant_walkway"],
    },
    "lab": {
        "label": "Lab Bench / Desk Sandbox",
        "speed_cap_l1_pct": 30,
        "coolant_wet_guard": False,
        "key_keepouts": ["bench_operator_edge", "table_surface_guard"],
    },
    "warehouse": {
        "label": "Warehouse / Mobile Picking Zone",
        "speed_cap_l1_pct": 30,
        "coolant_wet_guard": False,
        "key_keepouts": ["human_egress_corridor", "pallet_forklift_aisle"],
    },
}


def build_connect_agent_bundle(
    client: str = "claude",
    robot: str = "ur5e",
    environment: str = "industrial",
    include_vault: bool = False,
    plugin_version: str = PLUGIN_ECOSYSTEM_VERSION,
) -> dict[str, Any]:
    """Generate exact copy-paste MCP client config, L0 OBSERVE starter prompt, and safety boundaries."""
    raw_client = (client or "claude").strip().lower()
    norm_client = _CONNECT_CLIENT_ALIASES.get(raw_client)
    if norm_client is None:
        supported = ["claude", "antigravity", "codex", "gemini", "cursor", "apple_mlx", "google_gemma4"]
        raise ValueError(f"Unsupported client '{client}'. Expected one of: {supported}")

    raw_robot = (robot or "ur5e").strip().lower().replace("-", "_")
    robot_profile = _CONNECT_ROBOT_PROFILES.get(raw_robot)
    if robot_profile is None:
        robot_profile = {
            "label": f"Custom Robot ({robot})",
            "preset": "ur5e",
            "ros2_stack": "moveit2",
            "frame_id": "base_link",
            "hand_family": "parallel_2f",
        }
        norm_robot = raw_robot or "ur5e"
    else:
        norm_robot = raw_robot

    norm_env = (environment or "industrial").strip().lower()
    if norm_env not in _CONNECT_ENVIRONMENTS:
        raise ValueError(
            f"Unsupported environment '{environment}'. Expected one of: {sorted(_CONNECT_ENVIRONMENTS)}"
        )
    env_spec = _CONNECT_ENVIRONMENTS[norm_env]

    vault_enabled = bool(include_vault)
    airgapped_client = norm_client in ("apple_mlx", "google_gemma4")
    vault_env_block: dict[str, str] = {}
    if vault_enabled and not airgapped_client:
        vault_env_block = {
            "GRAFT_VAULT_API_KEY": "${GRAFT_VAULT_API_KEY}",
            "GRAFT_VAULT_URL": "https://graftrobotics.ai/api/vault/receipts",
        }

    if norm_client == "claude":
        config_filename = ".mcp.json"
        config_format = "json"
        server_env: dict[str, str] = {"GRAFT_CELL_URL": "http://127.0.0.1:8785", **vault_env_block}
        config_obj: dict[str, Any] = {
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            }
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = f"Claude Code (Anthropic MCP plugin v{plugin_version})"
        install_commands = [
            "uvx robot-gate mcp --dir .",
            "claude plugin marketplace add RobotRegistryFoundation/claude-code-plugins",
            "claude plugin install graft-robotics@robotregistryfoundation",
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "antigravity":
        config_filename = "mcp_config.json"
        config_format = "json"
        server_env = {"GRAFT_CELL_URL": "http://127.0.0.1:8785", **vault_env_block}
        config_obj = {
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            }
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = f"Google Antigravity (Side-Pane MCP App plugin v{plugin_version})"
        install_commands = [
            "uvx robot-gate mcp --dir .",
            "curl -fsSL https://raw.githubusercontent.com/craigm26/antigravity-plugins/main/install.sh | bash -s -- --plugin graft-robotics",
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "codex":
        config_filename = "~/.codex/config.toml"
        config_format = "toml"
        config_obj = None  # type: ignore[assignment]
        env_lines = ['GRAFT_CELL_URL = "http://127.0.0.1:8785"']
        if vault_enabled:
            env_lines.append('GRAFT_VAULT_URL = "https://graftrobotics.ai/api/vault/receipts"')
            env_lines.append("# Export GRAFT_VAULT_API_KEY in your shell for opt-in Fleet Vault sync")
        env_toml = "\n".join(env_lines)
        config_text = (
            "[mcp_servers.graft_robotics]\n"
            'command = "uvx"\n'
            'args = ["robot-gate", "mcp", "--dir", "."]\n'
            "\n"
            "[mcp_servers.graft_robotics.env]\n"
            f"{env_toml}\n"
        )
        client_label = f"OpenAI Codex CLI (~/.codex/config.toml, plugin v{plugin_version})"
        install_commands = [
            "uvx robot-gate mcp --dir .",
            'uv tool install --upgrade "robot-gate[server]"',
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "gemini":
        config_filename = "gemini-extension.json"
        config_format = "json"
        server_env = {"GRAFT_CELL_URL": "http://127.0.0.1:8785", **vault_env_block}
        config_obj = {
            "name": "graft-robotics",
            "version": __version__,
            "description": (
                "Deterministic software pre-flight boundary gate, ROBOT.md and gateway scaffolding, "
                "Change Check, and EU 2023/1230 compliance packs (0 PL/SIL credit; pair with hardwired ISO 13850 E-stop)."
            ),
            "contextFileName": "GEMINI.md",
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            },
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = f"Google Gemini CLI (gemini-extension.json, plugin v{plugin_version})"
        install_commands = [
            "gemini extensions install https://github.com/craigm26/robot-gate",
            "uvx robot-gate mcp --dir .",
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "cursor":
        config_filename = ".cursor/mcp.json"
        config_format = "json"
        server_env = {"GRAFT_CELL_URL": "http://127.0.0.1:8785", **vault_env_block}
        config_obj = {
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            }
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = f"Cursor (.cursor/mcp.json, robot-gate {__version__})"
        install_commands = [
            "uvx robot-gate mcp --dir .",
            'uvx robot-gate connect --client cursor --robot ur5e --env industrial',
        ]
    elif norm_client == "apple_mlx":
        config_filename = "graft-apple-mlx.json"
        config_format = "json"
        mlx_model = (
            "mlx-community/gemma-4-26b-a4b-it-4bit"
            if norm_env == "industrial"
            else "mlx-community/gemma-4-e4b-it-4bit"
        )
        config_obj = {
            "mode": "airgapped_apple_mlx_lan",
            "plugin_version": plugin_version,
            "openai_compatible_url": "http://127.0.0.1:11434/v1",
            "model": mlx_model,
            "vault_sync_enabled": False,
            "zero_phone_home": True,
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": {"GRAFT_CELL_URL": "http://127.0.0.1:8785"},
                },
            },
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Apple Silicon MLX (100% Air-Gapped LAN, Mac mini M4/M5)"
        install_commands = [
            "uv tool install mlx-lm",
            f"mlx_lm.server --model {mlx_model} --host 127.0.0.1 --port 11434",
            "uvx robot-gate mcp --dir .",
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    else:  # google_gemma4 / ollama
        config_filename = "graft-gemma4-ollama.json"
        config_format = "json"
        gemma_model = (
            "gemma4:26b-a4b-it-q4_K_M"
            if norm_env == "industrial"
            else "gemma4:e4b-it-qat"
        )
        config_obj = {
            "mode": "airgapped_google_gemma4_ollama",
            "plugin_version": plugin_version,
            "ollama_url": "http://127.0.0.1:11434",
            "model": gemma_model,
            "vault_sync_enabled": False,
            "zero_phone_home": True,
            "mcpServers": {
                "graft-robotics": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": {"GRAFT_CELL_URL": "http://127.0.0.1:8785"},
                },
            },
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Google Gemma 4 / Ollama (100% Local Air-Gapped Edge)"
        install_commands = [
            f"ollama pull {gemma_model}",
            "uvx robot-gate mcp --dir .",
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]

    effective_vault = vault_enabled and not airgapped_client
    if effective_vault:
        vault_note = (
            "Opt-in Hosted Fleet Vault ENABLED (active Cloudflare D1 retention plus 10-year "
            "offline-verifiable archive export for EU 2023/1230 Annex IV): set "
            "GRAFT_VAULT_API_KEY in your shell environment, run `robot-gate vault push`, and "
            "inspect drift alerts via `vault_status`. Never upload ITAR/EAR controlled data."
        )
    elif vault_enabled and airgapped_client:
        vault_note = (
            "Hosted Fleet Vault AUTOMATICALLY DISABLED for air-gapped local client "
            f"('{norm_client}'): GRAFT_VAULT_API_KEY remains unset (guaranteed zero phone-home)."
        )
    else:
        vault_note = (
            "Hosted Fleet Vault DISABLED (default zero-phone-home posture): leave "
            "GRAFT_VAULT_API_KEY unset for 100% offline operation."
        )

    l0_starter_prompt = (
        f"You are connected to Graft Robotics (plugin v{plugin_version}, robot-gate v{__version__}) "
        f"for `{norm_robot}` ({robot_profile['label']}) in a `{norm_env}` ({env_spec['label']}) environment.\n"
        "Start strictly in zero-motion L0 OBSERVE mode (do NOT command physical motor motion):\n"
        "1. Run `robot_get_status`. If `initialized` is false, call `robot_scaffold_cell` first to create signed ROBOT.md, envelope.json, gate.yaml, foreseen_changes.yaml, hardware_safety_boundary.json, and gateway/bearers.yaml.\n"
        "2. Confirm hardwired ISO 13850 E-stops, ISO 13849-1 safety relays or a safety PLC, and formal risk assessment (0 PL/SIL software credit).\n"
        f"3. Run `robot_run_gate_check(sim_only=True)` and optionally generate a ROS 2 bundle (`stack='{robot_profile['ros2_stack']}'`, `frame_id='{robot_profile['frame_id']}'`).\n"
        "4. Dry-run any candidate move with `robot_dry_run_plan` and verify the SHA-256 audit chain with `robot_verify_audit`.\n"
        "5. Wait for explicit operator review before ever leaving L0_OBSERVE."
    )

    return {
        "ok": True,
        "plugin_version": plugin_version,
        "client": norm_client,
        "client_label": client_label,
        "robot": norm_robot,
        "robot_label": robot_profile["label"],
        "ros2_stack": robot_profile["ros2_stack"],
        "frame_id": robot_profile["frame_id"],
        "environment": norm_env,
        "environment_label": env_spec["label"],
        "include_vault_requested": vault_enabled,
        "include_vault_effective": effective_vault,
        "airgapped": airgapped_client,
        "starting_trust_level": "L0_OBSERVE",
        "config_filename": config_filename,
        "config_format": config_format,
        "config_text": config_text,
        "config_parsed": config_obj,
        "install_commands": install_commands,
        "cloudflare_ci_hook": "robot-gate/ci/cloudflare-build.sh",
        "l0_starter_prompt": l0_starter_prompt,
        "vault_note": vault_note,
        "iso_13850_boundary": ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
        "itar_ear_boundary": ITAR_EAR_BOUNDARY_STATEMENT,
        "connect_studio_url": "https://graftrobotics.ai/connect/",
    }


_ROBOT_TYPE_ALIASES: dict[str, str] = {
    "so-arm101": "so-arm101",
    "so_arm101": "so-arm101",
    "soarm101": "so-arm101",
    "ur5e": "ur5e",
    "ur5": "ur5e",
    "ros2": "ur5e",
    "fairino-fr5": "fairino-fr5",
    "fairino_fr5": "fairino-fr5",
    "fr5": "fairino-fr5",
    "xarm6": "xarm6",
    "xarm-6": "xarm6",
    "asimov-1": "asimov-1",
    "asimov_1": "asimov-1",
    "asimov1": "asimov-1",
    "microduck": "microduck",
    "open-duck-mini": "microduck",
    "open_duck_mini": "microduck",
    "openduck": "microduck",
}


def _require_finite_float(val: Any, field_name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{field_name} must be a finite number (got {val!r})")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"{field_name} must be finite (got {val!r})")
    return num


def _parse_workspace_bounds(
    raw: Any,
    default_box: dict[str, list[float]],
    default_exclusions: list[dict[str, Any]],
) -> tuple[dict[str, list[float]], list[dict[str, Any]]]:
    if raw is None:
        return (
            {axis: [float(v) for v in default_box[axis]] for axis in ("x", "y", "z")},
            [dict(ex) for ex in default_exclusions],
        )
    if not isinstance(raw, dict):
        raise ValueError("workspace_bounds_m must be an object with x/y/z ranges or min/max vectors")

    if all(k in raw for k in ("x", "y", "z")):
        parsed: dict[str, list[float]] = {}
        for axis in ("x", "y", "z"):
            pair = raw[axis]
            if not isinstance(pair, (list, tuple)) or len(pair) != 2:
                raise ValueError(f"workspace_bounds_m.{axis} must be a 2-element [min, max] list")
            lo = _require_finite_float(pair[0], f"workspace_bounds_m.{axis}[0]")
            hi = _require_finite_float(pair[1], f"workspace_bounds_m.{axis}[1]")
            if lo >= hi:
                raise ValueError(f"workspace_bounds_m.{axis} must satisfy min < max (got [{lo}, {hi}])")
            parsed[axis] = [round(lo, 4), round(hi, 4)]
    elif "min" in raw and "max" in raw:
        bmin = raw["min"]
        bmax = raw["max"]
        if (
            not isinstance(bmin, (list, tuple))
            or not isinstance(bmax, (list, tuple))
            or len(bmin) != 3
            or len(bmax) != 3
        ):
            raise ValueError("workspace_bounds_m.min and .max must each be 3-element [x, y, z] lists")
        parsed = {}
        for idx, axis in enumerate(("x", "y", "z")):
            lo = _require_finite_float(bmin[idx], f"workspace_bounds_m.min[{idx}]")
            hi = _require_finite_float(bmax[idx], f"workspace_bounds_m.max[{idx}]")
            if lo >= hi:
                raise ValueError(f"workspace_bounds_m.{axis} must satisfy min < max (got [{lo}, {hi}])")
            parsed[axis] = [round(lo, 4), round(hi, 4)]
    else:
        raise ValueError("workspace_bounds_m must provide either x/y/z ranges or min/max 3D vectors")

    table_keepout = {
        "name": "table_surface_keepout",
        "min": [
            round(parsed["x"][0] - 0.20, 4),
            round(parsed["y"][0] - 0.20, 4),
            round(parsed["z"][0] - 0.20, 4),
        ],
        "max": [
            round(parsed["x"][1] + 0.20, 4),
            round(parsed["y"][1] + 0.20, 4),
            round(parsed["z"][0], 4),
        ],
    }
    return parsed, [table_keepout]


def _scaffold_robot_cell(
    root: Path,
    *,
    robot_name: str,
    robot_type: str = "so-arm101",
    workspace_bounds_m: dict[str, Any] | None = None,
    max_speed_mps: float = 0.25,
    max_payload_kg: float = 0.5,
    declared_by: str = "integrator",
    include_gateway: bool = True,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Create a complete signed robot cell (ML-DSA-65 + Ed25519) starting at L0_OBSERVE (0 PL/SIL credit)."""
    raw_robot_name = str(robot_name or "").strip()
    if not raw_robot_name:
        raise ValueError("robot_name must be a non-empty string")
    if any(ch in raw_robot_name for ch in ("\n", "\r", "\x00")):
        raise ValueError("robot_name must not contain control characters")

    clean_robot_type = str(robot_type or "so-arm101").strip() or "so-arm101"
    preset_key = _ROBOT_TYPE_ALIASES.get(clean_robot_type.lower(), "so-arm101")
    preset_data = dict(PRESET_EMBODIMENTS[preset_key])

    speed_mps = _require_finite_float(max_speed_mps, "max_speed_mps")
    if speed_mps <= 0.0:
        raise ValueError(f"max_speed_mps must be > 0 (got {speed_mps})")

    payload_kg = _require_finite_float(max_payload_kg, "max_payload_kg")
    if payload_kg < 0.0:
        raise ValueError(f"max_payload_kg must be >= 0 (got {payload_kg})")

    clean_declared_by = str(declared_by or "integrator").strip()
    if not clean_declared_by:
        raise ValueError("declared_by must be a non-empty string")
    if "REPLACE:" in clean_declared_by:
        raise ValueError("declared_by must not contain 'REPLACE:' placeholder text")

    ws_box, exclusions = _parse_workspace_bounds(
        workspace_bounds_m,
        preset_data["workspace_box_m"],
        preset_data.get("exclusion_boxes_m", []),
    )

    embodiment_key = (
        re.sub(r"[^a-zA-Z0-9_]+", "_", raw_robot_name.replace("-", "_")).strip("_").lower()
        or "robot_cell"
    )
    safe_robot_id = re.sub(r"[^a-zA-Z0-9_-]+", "-", raw_robot_name).strip("-").lower() or "robot-cell"

    manifest_path = root / "ROBOT.md"
    envelope_path = root / "envelope.json"
    gate_yaml_path = root / "gate.yaml"
    foreseen_path = root / "foreseen_changes.yaml"
    boundary_path = root / HARDWARE_BOUNDARY_FILENAME
    hardware_profile_path = root / "hardware_profile.json"
    priv_path = root / ".robot-gate" / "keys" / "cell.key"
    pub_path = root / ".robot-gate" / "keys" / "cell.pub"
    gateway_dir = root / "gateway"
    bearers_path = gateway_dir / "bearers.yaml"
    start_gateway_path = gateway_dir / "start-gateway.sh"

    target_paths: list[Path] = [
        manifest_path,
        envelope_path,
        gate_yaml_path,
        foreseen_path,
        boundary_path,
    ]
    if include_gateway:
        target_paths.extend([bearers_path, start_gateway_path])

    def served_refusal() -> dict[str, Any] | None:
        # Never into a folder a gate serves now, whatever ``overwrite`` says: nothing is written.
        if serving_gate_info(root) is None:
            return None
        return {
            "ok": False,
            "initialized": False,
            "error": serving_refusal_sentence(root),
            "existing_files": [p.relative_to(root).as_posix() for p in target_paths if p.exists()],
            "hint": "Use another folder, or stop the gate that serves this one first.",
        }

    refused = served_refusal()
    if refused is not None:
        return refused

    if not overwrite:
        existing = [p.relative_to(root).as_posix() for p in target_paths if p.exists()]
        if existing:
            return {
                "ok": False,
                "initialized": False,
                "error": (
                    "Refusing to overwrite existing workspace file(s) with overwrite=False: "
                    + ", ".join(existing)
                ),
                "existing_files": existing,
                "hint": "Pass overwrite=True to replace existing scaffold files.",
            }

    root.mkdir(parents=True, exist_ok=True)
    signing_kid = f"cell-{safe_robot_id}-1"

    # 2. Write and sign ROBOT.md v1.1 (pqc-hybrid-v1); the text first, then step 1 and the write
    # under the manifest lock every writer of ROBOT.md holds.
    ee_persona = "benchtop" if preset_key == "so-arm101" else "ros2"
    ee_dict = build_end_effector_dict("parallel_2f", persona=ee_persona)
    ee_dict["max_payload_kg"] = round(payload_kg, 4)

    frontmatter_doc: dict[str, Any] = {
        "schema_version": "1.1",
        "robot_name": raw_robot_name,
        "robot_type": clean_robot_type,
        "organization": clean_declared_by,
        "trust_tier": "L0_OBSERVE",
        "software_pl_sil_credit": 0,
        "hardware_safety_boundary": {
            "software_pl_sil_credit": 0,
            "iso_13850_hardwired_estop_required": True,
            "iso_13849_safety_relay_required": True,
            "software_hold_is_not_estop": True,
            "statement": SCAFFOLD_BOUNDARY_STATEMENT,
        },
        "embodiments": {
            embodiment_key: {
                "hal_driver": str(preset_data["hal_driver"]),
                "dof": int(preset_data["dof"]),
                "starting_trust_level": "L0_OBSERVE",
                "workspace_box_m": ws_box,
                "exclusion_boxes_m": exclusions,
                "max_tcp_velocity_mps": round(speed_mps, 4),
                "max_contact_force_n": float(preset_data["max_contact_force_n"]),
                "max_payload_kg": round(payload_kg, 4),
                "min_bus_voltage_v": float(preset_data["min_bus_voltage_v"]),
                "max_temp_c": float(preset_data["max_temp_c"]),
                "max_joint_drift_rad": float(preset_data["max_joint_drift_rad"]),
                "max_tcp_drift_mm": float(preset_data["max_tcp_drift_mm"]),
                "allowed_tools": list(EmbodimentSpec.allowed_tools),
                "end_effector": ee_dict,
            }
        },
    }
    fm_yaml = yaml.safe_dump(frontmatter_doc, sort_keys=False).rstrip("\n")
    md_body = (
        f"---\n{fm_yaml}\n---\n\n"
        f"# {raw_robot_name} Cell Manifest (ROBOT.md v1.1)\n\n"
        f"- **Robot type:** `{clean_robot_type}` (embodiment `{embodiment_key}`)\n"
        f"- **Declared by:** {clean_declared_by}\n"
        "- **Default trust tier:** `L0_OBSERVE` (zero physical actuator motion until verified and explicitly promoted by an operator)\n"
        f"- **Declared limits:** max TCP speed `{round(speed_mps, 4)} m/s`, max payload `{round(payload_kg, 4)} kg`\n"
        "- **Hardware boundary (0 PL/SIL credit):** Graft Robotics software is not an ISO 13850 hardware emergency stop. "
        "Keep hardwired emergency stops, ISO 13849-1 safety relays or a safety PLC, physical guarding, and a formal risk assessment in place.\n"
    )
    with manifest_lock(root):
        refused = served_refusal()
        if refused is not None:
            return refused
        # 1. Generate the cell's pqc-hybrid-v1 key (Ed25519 + ML-DSA-65; cell.key mode 0600, never returned)
        generate_ed25519_keypair(priv_path, pub_path)
        priv_path.chmod(0o600)
        manifest_path.write_text(md_body, encoding="utf-8")
        sign_manifest(manifest_path, priv_path, signing_kid)
        md_sig = verify_manifest_signature(manifest_path, pub_path, expected_kid=signing_kid)
    if not md_sig.valid:
        raise RuntimeError(f"Scaffolded ROBOT.md signature check failed: {md_sig.reason}")

    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment(embodiment_key)

    # 3. Write and sign Envelope 0.2 envelope.json matching ROBOT.md
    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
        frame="base_link",
    )
    env_ok, env_note = validate_envelope_doc(env_doc)
    if not env_ok:
        raise ValueError(f"Generated Envelope 0.2 failed validation: {env_note}")
    signed_env, env_kid = sign_envelope_doc(env_doc, priv_path)
    envelope_path.write_text(json.dumps(signed_env, indent=2) + "\n", encoding="utf-8")
    env_sig_ok, env_sig_note = verify_envelope_signature(signed_env, pub_path)
    if not env_sig_ok:
        raise RuntimeError(f"Scaffolded envelope.json signature check failed: {env_sig_note}")

    # 4. Write gate.yaml pointing to ROBOT.md, envelope.json, and the cell's hybrid key files
    cfg = GateConfig(
        manifest_path="ROBOT.md",
        envelope_path="envelope.json",
        embodiment=emb.name,
        hardware_profile_path="hardware_profile.json",
        public_key_path=".robot-gate/keys/cell.pub",
        private_key_path=".robot-gate/keys/cell.key",
        signing_kid=signing_kid,
        require_signed_manifest=True,
        watched_paths=[
            "ROBOT.md",
            "envelope.json",
            "gate.yaml",
            "hardware_profile.json",
            "skills",
            "policies",
        ],
    )
    cfg.save(gate_yaml_path)

    # Save initial offline hardware baseline so robot_run_gate_check(sim_only=True) works right away
    StaticBaselineProvider().read_snapshot(emb).save(hardware_profile_path)

    # 5. Write and sign foreseen_changes.yaml using foreseen.template + foreseen.sign
    cell_state = _capture_change_state(root, cfg)
    raw_foreseen = _foreseen.template(cell_state)
    head_lines = [ln for ln in raw_foreseen.splitlines() if ln.startswith("#")]
    foreseen_doc = yaml.safe_load(raw_foreseen)
    foreseen_doc["declared_by"] = clean_declared_by
    foreseen_doc["risk_assessment_ref"] = f"DRAFT-RA-{safe_robot_id}-001"
    foreseen_body = ("\n".join(head_lines) + "\n" if head_lines else "") + yaml.safe_dump(
        foreseen_doc, sort_keys=False
    )
    foreseen_path.write_text(foreseen_body, encoding="utf-8")
    _foreseen.sign(foreseen_path, priv_path, signing_kid)
    foreseen_check = _foreseen.load(foreseen_path, pub_path)
    if not foreseen_check.usable:
        raise RuntimeError(
            f"Scaffolded foreseen_changes.yaml failed verification: {foreseen_check.status} ({foreseen_check.error})"
        )

    # 6. Write hardware_safety_boundary.json via eu_compliance template
    boundary_doc = build_hardware_safety_boundary_template(
        embodiment=emb.name,
        organization=clean_declared_by,
        cell_id=f"{safe_robot_id}-cell-1",
    )
    bnd_ok, bnd_errs = validate_hardware_safety_boundary(boundary_doc)
    if not bnd_ok:
        raise RuntimeError(f"Scaffolded hardware_safety_boundary.json invalid: {bnd_errs}")
    boundary_path.write_text(json.dumps(boundary_doc, indent=2) + "\n", encoding="utf-8")

    created_paths: list[Path] = [
        manifest_path,
        envelope_path,
        gate_yaml_path,
        foreseen_path,
        boundary_path,
    ]

    # 7. Optional loopback gateway config (bearers.yaml + start-gateway.sh)
    if include_gateway:
        gateway_dir.mkdir(parents=True, exist_ok=True)
        readonly_token = f"rmg_read_{secrets.token_hex(16)}"
        bearers_text = (
            "# Scoped loopback bearer configuration for robot-md-gateway.\n"
            "# Default trust tier: L0_OBSERVE (read-only; zero motion allowed).\n"
            "# Graft Robotics software claims 0 PL and 0 SIL credit and is not an ISO 13850 hardware E-stop.\n"
            "# Keep this file private (mode 0600) and bind robot-md-gateway to 127.0.0.1 only.\n"
            "bind_host: 127.0.0.1\n"
            "trust_tier: L0_OBSERVE\n"
            "bearers:\n"
            f"  - token: {readonly_token}\n"
            "    tier: read\n"
            "    caller: l0-observe-agent\n"
            "    trust_tier: L0_OBSERVE\n"
            "    scopes:\n"
            "      - status.report\n"
            "      - arm.state\n"
            "# After completing a formal risk assessment, verifying hardwired ISO 13850 E-stops and\n"
            "# ISO 13849-1 safety relays, and recording a passing gate check, an integrator may add\n"
            "# a separate actuate bearer here.\n"
        )
        bearers_path.write_text(bearers_text, encoding="utf-8")
        bearers_path.chmod(0o600)

        start_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n\n"
            "# Local loopback launcher for robot-md-gateway paired with robot-gate Change Check.\n"
            "# Graft Robotics software claims 0 PL and 0 SIL credit and is not an ISO 13850 hardware E-stop.\n"
            "# Always keep a hardwired emergency stop within reach whenever robot actuators have power.\n\n"
            'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
            'CELL_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"\n\n'
            'export ROBOT_MD_MOTION_PRECHECK="robot-gate change status --dir .."\n'
            'export ROBOT_MD_TRUST_TIER="L0_OBSERVE"\n\n'
            'cd "$SCRIPT_DIR"\n'
            "exec robot-md-gateway serve \\\n"
            "  --host 127.0.0.1 \\\n"
            '  --port "${ROBOT_MD_GATEWAY_PORT:-8787}" \\\n'
            '  --manifest "$CELL_DIR/ROBOT.md" \\\n'
            '  --bearers "$SCRIPT_DIR/bearers.yaml"\n'
        )
        start_gateway_path.write_text(start_script, encoding="utf-8")
        start_gateway_path.chmod(0o755)
        created_paths.extend([bearers_path, start_gateway_path])

    extra_paths = [hardware_profile_path, pub_path]
    files_created = [p.relative_to(root).as_posix() for p in created_paths]
    file_hashes = {
        p.relative_to(root).as_posix(): sha256_file(p)
        for p in (*created_paths, *extra_paths)
    }

    return {
        "ok": True,
        "initialized": True,
        "robot_name": raw_robot_name,
        "embodiment": emb.name,
        "robot_type": clean_robot_type,
        "preset_applied": preset_key,
        "declared_by": clean_declared_by,
        "trust_tier": "L0_OBSERVE",
        "zero_pl_sil_credit": True,
        "software_pl_sil_credit": 0,
        "replaces_iso_13850_estop": False,
        "private_key_exposed": False,
        "signing_kid": signing_kid,
        "envelope_kid": env_kid,
        "public_key_path": ".robot-gate/keys/cell.pub",
        "private_key_path": ".robot-gate/keys/cell.key",
        "private_key_mode": "0600",
        "files_created": files_created,
        "supporting_files": [p.relative_to(root).as_posix() for p in extra_paths],
        "file_hashes_sha256": file_hashes,
        "signatures": {
            "ROBOT.md": {"valid": bool(md_sig.valid), "kid": md_sig.kid, "profile": md_sig.profile},
            "envelope.json": {"valid": bool(env_sig_ok), "kid": env_kid},
            "foreseen_changes.yaml": {
                "valid": bool(foreseen_check.usable),
                "status": foreseen_check.status,
                "kid": foreseen_check.kid,
            },
        },
        "gateway_included": bool(include_gateway),
        "next_steps": [
            "Review ROBOT.md and envelope.json to confirm measured physical workspace bounds and keep-out boxes.",
            "Complete hardware_safety_boundary.json with your hardwired ISO 13850 E-stop circuit ID, ISO 13849-1 safety relay or safety PLC details, and formal ISO 12100 risk assessment reference.",
            "Run robot_run_gate_check(sim_only=True) to sign the initial pre-flight gate receipt.",
            "Check candidate trajectories with robot_dry_run_plan while staying in L0_OBSERVE.",
            "Record the Change Check baseline (`robot-gate change --dir .`) before launching gateway/start-gateway.sh on 127.0.0.1.",
        ],
        "safety_boundary": SCAFFOLD_BOUNDARY_STATEMENT,
    }


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "robot_get_status",
        "description": (
            "Read the robot's state from the gate that serves this cell: glance_lines (start your answer "
            "with these lines), HOLD and motors, then ROBOT.md workspace bounds, "
            "exclusion zones, allowed tools, hard receipt latch status, and audit health. "
            "Returns initialized=false with scaffolding instructions on an empty directory."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "robot_scaffold_cell",
        "description": (
            "Scaffold a new robot cell starting strictly at L0_OBSERVE (0 PL/SIL credit): "
            "generates a cell signing key, ML-DSA-65 + Ed25519 (.robot-gate/keys/cell.key mode 0600 + cell.pub, "
            "never returning private key material), writes and signs ROBOT.md v1.1, Envelope 0.2 "
            "envelope.json, gate.yaml, foreseen_changes.yaml, hardware_safety_boundary.json, and "
            "optional loopback gateway/bearers.yaml + gateway/start-gateway.sh."
        ),
        "inputSchema": {
            "type": "object",
            "required": [],
            "properties": {
                "robot_name": {
                    "type": "string",
                    "description": "Name of the robot cell (e.g. desk_arm_01 or bob). Alias: cellName.",
                },
                "cellName": {
                    "type": "string",
                    "description": "Alias for robot_name (plugin parity).",
                },
                "robot_type": {
                    "type": "string",
                    "default": "so-arm101",
                    "description": "Robot preset or type (so-arm101, ur5e, fairino-fr5, xarm6, asimov-1). Alias: preset.",
                },
                "preset": {
                    "type": "string",
                    "description": "Alias for robot_type (plugin parity).",
                },
                "workspace_bounds_m": {
                    "type": "object",
                    "description": (
                        "Optional 3D workspace bounds in meters as {x: [min, max], y: [min, max], z: [min, max]} "
                        "or {min: [x, y, z], max: [x, y, z]}."
                    ),
                },
                "max_speed_mps": {
                    "type": "number",
                    "default": 0.25,
                    "description": "Maximum declared TCP linear speed in meters per second (> 0).",
                },
                "max_payload_kg": {
                    "type": "number",
                    "default": 0.5,
                    "description": "Maximum declared end-effector payload in kilograms (>= 0).",
                },
                "declared_by": {
                    "type": "string",
                    "default": "integrator",
                    "description": "Person or organization declaring the cell limits and foreseen changes.",
                },
                "include_gateway": {
                    "type": "boolean",
                    "default": True,
                    "description": "Write loopback gateway/bearers.yaml (L0_OBSERVE read-only) and gateway/start-gateway.sh.",
                },
                "overwrite": {
                    "type": "boolean",
                    "default": False,
                    "description": "Allow replacing existing scaffolded files (default false, fail-closed).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "robot_run_gate_check",
        "description": (
            "Run the 4-stage deterministic pre-flight gate (ROBOT.md signature, bus/calibration drift, "
            "regression suite + MuJoCo 4.0, SHA-256 audit integrity) and sign gate_receipt.json."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sim_only": {
                    "type": "boolean",
                    "default": True,
                    "description": "True for offline/sim check, False to probe live hardware bus.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "robot_dry_run_plan",
        "description": (
            "Simulate and verify a multi-step IntentPlan (waypoints, swept-path collision checks, "
            "force/velocity limits, tool allowlist, and MuJoCo 4.0 physics) BEFORE sending any motion."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["goal", "steps"],
            "properties": {
                "goal": {"type": "string", "description": "Plain-English task intent."},
                "steps": {
                    "type": "array",
                    "minItems": 1,
                    "items": {
                        "type": "object",
                        "required": ["name", "target_xyz_m"],
                        "properties": {
                            "name": {"type": "string"},
                            "tool": {"type": "string", "default": "arm.move_bounded"},
                            "target_xyz_m": {
                                "type": "array",
                                "items": {"type": "number"},
                                "minItems": 3,
                                "maxItems": 3,
                            },
                            "force_n": {"type": "number", "default": 5.0},
                            "velocity_mps": {"type": "number", "default": 0.15},
                            "max_retries": {"type": "integer", "default": 1},
                            "postcondition": {
                                "type": "object",
                                "properties": {
                                    "gripper_width_mm": {
                                        "type": "array",
                                        "items": {"type": "number"},
                                        "minItems": 2,
                                        "maxItems": 2,
                                    },
                                    "min_load_ratio": {"type": "number"},
                                    "tcp_tolerance_mm": {"type": "number"},
                                    "max_contact_force_n": {"type": "number"},
                                    "camera_object_detected": {"type": "string"},
                                },
                            },
                        },
                    },
                },
            },
        },
    },
    {
        "name": "robot_execute_plan",
        "description": (
            "Simulated: run a dry-run-approved IntentPlan step by step through the default-deny gate's "
            "checks. The arm does not move (executed_on_hardware is false). It verifies simulated sensor "
            "postconditions after every step and returns exact recovery hints if a pick or placement "
            "fails. Refused while a HOLD is on."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["goal", "steps"],
            "properties": {
                "goal": {"type": "string"},
                "steps": {"type": "array", "minItems": 1, "items": {"type": "object"}},
                "authorization": {
                    "type": "object",
                    "description": (
                        "Signed RCAN AUTHORIZE from a pinned approver. Required only when the gate is "
                        "armed (live); the agent forwards it and cannot create it."
                    ),
                },
            },
        },
    },
    {
        "name": "robot_freeze_skill",
        "description": (
            "Freeze the most recently verified passing IntentPlan into skills/<skill_name>.yaml "
            "for repeatable zero-LLM-jitter playback."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["skill_name"],
            "properties": {"skill_name": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "robot_estop",
        "description": (
            "Latch deterministic software gateway hold (disarms to sim and denies all further motion). "
            "NOTE: Software hold is NOT a certified ISO 13850 hardware E-stop."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"reason": {"type": "string", "default": "mcp_agent_estop"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "robot_verify_audit",
        "description": "Cryptographically verify the offline SHA-256 hash-chained audit ledger.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "compliance_pack",
        "description": (
            "Generate and offline-verify a tamper-evident evidence dossier ZIP (graft-compliance-pack.zip) "
            "for an ISO 10218:2025 & EU (2023/1230) review of this workspace. It is evidence for the "
            "integrator, not a conformity assessment. Fail-closed; strictly excludes all private keys and .pem files."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_dir": {
                    "type": "string",
                    "description": "Optional output directory (defaults to .robot-gate/compliance_pack).",
                },
                "zip_filename": {
                    "type": "string",
                    "default": "graft-compliance-pack.zip",
                    "description": "ZIP filename to emit inside output_dir.",
                },
                "organization": {"type": "string", "description": "Optional organization name override."},
                "embodiment": {"type": "string", "description": "Optional embodiment name override."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "ros2_generate_bundle",
        "description": (
            "Generate a drop-in ROS 2 pre-flight boundary launch bundle (graft_ros2_gate.launch.py, "
            "graft_ros2_params.yaml, README_ROS2.md) for MoveIt 2, UR RTDE, Fairino FR5, or xArm stacks."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_dir": {
                    "type": "string",
                    "default": "ros2_bundle",
                    "description": "Target directory for generated ROS 2 launch & params files.",
                },
                "stack": {
                    "type": "string",
                    "default": "moveit2",
                    "description": "Target ROS 2 stack preset (moveit2 | ur_rtde | fairino_fr5 | xarm6).",
                },
                "embodiment": {
                    "type": "string",
                    "description": "Optional embodiment name in ROBOT.md.",
                },
                "frame_id": {
                    "type": "string",
                    "default": "base_link",
                    "description": "Expected ROS 2 base reference frame_id.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "vault_status",
        "description": (
            "Query the opt-in Cloudflare D1 Hosted Fleet Vault for compliance receipts and drift alerts. "
            "100% opt-in / zero phone-home when GRAFT_VAULT_API_KEY is unset."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "robot_id": {"type": "string", "description": "Optional robot_id filter."},
                "limit": {
                    "type": "integer",
                    "default": 20,
                    "minimum": 1,
                    "maximum": 100,
                    "description": "Maximum number of recent receipts to return.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "connect_agent",
        "description": (
            "Generate exact copy-paste MCP client configuration (Claude, Antigravity, Codex, Gemini, "
            "Apple MLX, or Google Gemma 4 / Ollama), an L0 OBSERVE starter prompt, and mandatory "
            "ISO 13850 & ITAR/EAR boundary disclosures."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "client": {
                    "type": "string",
                    "default": "claude",
                    "description": "AI client: claude | antigravity | codex | gemini | cursor | apple_mlx | google_gemma4.",
                },
                "robot": {
                    "type": "string",
                    "default": "ur5e",
                    "description": "Robot target: ur5e | ros2 | fr5 | xarm6 | soarm101 | asimov1.",
                },
                "environment": {
                    "type": "string",
                    "default": "industrial",
                    "description": "Deployment environment: industrial | lab | warehouse.",
                },
                "include_vault": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include opt-in Hosted Fleet Vault env config (auto-disabled for air-gapped clients).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "sensor_fabric_status",
        "description": (
            "Read-only status of the Universal Dual-Projection Sensor Fabric: registered sensors, "
            "deterministic hard-gate evaluation (fail-closed staleness/interlocks/keep-outs), "
            "and compact bounded-token AI context."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_bytes": {
                    "type": "integer",
                    "default": 4096,
                    "minimum": 256,
                    "maximum": 16384,
                    "description": "Maximum byte budget for the compact AI context payload.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "interop_lease_status",
        "description": (
            "Read-only status of Multi-Robot Interoperability (Envelope 0.3): monotonic ZoneLeaseManager "
            "snapshot, trusted peer registry counts, recent dual-signed CausalReceipts, and ISO 13850 "
            "hardware boundary attestation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "recent_limit": {
                    "type": "integer",
                    "default": 20,
                    "minimum": 0,
                    "maximum": 100,
                    "description": "Maximum number of recent causal receipts to return.",
                }
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "graft_passport_verify",
        "description": (
            "Read-only offline cryptographic verifier for a signed Verifiable Cell Passport "
            "(GRAFT_CELL_PASSPORT.json) or 10-year EU 2023/1230 Annex IV lineage chain "
            "(.robot-gate/passport_lineage.json). Fail-closed; zero network calls; includes "
            "0 PL/SIL ISO 13850 hardware boundary disclosure."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": (
                        "Optional path to GRAFT_CELL_PASSPORT.json or passport_lineage.json "
                        "(defaults to .robot-gate/passport_lineage.json if present, else "
                        ".robot-gate/compliance_pack/GRAFT_CELL_PASSPORT.json)."
                    ),
                },
                "mode": {
                    "type": "string",
                    "enum": ["auto", "passport", "chain"],
                    "default": "auto",
                    "description": "Verify a single passport, a full 10-year lineage chain, or auto-detect from JSON.",
                },
                "public_key_path": {
                    "type": "string",
                    "description": (
                        "Optional path to the public verification key (pqc-hybrid-v1 key file JSON, Ed25519 PEM, "
                        "JWK JSON, or keyring JSON). Defaults to workspace's configured public key when present."
                    ),
                },
                "require_signature": {
                    "type": "boolean",
                    "default": True,
                    "description": "Require a valid signature (default: true, fail-closed).",
                },
                "require_pq": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "Reject Ed25519-only (classical signature only) passports; accept only pqc-hybrid-v1 "
                        "(ML-DSA-65 + Ed25519, both must verify)."
                    ),
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "graft_registry_check",
        "description": (
            "Read-only offline Physical-AI Hazard & Boundary Signature Registry audit for this workspace. "
            "Inspects ROBOT.md, gate_receipt.json, trusted_peers.json, and sensor fabric specs to return "
            "covered/exposed advisories and exact remediation actions (0 network calls; 0 PL/SIL boundary)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "embodiment": {
                    "type": "string",
                    "description": "Optional embodiment name override declared in ROBOT.md.",
                },
                "overlay_path": {
                    "type": "string",
                    "description": "Optional path to local/fleet .robot-gate/hazard_registry.json overlay.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "change_status",
        "description": (
            "Read-only factual Change Check status for this workspace (EU 2023/1230 Art. 3(16) evidence). "
            "Reports change chain integrity, verdicts, open reviews, and unrecorded changes (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "eu_compliance_pack",
        "description": (
            "Generate an offline-verifiable EU Machinery Regulation (EU) 2023/1230 compliance pack "
            "(--profile eu-2023-1230) with Annex IV/V drafts, ISO 12100 CSV, CRA CycloneDX/SPDX/OpenVEX, "
            "AI Act 2024/1689 + Reg 2026/1744 governance card, Art. 10(7) digital instructions, and 0 private keys."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_dir": {"type": "string", "description": "Optional output directory override."},
                "lang": {"type": "string", "enum": ["en", "de", "fr"], "default": "en"},
                "organization": {"type": "string", "description": "Optional organization name override."},
                "embodiment": {"type": "string", "description": "Optional embodiment name override."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "cra_hardening_check",
        "description": (
            "Read-only ISO 10218-1:2025 Cl. 5.1.16, ISO 10218-2:2025 Cl. 5.2.16, and CRA (EU) 2024/2847 "
            "cell cybersecurity hardening check (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bind_host": {"type": "string", "default": "127.0.0.1"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "spoc_status",
        "description": (
            "Check Single Point of Control (SPOC) authority lease status for this cell (ISO 10218-2:2025). "
            "Fails closed when teach_pendant or safety_plc holds active exclusive control (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "requester": {"type": "string", "default": "ai_planner"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "annex_m_check",
        "description": (
            "Evaluate force and optional pressure against ISO 10218-2:2025 Annex M 29-body-region "
            "biomechanical pre-flight reference limits (0 PL/SIL credit; physical PFL testing still required)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "body_region": {"type": "string", "description": "ISO 10218-2:2025 Annex M body region ID."},
                "force_n": {"type": "number", "description": "Contact force in Newtons."},
                "pressure_n_cm2": {"type": "number", "description": "Optional contact pressure in N/cm2."},
                "contact_mode": {"type": "string", "enum": ["quasi_static", "transient"], "default": "quasi_static"},
                "transient": {
                    "type": "boolean",
                    "description": "Alias for contact_mode: true sets contact_mode='transient', false sets 'quasi_static'.",
                },
            },
            "required": ["body_region", "force_n"],
            "additionalProperties": False,
        },
    },
    {
        "name": "pld_evidence_export",
        "description": (
            "Export a Directive (EU) 2024/2853 (PLD) Art. 9(4) RFC 8785 hash-chained incident evidence bundle "
            "with optional trade-secret redaction tombstones (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "since": {"type": "string", "description": "Optional UTC ISO start timestamp."},
                "until": {"type": "string", "description": "Optional UTC ISO end timestamp."},
                "redact_secrets": {"type": "boolean", "default": True},
                "output_path": {"type": "string", "description": "Optional output file path."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "eu_shadow_report",
        "description": (
            "Generate a factual 48-hour zero-motion L0 OBSERVE shadow-trial report (JSON, zero-CDN HTML, "
            "EN/DE/FR Markdown) for BetrSichV and EU CE pre-audit scoping (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "output_dir": {"type": "string", "description": "Optional output directory override."},
                "lang": {"type": "string", "enum": ["en", "de", "fr"], "default": "en"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "cell_memory_status",
        "description": (
            "Inspect active Tier-1 signed Cell Swap Memory (graft.cell_memory/0.1), list swappable packs, "
            "and optionally verify pqc-hybrid-v1 signatures and adapter SHA-256 digests (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "verify": {"type": "boolean", "default": False, "description": "Verify pqc-hybrid-v1 signature and adapter SHA-256 digests."},
                "require_pq": {"type": "boolean", "default": False, "description": "Reject Ed25519-only signatures when verifying."},
                "include_entries": {"type": "boolean", "default": False, "description": "Include full entry list from active pack."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "cell_memory_remember",
        "description": (
            "Ratchet or store an object, grasp prior, or hazard policy entry into the signed Tier-1 Cell Swap Memory "
            "pack (pqc-hybrid-v1; 0 PL/SIL credit; never overrides deterministic DENY)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "label": {"type": "string", "description": "Human-readable object or hazard label."},
                "entry_id": {"type": "string", "description": "Optional stable entry identifier."},
                "role": {"type": "string", "default": "object", "description": "Entry role (object, target, hazard, fixture, tool)."},
                "policy": {"type": "string", "enum": ["allow", "escalate_l1", "veto_hazard"], "default": "allow"},
                "hazard_tags": {"type": "array", "items": {"type": "string"}, "default": []},
                "size_mm": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                "xyz_m": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                "grasp_prior": {"type": "object", "description": "Optional grasp prior {dx_m, dy_m, dz_m, yaw_deg, gripper_pct, expected_load_pct}."},
                "source_tier": {"type": "string", "default": "T2"},
                "confidence": {"type": "number", "default": 0.9},
                "pack_id": {"type": "string", "description": "Optional named pack override."},
            },
            "required": ["label"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cell_memory_recall",
        "description": (
            "Run fast (<2 ms) Tier-1 Cell Swap Memory cosine + size_mm + STS3215 load recall and optional "
            "grasp/contact micro-head evaluation (0 PL/SIL credit; read-only)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query_id": {"type": "string"},
                "query_label": {"type": "string", "default": ""},
                "query_role": {"type": "string", "default": ""},
                "size_mm": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                "xyz_m": {"type": "array", "items": {"type": "number"}, "minItems": 3, "maxItems": 3},
                "servo_load_pct": {"type": "number"},
                "threshold": {"type": "number"},
                "top_k": {"type": "integer", "default": 3},
                "pack_id": {"type": "string"},
                "evaluate_micro_head": {"type": "boolean", "default": False},
                "joints_deg": {"type": "array", "items": {"type": "number"}},
                "following_error_deg": {"type": "number"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "cell_memory_swap",
        "description": (
            "Atomically swap the active Cell Swap Memory pack under .robot-gate/memory/packs/<pack_id>.graftmem.json "
            "after verifying its pqc-hybrid-v1 signature (or create a new signed pack when create_if_missing=true)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "pack_id": {"type": "string", "description": "Target pack identifier."},
                "create_if_missing": {"type": "boolean", "default": False},
                "require_pq": {"type": "boolean", "default": False},
            },
            "required": ["pack_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cell_memory_adapters",
        "description": (
            "List, register, activate, deactivate, or verify SHA-256 pinned adjustable weight adapters "
            "(lora_vlm, onnx_grasp_head, onnx_embedder, micro_vla, jepa_world_model, jepa_360_encoder) "
            "for Ollama, vLLM multi-LoRA, llama.cpp, ONNX Runtime, or local JEPA sidecars (0 PL/SIL)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "register", "activate", "deactivate", "verify"],
                    "default": "list",
                },
                "adapter_id": {"type": "string"},
                "kind": {
                    "type": "string",
                    "enum": ["lora_vlm", "onnx_grasp_head", "onnx_embedder", "micro_vla", "jepa_world_model", "jepa_360_encoder"],
                },
                "base_model": {"type": "string", "default": "gemma4:e2b"},
                "backend": {"type": "string", "enum": ["ollama", "vllm", "llama_cpp", "onnxruntime", "jepa_sidecar"]},
                "path_or_ref": {"type": "string"},
                "sha256": {"type": "string"},
                "size_mb": {"type": "number"},
                "eval_metrics": {"type": "object"},
                "active": {"type": "boolean", "default": False},
                "require_pq": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "cell_memory_export",
        "description": (
            "Export signed Cell Swap Memory entries, audit events, and bench records to consolidation JSONL "
            "plus turnkey Google Colab CLI command (0 PL/SIL credit)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "out_path": {"type": "string", "description": "Optional output JSONL path."},
                "include_audit_log": {"type": "boolean", "default": True},
                "include_bench_record": {"type": "boolean", "default": True},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "robot_handover",
        "description": (
            "1-command offline commissioning handover wizard (strictly read-only L0_OBSERVE, --sim-only, "
            "0% motor motion, 0 PL/SIL credit; never replaces a hardwired ISO 13850 E-stop). "
            "Auto-initializes a pqc-hybrid-v1 (ML-DSA-65 + Ed25519) cell if needed, ensures signed "
            "foreseen_changes.yaml and Change Check baseline/diff, runs 4-stage + change_control gate, "
            "builds the EU 2023/1230 compliance pack + signed Cell Passport + standalone START_HERE_BUYER.html "
            "with 0 private keys, and self-verifies both folder and ZIP offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_dir": {
                    "type": "string",
                    "description": "Optional target cell workspace directory (defaults to MCP server root).",
                },
                "preset": {
                    "type": "string",
                    "enum": [
                        "asimov-1",
                        "fairino-fr5",
                        "fanuc-crx10",
                        "kuka-iiwa14",
                        "microduck",
                        "so-arm101",
                        "ur5e",
                        "xarm6",
                    ],
                    "default": "ur5e",
                    "description": "Robot preset used when auto-initializing an uninitialized workspace.",
                },
                "organization": {"type": "string", "description": "Optional organization name override."},
                "integrator": {"type": "string", "description": "Systems integrator company name signed into Cell Passport."},
                "engineer": {"type": "string", "description": "Commissioning engineer name."},
                "commissioned_date": {"type": "string", "description": "Commissioning date YYYY-MM-DD (default today UTC)."},
                "partner_id": {"type": "string", "description": "Optional Graft partner id."},
                "rrn": {"type": "string", "description": "Optional RRF Robot Registration Number (RRN-XXXXXXXXXXXX)."},
                "risk_assessment_ref": {
                    "type": "string",
                    "description": "Risk assessment reference for auto-generated foreseen_changes.yaml.",
                },
                "lang": {"type": "string", "enum": ["en", "de", "fr"], "default": "en"},
                "out": {"type": "string", "description": "Optional output folder or .zip path (default <dir>/handover-bundle)."},
                "require_pq": {"type": "boolean", "default": False},
                "force": {"type": "boolean", "default": False},
                "verify_path": {
                    "type": "string",
                    "description": "Optional existing handover folder or .zip path to offline-verify instead of generating.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "swarm_board_status",
        "description": (
            "Read-only snapshot of ShopSwarmBoard agents, tasks, active segment HOLDs, and "
            "RFC 8785 JCS SHA-256 hash-chained entries (0 PL/SIL). Optional hierarchical scope_uri filter."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope_uri": {
                    "type": "string",
                    "description": "Optional hierarchical scope URI filter (e.g. scope://campus/hall/pod/row).",
                },
                "limit": {"type": "integer", "default": 50},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "swarm_create_task",
        "description": (
            "Create a scoped factory or datacenter task on ShopSwarmBoard (0 PL/SIL) for one of the "
            "supported roles (cnc-tender, material-handler, qc-inspector, safety-gate, profit-optimizer, "
            "micro_inspector, heavy_manipulator, quadruped_patrol, human_remote_hands, noc_supervisor)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Short task title."},
                "summary": {"type": "string", "description": "Optional detailed summary (defaults to title)."},
                "role": {"type": "string", "description": "Target swarm role."},
                "scope_uri": {"type": "string", "description": "Optional scope://campus/hall/pod/row URI."},
                "priority": {
                    "type": "string",
                    "enum": ["critical", "high", "normal", "low"],
                    "default": "normal",
                },
                "payload": {"type": "object", "description": "Optional structured metadata."},
                "created_by": {"type": "string", "default": "mcp_agent"},
                "task_id": {"type": "string", "description": "Optional explicit task_id."},
            },
            "required": ["title", "role"],
            "additionalProperties": False,
        },
    },
    {
        "name": "swarm_claim_task",
        "description": (
            "Claim an OPEN task on ShopSwarmBoard (0 PL/SIL). Strictly fails closed if an active "
            "segment HOLD covers the task scope."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "role": {"type": "string"},
            },
            "required": ["task_id", "agent_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "swarm_complete_task",
        "description": (
            "Complete a CLAIMED task on ShopSwarmBoard with structured verification evidence (0 PL/SIL). "
            "Fails closed if a segment HOLD blocks normal completion."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "outcome": {"type": "string", "default": "completed"},
                "evidence": {"type": "object"},
                "note": {"type": "string"},
            },
            "required": ["task_id", "agent_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "swarm_segment_hold",
        "description": (
            "Engage a fail-closed scoped segment HOLD on ShopSwarmBoard (0 PL/SIL; never replaces "
            "hardwired ISO 13850 E-stops). Omitted or malformed scope_uri escalates fail-closed to global HOLD."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope_uri": {
                    "type": "string",
                    "description": "Optional scope://campus/hall/pod/row URI (omit or '*' for global HOLD).",
                },
                "reason": {"type": "string", "default": "mcp_swarm_segment_hold"},
                "source": {"type": "string", "default": "mcp_agent"},
                "latch_local_cell": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    },
]


# MCP tool annotations (spec 2025-03-26+): a title plus behaviour hints for every tool.
# readOnlyHint: changes nothing. destructiveHint: can move hardware. openWorldHint: reaches
# past this machine (a robot arm, a network service). Hints guide the client's confirmation
# UI; they never replace the gate's own checks.
_RO = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
_WRITE = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False}
_HOLD = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
_MOTION = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": True}

TOOL_ANNOTATIONS: dict[str, dict[str, Any]] = {
    "robot_get_status": {"title": "Read robot status", **_RO, "openWorldHint": True},
    "robot_scaffold_cell": {"title": "Set up a robot cell", **_WRITE, "destructiveHint": True},
    "robot_run_gate_check": {"title": "Run the pre-flight gate", **_WRITE},
    "robot_dry_run_plan": {"title": "Dry-run a motion plan", **_WRITE},
    "robot_execute_plan": {"title": "Run a checked plan on the robot", **_MOTION},
    "robot_freeze_skill": {"title": "Save a verified plan as a skill", **_WRITE},
    "robot_estop": {"title": "Engage software hold", **_HOLD, "openWorldHint": True},
    "robot_verify_audit": {"title": "Verify the audit log", **_RO},
    "compliance_pack": {"title": "Build an evidence pack", **_WRITE},
    "ros2_generate_bundle": {"title": "Generate a ROS 2 launch bundle", **_WRITE},
    "vault_status": {"title": "Read Fleet Vault status", **_RO, "openWorldHint": True},
    "connect_agent": {"title": "Generate AI client config", **_WRITE},
    "sensor_fabric_status": {"title": "Read sensor status", **_RO},
    "interop_lease_status": {"title": "Read zone lease status", **_RO},
    "graft_passport_verify": {"title": "Verify a cell passport", **_RO},
    "graft_registry_check": {"title": "Check the hazard registry", **_RO},
    "change_status": {"title": "Read change-check status", **_RO},
    "eu_compliance_pack": {"title": "Build an EU 2023/1230 pack", **_WRITE},
    "cra_hardening_check": {"title": "Check cybersecurity hardening", **_RO},
    "spoc_status": {"title": "Read single-point-of-control status", **_RO},
    "annex_m_check": {"title": "Check contact force limits (Annex M)", **_RO},
    "pld_evidence_export": {"title": "Export incident evidence", **_WRITE},
    "eu_shadow_report": {"title": "Write a shadow-trial report", **_WRITE},
    "cell_memory_status": {"title": "Inspect Cell Swap Memory", **_RO},
    "cell_memory_remember": {"title": "Ratchet entry into Cell Swap Memory", **_WRITE},
    "cell_memory_recall": {"title": "Recall from Cell Swap Memory (T1)", **_RO},
    "cell_memory_swap": {"title": "Swap active Cell Swap Memory pack", **_WRITE},
    "cell_memory_adapters": {"title": "Manage pinned model adapters", **_WRITE},
    "cell_memory_export": {"title": "Export memory consolidation dataset", **_WRITE},
    "robot_handover": {"title": "Build offline cell handover bundle", **_WRITE},
    "swarm_board_status": {"title": "Read ShopSwarmBoard status", **_RO},
    "swarm_create_task": {"title": "Create scoped swarm task", **_WRITE},
    "swarm_claim_task": {"title": "Claim scoped swarm task", **_WRITE},
    "swarm_complete_task": {"title": "Complete scoped swarm task", **_WRITE},
    "swarm_segment_hold": {"title": "Engage scoped segment hold", **_HOLD, "openWorldHint": True},
}

_tool_names = {tool["name"] for tool in TOOL_DEFINITIONS}
if _tool_names != set(TOOL_ANNOTATIONS):
    raise RuntimeError(
        "mcp_server: TOOL_ANNOTATIONS out of step with TOOL_DEFINITIONS: "
        f"missing {sorted(_tool_names - set(TOOL_ANNOTATIONS))}, "
        f"unknown {sorted(set(TOOL_ANNOTATIONS) - _tool_names)}"
    )
for _tool in TOOL_DEFINITIONS:
    _tool["title"] = TOOL_ANNOTATIONS[_tool["name"]]["title"]
    _tool["annotations"] = dict(TOOL_ANNOTATIONS[_tool["name"]])
del _tool, _tool_names

RESOURCE_DEFINITIONS: list[dict[str, Any]] = [
    {
        "uri": "graft://sensors/context",
        "name": "Graft Dual-Projection Sensor Fabric AI Context",
        "description": (
            "Compact, strictly byte-bounded semantic JSON state of all registered shop-floor "
            "sensors, active deterministic hard-gate constraints, and dynamic keep-out AABBs."
        ),
        "mimeType": "application/json",
    },
]

PROMPT_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "setup-robot-cell",
        "description": (
            "Scaffold a new robot cell with signed ROBOT.md v1.1 (ML-DSA-65 + Ed25519), Envelope 0.2 "
            "envelope.json, gate.yaml, foreseen_changes.yaml, hardware_safety_boundary.json, "
            "and loopback gateway config starting at L0_OBSERVE (0 PL/SIL credit)."
        ),
        "arguments": [
            {
                "name": "robot_name",
                "description": "Name of the robot cell (e.g. desk_arm_01).",
                "required": False,
            },
            {
                "name": "robot_type",
                "description": "Robot preset (so-arm101, ur5e, fairino-fr5, xarm6, asimov-1).",
                "required": False,
            },
        ],
    },
    {
        "name": "author-robot-md",
        "description": (
            "Author or update ROBOT.md v1.1 workspace bounds, keep-out boxes, velocity/payload "
            "limits, L0_OBSERVE posture, and re-signing workflow."
        ),
        "arguments": [
            {
                "name": "robot_name",
                "description": "Robot name or embodiment key in ROBOT.md.",
                "required": False,
            },
            {
                "name": "environment",
                "description": "Cell setting (lab, industrial, warehouse).",
                "required": False,
            },
        ],
    },
    {
        "name": "preflight-move-check",
        "description": (
            "Run deterministic pre-flight verification (robot_get_status, robot_run_gate_check, "
            "robot_dry_run_plan, change_status) before any physical actuator command."
        ),
        "arguments": [
            {
                "name": "goal",
                "description": "Plain-language task goal to verify in L0_OBSERVE.",
                "required": False,
            },
        ],
    },
]


def _render_prompt(name: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
    """Render one of the 3 guided MCP authoring/pre-flight prompts (0 em-dashes, CHARTER-aligned)."""
    p_def = next((p for p in PROMPT_DEFINITIONS if p["name"] == name), None)
    if p_def is None:
        return None
    args = arguments if isinstance(arguments, dict) else {}

    if name == "setup-robot-cell":
        robot_name = str(args.get("robot_name") or "my_robot_cell").strip() or "my_robot_cell"
        robot_type = str(args.get("robot_type") or "so-arm101").strip() or "so-arm101"
        text = (
            f"Set up a new Graft Robotics cell named `{robot_name}` (`{robot_type}`) in the current directory.\n\n"
            "Follow these steps strictly in L0_OBSERVE (zero physical actuator motion):\n"
            "1. Call `robot_get_status` first. If `initialized` is false, call `robot_scaffold_cell` with "
            f"`robot_name='{robot_name}'`, `robot_type='{robot_type}'`, conservative `workspace_bounds_m`, "
            "`max_speed_mps=0.25`, `max_payload_kg=0.5`, and `include_gateway=True`.\n"
            "2. Confirm that `ROBOT.md`, `envelope.json`, `gate.yaml`, `foreseen_changes.yaml`, "
            "`hardware_safety_boundary.json`, `gateway/bearers.yaml`, and `gateway/start-gateway.sh` were created "
            "and that signatures (ML-DSA-65 + Ed25519) verified cleanly with zero private key material printed.\n"
            "3. Remind the integrator to fill in `hardware_safety_boundary.json` with their hardwired "
            "ISO 13850 emergency stop circuit ID, ISO 13849-1 safety relays or safety PLC, and formal "
            "ISO 12100 risk assessment reference. Graft Robotics software claims 0 PL and 0 SIL credit "
            "and is not an ISO 13850 hardware E-stop.\n"
            "4. Run `robot_run_gate_check(sim_only=True)` and report the signed receipt summary.\n"
            "5. Keep `gateway/bearers.yaml` at mode 0600 on loopback `127.0.0.1` in `L0_OBSERVE` until "
            "the integrator completes physical checks and Change Check baseline (`robot-gate change --dir .`)."
        )
    elif name == "author-robot-md":
        robot_name = str(args.get("robot_name") or "robot_cell").strip() or "robot_cell"
        environment = str(args.get("environment") or "lab").strip() or "lab"
        text = (
            f"Author or update `ROBOT.md` v1.1 for `{robot_name}` in a `{environment}` setting.\n\n"
            "Rules to follow:\n"
            "1. Inspect the workspace with `robot_get_status`. If `ROBOT.md` does not exist yet, call "
            "`robot_scaffold_cell` first instead of hand-writing unsigned YAML.\n"
            "2. Declare explicit `workspace_box_m` (x, y, z min/max in meters), conservative `exclusion_boxes_m` "
            "(table surface, operator aisle, fixture/spindle keep-outs), `max_tcp_velocity_mps`, "
            "`max_contact_force_n`, `max_payload_kg`, and `starting_trust_level: L0_OBSERVE`.\n"
            "3. Keep `software_pl_sil_credit: 0` (0 PL / 0 SIL credit) and the hardwired ISO 13850 emergency stop notice intact. "
            "Never describe software bounds as a hardware E-stop or a PL/SIL rating.\n"
            "4. Keep `envelope.json` (Envelope 0.2) aligned with `ROBOT.md`, then re-sign `ROBOT.md` "
            "(`robot-gate sign --dir .`), run `robot_run_gate_check(sim_only=True)`, and record the change "
            "with `robot-gate change --dir .` so Change Check records the factual diff."
        )
    else:  # preflight-move-check
        goal = str(args.get("goal") or "proposed trajectory").strip() or "proposed trajectory"
        text = (
            f"Run a deterministic pre-flight boundary check for: {goal}.\n\n"
            "Required sequence before any physical actuator command:\n"
            "1. Call `robot_get_status`. If `initialized` is false, stop and call `robot_scaffold_cell` first.\n"
            "2. Confirm hardwired ISO 13850 E-stops and ISO 13849-1 safety relays are in place "
            "(Graft Robotics software has 0 PL and 0 SIL credit).\n"
            "3. Call `robot_run_gate_check(sim_only=True)` and confirm Stage 1 (manifest provenance), "
            "Stage 3 (regression suite), and Stage 4 (audit integrity) pass.\n"
            "4. Call `change_status` and `spoc_status` to verify no unrecorded changes or active "
            "teach-pendant/safety-PLC SPOC lock block motion.\n"
            "5. Call `robot_dry_run_plan` on the exact waypoints, forces, and speeds. Report every "
            "ALLOW or DENY margin and wait for explicit human confirmation before leaving L0_OBSERVE."
        )

    return {
        "description": p_def["description"],
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text,
                },
            }
        ],
    }


def _plan_step_target_mismatch(step: dict[str, Any]) -> str | None:
    """A plan step moves to ``target_xyz_m`` and only there. A ``pose`` or ``joints_deg`` sent with
    it must name that same point (Bob's FK, within the gate's 5 mm rule), else TARGET_MISMATCH; so
    the point checked is always the point moved to. Partial joints cannot be checked: refused."""
    from . import arm_model as _arm
    from .server import (
        BOB_NAMED_POSES,
        BOB_TARGET_MATCH_TOLERANCE_M,
        bob_named_pose_xyz_m,
    )

    if step.get("pose") is None and step.get("joints_deg") is None:
        return None
    try:
        tgt = [float(v) for v in step["target_xyz_m"]]
        if len(tgt) != 3 or not all(math.isfinite(v) for v in tgt):
            return None  # IntentPlan refuses a malformed target itself
    except (TypeError, ValueError):
        return None
    named: list[tuple[str, tuple[float, float, float] | None]] = []
    pose = step.get("pose")
    if pose is not None:
        key = str(pose).strip().lower().replace("-", "_").replace(" ", "_")
        named.append((f"pose '{pose}'", bob_named_pose_xyz_m(key) if key in BOB_NAMED_POSES else None))
    joints = step.get("joints_deg")
    if joints is not None:
        vals: dict[str, float] | None = None
        try:
            if isinstance(joints, dict) and all(n in joints for n in _arm.ARM_JOINTS):
                vals = {n: float(joints[n]) for n in _arm.ARM_JOINTS}
            elif isinstance(joints, (list, tuple)) and len(joints) in (5, 6):
                vals = {n: float(v) for n, v in zip(_arm.ARM_JOINTS, joints[:5])}
        except (TypeError, ValueError):
            vals = None
        if vals is not None and not all(math.isfinite(v) for v in vals.values()):
            vals = None
        named.append(("joints_deg", _arm.fk_gate_xyz_m(vals) if vals is not None else None))
    for label, pt in named:
        if pt is None:
            return f"TARGET_MISMATCH: {label} cannot be checked against target_xyz_m; send target_xyz_m only"
        off = math.dist(pt, tgt)
        if off > BOB_TARGET_MATCH_TOLERANCE_M:
            return (
                f"TARGET_MISMATCH: {label} puts the tool at {[round(v, 4) for v in pt]}, "
                f"{off * 1000:.1f} mm from target_xyz_m {[round(v, 4) for v in tgt]}; send one target"
            )
    return None


def _normalize_plan_args(args: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Normalize MCP plan arguments so plugin-style step keys (target_m, label) work cleanly."""
    if not isinstance(args, dict):
        return {}, "plan arguments must be an object"
    raw_steps = args.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        return {}, "steps must be a non-empty list of waypoint objects"
    norm_steps: list[dict[str, Any]] = []
    for idx, step in enumerate(raw_steps):
        if not isinstance(step, dict):
            return {}, f"steps[{idx}] must be an object"
        s = dict(step)
        if "target_xyz_m" not in s and "target_m" in s:
            s["target_xyz_m"] = s["target_m"]
        if "target_xyz_m" not in s:
            return {}, f"steps[{idx}] missing target_xyz_m (or target_m) [x, y, z] coordinates"
        if not s.get("name"):
            s["name"] = str(s.get("label") or f"step_{idx + 1}")
        mismatch = _plan_step_target_mismatch(s)
        if mismatch is not None:
            return {}, f"steps[{idx}] {mismatch}"
        norm_steps.append(s)
    out = dict(args)
    out["goal"] = str(args.get("goal") or "Verified motion plan")
    out["steps"] = norm_steps
    return out, None


#: A host a gate listens on for every address: reached on this computer's loopback.
_WILDCARD_HOSTS = {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1", "[::]": "::1"}


def _cell_cert_pin(root: Path) -> str | None:
    """SHA-256 of the cell's own TLS certificate (the one ``serve --tls`` uses), or None."""
    import hashlib
    import ssl

    from .device_auth import TLS_CERT_NAME, TLS_DIR_REL
    from .state_files import read_state_file

    try:
        pem = read_state_file(Path(root) / TLS_DIR_REL / TLS_CERT_NAME, 64 * 1024).decode("ascii")
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    except Exception:  # noqa: BLE001 - no readable certificate: no pin
        return None


def _gate_url(scheme: str, host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}:{port}"


def _hold_one_gate(
    target: dict[str, Any],
    reason: str,
    deadline: float,
    out: dict[str, Any],
    wire: dict[str, Any] | None = None,
) -> None:
    """POST /v1/hold to one gate, then read which cell it serves (GET /v1/ready). Fills ``out``.
    Never raises. ``target``: host, port, schemes (tried in order), pin (SHA-256 of the cell's
    own certificate, or None). The first scheme may use all the time there is until ``deadline``
    (a gate whose loop is busy answers late, and its HOLD must not be cut short); the second is
    tried only when the first was refused outright, never after the first ran out of time.

    Every https exchange takes whatever certificate the peer presents and hashes it. A gate whose
    certificate is not the pin, or any TLS gate when there is no pin, still gets the HOLD: a HOLD
    carries no secret, and a stop is never withheld. Such a gate is sent nothing else and is
    never counted as this cell's (``out["error"]`` is then ``_CERT_NOT_THIS_CELLS``).

    ``wire`` (from ``_hold_serving_gate``) lists each open socket with the time its attempt
    ends, so the caller can shut it down to wake a read that is still waiting. Once the caller
    has set ``wire["stopped"]`` no new connection is made."""
    import hashlib
    import http.client
    import socket
    import ssl
    import threading
    import time

    if wire is None:
        wire = {"lock": threading.Lock(), "stopped": False, "socks": []}
    host, port, pin = str(target["host"]), int(target["port"]), target.get("pin")
    unverified = False  # an https peer whose certificate is not known to be this cell's

    def exchange(scheme: str, method: str, path: str, body: bytes | None, until: float) -> tuple[int, Any]:
        nonlocal unverified

        def remaining() -> float:
            return max(0.05, until - time.monotonic())

        conns: list[Any] = []
        raw_sock = socket.create_connection((host, port), timeout=remaining())
        entry = {"sock": raw_sock, "until": until, "cut": False}
        with wire["lock"]:
            if wire["stopped"]:
                raw_sock.close()
                raise TimeoutError("the time for the HOLD is up")
            wire["socks"].append(entry)
        try:
            if scheme == "https":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE  # the certificate is compared with the pin below
                sock: Any = ctx.wrap_socket(raw_sock, server_hostname=host, do_handshake_on_connect=False)
                with wire["lock"]:
                    entry["sock"] = sock  # the descriptor moved to the TLS socket
                    if entry["cut"] or wire["stopped"]:
                        raise TimeoutError("no reply in time")
                sock.do_handshake()
                der = sock.getpeercert(binary_form=True) or b""
                if not pin or hashlib.sha256(der).hexdigest() != pin:
                    unverified = True  # the HOLD is sent all the same; see the docstring
                conn: Any = http.client.HTTPSConnection(host, port, timeout=remaining(), context=ctx)
            else:
                sock = raw_sock
                conn = http.client.HTTPConnection(host, port, timeout=remaining())
            conn.sock = sock
            conns.append(conn)
            headers = {"Content-Type": "application/json"} if body is not None else {}
            conn.request(method, path, body=body, headers=headers)
            sock.settimeout(remaining())
            resp = conn.getresponse()
            raw = resp.read(65536)
            if entry["cut"]:
                raise TimeoutError("no reply in time")
            try:
                doc = json.loads(raw or b"{}")
            except ValueError:
                doc = None
            return int(resp.status), doc
        except Exception:
            if entry["cut"]:
                raise TimeoutError("no reply in time") from None
            raise
        finally:
            with wire["lock"]:
                if entry in wire["socks"]:
                    wire["socks"].remove(entry)
            for c in conns:
                c.close()
            entry["sock"].close()

    # A reply that went wrong in a way the next scheme can cure: a TLS peer spoken to in plain
    # text (a reset, a disconnect, an alert record where a status line belongs) or the reverse.
    # Running out of time is not one of them: the request may have reached the gate.
    next_scheme_cures = (
        ssl.SSLError,
        http.client.HTTPException,
        ConnectionResetError,
        ConnectionAbortedError,
        BrokenPipeError,
    )
    schemes = list(target["schemes"])
    out["url"] = _gate_url(schemes[0], host, port)
    body = json.dumps({"reason": reason}).encode("utf-8")
    for i, scheme in enumerate(schemes):
        out["url"] = _gate_url(scheme, host, port)
        unverified = False
        try:
            status, doc = exchange(scheme, "POST", "/v1/hold", body, deadline)
        except Exception as exc:  # noqa: BLE001 - nothing answered; said so
            timed_out = isinstance(exc, TimeoutError)
            if i + 1 < len(schemes) and isinstance(exc, next_scheme_cures) and not timed_out and not wire["stopped"]:
                continue
            out["error"] = f"{type(exc).__name__}: {exc}"[:240]
            if timed_out:
                out["say"] = f"no reply from {out['url']} in time; it may or may not have latched"
            else:
                out["say"] = f"no gate answered at {out['url']} ({out['error']})"
            return
        break
    out["answered"] = True
    out["status"] = status
    reports = bool(200 <= status < 300 and isinstance(doc, dict) and doc.get("hold_latched") is True)
    out["gate_reports_latched"] = reports
    if isinstance(doc, dict):
        out["hold_complete"] = doc.get("hold_complete")
    if unverified:
        out["error"] = _CERT_NOT_THIS_CELLS
    if not reports:
        out["say"] = f"something answered at {out['url']} (HTTP {status}) but did not report a latched HOLD"
        return
    if unverified:
        return  # never matched to this cell: it is asked nothing else
    # Which cell does this gate serve? Its /v1/ready names it (read only).
    try:
        r_status, r_doc = exchange(scheme, "GET", "/v1/ready", None, deadline)
    except Exception:  # noqa: BLE001 - the cell could not be read
        r_status, r_doc = 0, None
    if unverified:
        # This read came over another certificate than the HOLD did: what it says is not trusted.
        r_status, r_doc = 0, None
    robot = r_doc.get("robot") if r_status == 200 and isinstance(r_doc, dict) else None
    out["robot"] = (
        {k: robot.get(k) for k in ("ruri", "cell_id") if isinstance(robot.get(k), str)}
        if isinstance(robot, dict)
        else None
    )


#: Why a TLS gate that took the HOLD is not counted as this cell's gate.
_CERT_NOT_THIS_CELLS = "the gate's certificate could not be matched to this cell's"


def _hold_serving_gate(
    reason: str,
    *,
    root: Path | None = None,
    cell: Any = None,
    timeout_s: float = 3.0,
    fallback_url: str | None = None,
) -> dict[str, Any]:
    """POST /v1/hold to the gate that serves the cell, and say what each gate answered.

    The gate is the one that holds the cell's serve lock, at the host and port it recorded (a
    wildcard host is reached on loopback; over https pinned to the cell's own certificate when
    the cell has one and the gate speaks TLS). When ``GRAFT_CELL_URL`` names another address the
    HOLD goes there as well. When no gate holds the serve lock, or where it listens cannot be
    read, the HOLD goes to ``GRAFT_CELL_URL`` (default http://127.0.0.1:8785) as before.
    ``fallback_url`` (``robot-gate hold``, which names its gate itself) takes the place of
    ``GRAFT_CELL_URL``.

    A gate counts as latched for this cell (``hold_latched``) only when it reports the HOLD
    latched and its ``/v1/ready`` names this cell (``cell``: a dict, or a callable returning
    one, with ``ruri`` and ``cell_id``). A TLS gate is counted only when the cell has a pin and
    the gate presents that certificate; any other TLS gate gets the HOLD and nothing else. Waits
    at most ``timeout_s`` in all; a worker still busy then has its socket shut down and is
    reported as no reply. Never raises."""
    import copy
    import os
    import socket
    import threading
    import time
    import urllib.parse

    from .gate import serving_gate_info

    deadline = time.monotonic() + max(0.1, float(timeout_s))
    targets: list[dict[str, Any]] = []
    notes: list[str] = []
    info: dict[str, Any] | None = None
    if root is not None:
        try:
            info = serving_gate_info(Path(root))
        except Exception:  # noqa: BLE001 - treated as a lock that could not be read
            info = {}
    pin = _cell_cert_pin(Path(root)) if root is not None else None
    port = info.get("port") if info else None
    if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
        raw_host = str(info.get("host") or "").strip() if info else ""
        host = _WILDCARD_HOSTS.get(raw_host, raw_host or "127.0.0.1")
        # The gate recorded which scheme it serves (0.9.0): that one goes first, so its POST is
        # in the gate's queue at once even when the gate is too busy to answer. Only a lock
        # without that record falls back to a guess from the cell's certificate.
        serves_tls = info.get("tls") if info else None
        https_first = serves_tls if isinstance(serves_tls, bool) else bool(pin)
        targets.append({"host": host, "port": port, "schemes": ["https", "http"] if https_first else ["http", "https"], "pin": pin})
    elif info is not None:
        notes.append("a gate holds this cell's serve lock, but where it listens could not be read")
    env_url = "" if fallback_url else (os.environ.get("GRAFT_CELL_URL") or "").strip().rstrip("/")
    if env_url or not targets:
        url = env_url or fallback_url or "http://127.0.0.1:8785"
        try:
            parts = urllib.parse.urlsplit(url)
            scheme = parts.scheme or "http"
            e_host = parts.hostname or "127.0.0.1"
            e_port = parts.port or (443 if scheme == "https" else 80)
        except ValueError:
            scheme, e_host, e_port = "", "", 0
        same = lambda h: "127.0.0.1" if h == "localhost" else h  # noqa: E731
        if scheme not in ("http", "https"):
            notes.append(f"GRAFT_CELL_URL is not an http or https URL ({url[:80]}), so nothing was sent there")
        elif not any(same(t["host"]) == same(e_host) and t["port"] == e_port for t in targets):
            # The scheme the URL names goes first; the other one follows when the gate refuses it
            # outright, so a gate named with the wrong scheme still gets the HOLD.
            other = "http" if scheme == "https" else "https"
            targets.append({"host": e_host, "port": e_port, "schemes": [scheme, other], "pin": pin})

    # Each worker fills its own dict. The reply holds copies taken when the wait ends, so
    # nothing a late worker writes reaches it.
    results: list[dict[str, Any]] = []
    workers: list[tuple[threading.Thread, dict[str, Any], dict[str, Any]]] = []
    for t in targets:
        res: dict[str, Any] = {
            "url": _gate_url(t["schemes"][0], t["host"], t["port"]),
            "answered": False,
            "hold_latched": False,
            "gate_reports_latched": False,
            "this_cell": None,
            "status": None,
            "error": None,
        }
        results.append(res)
        own = dict(res)
        wire: dict[str, Any] = {"lock": threading.Lock(), "stopped": False, "socks": []}
        th = threading.Thread(
            target=_hold_one_gate, args=(t, reason, deadline, own, wire), name="robot-gate-mcp-hold", daemon=True
        )
        th.start()
        workers.append((th, own, wire))
    # This cell's own name, read while the HOLD is on its way.
    try:
        mine = cell() if callable(cell) else cell
    except Exception:  # noqa: BLE001 - nothing to compare with
        mine = None

    def shut(entry: dict[str, Any]) -> None:
        # A close from another thread does not wake a blocked read on Linux; a shutdown does.
        entry["cut"] = True
        try:
            entry["sock"].shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # already closed or never connected

    # Wait for the workers; shut a socket whose attempt has used up its share of the time.
    while True:
        alive = [w for w in workers if w[0].is_alive()]
        now = time.monotonic()
        if not alive or now >= deadline:
            break
        for _th, _own, wire in alive:
            with wire["lock"]:
                for entry in wire["socks"]:
                    if not entry["cut"] and entry["until"] <= now:
                        shut(entry)
        alive[0][0].join(min(0.02, max(0.0, deadline - now)))
    finished: list[bool] = []
    for (th, own, wire), res in zip(workers, results):
        done = not th.is_alive()
        if not done:
            with wire["lock"]:
                wire["stopped"] = True
                for entry in wire["socks"]:
                    shut(entry)
            res["url"] = str(own.get("url") or res["url"])  # the address it was trying
        else:
            res.update(copy.deepcopy(own))
        finished.append(done)
    says: list[str] = []
    for t, done, res in zip(targets, finished, results):
        if not done:
            res["error"] = res["error"] or f"no reply within {timeout_s:g} s"
            res["answered"] = False
            res["say"] = f"no reply from {res['url']} within {timeout_s:g} s; it may or may not have latched"
        elif res.get("gate_reports_latched") and res.get("error") == _CERT_NOT_THIS_CELLS and not t.get("pin"):
            res["say"] = (
                f"a gate at {res['url']} reports the HOLD latched, but its certificate could not be checked "
                "against this cell's (the cell has no readable certificate), so it is not counted as this "
                "cell's gate"
            )
        elif res.get("gate_reports_latched") and res.get("error") == _CERT_NOT_THIS_CELLS:
            res["say"] = (
                f"a gate at {res['url']} reports the HOLD latched, but it presented a certificate that is "
                "not this cell's, so it is not counted as this cell's gate"
            )
        elif res.get("gate_reports_latched"):
            robot = res.get("robot")
            if isinstance(mine, dict) and isinstance(robot, dict) and robot.get("cell_id") and robot.get("ruri"):
                res["this_cell"] = bool(
                    robot.get("cell_id") == mine.get("cell_id") and robot.get("ruri") == mine.get("ruri")
                )
            if res["this_cell"] is True:
                res["hold_latched"] = True
                res["say"] = f"the gate at {res['url']} reports the HOLD latched, and it serves this cell"
            elif res["this_cell"] is False:
                res["say"] = (
                    f"a gate at {res['url']} reports the HOLD latched, but it serves another cell "
                    f"({str(robot.get('cell_id'))[:64]}), not this one"
                )
            else:
                res["say"] = (
                    f"a gate at {res['url']} reports the HOLD latched, but it could not be matched to this cell"
                )
        says.append(str(res.get("say") or f"no gate answered at {res['url']}"))
    latched = any(r["hold_latched"] for r in results)
    first = results[0] if results else {"url": None, "answered": False, "status": None, "error": "no gate address"}
    out: dict[str, Any] = {
        "url": first["url"],
        "answered": bool(first["answered"]),
        "hold_latched": latched,
        "status": first["status"],
        "error": first["error"],
        "gates": results,
    }
    if "hold_complete" in first:
        out["hold_complete"] = first["hold_complete"]
    text = "; ".join(notes + says)
    if not latched:
        text += ". Only this MCP server's own runtime is held for certain"
    out["say"] = text
    return out


class RobotGateMCPServer:
    """Stateful MCP JSON-RPC 2.0 handler backed by RobotGateRuntime."""

    def __init__(self, workspace_root: Path, config: GateConfig) -> None:
        self.root = workspace_root.resolve()
        self.config = config
        self.runtime = RobotGateRuntime(self.root, config)
        self._approved_dry_runs: dict[str, DryRunResult] = {}
        self._last_verified: tuple[IntentPlan, PlanExecutionResult] | None = None

    def _manifest_exists(self) -> bool:
        return (self.root / self.config.manifest_path).is_file()

    def _reload_workspace_config(self) -> None:
        gate_yaml = self.root / "gate.yaml"
        if gate_yaml.is_file():
            self.config = GateConfig.load(gate_yaml)
            self.runtime = RobotGateRuntime(self.root, self.config)
            self._approved_dry_runs.clear()
            self._last_verified = None

    def _uninitialized_response(self, tool_name: str) -> dict[str, Any]:
        return {
            "ok": False,
            "initialized": False,
            "tool": tool_name,
            "workspace": str(self.root),
            "manifest_present": self._manifest_exists(),
            "envelope_present": (self.root / self.config.envelope_path).is_file(),
            "gate_config_present": (self.root / "gate.yaml").is_file(),
            "trust_tier": "L0_OBSERVE",
            "zero_pl_sil_credit": True,
            "software_pl_sil_credit": 0,
            "next_step": UNINITIALIZED_NEXT_STEP,
            "safety_boundary": SCAFFOLD_BOUNDARY_STATEMENT,
        }

    def _serving_state(self) -> Any:
        """What the gate that serves this cell says now (robot_gate.gate_state, GET only). This
        tool server's own runtime is another process: it knows neither that gate's motors nor its
        HOLD."""
        from . import gate_state
        from .gate import serving_gate_info

        try:
            info = serving_gate_info(self.root)
        except Exception:  # noqa: BLE001 - a lock that cannot be read: some gate may serve the cell
            info = {}
        if info is None:
            return gate_state.GateState(self.root, gate_state.port_for(self.root, gate_state.pc.DEFAULT_GATE_PORT),
                                        gate_state.STOPPED, saved=gate_state.saved_hold(self.root))
        port = info.get("port")
        state = (gate_state.read(self.root, port) if isinstance(port, int) and 1 <= port <= 65535 else
                 gate_state.GateState(self.root, gate_state.pc.DEFAULT_GATE_PORT, gate_state.UNREADABLE,
                                      saved=gate_state.saved_hold(self.root)))
        if state.answer == gate_state.STOPPED:  # it holds the cell's lock, so it runs
            state.answer = gate_state.SLOW
        return state

    def _status_of_the_gate(self) -> dict[str, Any]:
        """``runtime.status()`` led by the glance, with HOLD, motors and level from the gate that
        serves the cell. What a running gate did not say is None ("not known"), never good news."""
        from . import bringup, gate_state
        from . import glance as glance_mod

        state = self._serving_state()
        st = self.runtime.status()
        g = state.glance()
        ready = state.ready or {}
        stopped = state.answer == gate_state.STOPPED
        if stopped:  # no gate runs: the motors are locked, and only a saved HOLD counts
            st["estop_latched"] = state.hold is True
        else:
            st["estop_latched"] = state.hold
            st["mode"] = ready.get("mode")
            st["trust_tier"] = ready.get("tier")
            st["last_hold"] = None  # this process's own; the glance names the gate's
        words = {"armed": "on", "sim": "locked"}
        plain = bringup.status_plain(st)
        if st["estop_latched"] is None:
            plain["hold"] = "It is not known if a HOLD is on. The gate did not say."
        elif state.hold is True:
            plain["hold"] = g["reason"]
        st["plain"] = plain
        return {
            "glance_lines": glance_mod.terminal_lines(g, name=self.root.name or None),
            "glance": g,
            "gate": {"running": not stopped, "answered": state.answered, "version": state.version,
                     "hold_latched": state.hold, "motors": words.get(str(st["mode"]), "not known")},
            **st,
        }

    def _plan_refused_by_hold(self) -> dict[str, Any] | None:
        """The refusal while a HOLD is on at the gate that serves this cell, or while a running
        gate does not say. None: go on."""
        from . import gate_state
        from . import glance as glance_mod

        state = self._serving_state()
        if state.hold is False or (state.hold is None and state.answer == gate_state.STOPPED):
            return None
        g = state.glance()
        why = g["reason"] if state.hold is True else "It is not known if a HOLD is on, because the gate did not say."
        return {
            "ok": False, "succeeded": False, "executed_on_hardware": False,
            "code": "SOFTWARE_HOLD_LATCHED" if state.hold is True else "GATE_STATE_UNKNOWN",
            "error": f"{why} Nothing was run. The arm did not move.",
            "next_step": glance_mod.next_line(g), "glance": g,
        }

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "robot_scaffold_cell":
            resolved_name = str(
                args.get("robot_name") or args.get("cellName") or args.get("cell_name") or ""
            ).strip()
            resolved_type = str(
                args.get("robot_type") or args.get("preset") or "so-arm101"
            ).strip()
            resolved_org = str(
                args.get("declared_by") or args.get("organization") or "integrator"
            ).strip()
            res = _scaffold_robot_cell(
                self.root,
                robot_name=resolved_name,
                robot_type=resolved_type,
                workspace_bounds_m=args.get("workspace_bounds_m"),
                max_speed_mps=args.get("max_speed_mps", 0.25),
                max_payload_kg=args.get("max_payload_kg", 0.5),
                declared_by=resolved_org,
                include_gateway=bool(args.get("include_gateway", True)),
                overwrite=bool(args.get("overwrite", False)),
            )
            if res.get("ok"):
                self._reload_workspace_config()
            return res

        if name == "robot_get_status":
            from .cell_memory import get_active_memory_summary

            st = self._status_of_the_gate() if self._manifest_exists() else self.runtime.status()
            gate_present = (self.root / "gate.yaml").is_file()
            oss_stack = inspect_oss_stack(
                self.root,
                config=self.config if gate_present else None,
            )
            cm_summary = get_active_memory_summary(self.root)
            if not self._manifest_exists():
                return {
                    **st,
                    "initialized": False,
                    "manifest_present": False,
                    "envelope_present": (self.root / self.config.envelope_path).is_file(),
                    "gate_config_present": gate_present,
                    "trust_tier": "L0_OBSERVE",
                    "zero_pl_sil_credit": True,
                    "embodiment": None,
                    "oss_stack": oss_stack,
                    "cell_memory": cm_summary,
                    "next_step": UNINITIALIZED_NEXT_STEP,
                }
            emb = load_manifest(self.root / self.config.manifest_path).get_embodiment(
                self.config.embodiment
            )
            return {
                **st,
                "initialized": True,
                "manifest_present": True,
                "envelope_present": (self.root / self.config.envelope_path).is_file(),
                "gate_config_present": gate_present,
                "oss_stack": oss_stack,
                "cell_memory": cm_summary,
                "embodiment": {
                    "name": emb.name,
                    "dof": emb.dof,
                    "workspace_min_m": list(emb.workspace.bmin),
                    "workspace_max_m": list(emb.workspace.bmax),
                    "exclusions": [
                        {"name": ex.name, "min": list(ex.bmin), "max": list(ex.bmax)}
                        for ex in emb.exclusions
                    ],
                    "allowed_tools": list(emb.allowed_tools),
                    "max_contact_force_n": emb.max_contact_force_n,
                    "max_tcp_velocity_mps": emb.max_tcp_velocity_mps,
                },
            }

        if name == "robot_run_gate_check":
            if not self._manifest_exists():
                return self._uninitialized_response("robot_run_gate_check")
            sim_only = bool(args.get("sim_only", True))
            # The same rule as every caller: a gate serving this cell holds the check lock while
            # its motors are armed, so this check is refused then instead of replacing the receipt.
            try:
                rec = run_gate_check(self.root, self.config, sim_only=sim_only)
            except CheckBusy as exc:
                return {"ok": False, "code": "CHECK_NOT_NOW", "error": str(exc)}
            except CheckLockUnavailable as exc:
                return {"ok": False, "code": "CHECK_LOCK_UNAVAILABLE", "error": str(exc)}
            return rec.to_dict()

        if name == "robot_dry_run_plan":
            if not self._manifest_exists():
                return self._uninitialized_response("robot_dry_run_plan")
            norm_args, norm_err = _normalize_plan_args(args)
            if norm_err:
                return {"ok": False, "approved": False, "error": norm_err}
            plan = IntentPlan.from_dict(norm_args)
            res = dry_run_plan(self.root, self.config, plan)
            if res.approved:
                self._approved_dry_runs[res.plan_hash] = res
            return res.to_dict()

        if name == "robot_execute_plan":
            if not self._manifest_exists():
                return self._uninitialized_response("robot_execute_plan")
            refused = self._plan_refused_by_hold()
            if refused is not None:
                return refused
            norm_args, norm_err = _normalize_plan_args(args)
            if norm_err:
                return {"ok": False, "succeeded": False, "error": norm_err}
            plan = IntentPlan.from_dict(norm_args)
            p_hash = plan.plan_hash()
            dry = self._approved_dry_runs.get(p_hash)
            if dry is None:
                dry = DryRunResult(
                    approved=False,
                    plan_hash="",
                    embodiment=self.config.embodiment or "unknown",
                    checked_steps=0,
                    swept_samples_checked=0,
                    failures=["plan has not been dry-run approved"],
                )
            res = execute_verified_plan(
                self.runtime, plan, dry_run=dry, authorization=args.get("authorization")
            )
            if res.succeeded:
                self._last_verified = (plan, res)
            return res.to_dict()

        if name == "robot_freeze_skill":
            # robot-gate 0.10.0 (G2): a frozen skill is what an L3 lease trusts, so freezing one
            # needs a person's signed skill.freeze approval. This tool carries no approval, so it
            # is refused; nothing is written.
            return {
                "ok": False,
                "code": CODE_SKILL_FREEZE_REQUIRED,
                "error": (
                    "Freezing a skill needs a person's signed approval. Use the gate: POST "
                    "/v1/skills/freeze/request, approve the card on a pinned approver phone, then POST "
                    "/v1/skills/freeze with its AUTHORIZE. Nothing was frozen."
                ),
            }

        if name == "robot_estop":
            reason = str(args.get("reason", "mcp_agent_estop"))
            pusher_sent_before = self.runtime._pusher_stop_sent_for_current_hold()
            self.runtime.latch_hold_flags(reason)
            # The gate that serves the cell (and owns the servo bus) is a separate process: latch
            # it too, then finish this runtime's own HOLD. Both results are reported.
            serving = _hold_serving_gate(
                reason,
                root=self.root,
                cell=lambda: {"ruri": self.runtime.hitl.ruri(), "cell_id": self.runtime.hitl.cell_id()},
            )
            out = self.runtime.latch_estop(reason, _pusher_sent_before=pusher_sent_before)
            return {**out, "serving_gate": serving}

        if name == "robot_verify_audit":
            ver = verify_audit_chain(self.root / self.config.audit_path)
            return {
                "valid": ver.valid,
                "record_count": ver.record_count,
                "head_hash": ver.head_hash,
                "error": ver.error,
            }

        if name == "compliance_pack":
            if not self._manifest_exists():
                return self._uninitialized_response("compliance_pack")
            raw_out = str(args.get("output_dir") or "").strip()
            out_dir = (
                Path(raw_out).expanduser().resolve()
                if raw_out and Path(raw_out).is_absolute()
                else ((self.root / raw_out).resolve() if raw_out else None)
            )
            raw_zip = str(args.get("zip_filename") or "graft-compliance-pack.zip").strip()
            safe_zip = Path(raw_zip).name if raw_zip else "graft-compliance-pack.zip"
            if not safe_zip.lower().endswith(".zip"):
                safe_zip += ".zip"
            org = str(args.get("organization") or "").strip() or None
            emb = str(args.get("embodiment") or "").strip() or self.config.embodiment
            pack = generate_compliance_pack(
                self.root,
                output_dir=out_dir,
                zip_filename=safe_zip,
                organization=org,
                embodiment=emb,
            )
            ver = verify_compliance_pack(pack.zip_path)
            if not ver.valid:
                return {
                    "ok": False,
                    "valid": False,
                    "fail_closed": True,
                    "zip_path": str(pack.zip_path),
                    "manifest_sha256": pack.manifest_sha256,
                    "verification": ver.to_dict(),
                }
            return {
                "ok": True,
                "valid": True,
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                "compliance_pack": pack.to_dict(),
                "verification": ver.to_dict(),
                "security_exclusions": dict(pack.manifest.get("security_exclusions", {})),
                "private_keys_exposed": False,
                "safety_boundary": ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
            }

        if name == "ros2_generate_bundle":
            if not self._manifest_exists():
                return self._uninitialized_response("ros2_generate_bundle")
            raw_out = str(args.get("output_dir") or "ros2_bundle").strip() or "ros2_bundle"
            out_path = Path(raw_out).expanduser()
            if not out_path.is_absolute():
                out_path = (self.root / out_path).resolve()
            else:
                out_path = out_path.resolve()
            stack = str(args.get("stack") or "moveit2").strip() or "moveit2"
            emb = str(args.get("embodiment") or "").strip() or self.config.embodiment
            frame_id = str(args.get("frame_id") or "base_link").strip() or "base_link"
            bundle = generate_ros2_launch_bundle(
                self.root,
                out_path,
                embodiment=emb,
                stack=stack,
                frame_id=frame_id,
            )
            return {
                "ok": True,
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                **bundle,
            }

        if name == "vault_status":
            rid = str(args.get("robot_id") or "").strip() or None
            limit = int(args.get("limit", 20))
            res = fetch_vault_status(robot_id=rid, limit=limit)
            return {
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                **res.to_dict(),
            }

        if name == "connect_agent":
            return build_connect_agent_bundle(
                client=str(args.get("client") or "claude"),
                robot=str(args.get("robot") or self.config.embodiment or "ur5e"),
                environment=str(args.get("environment") or "industrial"),
                include_vault=bool(args.get("include_vault", False)),
            )

        if name == "sensor_fabric_status":
            max_bytes = int(args.get("max_bytes", 4096))
            return {
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                **self.runtime.sensor_fabric_status(max_bytes=max_bytes),
            }

        if name == "interop_lease_status":
            recent_limit = max(0, min(100, int(args.get("recent_limit", 20))))
            return {
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                **self.runtime.interop_status(recent_limit=recent_limit),
            }

        if name == "graft_passport_verify":
            from .passport import (
                PASSPORT_FILENAME,
                PASSPORT_LINEAGE_REL_PATH,
                verify_cell_passport,
                verify_passport_lineage,
            )

            mode = str(args.get("mode") or "auto").strip().lower()
            if mode not in {"auto", "passport", "chain"}:
                mode = "auto"
            require_sig = bool(args.get("require_signature", True))

            raw_path = str(args.get("path") or "").strip()
            if raw_path:
                cand = Path(raw_path).expanduser()
                target_path = cand.resolve() if cand.is_absolute() else (self.root / cand).resolve()
            else:
                lineage_default = self.root / PASSPORT_LINEAGE_REL_PATH
                passport_default = self.root / ".robot-gate" / "compliance_pack" / PASSPORT_FILENAME
                if mode == "passport":
                    target_path = passport_default if passport_default.is_file() else (self.root / PASSPORT_FILENAME)
                elif mode == "chain":
                    target_path = lineage_default
                else:
                    target_path = lineage_default if lineage_default.is_file() else passport_default

            raw_key = str(args.get("public_key_path") or "").strip()
            key_path: Path | None = None
            if raw_key:
                kc = Path(raw_key).expanduser()
                key_path = kc.resolve() if kc.is_absolute() else (self.root / kc).resolve()
            else:
                key_candidates = [
                    *(
                        [self.root / self.config.public_key_path]
                        if getattr(self.config, "public_key_path", None)
                        else []
                    ),
                    self.root / ".robot-gate" / "keys" / "cell.pub",
                    self.root / ".robot-gate" / "keys" / "robot_gate.pub.json",
                    self.root / ".robot-gate" / "keys" / "robot_gate.pub.pem",
                    self.root / ".robot-gate" / "keys" / "ed25519_public.pem",
                ]
                key_path = next((p.resolve() for p in key_candidates if p.is_file()), None)

            base_boundary = {
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                "offline_only": True,
                "network_calls": 0,
                "software_pl_sil_credit": 0,
                "replaces_iso_13850_estop": False,
                "safety_boundary": ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
            }

            if not target_path.is_file():
                return {
                    **base_boundary,
                    "ok": False,
                    "valid": False,
                    "mode": mode,
                    "target_path": str(target_path),
                    "errors": [f"Target file not found: {target_path}"],
                }

            try:
                doc = json.loads(target_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                return {
                    **base_boundary,
                    "ok": False,
                    "valid": False,
                    "mode": mode,
                    "target_path": str(target_path),
                    "errors": [f"Unable to parse JSON from {target_path}: {exc}"],
                }

            is_chain = (
                mode == "chain"
                or (
                    mode == "auto"
                    and (
                        isinstance(doc, list)
                        or (isinstance(doc, dict) and isinstance(doc.get("passports"), list))
                    )
                )
            )

            if is_chain:
                if isinstance(doc, dict) and isinstance(doc.get("passports"), list):
                    passports_list = [p for p in doc["passports"] if isinstance(p, dict)]
                elif isinstance(doc, list):
                    passports_list = [p for p in doc if isinstance(p, dict)]
                else:
                    return {
                        **base_boundary,
                        "ok": False,
                        "valid": False,
                        "mode": "chain",
                        "target_path": str(target_path),
                        "errors": ["Lineage file must be a JSON array or object with 'passports' list"],
                    }
                if key_path is None and require_sig:
                    return {
                        **base_boundary,
                        "ok": False,
                        "valid": False,
                        "mode": "chain",
                        "target_path": str(target_path),
                        "errors": ["No public verification key found or supplied (pass public_key_path)"],
                    }
                ver_res = verify_passport_lineage(
                    passports_list,
                    key_path if key_path is not None else {},
                    require_signatures=require_sig,
                    require_pq=bool(args.get("require_pq", False)),
                )
                return {
                    **base_boundary,
                    "ok": bool(ver_res.get("valid")),
                    "valid": bool(ver_res.get("valid")),
                    "mode": "chain",
                    "target_path": str(target_path),
                    "public_key_path": str(key_path) if key_path is not None else None,
                    "result": ver_res,
                }

            if not isinstance(doc, dict):
                return {
                    **base_boundary,
                    "ok": False,
                    "valid": False,
                    "mode": "passport",
                    "target_path": str(target_path),
                    "errors": ["Passport file must contain a JSON object"],
                }
            ver_res = verify_cell_passport(
                doc, key_path, require_signature=require_sig, require_pq=bool(args.get("require_pq", False))
            )
            return {
                **base_boundary,
                "ok": bool(ver_res.get("valid")),
                "valid": bool(ver_res.get("valid")),
                "mode": "passport",
                "target_path": str(target_path),
                "public_key_path": str(key_path) if key_path is not None else None,
                "result": ver_res,
            }

        if name == "graft_registry_check":
            if not self._manifest_exists():
                return self._uninitialized_response("graft_registry_check")
            from .hazard_registry import audit_cell_against_registry

            emb = str(args.get("embodiment") or "").strip() or self.config.embodiment
            raw_overlay = str(args.get("overlay_path") or "").strip()
            overlay_path: Path | None = None
            if raw_overlay:
                ov = Path(raw_overlay).expanduser()
                overlay_path = ov.resolve() if ov.is_absolute() else (self.root / ov).resolve()

            audit_res = audit_cell_against_registry(
                self.root,
                embodiment=emb,
                overlay_path=overlay_path,
            )
            payload = audit_res.to_dict()
            findings_list = payload.get("findings") or []
            covered = [f for f in findings_list if f.get("status") == "COVERED"]
            exposed = [f for f in findings_list if f.get("status") == "EXPOSED"]
            advisory_only = [f for f in findings_list if f.get("status") == "ADVISORY_ONLY"]
            remediations = [
                {
                    "advisory_id": f.get("advisory_id"),
                    "severity": f.get("severity"),
                    "status": f.get("status"),
                    "deny_code": f.get("deny_code"),
                    "reason": f.get("reason"),
                    "remediation_action": f.get("remediation_action"),
                    "recommended_rule": f.get("recommended_rule"),
                }
                for f in findings_list
                if f.get("status") != "COVERED"
            ]
            return {
                "ok": True,
                "plugin_version": PLUGIN_ECOSYSTEM_VERSION,
                "offline_only": True,
                "network_calls": 0,
                "software_pl_sil_credit": 0,
                "replaces_iso_13850_estop": False,
                **payload,
                "covered": covered,
                "exposed": exposed,
                "advisory_only": advisory_only,
                "remediations": remediations,
            }

        if name == "change_status":
            if not self._manifest_exists():
                return self._uninitialized_response("change_status")
            from .changes import status as _ch_status
            from .changes import summarize_change_history

            st = _ch_status(self.root, self.config)
            hist = summarize_change_history(self.root, self.config)
            return {
                "ok": True,
                "offline_only": True,
                "software_pl_sil_credit": 0,
                "replaces_iso_13850_estop": False,
                "status": st,
                "history": hist,
            }

        if name == "eu_compliance_pack":
            if not self._manifest_exists():
                return self._uninitialized_response("eu_compliance_pack")
            from .eu_compliance import EU_PROFILE_NAME

            out_dir = Path(str(args["output_dir"])).expanduser().resolve() if args.get("output_dir") else None
            lang = str(args.get("lang") or "en")
            pack = generate_compliance_pack(
                self.root,
                output_dir=out_dir,
                organization=str(args["organization"]) if args.get("organization") else None,
                embodiment=str(args["embodiment"]) if args.get("embodiment") else None,
                profile=EU_PROFILE_NAME,
                lang=lang,
            )
            return {
                "ok": True,
                "offline_only": True,
                "software_pl_sil_credit": 0,
                "replaces_iso_13850_estop": False,
                "lang": lang,
                **pack.to_dict(),
            }

        if name == "cra_hardening_check":
            from .cra_sbom import run_cra_hardening_check

            bind_host = str(args.get("bind_host") or "127.0.0.1")
            rep = run_cra_hardening_check(self.root, self.config, bind_host=bind_host)
            return {
                "ok": True,
                "offline_only": True,
                **rep.to_dict(),
            }

        if name == "spoc_status":
            from .spoc import check_spoc_authority

            requester = str(args.get("requester") or "ai_planner")
            res = check_spoc_authority(self.root, requester=requester)
            return {
                "ok": True,
                "offline_only": True,
                **res.to_dict(),
            }

        if name == "annex_m_check":
            from .mechanics import check_collaborative_contact_limits

            body_region = str(args.get("body_region") or "")
            force_n = float(args.get("force_n", 0.0))
            pressure = float(args["pressure_n_cm2"]) if args.get("pressure_n_cm2") is not None else None
            raw_mode = args.get("contact_mode")
            raw_transient = args.get("transient")
            if raw_transient is not None and not isinstance(raw_transient, bool):
                return {"ok": False, "allowed": False, "error": "transient must be a boolean"}
            if raw_mode is not None and raw_transient is not None:
                expected = "transient" if raw_transient else "quasi_static"
                if str(raw_mode) != expected:
                    return {
                        "ok": False,
                        "allowed": False,
                        "error": f"conflicting contact_mode={raw_mode!r} and transient={raw_transient!r}",
                    }
            if raw_mode is not None:
                mode = str(raw_mode)
            elif raw_transient is not None:
                mode = "transient" if raw_transient else "quasi_static"
            else:
                mode = "quasi_static"
            if mode not in ("quasi_static", "transient"):
                return {"ok": False, "allowed": False, "error": f"invalid contact_mode: {mode!r}"}
            verdict = check_collaborative_contact_limits(
                body_region,
                force_n=force_n,
                pressure_n_cm2=pressure,
                contact_mode=mode,
            )
            return {
                "ok": True,
                "offline_only": True,
                **verdict.to_dict(),
            }

        if name == "pld_evidence_export":
            from .pld_evidence import export_pld_evidence_bundle

            out_p = (
                Path(str(args["output_path"])).expanduser().resolve()
                if args.get("output_path")
                else (self.root / ".robot-gate" / "pld_evidence_bundle.json")
            )
            bundle = export_pld_evidence_bundle(
                self.root,
                self.config,
                since=str(args["since"]) if args.get("since") else None,
                until=str(args["until"]) if args.get("until") else None,
                redact_secrets=bool(args.get("redact_secrets", True)),
                output_path=out_p,
            )
            return {
                "ok": True,
                "offline_only": True,
                "software_pl_sil_credit": 0,
                "path": str(out_p),
                "entry_count": len(bundle.get("entries") or []),
                "redacted_field_count": int(bundle.get("redacted_field_count", 0)),
                "bundle_id": bundle.get("bundle_id"),
            }

        if name == "eu_shadow_report":
            if not self._manifest_exists():
                return self._uninitialized_response("eu_shadow_report")
            from .eu_shadow import generate_eu_shadow_report

            out_dir = Path(str(args["output_dir"])).expanduser().resolve() if args.get("output_dir") else None
            lang = str(args.get("lang") or "en")
            res = generate_eu_shadow_report(self.root, output_dir=out_dir, lang=lang)
            return {
                "ok": True,
                "offline_only": True,
                "software_pl_sil_credit": 0,
                **res.to_dict(),
            }

        if name == "cell_memory_status":
            from .cell_memory import (
                CELL_MEMORY_SAFETY_NOTICE,
                get_active_memory_summary,
                list_memory_packs,
                load_cell_memory,
                verify_cell_memory,
            )

            verify_flag = bool(args.get("verify", False))
            summary = get_active_memory_summary(self.root, verify=verify_flag)
            packs = list_memory_packs(self.root)
            out: dict[str, Any] = {
                "ok": True,
                **summary,
                "packs": packs.get("packs", []),
                "safety_notice": CELL_MEMORY_SAFETY_NOTICE,
            }
            if verify_flag and summary.get("present"):
                out["verification"] = verify_cell_memory(
                    self.root,
                    require_pq=bool(args.get("require_pq", False)),
                )
            if bool(args.get("include_entries", False)) and summary.get("present"):
                out["entries"] = list(load_cell_memory(self.root).get("entries") or [])
            return out

        if name == "cell_memory_remember":
            from .cell_memory import remember_entry

            return remember_entry(
                self.root,
                label=str(args.get("label") or ""),
                entry_id=args.get("entry_id"),
                role=str(args.get("role") or "object"),
                policy=str(args.get("policy") or "allow"),
                hazard_tags=args.get("hazard_tags") or (),
                size_mm=args.get("size_mm"),
                xyz_m=args.get("xyz_m"),
                grasp_prior=args.get("grasp_prior"),
                source_tier=str(args.get("source_tier") or "T2"),
                confidence=float(args.get("confidence", 0.90)),
                pack_id=args.get("pack_id"),
            )

        if name == "cell_memory_recall":
            from .cell_memory import evaluate_micro_head, recall_entry

            rec = recall_entry(
                self.root,
                query_id=args.get("query_id"),
                query_label=str(args.get("query_label") or ""),
                query_role=str(args.get("query_role") or ""),
                size_mm=args.get("size_mm"),
                xyz_m=args.get("xyz_m"),
                servo_load_pct=args.get("servo_load_pct"),
                threshold=args.get("threshold"),
                top_k=int(args.get("top_k", 3)),
                pack_id=args.get("pack_id"),
            )
            if bool(args.get("evaluate_micro_head", False)):
                rec["micro_head"] = evaluate_micro_head(
                    self.root,
                    visual_embedding=(rec.get("matched_entry") or {}).get("visual_embedding"),
                    size_mm=args.get("size_mm") or (rec.get("matched_entry") or {}).get("size_mm"),
                    joints_deg=args.get("joints_deg"),
                    servo_load_pct=args.get("servo_load_pct"),
                    following_error_deg=args.get("following_error_deg"),
                    grasp_prior=rec.get("grasp_prior"),
                )
            return rec

        if name == "cell_memory_swap":
            from .cell_memory import swap_memory_pack

            return swap_memory_pack(
                self.root,
                str(args.get("pack_id") or ""),
                create_if_missing=bool(args.get("create_if_missing", False)),
                require_pq=bool(args.get("require_pq", False)),
            )

        if name == "cell_memory_adapters":
            from .cell_memory import (
                CELL_MEMORY_SAFETY_NOTICE,
                activate_adapter,
                get_active_memory_summary,
                load_cell_memory,
                register_adapter,
                verify_cell_memory,
            )

            action = str(args.get("action") or "list").strip().lower()
            if action == "list":
                summary = get_active_memory_summary(self.root)
                adapters: list[dict[str, Any]] = []
                if summary.get("present"):
                    adapters = list(load_cell_memory(self.root).get("adapters") or [])
                return {
                    "ok": True,
                    "pack_id": summary.get("pack_id"),
                    "pack_sha256": summary.get("pack_sha256"),
                    "adapters": adapters,
                    "active_adapters": summary.get("active_adapters", []),
                    "safety_notice": CELL_MEMORY_SAFETY_NOTICE,
                    "safety_credit": "0_PL_SIL",
                }
            if action == "register":
                return register_adapter(
                    self.root,
                    adapter_id=str(args.get("adapter_id") or ""),
                    kind=str(args.get("kind") or "lora_vlm"),
                    base_model=str(args.get("base_model") or "gemma4:e2b"),
                    backend=str(args.get("backend") or "ollama"),
                    path_or_ref=str(args.get("path_or_ref") or ""),
                    sha256=args.get("sha256"),
                    size_mb=args.get("size_mb"),
                    eval_metrics=args.get("eval_metrics"),
                    active=bool(args.get("active", False)),
                )
            if action in ("activate", "deactivate"):
                return activate_adapter(
                    self.root,
                    str(args.get("adapter_id") or ""),
                    active=(action == "activate"),
                )
            if action == "verify":
                return verify_cell_memory(
                    self.root,
                    require_pq=bool(args.get("require_pq", False)),
                    check_adapters=True,
                )
            raise ValueError(f"Unsupported cell_memory_adapters action: {action!r}")

        if name == "cell_memory_export":
            from .cell_memory import export_training_jsonl

            return export_training_jsonl(
                self.root,
                out_path=args.get("out_path"),
                include_audit_log=bool(args.get("include_audit_log", True)),
                include_bench_record=bool(args.get("include_bench_record", True)),
            )

        if name == "robot_handover":
            from .handover_wizard import (
                format_handover_summary,
                run_handover,
                verify_handover_bundle,
            )

            verify_path = args.get("verify_path")
            if verify_path:
                v_res = verify_handover_bundle(
                    Path(str(verify_path)).expanduser().resolve(),
                    require_pq=bool(args.get("require_pq", False)),
                )
                return {
                    "ok": v_res.valid,
                    "safety_credit": "0_PL_SIL",
                    "verification": v_res.to_dict(),
                }

            target_dir = Path(str(args["workspace_dir"])).expanduser().resolve() if args.get("workspace_dir") else self.root
            h_res = run_handover(
                workspace_dir=target_dir,
                preset=str(args.get("preset") or "ur5e"),
                organization=args.get("organization"),
                integrator=args.get("integrator"),
                engineer=args.get("engineer"),
                commissioned_date=args.get("commissioned_date"),
                partner_id=args.get("partner_id"),
                rrn=args.get("rrn"),
                risk_assessment_ref=args.get("risk_assessment_ref"),
                lang=str(args.get("lang") or "en"),
                out=args.get("out"),
                require_pq=bool(args.get("require_pq", False)),
                force=bool(args.get("force", False)),
            )
            return {
                **h_res.to_dict(),
                "summary": format_handover_summary(h_res),
            }

        if name == "swarm_board_status":
            scope_uri = args.get("scope_uri")
            limit = int(args.get("limit", 50))
            return self.runtime.swarm_board_snapshot(scope_uri=scope_uri, limit=limit)

        if name == "swarm_create_task":
            _code, body = self.runtime.swarm_create_task(args)
            return body

        if name == "swarm_claim_task":
            task_id = str(args.get("task_id") or "").strip()
            _code, body = self.runtime.swarm_claim_task(task_id, args)
            return body

        if name == "swarm_complete_task":
            task_id = str(args.get("task_id") or "").strip()
            _code, body = self.runtime.swarm_complete_task(task_id, args)
            return body

        if name == "swarm_segment_hold":
            payload = {
                "scope_uri": args.get("scope_uri"),
                "reason": str(args.get("reason") or "mcp_swarm_segment_hold"),
                "source": str(args.get("source") or "mcp_agent"),
                "latch_local_cell": bool(args.get("latch_local_cell", False)),
            }
            return self.runtime.swarm_engage_hold(payload)

        raise KeyError(f"Unknown MCP tool '{name}'")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        # Notifications have no id and expect no response
        if method == "notifications/initialized" or (req_id is None and method != "initialize"):
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    # The client's version when we support it, otherwise our latest (MCP lifecycle).
                    "protocolVersion": (
                        params.get("protocolVersion")
                        if params.get("protocolVersion") in SUPPORTED_PROTOCOL_VERSIONS
                        else MCP_PROTOCOL_VERSION
                    ),
                    "capabilities": {"tools": {}, "resources": {}, "prompts": {}},
                    "serverInfo": {
                        "name": "graft-robot-gate",
                        "version": __version__,
                    },
                    "instructions": SAFETY_BOUNDARY_STATEMENT,
                },
            }

        if method == "prompts/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"prompts": PROMPT_DEFINITIONS},
            }

        if method == "prompts/get":
            p_name = str(params.get("name") or "").strip()
            p_args = params.get("arguments") or {}
            rendered = _render_prompt(p_name, p_args if isinstance(p_args, dict) else {})
            if rendered is None:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown prompt: {p_name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": rendered,
            }

        if method == "resources/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"resources": RESOURCE_DEFINITIONS},
            }

        if method == "resources/read":
            uri = str(params.get("uri") or "").strip()
            if uri == "graft://sensors/context":
                ctx = self.runtime.sensor_fabric.to_ai_context()
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "contents": [
                            {
                                "uri": "graft://sensors/context",
                                "mimeType": "application/json",
                                "text": json.dumps(ctx, indent=2),
                            }
                        ]
                    },
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": TOOL_DEFINITIONS},
            }

        if method == "tools/call":
            t_name = str(params.get("name", ""))
            t_args = params.get("arguments") or {}
            try:
                payload = self._call_tool(t_name, t_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, inp: TextIO | None = None, out: TextIO | None = None) -> None:
        reader = inp or sys.stdin
        writer = out or sys.stdout
        for line in reader:
            s = line.strip()
            if not s:
                continue
            try:
                req = json.loads(s)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                writer.write(json.dumps(err) + "\n")
                writer.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                writer.write(json.dumps(resp) + "\n")
                writer.flush()
