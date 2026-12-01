"""Zero-dependency Model Context Protocol (MCP) JSON-RPC 2.0 stdio server (`robot-gate mcp`).

Plug Claude Code, Antigravity, Gemini CLI, or Codex directly into any robot governed by
`ROBOT.md` in 1 config line. Exposes structured, intent-verified robotics, ROS 2 pre-flight & compliance tools:
  - robot_get_status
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

Resources:
  - graft://sensors/context
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from .audit import verify_audit_chain
from .compliance_pack import (
    ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
    generate_compliance_pack,
    verify_compliance_pack,
)
from .gate import GateConfig, run_gate_check
from .intent import (
    DryRunResult,
    IntentPlan,
    PlanExecutionResult,
    dry_run_plan,
    execute_verified_plan,
    freeze_verified_skill,
)
from .manifest import load_manifest
from .ros2_adapter import generate_ros2_launch_bundle
from .server import RobotGateRuntime
from .vault_client import fetch_vault_status

MCP_PROTOCOL_VERSION = "2024-11-05"
PLUGIN_ECOSYSTEM_VERSION = "0.5.0"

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
        "preset": "ur5e",
        "ros2_stack": "moveit2",
        "frame_id": "pelvis_link",
        "hand_family": "bimanual_coordinated",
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
        supported = ["claude", "antigravity", "codex", "gemini", "apple_mlx", "google_gemma4"]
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
                    "command": "python3",
                    "args": ["${CLAUDE_PLUGIN_ROOT}/server/server.py"],
                    "env": server_env,
                },
                "robot-gate": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            }
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Claude Code (Anthropic MCP v0.5.0)"
        install_commands = [
            "claude plugin marketplace add RobotRegistryFoundation/claude-code-plugins",
            "claude plugin install graft-robotics@robotregistryfoundation",
            'uv tool install --upgrade "robot-gate[server]"',
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "antigravity":
        config_filename = "mcp_config.json"
        config_format = "json"
        server_env = {"GRAFT_CELL_URL": "http://127.0.0.1:8785", **vault_env_block}
        config_obj = {
            "mcpServers": {
                "workbench": {
                    "command": "python3",
                    "args": ["${PLUGIN_ROOT}/server/server.py"],
                    "env": server_env,
                },
                "robot-gate": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            }
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Google Antigravity (Side-Pane MCP App v0.5.0)"
        install_commands = [
            "curl -fsSL https://raw.githubusercontent.com/craigm26/antigravity-plugins/main/install.sh | bash -s -- --plugin graft-robotics",
            'uv tool install --upgrade "robot-gate[server]"',
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "codex":
        config_filename = "~/.codex/config.toml"
        config_format = "toml"
        config_obj = None  # type: ignore[assignment]
        env_lines = ['GRAFT_CELL_URL = "http://127.0.0.1:8785"']
        if vault_enabled:
            env_lines.append('GRAFT_VAULT_URL = "https://graftrobotics.ai/api/vault/receipts"')
            env_lines.append('# Export GRAFT_VAULT_API_KEY in your shell for opt-in Fleet Vault sync')
        env_toml = "\n".join(env_lines)
        config_text = (
            "[mcp_servers.graft_robotics]\n"
            'command = "python3"\n'
            'args = ["~/.gemini/config/plugins/graft-robotics/server/server.py"]\n'
            "\n"
            "[mcp_servers.graft_robotics.env]\n"
            f"{env_toml}\n"
            "\n"
            "[mcp_servers.robot_gate]\n"
            'command = "uvx"\n'
            'args = ["robot-gate", "mcp", "--dir", "."]\n'
        )
        client_label = "OpenAI Codex CLI (~/.codex/config.toml)"
        install_commands = [
            "curl -fsSL https://raw.githubusercontent.com/craigm26/antigravity-plugins/main/install.sh | bash -s -- --plugin graft-robotics",
            'uv tool install --upgrade "robot-gate[server]"',
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]
    elif norm_client == "gemini":
        config_filename = "gemini-extension.json"
        config_format = "json"
        server_env = {"GRAFT_CELL_URL": "http://127.0.0.1:8785", **vault_env_block}
        config_obj = {
            "name": "graft-robotics",
            "version": plugin_version,
            "description": "Graft Robotics v0.5.0 deterministic ROS 2 pre-flight boundary & ISO 10218:2025 / EU 2023/1230 compliance MCP extension.",
            "mcpServers": {
                "graft-robotics": {
                    "command": "python3",
                    "args": ["~/.gemini/config/plugins/graft-robotics/server/server.py"],
                    "env": server_env,
                },
                "robot-gate": {
                    "command": "uvx",
                    "args": ["robot-gate", "mcp", "--dir", "."],
                    "env": server_env,
                },
            },
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Google Gemini CLI (gemini-extension.json v0.5.0)"
        install_commands = [
            "curl -fsSL https://raw.githubusercontent.com/craigm26/antigravity-plugins/main/install.sh | bash -s -- --plugin graft-robotics",
            'uv tool install --upgrade "robot-gate[server]"',
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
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
                    "command": "python3",
                    "args": ["~/.gemini/config/plugins/graft-robotics/server/server.py"],
                    "env": {"GRAFT_CELL_URL": "http://127.0.0.1:8785"},
                },
                "robot-gate": {
                    "command": "robot-gate",
                    "args": ["mcp", "--dir", "."],
                    "env": {"GRAFT_CELL_URL": "http://127.0.0.1:8785"},
                },
            },
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Apple Silicon MLX (100% Air-Gapped LAN — Mac mini M4/M5)"
        install_commands = [
            "uv tool install mlx-lm",
            f"mlx_lm.server --model {mlx_model} --host 127.0.0.1 --port 11434",
            'uv tool install --upgrade "robot-gate[server]"',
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
                    "command": "python3",
                    "args": ["~/.gemini/config/plugins/graft-robotics/server/server.py"],
                    "env": {"GRAFT_CELL_URL": "http://127.0.0.1:8785"},
                },
                "robot-gate": {
                    "command": "robot-gate",
                    "args": ["mcp", "--dir", "."],
                    "env": {"GRAFT_CELL_URL": "http://127.0.0.1:8785"},
                },
            },
        }
        config_text = json.dumps(config_obj, indent=2)
        client_label = "Google Gemma 4 / Ollama (100% Local Air-Gapped Edge)"
        install_commands = [
            f"ollama pull {gemma_model}",
            'uv tool install --upgrade "robot-gate[server]"',
            "uv tool install robot-md-gateway --with-executables-from robot-md --with bounded-embodiment --with castor-hal",
        ]

    effective_vault = vault_enabled and not airgapped_client
    if effective_vault:
        vault_note = (
            "Opt-in Hosted Fleet Vault ENABLED (5-year active Cloudflare D1 retention + 10-year "
            "offline-verifiable compliance archive export for EU 2023/1230 Annex IV): set "
            "GRAFT_VAULT_API_KEY in your shell environment, run `robot-gate vault push`, and "
            "inspect drift alerts via `graft_vault_status`. Never upload ITAR/EAR controlled data."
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
        f"You are connected to Graft Robotics v{plugin_version} for `{norm_robot}` "
        f"({robot_profile['label']}) in a `{norm_env}` ({env_spec['label']}) environment.\n"
        "Start strictly in zero-motion L0 OBSERVE mode (do NOT command physical motor motion):\n"
        "1. Read `graft://safety/boundary-policy` and confirm hardwired ISO 13850 E-stop + ISO 13849-1 interlocks.\n"
        "2. Run `robot_get_status` / `graft_world_model_status` and `graft_discover_devices` (read-only) to verify bounds & sensor freshness.\n"
        f"3. Run `robot_run_gate_check(sim_only=True)` and generate a ROS 2 drop-in bundle (`stack='{robot_profile['ros2_stack']}'`, `frame_id='{robot_profile['frame_id']}'`).\n"
        "4. Generate & offline-verify `graft-compliance-pack.zip` (0 private keys) and verify the SHA-256 audit chain.\n"
        "5. Wait for explicit operator MCP Form Elicitation before ever promoting past L0_OBSERVE."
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


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "robot_get_status",
        "description": (
            "Read the robot's current harness mode (sim/armed), ROBOT.md workspace bounds, "
            "exclusion zones, allowed tools, hard receipt latch status, and audit health."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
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
            "Execute a dry-run-approved IntentPlan step-by-step through the default-deny gate, "
            "verifying deterministic sensor postconditions after every step and returning exact "
            "recovery hints if a pick or placement fails."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["goal", "steps"],
            "properties": {
                "goal": {"type": "string"},
                "steps": {"type": "array", "minItems": 1, "items": {"type": "object"}},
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
            "Generate and offline-verify a tamper-evident ISO 10218:2025 & EU (2023/1230) compliance "
            "dossier ZIP (graft-compliance-pack.zip) for this workspace. Fail-closed; strictly excludes "
            "all private keys and .pem files."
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
                    "description": "AI client: claude | antigravity | codex | gemini | apple_mlx | google_gemma4.",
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
                        "Optional path to Ed25519 public verification key (PEM, JWK JSON, or keyring JSON). "
                        "Defaults to workspace's configured public key when present."
                    ),
                },
                "require_signature": {
                    "type": "boolean",
                    "default": True,
                    "description": "Require valid Ed25519 signature verification (default: true, fail-closed).",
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
]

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


class RobotGateMCPServer:
    """Stateful MCP JSON-RPC 2.0 handler backed by RobotGateRuntime."""

    def __init__(self, workspace_root: Path, config: GateConfig) -> None:
        self.root = workspace_root.resolve()
        self.config = config
        self.runtime = RobotGateRuntime(self.root, config)
        self._approved_dry_runs: dict[str, DryRunResult] = {}
        self._last_verified: tuple[IntentPlan, PlanExecutionResult] | None = None

    def _call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "robot_get_status":
            st = self.runtime.status()
            emb = load_manifest(self.root / self.config.manifest_path).get_embodiment(
                self.config.embodiment
            )
            return {
                **st,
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
            sim_only = bool(args.get("sim_only", True))
            rec = run_gate_check(self.root, self.config, sim_only=sim_only)
            return rec.to_dict()

        if name == "robot_dry_run_plan":
            plan = IntentPlan.from_dict(args)
            res = dry_run_plan(self.root, self.config, plan)
            if res.approved:
                self._approved_dry_runs[res.plan_hash] = res
            return res.to_dict()

        if name == "robot_execute_plan":
            plan = IntentPlan.from_dict(args)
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
            res = execute_verified_plan(self.runtime, plan, dry_run=dry)
            if res.succeeded:
                self._last_verified = (plan, res)
            return res.to_dict()

        if name == "robot_freeze_skill":
            if self._last_verified is None:
                return {"ok": False, "error": "No verified passing plan in this session to freeze."}
            plan, exec_res = self._last_verified
            out_path = freeze_verified_skill(
                self.root, self.config, plan, exec_res, str(args["skill_name"])
            )
            return {
                "ok": True,
                "skill_path": str(out_path),
                "verified_plan_hash": plan.plan_hash(),
                "note": "Workspace fingerprint updated; run robot_run_gate_check to sign the new skill.",
            }

        if name == "robot_estop":
            return self.runtime.latch_estop(str(args.get("reason", "mcp_agent_estop")))

        if name == "robot_verify_audit":
            ver = verify_audit_chain(self.root / self.config.audit_path)
            return {
                "valid": ver.valid,
                "record_count": ver.record_count,
                "head_hash": ver.head_hash,
                "error": ver.error,
            }

        if name == "compliance_pack":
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
                        "errors": ["No Ed25519 public verification key found or supplied (pass public_key_path)"],
                    }
                ver_res = verify_passport_lineage(
                    passports_list,
                    key_path if key_path is not None else {},
                    require_signatures=require_sig,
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
            ver_res = verify_cell_passport(doc, key_path, require_signature=require_sig)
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
            mode = str(args.get("contact_mode") or "quasi_static")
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
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": {
                        "name": "graft-robot-gate",
                        "version": __version__,
                    },
                    "instructions": SAFETY_BOUNDARY_STATEMENT,
                },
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
