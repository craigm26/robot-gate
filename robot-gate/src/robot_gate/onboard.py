"""Guided, offline-capable self-serve onboarding wizard for `robot-gate onboard`.

Enables any shop, lab, OEM, benchtop, or EHS user on a Raspberry Pi 5, Mac mini, or
Ubuntu shop PC to self-onboard a robot cell in ~5 minutes without an FDE or machining
specialist:
  - 6 tailored personas: `cnc`, `lab`, `oem`, `benchtop`, `ehs`, `ros2`
  - Two setup depths: `quick` (safe conservative defaults) and `advanced` (custom bounds)
  - Plain-English `?` contextual help at every interactive prompt (what it is, what to
    check in the shop, and the safe default)
  - Strictly read-only optional `--probe-hardware` via `device_discovery.py` (NEVER moves)
  - Generates a signed `ROBOT.md` v1.1 (ML-DSA-65 + Ed25519) (with 6-family Hand HAL & Envelope 0.2
    keep-outs, always starting in `L0_OBSERVE`), `llm-coach-prompt.md`,
    `cell-quickstart.txt`, `gate.yaml`, `envelope.json`, and `hardware_profile.json`
  - Runs an automatic offline `L0 OBSERVE` self-test (signature check, Hand HAL
    physics check, 1 in-bounds ALLOW, 1 keep-out DENY, and RFC 8785 JCS SHA-256 summary)

Safety framing: `robot-gate` is a deterministic, default-deny software pre-flight and
runtime guardrail. It is NOT a safety-rated ISO 13850 emergency stop and never replaces
certified hardwired red mushroom power cutoffs, light curtains, or ISO 13849-1 relays.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from .bounded_bridge import (
    build_envelope_doc,
    sha256_canonical,
    sign_envelope_doc,
    validate_envelope_doc,
)
from .device_discovery import discover_environment_devices
from .gate import CODE_GATE_ALREADY_SERVING, CellFolderServed, GateConfig, refuse_if_served
from .manifest import (
    EmbodimentSpec,
    generate_ed25519_keypair,
    manifest_lock,
    load_manifest,
    sign_manifest,
    verify_manifest_signature,
)
from .mechanics import (
    SUPPORTED_END_EFFECTOR_FAMILIES,
    EndEffectorConfig,
    GraspIntent,
    evaluate_grasp_intent,
)
from .telemetry import StaticBaselineProvider
from .trust import TRUST_POLICIES, TrustLadder, TrustLevel


PERSONA_CHOICES: tuple[str, ...] = ("cnc", "lab", "oem", "benchtop", "ehs", "ros2")
MODE_CHOICES: tuple[str, ...] = ("quick", "advanced")
HAND_FAMILY_CHOICES: tuple[str, ...] = (
    "parallel_2f",
    "concentric_3f",
    "dexterous_5f",
    "vacuum_suction",
    "magnetic_atc",
    "bimanual_coordinated",
)
AI_TIER_CHOICES: tuple[str, ...] = (
    "apple_mlx",
    "google_gemma4",
    "claude",
    "antigravity",
    "ollama",
)


@dataclass(frozen=True)
class PromptHelp:
    explanation: str
    shop_check: str
    safe_default: str


@dataclass(frozen=True)
class PersonaProfile:
    persona: str
    label: str
    summary: str
    default_org: str
    default_robot_name: str
    default_hand_family: str
    default_ai_tier: str
    hal_driver: str
    dof: int
    workspace_box_m: dict[str, list[float]]
    exclusion_boxes_m: list[dict[str, Any]]
    max_tcp_velocity_mps: float
    max_contact_force_n: float
    min_bus_voltage_v: float
    max_temp_c: float
    max_joint_drift_rad: float
    max_tcp_drift_mm: float
    datums_to_teach: tuple[str, ...]
    photo_checklist: tuple[str, ...]


PERSONA_PROFILES: dict[str, PersonaProfile] = {
    "cnc": PersonaProfile(
        persona="cnc",
        label="CNC Machine Shop Tending",
        summary="VMC / lathe machine tending (Haas, Mazak, DMG) with conservative spindle & operator aisle keep-outs.",
        default_org="CNC Machine Shop",
        default_robot_name="cnc_cell_ur5e",
        default_hand_family="parallel_2f",
        default_ai_tier="claude",
        hal_driver="castor_hal.drivers.ur_rtde",
        dof=6,
        workspace_box_m={"x": [-0.65, 0.80], "y": [-0.55, 0.55], "z": [0.05, 0.90]},
        exclusion_boxes_m=[
            {
                "name": "cnc_spindle_head",
                "min": [0.35, -0.25, 0.55],
                "max": [0.85, 0.25, 1.15],
            },
            {
                "name": "operator_front_aisle",
                "min": [-0.75, -0.60, 0.00],
                "max": [-0.48, 0.60, 1.20],
            },
        ],
        max_tcp_velocity_mps=0.40,
        max_contact_force_n=55.0,
        min_bus_voltage_v=46.0,
        max_temp_c=60.0,
        max_joint_drift_rad=0.015,
        max_tcp_drift_mm=0.15,
        datums_to_teach=(
            "raw_billet_nest",
            "cnc_door_window_entry",
            "vise_or_chuck_datum",
        ),
        photo_checklist=(
            "CNC spindle head, tool changer umbrella, and quill clearance",
            "Sliding machine door frame & hardwired ISO 13849-1 door interlock reed switch",
            "Kurt vise or 3-jaw chuck position and coolant nozzle splash zone",
            "Hardwired red ISO 13850 E-stop mushroom button outside the door",
            "Raw stock staging tray and finished-part QC drop table",
        ),
    ),
    "lab": PersonaProfile(
        persona="lab",
        label="Robotics & Humanoid R&D Lab",
        summary="Dexterous & bimanual manipulation lab cell (Asimov-1, Franka, dual-arm) with conservative researcher desk keep-out.",
        default_org="Robotics Research Lab",
        default_robot_name="lab_asimov_1",
        default_hand_family="dexterous_5f",
        default_ai_tier="antigravity",
        hal_driver="castor_hal.drivers.menlo_asimov_radxa_pi5",
        dof=25,
        workspace_box_m={"x": [-0.75, 0.75], "y": [-0.65, 0.65], "z": [0.10, 1.30]},
        exclusion_boxes_m=[
            {
                "name": "researcher_console_keepout",
                "min": [-0.80, -0.70, 0.00],
                "max": [-0.50, 0.70, 1.35],
            },
            {
                "name": "overhead_sensor_rig",
                "min": [-0.40, -0.40, 1.15],
                "max": [0.40, 0.40, 1.45],
            },
        ],
        max_tcp_velocity_mps=0.35,
        max_contact_force_n=40.0,
        min_bus_voltage_v=44.0,
        max_temp_c=60.0,
        max_joint_drift_rad=0.02,
        max_tcp_drift_mm=0.40,
        datums_to_teach=(
            "inbound_tray_center",
            "workbench_manipulation_pad",
            "outbound_drop_zone",
        ),
        photo_checklist=(
            "Overhead stereo/RGB-D sensor mount and lighting truss clearance",
            "Researcher laptop/monitor console side of the bench",
            "Cable harnesses, tether slack, and power supply cutoff",
            "Hardwired red ISO 13850 E-stop button within immediate arm reach",
            "Fragile test objects & calibration target placement",
        ),
    ),
    "oem": PersonaProfile(
        persona="oem",
        label="OEM Machine Builder & System Integrator",
        summary="Repeatable factory automation cell template with guard fence keep-out & ATC tool-bay interlocks.",
        default_org="OEM Robotics Integration",
        default_robot_name="oem_cell_fr5",
        default_hand_family="magnetic_atc",
        default_ai_tier="claude",
        hal_driver="castor_hal.drivers.fairino_fr5",
        dof=6,
        workspace_box_m={"x": [-0.65, 0.80], "y": [-0.55, 0.55], "z": [0.05, 0.90]},
        exclusion_boxes_m=[
            {
                "name": "guard_fence_front",
                "min": [-0.75, -0.60, 0.00],
                "max": [-0.48, 0.60, 1.25],
            },
            {
                "name": "atc_tool_rack_keepout",
                "min": [0.42, -0.45, 0.05],
                "max": [0.78, -0.15, 0.45],
            },
        ],
        max_tcp_velocity_mps=0.45,
        max_contact_force_n=55.0,
        min_bus_voltage_v=44.0,
        max_temp_c=65.0,
        max_joint_drift_rad=0.015,
        max_tcp_drift_mm=0.15,
        datums_to_teach=(
            "infeed_conveyor_datum",
            "fixture_nest_datum",
            "atc_dock_approach",
        ),
        photo_checklist=(
            "Perimeter safety fencing, light curtains, and access gate interlocks",
            "PLC safety relay cabinet (ISO 13849-1) & main disconnect",
            "ATC tool changer rack clearance and lock-pin verification sensor",
            "Infeed/outfeed conveyor pinch zones",
            "All hardwired ISO 13850 E-stop stations around the cell perimeter",
        ),
    ),
    "benchtop": PersonaProfile(
        persona="benchtop",
        label="Benchtop Kitting, QC & Pi 5 Cell",
        summary="Compact desktop arm (SO-ARM101 / Feetech STS3215 on Pi 5 or Mac mini) with strict 20 N force & table keep-out.",
        default_org="Benchtop Automation Cell",
        default_robot_name="so_arm101_bench",
        default_hand_family="parallel_2f",
        default_ai_tier="apple_mlx",
        hal_driver="castor_hal.drivers.feetech_sts3215",
        dof=6,
        workspace_box_m={"x": [-0.20, 0.34], "y": [-0.34, 0.34], "z": [0.02, 0.25]},
        exclusion_boxes_m=[
            {
                "name": "front_monitor_keepout",
                "min": [-0.25, -0.35, 0.01],
                "max": [-0.10, 0.35, 0.30],
            },
            {
                "name": "table_surface_keepout",
                "min": [-0.50, -0.50, -0.20],
                "max": [0.50, 0.50, 0.01],
            },
        ],
        max_tcp_velocity_mps=0.30,
        max_contact_force_n=20.0,
        min_bus_voltage_v=10.5,
        max_temp_c=65.0,
        max_joint_drift_rad=0.04,
        max_tcp_drift_mm=1.0,
        datums_to_teach=(
            "pick_bin_a",
            "kit_tray_center",
            "qc_reject_chute",
        ),
        photo_checklist=(
            "Workbench surface plane (Z = 0.00 m reference) and base mounting clamp",
            "Inline 12 V DC hardware power cutoff switch / desktop red E-stop",
            "USB overhead camera framing of bins and kit tray",
            "Nearby laptop, monitor, or power strip keep-out zone",
            "Small parts bin walls and tray dividers",
        ),
    ),
    "ehs": PersonaProfile(
        persona="ehs",
        label="EHS Safety & Compliance Officer",
        summary="Audit-first, ultra-conservative collaborative bounds (0.25 m/s, 35 N) with strict walkway & pinch keep-outs.",
        default_org="Plant EHS Compliance",
        default_robot_name="ehs_audited_cell",
        default_hand_family="parallel_2f",
        default_ai_tier="google_gemma4",
        hal_driver="castor_hal.drivers.ur_rtde",
        dof=6,
        workspace_box_m={"x": [-0.55, 0.65], "y": [-0.50, 0.50], "z": [0.08, 0.85]},
        exclusion_boxes_m=[
            {
                "name": "operator_walkway_keepout",
                "min": [-0.65, -0.60, 0.00],
                "max": [-0.35, 0.60, 1.30],
            },
            {
                "name": "overhead_pinch_keepout",
                "min": [-0.60, -0.60, 0.78],
                "max": [0.70, 0.60, 1.40],
            },
        ],
        max_tcp_velocity_mps=0.25,
        max_contact_force_n=35.0,
        min_bus_voltage_v=46.0,
        max_temp_c=55.0,
        max_joint_drift_rad=0.01,
        max_tcp_drift_mm=0.10,
        datums_to_teach=(
            "verified_home_datum",
            "safe_pick_datum",
            "safe_place_datum",
        ),
        photo_checklist=(
            "ISO 13850 red mushroom E-stop reachability from every operator stance",
            "ISO 13849-1 safety relay, light curtain, or area laser scanner coverage",
            "ISO/TS 15066 / ANSI R15.06 crushing & shearing pinch points",
            "Painted floor perimeter tape and walkway clearance",
            "Lockout/Tagout (LOTO) main energy isolation disconnect",
        ),
    ),
    "ros2": PersonaProfile(
        persona="ros2",
        label="Commercial ROS 2 / VLA Cell",
        summary="ROS 2 Humble/Iron/Jazzy + MoveIt 2 / VLA cell (UR5e, FR5, xArm6) with pre-flight boundary launch bundle & compliance pack.",
        default_org="ROS 2 Automation Cell",
        default_robot_name="ros2_vla_ur5e",
        default_hand_family="parallel_2f",
        default_ai_tier="claude",
        hal_driver="castor_hal.drivers.ur_rtde",
        dof=6,
        workspace_box_m={"x": [-0.70, 0.75], "y": [-0.60, 0.60], "z": [0.05, 0.92]},
        exclusion_boxes_m=[
            {
                "name": "workcell_spindle_fixture",
                "min": [0.35, -0.25, 0.55],
                "max": [0.78, 0.25, 1.05],
            },
            {
                "name": "operator_front_aisle",
                "min": [-0.75, -0.65, 0.00],
                "max": [-0.48, 0.65, 1.25],
            },
        ],
        max_tcp_velocity_mps=0.40,
        max_contact_force_n=55.0,
        min_bus_voltage_v=46.0,
        max_temp_c=60.0,
        max_joint_drift_rad=0.015,
        max_tcp_drift_mm=0.15,
        datums_to_teach=(
            "ros2_base_link_origin",
            "vla_pick_datum",
            "vla_place_datum",
        ),
        photo_checklist=(
            "Robot base mounting orientation (+X/+Y/+Z axes matching ROS 2 base_link TF)",
            "Workcell fixture, CNC door, or spindle head keep-out boundaries",
            "Overhead RGB-D / wrist camera mount and cable routing slack",
            "Hardwired red ISO 13850 E-stop button and ISO 13849-1 safety relay cabinet",
            "Operator front aisle perimeter and ros2_control host workstation",
        ),
    ),
}


HAND_FAMILY_DESCRIPTIONS: dict[str, str] = {
    "parallel_2f": "2-finger parallel jaw gripper (Robotiq 2F-85/140, SO-ARM jaw, SMC pneumatic)",
    "concentric_3f": "3-jaw concentric chuck / gripper (Schunk PZN-plus, Kitagawa/Haas CNC chuck)",
    "dexterous_5f": "5-finger dexterous hand (Asimov 1, Shadow, Tesollo, Inspire, Ability)",
    "vacuum_suction": "Vacuum / Bernoulli suction cup array (Piab, Schmalz, Festo)",
    "magnetic_atc": "Electromagnetic gripper & Automatic Tool Changer (Schunk EGM, ATI QC)",
    "bimanual_coordinated": "Dual-arm coordinated manipulation (Asimov 1, dual UR5e/FR5/YAM)",
}


AI_TIER_INFO: dict[str, dict[str, str]] = {
    "apple_mlx": {
        "label": "Apple MLX (100% Local on Apple Silicon Mac mini / MacBook)",
        "runtime_hint": "Run locally with `mlx-vlm` (e.g. Qwen2.5-VL / Gemma 4 MLX) — zero shop photos leave your LAN.",
        "setup_cmd": "uv pip install mlx-vlm  # then load a local vision model and paste llm-coach-prompt.md",
    },
    "google_gemma4": {
        "label": "Google Gemma 4 (Local / Edge Multimodal on Pi 5, Jetson, or Workstation)",
        "runtime_hint": "Run Gemma 4 multimodal locally via Ollama, llama.cpp, or Google AI Studio with shop photo attached.",
        "setup_cmd": "ollama run gemma4  # attach shop cell photo + paste llm-coach-prompt.md",
    },
    "claude": {
        "label": "Claude (Claude Code / Claude Desktop with Graft MCP Plugin)",
        "runtime_hint": "Attach a phone photo in Claude Desktop or Claude Code; optionally wire MCP via `robot-gate mcp-config`.",
        "setup_cmd": "robot-gate mcp-config --dir <cell_dir>  # or paste llm-coach-prompt.md into Claude",
    },
    "antigravity": {
        "label": "Antigravity (AGY IDE / CLI with `/remote-shop-onboarding` & Graft MCP)",
        "runtime_hint": "Open this cell folder in Antigravity, attach a photo of the cell, and paste `llm-coach-prompt.md` or run `/remote-shop-onboarding`.",
        "setup_cmd": "robot-gate mcp-config --dir <cell_dir>  # plug into Antigravity MCP config",
    },
    "ollama": {
        "label": "Ollama (100% Air-Gapped Shop PC Local Vision Model)",
        "runtime_hint": "Run an air-gapped local vision model (e.g., `llama3.2-vision`, `qwen2.5vl`, or `gemma4`) with zero cloud traffic.",
        "setup_cmd": "ollama run llama3.2-vision  # attach photo + paste llm-coach-prompt.md",
    },
}


def build_end_effector_dict(hand_family: str, *, persona: str) -> dict[str, Any]:
    """Return a strictly valid ROBOT.md v1.1 `end_effector` mapping for any of the 6 HAL families."""
    if hand_family not in SUPPORTED_END_EFFECTOR_FAMILIES:
        raise ValueError(
            f"Unsupported hand family '{hand_family}'. Choose from: {sorted(SUPPORTED_END_EFFECTOR_FAMILIES)}"
        )

    is_benchtop = persona == "benchtop"

    if hand_family == "parallel_2f":
        if is_benchtop:
            return {
                "name": "so_arm_jaw_2f",
                "family": "parallel_2f",
                "driver": "castor_hal.end_effectors.feetech_sts3215_jaw",
                "max_payload_kg": 0.35,
                "max_accel_mps2": 1.2,
                "stroke_mm": [0.0, 58.0],
                "force_range_n": [2.0, 18.0],
                "slip_safety_factor": 1.8,
                "fragile_mode_cap_n": 14.0,
                "fail_safe_on_software_hold": "maintain_grasp",
                "tcp_offset_m": [0.0, 0.0, 0.08],
            }
        return {
            "name": "robotiq_2f85_primary",
            "family": "parallel_2f",
            "driver": "castor_hal.end_effectors.robotiq_2f85",
            "max_payload_kg": 5.0,
            "max_accel_mps2": 2.0,
            "stroke_mm": [0.0, 85.0],
            "force_range_n": [10.0, 200.0],
            "slip_safety_factor": 1.8,
            "fragile_mode_cap_n": 35.0,
            "fail_safe_on_software_hold": "maintain_grasp",
            "tcp_offset_m": [0.0, 0.0, 0.16],
        }

    if hand_family == "concentric_3f":
        return {
            "name": "concentric_chuck_3f",
            "family": "concentric_3f",
            "driver": "castor_hal.end_effectors.concentric_3f",
            "max_payload_kg": 12.0,
            "max_accel_mps2": 1.5,
            "bore_diameter_mm": [15.0, 120.0],
            "jaw_force_range_n": [40.0, 1500.0],
            "max_chuck_rpm": 2000.0,
            "min_chuck_pressure_bar": 14.0,
            "require_drawbar_locked": True,
            "require_part_seated": True,
            "jaw_mass_kg": 0.30,
            "slip_safety_factor": 1.8,
            "torque_safety_factor": 1.8,
            "fail_safe_on_software_hold": "maintain_grasp",
        }

    if hand_family == "dexterous_5f":
        return {
            "name": "dexterous_5f_hand",
            "family": "dexterous_5f",
            "driver": "castor_hal.end_effectors.asimov_5f_hand",
            "max_payload_kg": 2.5,
            "max_accel_mps2": 1.5,
            "allowed_primitives": [
                "pinch",
                "tripod",
                "power",
                "hook",
                "lateral_key",
                "precision_cylindrical",
            ],
            "max_total_crush_force_n": 38.0,
            "fragile_mode_cap_n": 14.0,
            "max_tendon_tension_n": 28.0,
            "max_tactile_normal_n": 14.0,
            "max_finger_temp_c": 55.0,
            "tactile_feedback_required": True,
            "fail_safe_on_software_hold": "maintain_grasp",
            "per_finger_limits": {
                "thumb": {"max_force_n": 14.0, "max_torque_nm": 0.9, "max_temp_c": 55.0},
                "index": {"max_force_n": 10.0, "max_torque_nm": 0.7, "max_temp_c": 55.0},
                "middle": {"max_force_n": 10.0, "max_torque_nm": 0.7, "max_temp_c": 55.0},
                "ring": {"max_force_n": 8.0, "max_torque_nm": 0.5, "max_temp_c": 55.0},
                "pinky": {"max_force_n": 6.0, "max_torque_nm": 0.4, "max_temp_c": 55.0},
            },
        }

    if hand_family == "vacuum_suction":
        return {
            "name": "vacuum_array_primary",
            "family": "vacuum_suction",
            "driver": "castor_hal.end_effectors.piab_picobot",
            "max_payload_kg": 6.0,
            "max_accel_mps2": 1.8,
            "cup_count": 4,
            "effective_area_cm2": 19.6,
            "min_vacuum_kpa": -62.0,
            "slip_guard_drop_pct": 15.0,
            "pad_friction_coeff": 0.50,
            "slip_safety_factor": 1.8,
            "fail_safe_on_software_hold": "maintain_grasp",
        }

    if hand_family == "magnetic_atc":
        return {
            "name": "magnetic_atc_primary",
            "family": "magnetic_atc",
            "driver": "castor_hal.end_effectors.ati_qc21",
            "max_payload_kg": 10.0,
            "max_accel_mps2": 1.8,
            "ferromagnetic_only": True,
            "max_holding_force_n": 480.0,
            "min_airgap_derating_mm": 0.5,
            "max_airgap_mm": 2.0,
            "require_lock_pin_verified": True,
            "require_spindle_zero_rpm": True,
            "require_flux_verified": True,
            "max_spindle_rpm_for_entry": 0.0,
            "dock_zone_box_m": {
                "min": [-0.45, -0.35, 0.12],
                "max": [-0.25, -0.15, 0.35],
            },
            "fail_safe_on_software_hold": "maintain_grasp",
            "tool_bay": {
                "tool_01_2f85": {
                    "family": "parallel_2f",
                    "driver": "castor_hal.end_effectors.robotiq_2f85",
                    "stroke_mm": [0.0, 85.0],
                    "force_range_n": [10.0, 200.0],
                    "slip_safety_factor": 1.8,
                }
            },
        }

    # bimanual_coordinated
    return {
        "name": "bimanual_coord_primary",
        "family": "bimanual_coordinated",
        "driver": "castor_hal.end_effectors.bimanual_coordinated",
        "max_payload_kg": 5.0,
        "max_combined_payload_kg": 5.0,
        "max_single_arm_payload_kg": 3.0,
        "allowed_load_split_ratio": [0.35, 0.65],
        "min_inter_arm_clearance_m": 0.06,
        "max_opposing_squeeze_n": 42.0,
        "max_sync_skew_ms": 20.0,
        "slip_safety_factor": 1.8,
        "fail_safe_on_software_hold": "maintain_grasp",
        "allowed_coordinated_primitives": [
            "bimanual_crate_lift",
            "hold_and_twist",
            "tension_and_zip",
            "bimanual_carry",
            "bimanual_handoff",
        ],
    }


def _build_selftest_grasp_intent(ee: EndEffectorConfig) -> GraspIntent:
    """Create a deterministic, nominal GraspIntent for the configured Hand HAL family."""
    fam = ee.family
    if fam == "parallel_2f":
        # Safe for both compact benchtop (0.35 kg / 18 N) and industrial cobots (5 kg / 200 N)
        mass = min(0.15, ee.max_payload_kg * 0.5)
        width = min(30.0, ee.stroke_mm[1] * 0.6)
        force = max(ee.force_range_n[0], min(12.0, ee.force_range_n[1] * 0.7))
        return GraspIntent(
            part_id="l0_selftest_sample",
            material="aluminum_6061_t6",
            mass_kg=round(mass, 3),
            grasp_width_mm=round(width, 1),
            commanded_force_n=round(force, 2),
            coolant_wet=False,
        )
    if fam == "concentric_3f":
        return GraspIntent(
            part_id="l0_selftest_round_bar",
            material="steel_1018",
            mass_kg=2.0,
            part_diameter_mm=60.0,
            commanded_force_n=400.0,
            cutting_torque_nm=5.0,
            chuck_rpm=600.0,
            chuck_pressure_bar=20.0,
            drawbar_locked=True,
            part_seated_ok=True,
        )
    if fam == "dexterous_5f":
        return GraspIntent(
            part_id="l0_selftest_cylinder",
            material="aluminum_6061_t6",
            mass_kg=0.4,
            grasp_width_mm=50.0,
            primitive="tripod",
            finger_forces_n={"thumb": 8.0, "index": 6.0, "middle": 6.0},
            finger_torques_nm={"thumb": 0.4, "index": 0.3, "middle": 0.3},
            finger_tendon_tensions_n={"thumb": 10.0, "index": 8.0, "middle": 8.0},
            finger_temps_c={"thumb": 35.0, "index": 34.0, "middle": 34.0},
            tactile_contact_fingers=3,
            tactile_feedback_ok=True,
        )
    if fam == "vacuum_suction":
        return GraspIntent(
            part_id="l0_selftest_plate",
            material="aluminum_6061_t6",
            mass_kg=1.5,
            measured_vacuum_kpa=-70.0,
            active_cup_count=ee.cup_count,
            leak_rate_kpa_s=0.3,
            vacuum_drop_pct=2.0,
            vacuum_loss_detected=False,
            lateral_accel_mps2=0.5,
        )
    if fam == "magnetic_atc":
        return GraspIntent(
            part_id="l0_selftest_steel_block",
            material="steel_1018",
            mass_kg=2.0,
            atc_lock_pin_verified=True,
            spindle_rpm=0.0,
            spindle_enabled=False,
            mag_flux_verified=True,
            airgap_mm=0.2,
            atc_swap_requested=False,
        )
    # bimanual_coordinated
    return GraspIntent(
        part_id="l0_selftest_box",
        material="corrugated_cardboard_ect32",
        mass_kg=1.0,
        coordinated_primitive="bimanual_crate_lift",
        left_arm_ready=True,
        right_arm_ready=True,
        left_force_n=28.0,
        right_force_n=28.0,
        left_payload_kg=0.5,
        right_payload_kg=0.5,
        inter_arm_clearance_m=0.22,
        sync_skew_ms=4.0,
    )


def _sanitize_robot_name(raw: str, fallback: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", raw.strip().replace("-", "_")).strip("_").lower()
    return cleaned or fallback


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _pick_safe_interior_point(emb: EmbodimentSpec) -> tuple[float, float, float]:
    bmin = emb.workspace.bmin
    bmax = emb.workspace.bmax
    candidates = [
        (
            0.5 * (bmin[0] + bmax[0]),
            0.5 * (bmin[1] + bmax[1]),
            bmin[2] + 0.35 * (bmax[2] - bmin[2]),
        ),
        (
            0.5 * (bmin[0] + bmax[0]),
            0.5 * (bmin[1] + bmax[1]),
            0.5 * (bmin[2] + bmax[2]),
        ),
    ]
    for fx in (0.25, 0.50, 0.75):
        for fy in (0.25, 0.50, 0.75):
            for fz in (0.25, 0.50, 0.75):
                candidates.append(
                    (
                        bmin[0] + fx * (bmax[0] - bmin[0]),
                        bmin[1] + fy * (bmax[1] - bmin[1]),
                        bmin[2] + fz * (bmax[2] - bmin[2]),
                    )
                )
    for pt in candidates:
        rounded = (round(pt[0], 4), round(pt[1], 4), round(pt[2], 4))
        ok, _, _ = emb.evaluate_point(
            rounded,
            force_n=min(5.0, emb.max_contact_force_n * 0.25),
            velocity_mps=min(0.10, emb.max_tcp_velocity_mps * 0.5),
            tool_name="arm.move_bounded",
        )
        if ok:
            return rounded
    raise RuntimeError(
        f"No valid safe interior point found in workspace for embodiment '{emb.name}'. "
        "Check that exclusion boxes do not completely cover workspace_box_m."
    )


def _pick_keepout_probe_point(emb: EmbodimentSpec) -> tuple[tuple[float, float, float], str]:
    """Pick a deterministic point strictly inside the primary exclusion zone (preferring workspace overlap)."""
    ws_min, ws_max = emb.workspace.bmin, emb.workspace.bmax
    for ex in emb.exclusions:
        # Prefer overlap with workspace so DENY specifically cites the exclusion zone
        ov_min = [max(ws_min[i], ex.bmin[i]) for i in range(3)]
        ov_max = [min(ws_max[i], ex.bmax[i]) for i in range(3)]
        if all(ov_min[i] < ov_max[i] for i in range(3)):
            pt = tuple(round(0.5 * (ov_min[i] + ov_max[i]), 4) for i in range(3))
            return (pt[0], pt[1], pt[2]), ex.name
    if emb.exclusions:
        ex = emb.exclusions[0]
        pt = tuple(round(0.5 * (ex.bmin[i] + ex.bmax[i]), 4) for i in range(3))
        return (pt[0], pt[1], pt[2]), ex.name
    # Fallback outside workspace +X
    pt = (
        round(ws_max[0] + 0.25, 4),
        round(0.5 * (ws_min[1] + ws_max[1]), 4),
        round(0.5 * (ws_min[2] + ws_max[2]), 4),
    )
    return pt, "workspace_boundary"


@dataclass
class OnboardConfig:
    persona: str
    mode: str
    out_dir: Path
    organization: str
    robot_name: str
    hand_family: str
    ai_tier: str
    signing_kid: str
    workspace_box_m: dict[str, list[float]]
    exclusion_boxes_m: list[dict[str, Any]]
    max_tcp_velocity_mps: float
    max_contact_force_n: float
    probe_hardware: bool = False
    hardwired_estop_acknowledged: bool = True
    with_ros2: bool = False


# ==============================================================================
# INTERACTIVE PROMPT ENGINE WITH PLAIN-ENGLISH `?` HELP AT EVERY STEP
# ==============================================================================
def _print_help(out: Callable[[str], None], help_info: PromptHelp) -> None:
    out("")
    out("  ┌─ Plain-English Help (?) ───────────────────────────────────────────────")
    out(f"  │ What this means : {help_info.explanation}")
    out(f"  │ Check in shop   : {help_info.shop_check}")
    out(f"  │ Safe default    : {help_info.safe_default}")
    out("  └────────────────────────────────────────────────────────────────────────")
    out("")


def _ask_choice(
    prompt: str,
    choices: Sequence[str],
    default: str,
    help_info: PromptHelp,
    *,
    descriptions: dict[str, str] | None = None,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> str:
    output_fn(f"\n{prompt}")
    for idx, c in enumerate(choices, 1):
        desc = f" — {descriptions[c]}" if descriptions and c in descriptions else ""
        mark = " (default)" if c == default else ""
        output_fn(f"  {idx}. {c}{mark}{desc}")
    while True:
        try:
            raw = input_fn(f"Choose [{'/'.join(choices)}] (default: {default}, type ? for help): ")
        except EOFError:
            return default
        ans = raw.strip().lower()
        if ans in ("?", "help", "h"):
            _print_help(output_fn, help_info)
            continue
        if not ans:
            return default
        if ans.isdigit():
            num = int(ans)
            if 1 <= num <= len(choices):
                return choices[num - 1]
        if ans in choices:
            return ans
        output_fn(f"  Please enter one of {', '.join(choices)} (or 1-{len(choices)}), Enter for '{default}', or '?' for help.")


def _ask_text(
    prompt: str,
    default: str,
    help_info: PromptHelp,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> str:
    while True:
        try:
            raw = input_fn(f"{prompt} [default: {default}] (type ? for help): ")
        except EOFError:
            return default
        ans = raw.strip()
        if ans.lower() in ("?", "help"):
            _print_help(output_fn, help_info)
            continue
        return ans or default


def _ask_yes_no(
    prompt: str,
    default: bool,
    help_info: PromptHelp,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        try:
            raw = input_fn(f"{prompt} [{hint}] (type ? for help): ")
        except EOFError:
            return default
        ans = raw.strip().lower()
        if ans in ("?", "help", "h"):
            _print_help(output_fn, help_info)
            continue
        if not ans:
            return default
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        output_fn("  Please enter y, n, Enter for default, or '?' for help.")


def _ask_float(
    prompt: str,
    default: float,
    help_info: PromptHelp,
    *,
    min_val: float,
    max_val: float,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> float:
    while True:
        try:
            raw = input_fn(f"{prompt} [default: {default}] (type ? for help): ")
        except EOFError:
            return default
        ans = raw.strip()
        if ans.lower() in ("?", "help"):
            _print_help(output_fn, help_info)
            continue
        if not ans:
            return default
        try:
            val = float(ans)
        except ValueError:
            output_fn("  Please enter a valid number (e.g. 0.35), Enter for default, or '?' for help.")
            continue
        if not math.isfinite(val) or val < min_val or val > max_val:
            output_fn(f"  Value must be a finite number between {min_val} and {max_val}.")
            continue
        return round(val, 4)


def _ask_box_axis(
    axis: str,
    default_pair: list[float],
    help_info: PromptHelp,
    *,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> list[float]:
    default_str = f"{default_pair[0]}, {default_pair[1]}"
    while True:
        try:
            raw = input_fn(f"  Workspace {axis.upper()} min,max in meters [default: {default_str}] (? for help): ")
        except EOFError:
            return list(default_pair)
        ans = raw.strip()
        if ans.lower() in ("?", "help"):
            _print_help(output_fn, help_info)
            continue
        if not ans:
            return list(default_pair)
        parts = [p.strip() for p in ans.replace(" ", ",").split(",") if p.strip()]
        if len(parts) != 2:
            output_fn("  Enter two numbers separated by a comma, e.g. `-0.60, 0.75`.")
            continue
        try:
            lo, hi = float(parts[0]), float(parts[1])
        except ValueError:
            output_fn("  Both bounds must be finite numbers in meters.")
            continue
        if not (math.isfinite(lo) and math.isfinite(hi)) or lo >= hi:
            output_fn("  Fail-closed check: bounds must be finite and min < max.")
            continue
        return [round(lo, 4), round(hi, 4)]


def gather_onboard_config(
    *,
    persona: str | None = None,
    mode: str | None = None,
    out_dir: str | Path = "./graft-cell",
    organization: str | None = None,
    robot_name: str | None = None,
    hand_family: str | None = None,
    ai_tier: str | None = None,
    non_interactive: bool = False,
    probe_hardware: bool = False,
    with_ros2: bool = False,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
) -> OnboardConfig:
    """Resolve onboarding choices from CLI flags or guided interactive prompts."""
    if non_interactive:
        chosen_persona = persona or "cnc"
        if chosen_persona not in PERSONA_PROFILES:
            raise ValueError(f"Unknown persona '{chosen_persona}'. Choose from: {list(PERSONA_CHOICES)}")
        prof = PERSONA_PROFILES[chosen_persona]
        chosen_mode = mode or "quick"
        if chosen_mode not in MODE_CHOICES:
            raise ValueError(f"Unknown mode '{chosen_mode}'. Choose from: {list(MODE_CHOICES)}")
        chosen_hand = hand_family or prof.default_hand_family
        if chosen_hand not in SUPPORTED_END_EFFECTOR_FAMILIES:
            raise ValueError(f"Unknown hand family '{chosen_hand}'. Choose from: {list(HAND_FAMILY_CHOICES)}")
        chosen_ai = ai_tier or prof.default_ai_tier
        if chosen_ai not in AI_TIER_CHOICES:
            raise ValueError(f"Unknown AI tier '{chosen_ai}'. Choose from: {list(AI_TIER_CHOICES)}")
        chosen_robot = _sanitize_robot_name(robot_name or prof.default_robot_name, prof.default_robot_name)
        chosen_org = (organization or prof.default_org).strip() or prof.default_org
        return OnboardConfig(
            persona=chosen_persona,
            mode=chosen_mode,
            out_dir=Path(out_dir).resolve(),
            organization=chosen_org,
            robot_name=chosen_robot,
            hand_family=chosen_hand,
            ai_tier=chosen_ai,
            signing_kid=f"{chosen_robot}-onboard-1",
            workspace_box_m=copy.deepcopy(prof.workspace_box_m),
            exclusion_boxes_m=copy.deepcopy(prof.exclusion_boxes_m),
            max_tcp_velocity_mps=prof.max_tcp_velocity_mps,
            max_contact_force_n=prof.max_contact_force_n,
            probe_hardware=probe_hardware,
            hardwired_estop_acknowledged=True,
            with_ros2=bool(with_ros2 or chosen_persona == "ros2"),
        )

    # Interactive guided flow
    output_fn("=" * 76)
    output_fn("  Graft Robotics — Guided Offline Cell Onboarding (`robot-gate onboard`)")
    output_fn("  Type `?` at ANY prompt for plain-English help, shop check, & safe default.")
    output_fn("  No robot motion will ever be commanded during onboarding (starts at L0_OBSERVE).")
    output_fn("=" * 76)

    # 1. Persona
    chosen_persona = persona
    if chosen_persona is None:
        chosen_persona = _ask_choice(
            "Step 1/7 · Which shop or team best describes your cell?",
            PERSONA_CHOICES,
            default="cnc",
            descriptions={k: v.summary for k, v in PERSONA_PROFILES.items()},
            help_info=PromptHelp(
                explanation="Picks conservative day-1 reach bounds, keep-out zones, and datum checklist tailored to your environment.",
                shop_check="Look at what the robot sits next to: CNC machine (cnc), research bench/humanoid (lab), customer factory machine (oem), desktop Pi 5 arm (benchtop), plant safety audit (ehs), or commercial ROS 2 / VLA cell (ros2).",
                safe_default="cnc (or ehs if you want the strictest 0.25 m/s / 35 N compliance defaults)",
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )
    prof = PERSONA_PROFILES[chosen_persona]

    # 2. Mode (quick vs advanced)
    chosen_mode = mode
    if chosen_mode is None:
        chosen_mode = _ask_choice(
            "Step 2/7 · Choose setup depth:",
            MODE_CHOICES,
            default="quick",
            descriptions={
                "quick": "5-min guided setup with conservative Envelope 0.2 bounds & instant L0 self-test",
                "advanced": "Customize workspace box dimensions, speed/force caps, keep-out zone, and signing key ID",
            },
            help_info=PromptHelp(
                explanation="'quick' uses tested, conservative day-1 limits so you can start safely in L0_OBSERVE in under 5 minutes. 'advanced' lets you type tape-measured workspace & keep-out coordinates now.",
                shop_check="If you haven't tape-measured your cell yet, pick 'quick' — you can refine keep-outs with your LLM photo coach before ever leaving L0_OBSERVE.",
                safe_default="quick",
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )

    # 3. Organization & Robot Name
    chosen_org = organization
    if chosen_org is None:
        chosen_org = _ask_text(
            "\nStep 3/7 · Shop / Organization name",
            default=prof.default_org,
            help_info=PromptHelp(
                explanation="Printed inside your signed ROBOT.md manifest and offline SHA-256 audit receipts.",
                shop_check="Use your shop, lab, or plant cell name (e.g., 'Acme Precision Bay 2').",
                safe_default=prof.default_org,
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )

    chosen_robot_raw = robot_name
    if chosen_robot_raw is None:
        chosen_robot_raw = _ask_text(
            "Robot / Cell identifier (letters, numbers, underscores)",
            default=prof.default_robot_name,
            help_info=PromptHelp(
                explanation="Unique short name for this robot embodiment in ROBOT.md, gate.yaml, and the Trust Ladder.",
                shop_check="Match the asset tag or machine bay (e.g., 'haas_vf2_ur5e' or 'so_arm101_bench').",
                safe_default=prof.default_robot_name,
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )
    chosen_robot = _sanitize_robot_name(chosen_robot_raw, prof.default_robot_name)

    # 4. End-Effector / Hand HAL Family
    chosen_hand = hand_family
    if chosen_hand is None:
        chosen_hand = _ask_choice(
            "Step 4/7 · Which end-effector / Hand HAL family is mounted on the wrist?",
            HAND_FAMILY_CHOICES,
            default=prof.default_hand_family,
            descriptions=HAND_FAMILY_DESCRIPTIONS,
            help_info=PromptHelp(
                explanation="Activates the matching deterministic grasp-physics & interlock engine in ROBOT.md v1.1 (slip margin, crush cap, chuck RPM, vacuum leak, ATC lock-pin, or bimanual load-split).",
                shop_check="Look at the tool bolted to the robot flange: 2 parallel fingers (parallel_2f), 3-jaw round chuck (concentric_3f), 5-finger hand (dexterous_5f), suction cups (vacuum_suction), magnet/quick-changer (magnetic_atc), or two arms carrying together (bimanual_coordinated).",
                safe_default=prof.default_hand_family,
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )

    # 5. AI Coach Tier
    chosen_ai = ai_tier
    if chosen_ai is None:
        chosen_ai = _ask_choice(
            "Step 5/7 · Which AI assistant will you paste your shop cell photo into?",
            AI_TIER_CHOICES,
            default=prof.default_ai_tier,
            descriptions={k: v["label"] for k, v in AI_TIER_INFO.items()},
            help_info=PromptHelp(
                explanation="Tailors `llm-coach-prompt.md` so your preferred local or cloud AI walks you through taking a cell photo, verifying keep-outs, and teaching datums in plain English.",
                shop_check="Need 100% air-gapped shop privacy? Pick 'apple_mlx' (Mac mini), 'google_gemma4', or 'ollama'. Already using Claude Code or Antigravity? Pick 'claude' or 'antigravity'.",
                safe_default=prof.default_ai_tier,
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )

    # 6. Hardwired ISO 13850 E-Stop Safety Boundary Acknowledgment
    output_fn("")
    estop_ack = _ask_yes_no(
        "Step 6/7 · Confirm you understand Software HOLD is NOT a hardwired ISO 13850 E-stop",
        default=True,
        help_info=PromptHelp(
            explanation="robot-gate provides deterministic software pre-flight checks and Software HOLD latches. It NEVER replaces certified hardwired red mushroom power cutoffs (ISO 13850) or ISO 13849-1 safety relays/light curtains.",
            shop_check="Locate the physical red mushroom E-stop button (or hardwired PSU cutoff on a benchtop arm) and verify it cuts motor power independently of the computer.",
            safe_default="Y (cell stays in zero-motion L0_OBSERVE either way until you explicitly promote it)",
        ),
        input_fn=input_fn,
        output_fn=output_fn,
    )

    # 7. Optional read-only hardware probe
    do_probe = probe_hardware
    if not do_probe:
        do_probe = _ask_yes_no(
            "Step 7/7 · Run read-only hardware discovery now (cameras, mics, serial buses, Wi-Fi — ZERO motion)?",
            default=False,
            help_info=PromptHelp(
                explanation="Passively lists local USB cameras (/dev/video*), serial actuator ports (/dev/ttyACM*), mics, Wi-Fi interfaces, and known LAN peers via device_discovery.py. Never writes to any actuator or commands motion.",
                shop_check="Useful if your USB webcam or Feetech/UR cable is already plugged into this Pi 5 / shop PC.",
                safe_default="N (you can run `robot-gate devices scan` anytime later)",
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )

    workspace_box = copy.deepcopy(prof.workspace_box_m)
    exclusion_boxes = copy.deepcopy(prof.exclusion_boxes_m)
    max_vel = prof.max_tcp_velocity_mps
    max_force = prof.max_contact_force_n
    signing_kid = f"{chosen_robot}-onboard-1"

    if chosen_mode == "advanced":
        output_fn("\n── Advanced Bounds & Provenance Customization ───────────────────────────")
        ws_help = PromptHelp(
            explanation="Defines the outer keep-in cube (in meters, relative to robot base_link) that the tool center point (TCP) is allowed to enter.",
            shop_check="Measure from the center of the robot base with a tape measure. Leave at least 0.10 m margin inside walls, doors, and hard stops.",
            safe_default=str(prof.workspace_box_m),
        )
        workspace_box["x"] = _ask_box_axis("x", workspace_box["x"], ws_help, input_fn=input_fn, output_fn=output_fn)
        workspace_box["y"] = _ask_box_axis("y", workspace_box["y"], ws_help, input_fn=input_fn, output_fn=output_fn)
        workspace_box["z"] = _ask_box_axis("z", workspace_box["z"], ws_help, input_fn=input_fn, output_fn=output_fn)

        max_vel = _ask_float(
            "Max TCP velocity ceiling (m/s)",
            default=max_vel,
            min_val=0.05,
            max_val=1.50,
            help_info=PromptHelp(
                explanation="Hard upper speed limit enforced before motion. Even lower speed scaling applies in L1 (30%) and L2 (60%).",
                shop_check="ISO/TS 15066 collaborative default is 0.25 m/s; typical CNC tending day-1 cap is 0.35-0.45 m/s.",
                safe_default=f"{prof.max_tcp_velocity_mps} m/s",
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )
        max_force = _ask_float(
            "Max contact force ceiling (N)",
            default=max_force,
            min_val=5.0,
            max_val=250.0,
            help_info=PromptHelp(
                explanation="Maximum allowable contact/collision force before deterministic DENY.",
                shop_check="Check your robot manual and part fragility: 20 N for benchtop arms, 35 N for EHS, 55-60 N for industrial cobots.",
                safe_default=f"{prof.max_contact_force_n} N",
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )
        primary_ko_name = _ask_text(
            "Primary keep-out zone name",
            default=str(exclusion_boxes[0]["name"]),
            help_info=PromptHelp(
                explanation="Human-readable name for the main forbidden zone (e.g. cnc_spindle_head, operator_aisle, front_monitor_keepout).",
                shop_check="Name it after the most expensive or human-occupied obstacle inside the robot's reach.",
                safe_default=str(exclusion_boxes[0]["name"]),
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )
        exclusion_boxes[0]["name"] = _sanitize_robot_name(primary_ko_name, str(exclusion_boxes[0]["name"]))
        signing_kid = _ask_text(
            "Manifest signing key ID (kid)",
            default=signing_kid,
            help_info=PromptHelp(
                explanation="Identifier recorded in the `<!-- ROBOT-MD-SIG kid=... -->` cryptographic signature footer.",
                shop_check="Use a shop/year identifier so EHS auditors know which key signed ROBOT.md (e.g. 'shop-bay2-2026').",
                safe_default=signing_kid,
            ),
            input_fn=input_fn,
            output_fn=output_fn,
        )

    return OnboardConfig(
        persona=chosen_persona,
        mode=chosen_mode,
        out_dir=Path(out_dir).resolve(),
        organization=chosen_org,
        robot_name=chosen_robot,
        hand_family=chosen_hand,
        ai_tier=chosen_ai,
        signing_kid=signing_kid,
        workspace_box_m=workspace_box,
        exclusion_boxes_m=exclusion_boxes,
        max_tcp_velocity_mps=max_vel,
        max_contact_force_n=max_force,
        probe_hardware=do_probe,
        hardwired_estop_acknowledged=estop_ack,
        with_ros2=bool(with_ros2 or chosen_persona == "ros2"),
    )


# ==============================================================================
# ARTIFACT RENDERERS: ROBOT.md v1.1, llm-coach-prompt.md, cell-quickstart.txt
# ==============================================================================
def render_robot_md_v1_1(cfg: OnboardConfig) -> str:
    """Render an unsigned ROBOT.md v1.1 manifest valid against manifest.py + mechanics.py."""
    prof = PERSONA_PROFILES[cfg.persona]
    ee_block = build_end_effector_dict(cfg.hand_family, persona=cfg.persona)
    doc: dict[str, Any] = {
        "schema_version": "1.1",
        "organization": cfg.organization,
        "onboarding": {
            "persona": cfg.persona,
            "mode": cfg.mode,
            "ai_coach_tier": cfg.ai_tier,
            "starting_trust_level": TrustLevel.L0_OBSERVE.name,
            "motion_allowed_on_day1": False,
            "hardwired_estop_acknowledged": bool(cfg.hardwired_estop_acknowledged),
            "generated_by": f"robot-gate onboard v{__version__}",
        },
        "hardware_safety_boundary": {
            "statement": SAFETY_BOUNDARY_STATEMENT,
            "iso_13850_hardwired_estop_required": True,
            "iso_13849_safety_relay_required": True,
            "software_hold_is_not_estop": True,
        },
        "embodiments": {
            cfg.robot_name: {
                "hal_driver": prof.hal_driver,
                "dof": prof.dof,
                "starting_trust_level": TrustLevel.L0_OBSERVE.name,
                "workspace_box_m": cfg.workspace_box_m,
                "exclusion_boxes_m": cfg.exclusion_boxes_m,
                "max_tcp_velocity_mps": cfg.max_tcp_velocity_mps,
                "max_contact_force_n": cfg.max_contact_force_n,
                "min_bus_voltage_v": prof.min_bus_voltage_v,
                "max_temp_c": prof.max_temp_c,
                "max_joint_drift_rad": prof.max_joint_drift_rad,
                "max_tcp_drift_mm": prof.max_tcp_drift_mm,
                "allowed_tools": list(EmbodimentSpec.allowed_tools),
                "end_effector": ee_block,
            }
        },
    }
    return yaml.safe_dump(doc, sort_keys=False)


def render_llm_coach_prompt(
    cfg: OnboardConfig,
    *,
    probe_result: dict[str, Any] | None = None,
) -> str:
    """Render `llm-coach-prompt.md` tailored to persona, Hand HAL family, and AI tier."""
    prof = PERSONA_PROFILES[cfg.persona]
    ai_meta = AI_TIER_INFO[cfg.ai_tier]
    ko_lines = "\n".join(
        f"  - `{ex['name']}`: min={ex['min']} m, max={ex['max']} m"
        for ex in cfg.exclusion_boxes_m
    )
    datum_lines = "\n".join(f"  {i}. `{d}`" for i, d in enumerate(prof.datums_to_teach, 1))
    photo_lines = "\n".join(f"  - {item}" for item in prof.photo_checklist)

    hand_checks: dict[str, str] = {
        "parallel_2f": (
            "Verify jaw stroke clearance, dry vs coolant-wet friction (slip safety factor >= 1.8), "
            "and fragile part crush cap before closing jaws."
        ),
        "concentric_3f": (
            "Verify 3-jaw bore diameter range, hydraulic/pneumatic chuck pressure, drawbar lock sensor, "
            "part-seated verification, and centrifugal jaw-force derating at spindle RPM."
        ),
        "dexterous_5f": (
            "Verify per-finger force/torque/temperature limits, tendon tension cap, tactile contact "
            "feedback health, and allowed grasp primitives (pinch, tripod, power, hook)."
        ),
        "vacuum_suction": (
            "Verify active cup count, minimum vacuum threshold (-62 kPa), surface porosity derating "
            "(metal/glass vs cardboard vs foam), and leak-rate / slip-guard drop threshold."
        ),
        "magnetic_atc": (
            "Verify spindle is at 0 RPM before entering ATC dock zone, lock-pin verification sensor is "
            "wired, ferromagnetic part verification is active, and airgap derating is checked."
        ),
        "bimanual_coordinated": (
            "Verify dual-arm load split stays within 35%-65%, minimum inter-arm clearance >= 0.06 m, "
            "opposing squeeze <= 42 N, and sync skew <= 20 ms."
        ),
    }

    probe_section = ""
    if probe_result is not None:
        probe_section = (
            "\n## Read-Only Hardware Probe Snapshot (Zero Motion)\n"
            f"- Discovered devices: **{probe_result.get('discovered_count', 0)}** "
            f"(`{json.dumps(probe_result.get('by_modality', {}))}`)\n"
            "- Policy: Passive discovery only; operator approval is required before attaching any camera, mic, or LAN node.\n"
        )

    return f"""# Graft Robotics — LLM Remote Cell Coach Prompt ({ai_meta['label']})

> **How to use this prompt (No FDE or machining specialist required):**
> 1. Snap 1–2 clear phone photos of your robot cell (wide angle showing robot base, machine/bench, obstacles, and red E-stop button).
> 2. Open **{ai_meta['label']}** ({ai_meta['runtime_hint']}).
> 3. Attach your photo(s) and paste everything below the line.

---

## SYSTEM / COACH INSTRUCTIONS

You are acting as a calm, plain-English **Graft Robotics Remote Shop Onboarding Coach**.
Assume the user is NOT a machining specialist or robotics FDE. Use simple everyday words, short checklists, and tape-measure instructions (in meters or inches — convert inches to meters for YAML).

### Cell Profile (Generated by `robot-gate onboard`)
- **Organization**: `{cfg.organization}`
- **Persona**: `{cfg.persona}` ({prof.label})
- **Setup Depth**: `{cfg.mode}`
- **Robot / Embodiment**: `{cfg.robot_name}` (`{prof.dof}`-DoF, driver `{prof.hal_driver}`)
- **End-Effector / Hand HAL Family**: `{cfg.hand_family}` — {HAND_FAMILY_DESCRIPTIONS[cfg.hand_family]}
- **Starting Trust Level**: **`L0_OBSERVE`** (ZERO motion until signature, bounds, keep-outs, and hardwired E-stop are verified!)
- **Current Workspace Keep-In Box (m)**: `x={cfg.workspace_box_m['x']}, y={cfg.workspace_box_m['y']}, z={cfg.workspace_box_m['z']}`
- **Current Conservative Keep-Out Zones (m)**:
{ko_lines}
- **Speed & Force Ceilings**: `max_tcp_velocity_mps={cfg.max_tcp_velocity_mps}`, `max_contact_force_n={cfg.max_contact_force_n}`
{probe_section}
### Mandatory Safety Boundary (Never Compromise)
{SAFETY_BOUNDARY_STATEMENT}
- **NEVER** tell the operator to bypass or remove a hardwired ISO 13850 red mushroom E-stop or ISO 13849-1 door/light-curtain interlock.
- **ALWAYS** remind the operator that LLM suggestions are untrusted proposals: `robot-gate` validates every coordinate, force, velocity, and keep-out deterministically (fail-closed) and rejects `NaN`/`Inf` or out-of-envelope moves.

### Your 4-Step Coaching Flow for the Attached Photo(s)

1. **Hazard & Keep-Out Check (from the photo)**
   Inspect the photo(s) and ask me to confirm each of these physical checkpoints:
{photo_lines}
   Flag any missing keep-out boxes (walls, clamps, monitors, hoses, operator walkways) and recommend conservative `min`/`max` box bounds in meters.

2. **Hand HAL Check (`{cfg.hand_family}`)**
   Walk me through this end-effector check in plain English:
   - {hand_checks[cfg.hand_family]}

3. **Zero-Jargon Datum Teaching**
   Walk me step-by-step through teaching these {len(prof.datums_to_teach)} shop datums safely (jogging slowly or reading coordinates in `L0_OBSERVE` / `L1_ATOMIC_ASSIST`):
{datum_lines}

4. **Output Structured Refinements (Optional JSON)**
   At the end of our check, output a clean JSON block with only finite numbers (never NaN/Inf) so I can review and update `ROBOT.md` (then re-sign and run `robot-gate check --dir {cfg.out_dir} --sim-only`):
   ```json
   {{
     "robot_name": "{cfg.robot_name}",
     "starting_trust_level": "L0_OBSERVE",
     "hardwired_estop_verified_visually": true,
     "proposed_exclusions_m": [
       {{"name": "example_obstacle", "min": [0.30, -0.20, 0.00], "max": [0.60, 0.20, 0.50]}}
     ],
     "proposed_datums_m": {{
       "{prof.datums_to_teach[0]}": [0.10, 0.00, 0.25]
     }}
   }}
   ```

### Local AI Quick Launch Hint
```bash
{ai_meta['setup_cmd'].replace('<cell_dir>', str(cfg.out_dir))}
```
"""


def render_cell_quickstart(
    cfg: OnboardConfig,
    *,
    selftest: dict[str, Any],
    probe_result: dict[str, Any] | None = None,
    ros2_bundle: dict[str, Any] | None = None,
) -> str:
    """Render a plain-English 1-page `cell-quickstart.txt` operator guide."""
    prof = PERSONA_PROFILES[cfg.persona]
    ai_meta = AI_TIER_INFO[cfg.ai_tier]
    probe_line = (
        f"Hardware Probe (read-only): {probe_result['discovered_count']} device(s) detected {probe_result['by_modality']}"
        if probe_result is not None
        else "Hardware Probe: not run yet (run `robot-gate devices scan` anytime — read-only, zero motion)"
    )

    l0 = TRUST_POLICIES[TrustLevel.L0_OBSERVE]
    l1 = TRUST_POLICIES[TrustLevel.L1_ATOMIC_ASSIST]
    l2 = TRUST_POLICIES[TrustLevel.L2_SUPERVISED_CHAIN]
    l3 = TRUST_POLICIES[TrustLevel.L3_AUTONOMOUS_FROZEN]

    comp_zip = cfg.out_dir / ".robot-gate" / "compliance" / "graft-compliance-pack.zip"
    ros2_section = ""
    ros2_files_lines = ""
    if ros2_bundle is not None:
        launch_file = ros2_bundle["files"]["launch_file"]
        ros2_section = (
            "\n--------------------------------------------------------------------------------\n"
            "2B. ROS 2 PRE-FLIGHT BOUNDARY, COMPLIANCE PACK & CLOUDFLARE CI (ZERO GH ACTIONS)\n"
            "--------------------------------------------------------------------------------\n"
            "Launch the ROS 2 pre-flight boundary interceptor (starts in L0_OBSERVE shadow mode):\n\n"
            f'    ros2 launch "{launch_file}" workspace_dir:="{cfg.out_dir}"\n'
            f'    robot-gate ros2-bridge --dir "{cfg.out_dir}" --mode shadow\n\n'
            "Generate & offline-verify an ISO 10218:2025 & EU 2023/1230 compliance pack:\n\n"
            f'    robot-gate compliance-pack --dir "{cfg.out_dir}" --out "{comp_zip}"\n'
            f'    robot-gate compliance-pack --verify "{comp_zip}"\n\n'
            "Run local / Cloudflare-native CI pre-flight gate (Zero GitHub Actions):\n\n"
            f'    WORKSPACE_DIR="{cfg.out_dir}" bash robot-gate/ci/cloudflare-build.sh\n\n'
            "Opt-in Hosted Fleet Receipt Vault sync (100% offline / zero phone-home when key unset):\n\n"
            f'    robot-gate vault push --dir "{cfg.out_dir}"\n'
        )
        ros2_files_lines = (
            "  - ros2/graft_ros2_gate.launch.py   ROS 2 pre-flight boundary launch file\n"
            "  - ros2/graft_ros2_params.yaml      ROS 2 workspace bounds & topic remapping params\n"
            "  - ros2/README_ROS2.md              ROS 2 MoveIt 2 / UR / FR5 / xArm integration guide\n"
        )

    return f"""================================================================================
GRAFT ROBOTICS — CELL OPERATOR QUICKSTART (1-PAGE GUIDE)
================================================================================
Organization : {cfg.organization}
Cell / Robot : {cfg.robot_name}  ({prof.label})
Hand HAL     : {cfg.hand_family} — {HAND_FAMILY_DESCRIPTIONS[cfg.hand_family]}
AI Coach     : {ai_meta['label']}
Trust Start  : L0_OBSERVE (ZERO MOTION — Day-1 Shadow Safe Default)
Self-Test    : {'PASS' if selftest['passed'] else 'FAIL'}  (SHA-256: {selftest['selftest_sha256'][:16]}...)
{probe_line}

--------------------------------------------------------------------------------
1. START YOUR LOCAL GRAFT CELL CONSOLE (OFFLINE, PORT 8785)
--------------------------------------------------------------------------------
Run this exact command on your Pi 5, Mac mini, or Ubuntu shop PC:

    robot-gate serve --dir "{cfg.out_dir}" --port 8785

Then open in your local browser:

    http://127.0.0.1:8785/

Useful offline CLI checks (zero motion):
    robot-gate check --dir "{cfg.out_dir}" --sim-only
    robot-gate verify-audit --dir "{cfg.out_dir}"
    robot-gate compliance-pack --dir "{cfg.out_dir}" --out "{comp_zip}"
    robot-gate compliance-pack --verify "{comp_zip}"
    WORKSPACE_DIR="{cfg.out_dir}" bash robot-gate/ci/cloudflare-build.sh
    robot-gate vault push --dir "{cfg.out_dir}"
    robot-gate devices scan

Need datum or keep-out coaching? Open `llm-coach-prompt.md` in this folder,
attach a phone photo of your cell, and paste it into {ai_meta['label']}.
{ros2_section}
--------------------------------------------------------------------------------
2. SOFTWARE HOLD vs. HARDWIRED ISO 13850 SHOP E-STOP (READ FIRST!)
--------------------------------------------------------------------------------
{SAFETY_BOUNDARY_STATEMENT}

- SOFTWARE HOLD (in the Graft Cell Console or `robot-gate`):
  Immediately stops sending new motion commands in software and latches the
  deterministic gate in HOLD until an operator clears it and re-runs checks.
  It protects against bad AI plans, keep-out violations, and drift.

- HARDWIRED ISO 13850 RED MUSHROOM E-STOP (and ISO 13849-1 safety relays):
  Physically cuts electrical/pneumatic drive power to the robot motors even if
  the PC freezes, crashes, or loses power. ALWAYS keep your certified red shop
  E-stop within immediate reach and NEVER rely on Software HOLD as an E-stop.

--------------------------------------------------------------------------------
3. HOW PROGRESSIVE TRUST GRADUATION WORKS (L0 -> L1 -> L2 -> L3)
--------------------------------------------------------------------------------
Every new cell ALWAYS starts at L0_OBSERVE. Promotion is strictly evidence-gated
and operator-approved; any fault, drift, or manifest tamper auto-demotes.

  [L0] {l0.label}
       Speed: {int(l0.speed_scale*100)}% | Force: {int(l0.force_scale*100)}% | Motion: BLOCKED
       Goal : {l0.description}
       Exit : {l0.runs_needed_to_graduate} clean verified check(s) + explicit operator promotion.

  [L1] {l1.label}
       Speed: {int(l1.speed_scale*100)}% | Force: {int(l1.force_scale*100)}% | Human approval: EVERY STEP
       Goal : {l1.description}
       Exit : {l1.runs_needed_to_graduate} clean verified run(s) + explicit operator promotion.

  [L2] {l2.label}
       Speed: {int(l2.speed_scale*100)}% | Force: {int(l2.force_scale*100)}% | Human approval: PER CHAIN
       Goal : {l2.description}
       Exit : {l2.runs_needed_to_graduate} clean verified run(s) + explicit operator promotion.

  [L3] {l3.label}
       Speed: {int(l3.speed_scale*100)}% | Force: {int(l3.force_scale*100)}% | Frozen signed YAML skills
       Goal : {l3.description}

--------------------------------------------------------------------------------
4. FILES IN THIS CELL FOLDER
--------------------------------------------------------------------------------
  - ROBOT.md                         signed v1.1 manifest (bounds + Hand HAL)
  - gate.yaml                        Deterministic 4-stage gate config
  - envelope.json                    Signed bounded-embodiment Envelope 0.2
  - hardware_profile.json            Baseline actuator telemetry profile
  - llm-coach-prompt.md              Copy-paste photo coaching prompt for your AI
  - cell-quickstart.txt              This 1-page shop operator guide
{ros2_files_lines}  - .robot-gate/keys/                Local signing key (ML-DSA-65 + Ed25519)
  - .robot-gate/trust_ladder.json    Hash-chained Trust Ladder state (starts L0_OBSERVE)
  - .robot-gate/onboard_selftest.json Offline L0 verification receipt & SHA-256 hashes
================================================================================
"""


# ==============================================================================
# OFFLINE L0 OBSERVE SELF-TEST & WORKSPACE SCAFFOLDING
# ==============================================================================
def run_offline_l0_selftest(
    out_dir: Path,
    cfg: OnboardConfig,
    *,
    gate_cfg: GateConfig,
    envelope_doc: dict[str, Any],
) -> dict[str, Any]:
    """Run deterministic offline L0 OBSERVE self-test (zero hardware motion!)."""
    manifest_path = out_dir / gate_cfg.manifest_path
    pub_key_path = out_dir / str(gate_cfg.public_key_path)

    # 1. Verify the signature on ROBOT.md v1.1
    sig_res = verify_manifest_signature(manifest_path, pub_key_path, expected_kid=cfg.signing_kid)

    # 2. Load manifest + verify Hand HAL config via mechanics.py
    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment(cfg.robot_name)
    ee = emb.get_end_effector()
    if ee is None or ee.family != cfg.hand_family:
        raise RuntimeError(
            f"Hand HAL verification failed: expected family '{cfg.hand_family}', got {ee.family if ee else None}"
        )
    grasp_verdict = evaluate_grasp_intent(ee, _build_selftest_grasp_intent(ee))

    # 3. Validate Envelope 0.2 document
    env_ok, env_note = validate_envelope_doc(envelope_doc)

    # 4. In-bounds move -> MUST ALLOW
    in_pt = _pick_safe_interior_point(emb)
    in_allowed, in_h, in_reason = emb.evaluate_point(
        in_pt,
        force_n=round(min(5.0, emb.max_contact_force_n * 0.25), 2),
        velocity_mps=round(min(0.10, emb.max_tcp_velocity_mps * 0.5), 2),
        tool_name="arm.move_bounded",
    )

    # 5. Keep-out move -> MUST DENY
    ko_pt, ko_name = _pick_keepout_probe_point(emb)
    ko_allowed, ko_h, ko_reason = emb.evaluate_point(
        ko_pt,
        force_n=round(min(5.0, emb.max_contact_force_n * 0.25), 2),
        velocity_mps=round(min(0.10, emb.max_tcp_velocity_mps * 0.5), 2),
        tool_name="arm.move_bounded",
    )

    # 6. Trust Ladder starts safely in L0_OBSERVE (zero motion!)
    trust_path = out_dir / ".robot-gate" / "trust_ladder.json"
    legacy_trust_path = out_dir / ".robot-gate" / "trust_state.json"
    ladder = TrustLadder(legacy_trust_path if (not trust_path.exists() and legacy_trust_path.exists()) else trust_path)
    trust_rec = ladder.get(cfg.robot_name)
    trust_ok = trust_rec.level == TrustLevel.L0_OBSERVE and not TRUST_POLICIES[trust_rec.level].motion_allowed

    passed = all(
        [
            sig_res.valid,
            manifest.schema_version == "1.1",
            env_ok,
            grasp_verdict.allowed,
            in_allowed,
            not ko_allowed,
            trust_ok,
        ]
    )

    core_report: dict[str, Any] = {
        "schema": "robot_gate.onboard_selftest.v1",
        "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "robot_name": cfg.robot_name,
        "persona": cfg.persona,
        "mode": cfg.mode,
        "hand_family": cfg.hand_family,
        "ai_tier": cfg.ai_tier,
        "trust_level": trust_rec.level.name,
        "motion_commanded": False,
        "passed": passed,
        "checks": {
            "ed25519_signature": {
                "passed": sig_res.valid,
                "kid": sig_res.kid,
                "verified_via": sig_res.verified_via,
                "reason": sig_res.reason,
            },
            "envelope_0_2": {
                "passed": env_ok,
                "note": env_note,
            },
            "hand_hal_mechanics": {
                "passed": grasp_verdict.allowed,
                "family": ee.family,
                "decision": grasp_verdict.decision,
                "verdict_sha256": grasp_verdict.verdict_sha256,
                "reasons": list(grasp_verdict.reasons),
            },
            "in_bounds_move": {
                "passed": in_allowed,
                "decision": "ALLOW" if in_allowed else "DENY",
                "target_xyz_m": list(in_pt),
                "h_margin_m": round(in_h, 4),
                "reason": in_reason,
            },
            "keepout_move": {
                "passed": not ko_allowed,
                "decision": "ALLOW" if ko_allowed else "DENY",
                "zone": ko_name,
                "target_xyz_m": list(ko_pt),
                "h_margin_m": round(ko_h, 4),
                "reason": ko_reason,
            },
            "trust_ladder_l0_safe_start": {
                "passed": trust_ok,
                "level": trust_rec.level.name,
                "motion_allowed": TRUST_POLICIES[trust_rec.level].motion_allowed,
            },
        },
        "file_sha256": {
            "ROBOT.md": _sha256_file(manifest_path),
            "envelope.json": _sha256_file(out_dir / "envelope.json"),
            "gate.yaml": _sha256_file(out_dir / "gate.yaml"),
            "hardware_profile.json": _sha256_file(out_dir / gate_cfg.hardware_profile_path),
        },
    }
    core_report["selftest_sha256"] = sha256_canonical(core_report)
    return core_report


def execute_onboard(
    cfg: OnboardConfig,
    *,
    probe_fn: Callable[..., dict[str, Any]] = discover_environment_devices,
) -> dict[str, Any]:
    """Generate the signed cell folder, optional read-only hardware probe, and L0 self-test."""
    root = cfg.out_dir.resolve()
    # Never into a folder a gate serves now: nothing is written (CellFolderServed).
    refuse_if_served(root)
    root.mkdir(parents=True, exist_ok=True)

    # 1. Optional read-only hardware discovery (NEVER commands motion!)
    probe_result: dict[str, Any] | None = None
    if cfg.probe_hardware:
        probe_result = probe_fn(include_local=True, include_lan=True)
        probe_path = root / ".robot-gate" / "hardware_probe.json"
        probe_path.parent.mkdir(parents=True, exist_ok=True)
        probe_path.write_text(json.dumps(probe_result, indent=2) + "\n", encoding="utf-8")

    # 2. Write ROBOT.md v1.1 + signing key + signature (under the manifest lock every writer of
    # ROBOT.md holds) + gate.yaml
    manifest_path = root / "ROBOT.md"
    gate_cfg = GateConfig(
        embodiment=cfg.robot_name,
        require_signed_manifest=True,
        signing_kid=cfg.signing_kid,
    )
    priv_path = root / str(gate_cfg.private_key_path)
    pub_path = root / str(gate_cfg.public_key_path)
    with manifest_lock(root):
        refuse_if_served(root)
        manifest_path.write_text(render_robot_md_v1_1(cfg), encoding="utf-8")
        generate_ed25519_keypair(priv_path, pub_path)
        sign_manifest(manifest_path, priv_path, gate_cfg.signing_kid)
    gate_cfg.save(root / "gate.yaml")

    # 3. Load manifest, generate baseline hardware profile & signed Envelope 0.2
    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment(cfg.robot_name)
    StaticBaselineProvider().read_snapshot(emb).save(root / gate_cfg.hardware_profile_path)

    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
    )
    env_ok, env_note = validate_envelope_doc(env_doc)
    if not env_ok:
        raise RuntimeError(f"Generated Envelope 0.2 failed validation: {env_note}")
    signed_env, _ = sign_envelope_doc(env_doc, priv_path)
    (root / "envelope.json").write_text(json.dumps(signed_env, indent=2) + "\n", encoding="utf-8")

    # 4. Initialize Trust Ladder strictly at L0_OBSERVE
    trust_path = root / ".robot-gate" / "trust_ladder.json"
    legacy_trust_path = root / ".robot-gate" / "trust_state.json"
    if not trust_path.exists() and legacy_trust_path.exists():
        ladder = TrustLadder(legacy_trust_path)
        ladder.state_path = trust_path
    else:
        ladder = TrustLadder(trust_path)
    ladder.get(cfg.robot_name)

    # 5. Run automatic offline L0 OBSERVE self-test
    selftest = run_offline_l0_selftest(root, cfg, gate_cfg=gate_cfg, envelope_doc=env_doc)

    # 5B. Optional ROS 2 pre-flight launch bundle (auto-enabled for `ros2` persona or `--with-ros2`)
    ros2_bundle: dict[str, Any] | None = None
    if cfg.persona == "ros2" or cfg.with_ros2:
        from .ros2_adapter import generate_ros2_launch_bundle

        ros2_bundle = generate_ros2_launch_bundle(
            root,
            root / "ros2",
            embodiment=cfg.robot_name,
            stack="moveit2",
            frame_id="base_link",
        )
        selftest["file_sha256"]["ros2/graft_ros2_gate.launch.py"] = _sha256_file(
            Path(ros2_bundle["files"]["launch_file"])
        )
        selftest["file_sha256"]["ros2/graft_ros2_params.yaml"] = _sha256_file(
            Path(ros2_bundle["files"]["params_file"])
        )
        selftest["file_sha256"]["ros2/README_ROS2.md"] = _sha256_file(
            Path(ros2_bundle["files"]["readme_file"])
        )

    # 6. Write llm-coach-prompt.md and cell-quickstart.txt
    coach_path = root / "llm-coach-prompt.md"
    coach_path.write_text(render_llm_coach_prompt(cfg, probe_result=probe_result), encoding="utf-8")

    quickstart_path = root / "cell-quickstart.txt"
    quickstart_path.write_text(
        render_cell_quickstart(cfg, selftest=selftest, probe_result=probe_result, ros2_bundle=ros2_bundle),
        encoding="utf-8",
    )

    # Record hashes of coach prompt & quickstart in selftest artifact too
    selftest["file_sha256"]["llm-coach-prompt.md"] = _sha256_file(coach_path)
    selftest["file_sha256"]["cell-quickstart.txt"] = _sha256_file(quickstart_path)
    selftest_path = root / ".robot-gate" / "onboard_selftest.json"
    selftest_path.parent.mkdir(parents=True, exist_ok=True)
    selftest_path.write_text(json.dumps(selftest, indent=2) + "\n", encoding="utf-8")

    files_map: dict[str, str] = {
        "robot_md": str(manifest_path),
        "gate_yaml": str(root / "gate.yaml"),
        "envelope_json": str(root / "envelope.json"),
        "hardware_profile": str(root / gate_cfg.hardware_profile_path),
        "llm_coach_prompt": str(coach_path),
        "cell_quickstart": str(quickstart_path),
        "selftest_json": str(selftest_path),
    }
    if ros2_bundle is not None:
        files_map["ros2_launch"] = ros2_bundle["files"]["launch_file"]
        files_map["ros2_params"] = ros2_bundle["files"]["params_file"]
        files_map["ros2_readme"] = ros2_bundle["files"]["readme_file"]

    comp_zip = root / ".robot-gate" / "compliance" / "graft-compliance-pack.zip"
    return {
        "out_dir": str(root),
        "config": {
            **asdict(cfg),
            "out_dir": str(root),
        },
        "files": files_map,
        "ros2_bundle": ros2_bundle,
        "probe_hardware": probe_result,
        "selftest": selftest,
        "serve_command": f'robot-gate serve --dir "{root}" --port 8785',
        "check_command": f'robot-gate check --dir "{root}" --sim-only',
        "compliance_pack_command": f'robot-gate compliance-pack --dir "{root}" --out "{comp_zip}"',
        "compliance_verify_command": f'robot-gate compliance-pack --verify "{comp_zip}"',
        "cloudflare_ci_command": f'WORKSPACE_DIR="{root}" bash robot-gate/ci/cloudflare-build.sh',
        "vault_push_command": f'robot-gate vault push --dir "{root}"',
    }


def format_onboard_summary(result: dict[str, Any]) -> str:
    """Format a crisp human-readable onboarding & SHA-256 self-test verification summary."""
    cfg = result["config"]
    st = result["selftest"]
    checks = st["checks"]
    lines = [
        "",
        "=" * 76,
        f"  Graft Cell Onboarded -> {result['out_dir']}",
        "=" * 76,
        f"  Persona / Mode : {cfg['persona']} ({cfg['mode']})",
        f"  Robot / Hand   : {cfg['robot_name']} | Hand HAL: {cfg['hand_family']}",
        f"  AI Coach Tier  : {cfg['ai_tier']} ({AI_TIER_INFO[cfg['ai_tier']]['label']})",
        f"  Trust Start    : {st['trust_level']} (ZERO motion — safe Day-1 default)",
    ]
    if result["probe_hardware"] is not None:
        pr = result["probe_hardware"]
        lines.append(
            f"  Hardware Probe : {pr['discovered_count']} device(s) (read-only, zero motion) {pr['by_modality']}"
        )
    artifact_lines = [
        "",
        "  Generated Cell Artifacts:",
        f"    - ROBOT.md            (v1.1 signed, sha256={st['file_sha256']['ROBOT.md'][:16]}...)",
        f"    - llm-coach-prompt.md (photo coach prompt,  sha256={st['file_sha256']['llm-coach-prompt.md'][:16]}...)",
        f"    - cell-quickstart.txt (1-page shop guide,   sha256={st['file_sha256']['cell-quickstart.txt'][:16]}...)",
        f"    - envelope.json       (Envelope 0.2 signed, sha256={st['file_sha256']['envelope.json'][:16]}...)",
        f"    - gate.yaml           (4-stage gate config, sha256={st['file_sha256']['gate.yaml'][:16]}...)",
    ]
    if result.get("ros2_bundle") is not None:
        artifact_lines.extend(
            [
                f"    - ros2/graft_ros2_gate.launch.py (ROS 2 launch, sha256={st['file_sha256']['ros2/graft_ros2_gate.launch.py'][:16]}...)",
                f"    - ros2/graft_ros2_params.yaml    (ROS 2 params, sha256={st['file_sha256']['ros2/graft_ros2_params.yaml'][:16]}...)",
            ]
        )
    lines.extend(artifact_lines)
    lines.extend(
        [
            "",
            f"  Offline L0 OBSERVE Self-Test: {'PASS' if st['passed'] else 'FAIL'}",
            f"    [{'PASS' if checks['ed25519_signature']['passed'] else 'FAIL'}] Signature : kid={checks['ed25519_signature']['kid']} ({checks['ed25519_signature']['verified_via']})",
            f"    [{'PASS' if checks['envelope_0_2']['passed'] else 'FAIL'}] Envelope 0.2      : {checks['envelope_0_2']['note']}",
            f"    [{'PASS' if checks['hand_hal_mechanics']['passed'] else 'FAIL'}] Hand HAL ({checks['hand_hal_mechanics']['family']}) : {checks['hand_hal_mechanics']['decision']} ({checks['hand_hal_mechanics']['verdict_sha256'][:23]}...)",
            f"    [{'PASS' if checks['in_bounds_move']['passed'] else 'FAIL'}] In-bounds move    : {checks['in_bounds_move']['decision']} @ {checks['in_bounds_move']['target_xyz_m']} (h={checks['in_bounds_move']['h_margin_m']}m)",
            f"    [{'PASS' if checks['keepout_move']['passed'] else 'FAIL'}] Keep-out move     : {checks['keepout_move']['decision']} @ {checks['keepout_move']['target_xyz_m']} ({checks['keepout_move']['zone']}, h={checks['keepout_move']['h_margin_m']}m)",
            f"    [{'PASS' if checks['trust_ladder_l0_safe_start']['passed'] else 'FAIL'}] Trust Ladder      : {checks['trust_ladder_l0_safe_start']['level']} (motion_allowed={checks['trust_ladder_l0_safe_start']['motion_allowed']})",
            f"    Verification SHA-256 : {st['selftest_sha256']}",
            "",
            "  Safety Reminder:",
            f"    {SAFETY_BOUNDARY_STATEMENT}",
            "",
            "  Next Steps:",
            f"    1. Start local Cell Console : {result['serve_command']}",
            f"    2. Run full 4-stage gate    : {result['check_command']}",
            f"    3. Compliance / CI / Vault  : {result['compliance_pack_command']}",
            f"                                  {result['compliance_verify_command']}",
            f"                                  {result['cloudflare_ci_command']}",
            f"                                  {result['vault_push_command']}  (opt-in; offline when key unset)",
            f"    4. Open llm-coach-prompt.md + a photo of your cell in {cfg['ai_tier']} to verify keep-outs & datums.",
            "=" * 76,
        ]
    )
    return "\n".join(lines)


def run_onboard_cli(
    *,
    persona: str | None = None,
    mode: str | None = None,
    quick: bool = False,
    advanced: bool = False,
    out_dir: str | Path = "./graft-cell",
    organization: str | None = None,
    robot_name: str | None = None,
    hand_family: str | None = None,
    ai_tier: str | None = None,
    non_interactive: bool = False,
    probe_hardware: bool = False,
    with_ros2: bool = False,
    as_json: bool = False,
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], None] = print,
    probe_fn: Callable[..., dict[str, Any]] = discover_environment_devices,
) -> int:
    """Entry point invoked by `robot-gate onboard`."""
    if quick and advanced:
        print("error: cannot combine --quick and --advanced", file=sys.stderr)
        return 2
    resolved_mode = mode
    if quick:
        resolved_mode = "quick"
    elif advanced:
        resolved_mode = "advanced"

    cfg = gather_onboard_config(
        persona=persona,
        mode=resolved_mode,
        out_dir=out_dir,
        organization=organization,
        robot_name=robot_name,
        hand_family=hand_family,
        ai_tier=ai_tier,
        non_interactive=non_interactive,
        probe_hardware=probe_hardware,
        with_ros2=with_ros2,
        input_fn=input_fn,
        output_fn=output_fn,
    )
    try:
        result = execute_onboard(cfg, probe_fn=probe_fn)
    except CellFolderServed as exc:
        # The same words and exit code as every command that writes a new cell.
        if as_json:
            output_fn(json.dumps({"ok": False, "code": CODE_GATE_ALREADY_SERVING, "error": str(exc)}, indent=2))
        else:
            print(str(exc), file=sys.stderr)
        return 2
    if as_json:
        output_fn(json.dumps(result, indent=2))
    else:
        output_fn(format_onboard_summary(result))
    return 0 if result["selftest"]["passed"] else 1


__all__ = [
    "AI_TIER_CHOICES",
    "AI_TIER_INFO",
    "HAND_FAMILY_CHOICES",
    "HAND_FAMILY_DESCRIPTIONS",
    "MODE_CHOICES",
    "OnboardConfig",
    "PERSONA_CHOICES",
    "PERSONA_PROFILES",
    "PersonaProfile",
    "PromptHelp",
    "build_end_effector_dict",
    "execute_onboard",
    "format_onboard_summary",
    "gather_onboard_config",
    "render_cell_quickstart",
    "render_llm_coach_prompt",
    "render_robot_md_v1_1",
    "run_offline_l0_selftest",
    "run_onboard_cli",
]
