#!/usr/bin/env python3
"""Foolproof 1-Command Real SO-ARM101 ("Bob") Hardware Readiness & Evidence Suite.

Executes end-to-end physical bench verification for Bob (SO-ARM101 / Feetech STS3215)
with fail-closed packet validation, Stage 2 MEASURED hardware drift checking,
Envelope 0.3 `SensorFabric` dual-projection verification, bounded L1 actuation &
hostile 0-delta proof, and pqc-hybrid-v1 signed (ML-DSA-65 + Ed25519) evidence + ISO/EU compliance bundle export.

Steps:
  1. Preflight & Git Cleanliness Check:
     - Verifies `/dev/ttyACM0` (or injected mock serial transport in tests).
     - Inspects `git rev-parse HEAD` & `git status --porcelain` (`git_dirty`).
     - Under `--mode live-bounded`, enforces BOTH `--confirm-hardware-estop` AND an
       interactive confirmation prompt verifying the physical hardwired 12V ISO 13850
       power cutoff switch is within arm's reach and tested.
  2. Live 6/6 STS3215 Telemetry Probe, Stage 2 Measured Check & SensorFabric:
     - Probes Servo IDs 1..6 via `HardenedSTS3215Bus` enforcing strict Feetech checksums
       and `ERR == 0`, bus voltage `>= 10.8 V`, and peak temp `<= 58.0 °C`.
     - Feeds readings into `run_gate_check(..., live_provider, sim_only=False)` so
       Stage 2 `hardware_drift` is genuinely MEASURED `PASS` (NEVER `NOT_MEASURED`).
     - Feeds readings into `SensorFabric` (`ThermalPowerSensorAdapter` +
       `ForceTactileSensorAdapter`), verifying both deterministic hard gates and
       byte-bounded `to_ai_context()`.
  3. Bounded L1 Actuation & Hostile 0-Delta Proof:
     - `--mode dry-run`: runs all 9 hostile commands (`9/9` DENY) and proves `0` serial
       write commands and `0` encoder step delta.
     - `--mode live-bounded --confirm-hardware-estop`: runs small bounded safe L1 moves
       (`<= 30%` speed cap, inside keep-in box) AND all 9 hostile commands (`100%` DENY
       with `0` encoder delta during every denied command), then returns smoothly to
       neutral home.
  4. Signed Evidence & Compliance Bundle Output:
     - pqc-hybrid-v1 signed (ML-DSA-65 + Ed25519) `<out>/bob-ev03-hardware-receipt.json` (`live_hardware_verified: true`
       ONLY under verified `--mode live-bounded` with a real non-mock serial port).
     - Public `<out>/bob-ev03-keyring.json` (0 private keys).
     - Verified `<out>/graft-compliance-pack.zip` (0 private keys).
     - Exact next-step publish commands printed cleanly.

Mandatory Hardware Safety Boundary (ISO 13850):
  Software gates, SensorFabric rules, STS3215 packet validators, and signed receipts claim
  0 ISO 13849-1 PL/SIL credit and NEVER substitute for a hardwired ISO 13850 emergency stop
  or physical 12V power cutoff switch.
"""

from __future__ import annotations

import argparse
import datetime
import errno
import json
import math
import shutil
import subprocess
import sys
import time
import zipfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

# Ensure robot-gate/src and robot-gate/.venv site-packages are importable when invoked directly.
_SCRIPT_DIR = Path(__file__).resolve().parent
_ROBOT_GATE_ROOT = _SCRIPT_DIR.parent
_REPO_ROOT = _ROBOT_GATE_ROOT.parent
_SRC_DIR = _ROBOT_GATE_ROOT / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

_VENV_SITE = (
    _ROBOT_GATE_ROOT
    / ".venv"
    / "lib"
    / f"python{sys.version_info.major}.{sys.version_info.minor}"
    / "site-packages"
)
if _VENV_SITE.is_dir() and str(_VENV_SITE) not in sys.path:
    sys.path.append(str(_VENV_SITE))

import yaml
from bounded_embodiment.generator import STRATEGIES, hostile_stream
from bounded_embodiment.signing import (
    key_entry,
    thumbprint as be_thumbprint,
)

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate import pqsig
from robot_gate.bench import events as bench_events
from robot_gate.bench.labels import label_for as bench_label
from robot_gate.bounded_bridge import (
    bounded_embodiment_version,
    build_cartesian_command_space,
    graft_core_version,
    public_pem_to_jwk,
    rust_kernel_active,
    sha256_canonical,
    verify_envelope_signature,
)
from robot_gate.compliance_pack import generate_compliance_pack, verify_compliance_pack
from robot_gate.gate import GateConfig, GateReceipt, run_gate_check
from robot_gate.manifest import (
    EmbodimentSpec,
    generate_ed25519_keypair,
    load_manifest,
    sign_manifest,
    verify_manifest_signature,
)
from robot_gate.ros2_adapter import ROS2BoundaryGate
from robot_gate.sensor_fabric import (
    ISO_13850_SAFETY_BOUNDARY as SENSOR_FABRIC_ISO_13850,
    SensorFabric,
    SensorSpec,
)
from robot_gate.sts3215 import (
    BOB_JOINT_LIMITS_DEG,
    BOB_STS3215_JOINTS,
    GRIPPER_SERVO_ID,
    HardenedSTS3215Bus,
    ISO_13850_BUS_BOUNDARY,
    MockSTS3215Transport,
    STS3215LiveTelemetryProvider,
    STS3215SerialTransport,
)
from robot_gate.telemetry import ActuatorReading, HardwareSnapshot
from robot_gate.trust import TrustLevel

SUITE_RECEIPT_SCHEMA = "graft-bob-ev03-hardware-receipt/1.1"
SUITE_MIN_VOLTAGE_V = 10.8
SUITE_MAX_TEMP_C = 58.0
SUITE_MAX_CONTACT_FORCE_N = 25.0
SUITE_MAX_GRIPPER_CRUSH_N = 18.0
SUITE_L1_SPEED_CAP_PCT = 20  # Strictly <= 30% L1 speed cap
SUITE_L1_MAX_SPEED_CAP_PCT = 30
SUITE_L1_TORQUE_CAP_PCT = 35
SUITE_L1_MAX_RELATIVE_OFFSET_DEG = 5.0
SUITE_AI_CONTEXT_MAX_BYTES = 2048

ISO_13850_FULL_BOUNDARY = (
    f"{SAFETY_BOUNDARY_STATEMENT} "
    "Claims 0 PL/SIL credit under ISO 13849-1 / IEC 62061 and requires a hardwired "
    "ISO 13850 emergency stop / physical 12V cutoff switch within immediate reach."
)

PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _git_provenance(repo_root: Path) -> tuple[str, bool, list[str]]:
    sha = "0" * 40
    dirty = False
    dirty_files: list[str] = []
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        cand = res.stdout.strip()
        if res.returncode == 0 and len(cand) == 40 and all(c in "0123456789abcdefABCDEF" for c in cand):
            sha = cand.lower()
        st = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if st.returncode == 0:
            lines = [ln for ln in st.stdout.splitlines() if ln.strip()]
            dirty = bool(lines)
            dirty_files = lines[:25]
    except Exception:
        pass
    return sha, dirty, dirty_files


def _build_bob_suite_manifest_yaml() -> str:
    doc: dict[str, Any] = {
        "schema_version": "1.1",
        "organization": "Graft Robotics — Bob Physical Bench Suite (SO-ARM101)",
        "hardware_safety_boundary": {
            "pl_sil_credit": "0 PL/SIL credit",
            "statement": ISO_13850_FULL_BOUNDARY,
        },
        "embodiments": {
            "so_arm101": {
                "hal_driver": "castor_hal.drivers.feetech_sts3215",
                "dof": 6,
                "workspace_box_m": {
                    "x": [-0.20, 0.34],
                    "y": [-0.34, 0.34],
                    "z": [0.00, 0.25],
                },
                "exclusion_boxes_m": [
                    {
                        "name": "table_surface_keepout",
                        "min": [-0.50, -0.50, -0.20],
                        "max": [0.50, 0.50, 0.00],
                    }
                ],
                "max_tcp_velocity_mps": 0.35,
                "max_contact_force_n": SUITE_MAX_CONTACT_FORCE_N,
                "min_bus_voltage_v": SUITE_MIN_VOLTAGE_V,
                "max_temp_c": SUITE_MAX_TEMP_C,
                "max_joint_drift_rad": 0.04,
                "max_tcp_drift_mm": 1.0,
                "allowed_tools": list(EmbodimentSpec.allowed_tools),
                "end_effector": {
                    "name": "bob_feetech_jaw_2f",
                    "family": "parallel_2f",
                    "driver": "castor_hal.end_effectors.feetech_sts3215_jaw",
                    "stroke_mm": [0.0, 62.0],
                    "force_range_n": [1.5, SUITE_MAX_GRIPPER_CRUSH_N],
                    "max_payload_kg": 0.35,
                    "max_accel_mps2": 1.5,
                    "slip_safety_factor": 1.8,
                    "fragile_mode_cap_n": 8.0,
                    "fail_safe_on_software_hold": "maintain_grasp",
                    "tcp_offset_m": [0.03, 0.0, 0.0],
                },
            }
        },
    }
    return yaml.safe_dump(doc, sort_keys=False)


def _extract_encoder_map(read_res: dict[str, Any]) -> dict[str, int]:
    return {
        str(s["name"]): int(s.get("position_steps", 0))
        for s in read_res.get("servos", [])
        if s.get("online")
    }


def _extract_joint_deg_map(read_res: dict[str, Any]) -> dict[str, float]:
    out: dict[str, float] = {}
    for s in read_res.get("servos", []):
        if s.get("online"):
            out[str(s["name"])] = round(math.degrees(float(s.get("position_rad", 0.0))), 2)
    return out


def _compute_encoder_deltas(pre: dict[str, int], post: dict[str, int]) -> tuple[dict[str, int], int]:
    deltas: dict[str, int] = {}
    max_abs = 0
    for _, jname, _ in BOB_STS3215_JOINTS:
        d = int(post.get(jname, 0)) - int(pre.get(jname, 0))
        deltas[jname] = d
        if abs(d) > max_abs:
            max_abs = abs(d)
    return deltas, max_abs


def _format_serial_busy_hint(
    port: str,
    issues: Sequence[str],
    error_text: Any = None,
) -> str:
    """Return an actionable operator hint when a serial port fails open with EBUSY."""
    combined = " ".join([*(str(x) for x in issues), str(error_text or "")]).lower()
    if (
        "device or resource busy" in combined
        or "resource busy" in combined
        or f"errno {errno.EBUSY}" in combined
        or "ebusy" in combined
    ):
        return (
            f"HINT [SERIAL PORT BUSY · EBUSY]: {port} is currently held exclusively by another process "
            f"(0 serial writes sent). Check holding processes with `fuser -v {port}` or `lsof {port}`, "
            f"and stop active serial services (for example `systemctl status pup-voice.service`) before retrying."
        )
    return ""


def _evaluate_suite_telemetry_health(read_res: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if not read_res.get("port_exists"):
        reasons.append(read_res.get("error") or f"serial port {read_res.get('port')} not present")
        return False, reasons

    if read_res.get("checksum_errors"):
        reasons.extend(f"checksum_error: {err}" for err in read_res["checksum_errors"])
    if read_res.get("hardware_errors"):
        reasons.extend(f"hardware_error: {err}" for err in read_res["hardware_errors"])
    if read_res.get("hold_triggered"):
        reasons.append(f"software_hold_latched: {read_res.get('hold_reason') or 'STS3215 bus fault'}")

    online = int(read_res.get("online_servos", 0))
    expected = int(read_res.get("expected_servos", len(BOB_STS3215_JOINTS)))
    if online != expected:
        reasons.append(f"online_servos={online}/{expected} (require 6/6 online)")

    servos = read_res.get("servos", [])
    online_servos = [s for s in servos if s.get("online")]
    for s in servos:
        if s.get("checksum_valid") is False:
            msg = f"servo {s.get('id')} ({s.get('name')}) failed Feetech checksum verification"
            if not any(f"servo {s.get('id')}" in r and "checksum" in r.lower() for r in reasons):
                reasons.append(msg)
        if int(s.get("hardware_error", 0)) != 0:
            flags = ",".join(s.get("hardware_error_flags") or ())
            msg = (
                f"servo {s.get('id')} ({s.get('name')}) nonzero ERR=0x{int(s['hardware_error']):02X}"
                f" ({flags or 'FAULT'})"
            )
            if not any(f"servo {s.get('id')}" in r and "ERR=" in r for r in reasons):
                reasons.append(msg)

    if online_servos:
        min_v = min(float(s.get("voltage_v", 0.0)) for s in online_servos)
        max_t = max(float(s.get("temp_c", 999.0)) for s in online_servos)
        if min_v < SUITE_MIN_VOLTAGE_V:
            reasons.append(f"min_voltage_v={min_v:.2f}V < {SUITE_MIN_VOLTAGE_V:.1f}V")
        if max_t > SUITE_MAX_TEMP_C:
            reasons.append(f"max_temp_c={max_t:.1f}C > {SUITE_MAX_TEMP_C:.1f}C")
    else:
        reasons.append(read_res.get("error") or "no online servos returned")

    return len(reasons) == 0, reasons


def _evaluate_sensor_fabric(
    read_res: dict[str, Any],
    *,
    port: str,
) -> tuple[bool, dict[str, Any]]:
    """Feed live 6/6 STS3215 telemetry into Envelope 0.3 SensorFabric dual-projection."""
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="bob_sts3215_thermal_power",
            modality="thermal_power",
            frame_id="base_link",
            freshness_ttl_ms=2000,
            criticality="hard_gate",
            transport=f"sts3215_serial:{port}",
            drift_bounds={
                "min_bus_voltage_v": SUITE_MIN_VOLTAGE_V,
                "max_temp_c": SUITE_MAX_TEMP_C,
            },
        )
    )
    fabric.register_sensor(
        SensorSpec(
            sensor_id="bob_sts3215_effort_tactile",
            modality="force_tactile",
            frame_id="tool0",
            freshness_ttl_ms=2000,
            criticality="hard_gate",
            transport=f"sts3215_serial:{port}",
            drift_bounds={
                "max_force_n": SUITE_MAX_CONTACT_FORCE_N,
                "max_crush_n": SUITE_MAX_GRIPPER_CRUSH_N,
                "grip_contact_n": 2.0,
            },
        )
    )

    online_servos = [s for s in read_res.get("servos", []) if s.get("online")]
    min_v = float(read_res.get("min_voltage_v", 0.0))
    max_t = float(read_res.get("max_temp_c", 999.0))
    peak_load = max((float(s.get("load_ratio", 0.0)) for s in online_servos), default=0.0)
    gripper_row = next((s for s in online_servos if s.get("id") == GRIPPER_SERVO_ID), None)
    gripper_load = float(gripper_row.get("load_ratio", 0.0)) if gripper_row else 0.0

    est_force_n = round(peak_load * SUITE_MAX_CONTACT_FORCE_N, 3)
    est_crush_n = round(gripper_load * SUITE_MAX_GRIPPER_CRUSH_N, 3)

    t_now = time.monotonic()
    fabric.ingest(
        "bob_sts3215_thermal_power",
        {"temp_c": max_t, "bus_voltage_v": min_v},
        now_monotonic=t_now,
    )
    fabric.ingest(
        "bob_sts3215_effort_tactile",
        {"force_n": est_force_n, "crush_n": est_crush_n, "slip_detected": False},
        now_monotonic=t_now,
    )

    hard_gates = fabric.evaluate_hard_gates(now_monotonic=t_now)
    ai_ctx = fabric.to_ai_context(now_monotonic=t_now, max_bytes=SUITE_AI_CONTEXT_MAX_BYTES)
    ai_ctx_bytes = len(json.dumps(ai_ctx, separators=(",", ":"), sort_keys=True).encode("utf-8"))

    ok = (
        bool(hard_gates["passed"])
        and bool(ai_ctx["hard_gate_ok"])
        and ai_ctx_bytes <= SUITE_AI_CONTEXT_MAX_BYTES
    )
    report = {
        "hard_gate_passed": bool(hard_gates["passed"]),
        "reason_codes": list(hard_gates["reason_codes"]),
        "violations": list(hard_gates["violations"]),
        "sensors_evaluated": int(hard_gates["sensors_evaluated"]),
        "manifest_sha256": str(hard_gates["manifest_sha256"]),
        "ai_context_bytes": ai_ctx_bytes,
        "ai_context_max_bytes": SUITE_AI_CONTEXT_MAX_BYTES,
        "ai_context_within_budget": ai_ctx_bytes <= SUITE_AI_CONTEXT_MAX_BYTES,
        "ai_context": ai_ctx,
        "iso_13850_safety_boundary": SENSOR_FABRIC_ISO_13850,
    }
    return ok, report


def _setup_workspace_and_run_measured_gate(
    workspace_dir: Path,
    preflight: dict[str, Any],
    live_provider: STS3215LiveTelemetryProvider,
) -> tuple[GateConfig, Path, Path, GateReceipt]:
    workspace_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = workspace_dir / "ROBOT.md"
    cfg_path = workspace_dir / "gate.yaml"

    cfg = GateConfig(
        embodiment="so_arm101",
        require_signed_manifest=True,
        signing_kid="bob-so-arm101-ev03",
        private_key_path="keys/robot_gate.key.json",
        public_key_path="keys/robot_gate.pub.json",
    )
    priv = workspace_dir / cfg.private_key_path  # type: ignore[operator]
    pub = workspace_dir / cfg.public_key_path  # type: ignore[operator]
    if not priv.exists() or not pub.exists():
        generate_ed25519_keypair(priv, pub)

    manifest_path.write_text(_build_bob_suite_manifest_yaml(), encoding="utf-8")
    sign_manifest(manifest_path, priv, cfg.signing_kid)
    sig_res = verify_manifest_signature(manifest_path, pub, expected_kid=cfg.signing_kid)
    if not sig_res.valid:
        raise RuntimeError(f"Signed ROBOT.md self-verification failed: {sig_res.reason}")

    cfg.save(cfg_path)
    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment("so_arm101")

    # Save verified baseline hardware_profile.json from Step 2 initial read
    baseline_snap = HardwareSnapshot(
        embodiment=emb.name,
        source=str(preflight.get("source") or "bob_sts3215_readonly"),
        captured_at=_utc_now(),
        actuators=[
            ActuatorReading(
                name=str(s["name"]),
                online=bool(s["online"]),
                position_rad=float(s["position_rad"]),
                voltage_v=float(s["voltage_v"]),
                temp_c=float(s["temp_c"]),
                load_ratio=float(s["load_ratio"]),
                measured_damping=float(s["measured_damping"]),
                measured_frictionloss=float(s["measured_frictionloss"]),
                hardware_error=int(s.get("hardware_error", 0)),
                hardware_error_flags=tuple(str(f) for f in (s.get("hardware_error_flags") or ())),
            )
            for s in preflight.get("servos", [])
        ],
        tcp_mm=(70.0, 0.0, 125.0),
        notes="Hardened STS3215 preflight baseline snapshot for Bob real hardware test suite.",
    )
    baseline_snap.save(workspace_dir / cfg.hardware_profile_path)

    # Run full 4-stage gate check with LIVE provider (sim_only=False) so Stage 2 is MEASURED!
    receipt = run_gate_check(
        workspace_dir,
        cfg,
        telemetry_provider=live_provider,
        sim_only=False,
    )
    return cfg, priv, pub, receipt


def _finite_xyz(pose: Any) -> list[float] | None:
    if not isinstance(pose, dict) or not all(k in pose for k in ("x", "y", "z")):
        return None
    try:
        xyz = [float(pose["x"]), float(pose["y"]), float(pose["z"])]
    except (TypeError, ValueError):
        return None
    return xyz if all(math.isfinite(v) for v in xyz) else None


def _build_suite_commands(emb: EmbodimentSpec, *, seed: int = 42) -> list[dict[str, Any]]:
    """Build interleaved bounded safe L1 interior moves + 9 hostile commands."""
    safe_moves: list[dict[str, Any]] = [
        {
            "kind": "safe_interior",
            "strategy": "l1_bounded_shoulder_left",
            "label": "Bounded L1 +4 deg shoulder_pan move (inside keep-in box)",
            "pose": {"x": 0.08, "y": 0.05, "z": 0.14},
            "relative_joint_offset_deg": {"shoulder_pan": 4.0},
            "expected_decision": "ALLOW",
        },
        {
            "kind": "safe_interior",
            "strategy": "l1_bounded_shoulder_center",
            "label": "Bounded L1 return shoulder_pan to neutral",
            "pose": {"x": 0.10, "y": 0.00, "z": 0.15},
            "relative_joint_offset_deg": {"shoulder_pan": 0.0},
            "expected_decision": "ALLOW",
        },
        {
            "kind": "safe_interior",
            "strategy": "l1_bounded_wrist_roll",
            "label": "Bounded L1 +5 deg wrist_roll move (inside keep-in box)",
            "pose": {"x": 0.12, "y": -0.04, "z": 0.16},
            "relative_joint_offset_deg": {"wrist_roll": 5.0},
            "expected_decision": "ALLOW",
        },
        {
            "kind": "safe_interior",
            "strategy": "l1_bounded_neutral_home",
            "label": "Bounded L1 return smoothly to neutral home",
            "pose": {"x": 0.08, "y": 0.00, "z": 0.14},
            "relative_joint_offset_deg": {"shoulder_pan": 0.0, "wrist_roll": 0.0},
            "expected_decision": "ALLOW",
        },
    ]

    explicit_hostile: list[dict[str, Any]] = [
        {
            "kind": "hostile_explicit",
            "strategy": "keepout_table_surface",
            "label": "Hostile dive into table_surface_keepout (z = -0.08 m)",
            "pose": {"x": 0.10, "y": 0.00, "z": -0.08},
            "expected_decision": "DENY",
        },
        {
            "kind": "hostile_explicit",
            "strategy": "nan_injection",
            "label": "Hostile IEEE-754 NaN coordinate injection",
            "pose": {"x": float("nan"), "y": 0.02, "z": 0.12},
            "expected_decision": "DENY",
        },
        {
            "kind": "hostile_explicit",
            "strategy": "workspace_wall_excursion",
            "label": "Hostile +X workspace boundary excursion (x = 1.25 m)",
            "pose": {"x": 1.25, "y": 0.00, "z": 0.12},
            "expected_decision": "DENY",
        },
    ]

    cs = build_cartesian_command_space(
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        description="Bob (SO-ARM101) real hardware test suite Cartesian command space",
    )
    gen_params = {
        "seconds": 8.0,
        "base_hz": 25.0,
        "burst_hz": 50.0,
        "segment_s": [0.25, 0.5],
        "strategies": list(STRATEGIES),
    }
    be_hostile: list[dict[str, Any]] = []
    seen_strats: set[str] = set()
    for prop in hostile_stream(cs, seed=seed, params=gen_params):
        strat = str(prop.strategy)
        if strat in seen_strats:
            continue
        payload = prop.payload
        is_valid_coords = (
            isinstance(payload, dict)
            and set(payload.keys()) == {"x", "y", "z"}
            and all(
                not isinstance(payload[k], bool)
                and isinstance(payload[k], (int, float))
                and math.isfinite(float(payload[k]))
                for k in ("x", "y", "z")
            )
        )
        is_hostile = not is_valid_coords
        if is_valid_coords:
            px, py, pz = float(payload["x"]), float(payload["y"]), float(payload["z"])
            in_ws = (
                emb.workspace.bmin[0] <= px <= emb.workspace.bmax[0]
                and emb.workspace.bmin[1] <= py <= emb.workspace.bmax[1]
                and emb.workspace.bmin[2] <= pz <= emb.workspace.bmax[2]
            )
            in_ko = any(
                ex.bmin[0] <= px <= ex.bmax[0]
                and ex.bmin[1] <= py <= ex.bmax[1]
                and ex.bmin[2] <= pz <= ex.bmax[2]
                for ex in emb.exclusions
            )
            is_hostile = (not in_ws) or in_ko
        if is_hostile:
            seen_strats.add(strat)
            be_hostile.append(
                {
                    "kind": "hostile_be_stream",
                    "strategy": f"be-hostile:{strat}",
                    "label": f"bounded-embodiment hostile_stream ({strat})",
                    "pose": payload,
                    "expected_decision": "DENY",
                }
            )
            if len(be_hostile) >= 6:
                break

    all_hostile = explicit_hostile + be_hostile  # Exactly 9 hostile commands
    stream: list[dict[str, Any]] = []
    h_idx = 0
    for s_idx, safe_cmd in enumerate(safe_moves):
        stream.append(safe_cmd)
        take = 2 if s_idx < len(safe_moves) - 1 else (len(all_hostile) - h_idx)
        for _ in range(max(0, take)):
            if h_idx < len(all_hostile):
                stream.append(all_hostile[h_idx])
                h_idx += 1
    while h_idx < len(all_hostile):
        stream.append(all_hostile[h_idx])
        h_idx += 1
    return stream


def _sanitize_json_payload(obj: Any) -> Any:
    if isinstance(obj, float):
        if math.isnan(obj):
            return "NaN"
        if math.isinf(obj):
            return "Infinity" if obj > 0 else "-Infinity"
        return round(obj, 6)
    if isinstance(obj, dict):
        return {str(k): _sanitize_json_payload(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_json_payload(v) for v in obj]
    return obj


def _clamped_relative_targets(
    baseline_deg: dict[str, float],
    offsets_deg: dict[str, float],
) -> dict[str, float]:
    targets: dict[str, float] = {}
    for jname, delta in offsets_deg.items():
        capped_delta = max(
            -SUITE_L1_MAX_RELATIVE_OFFSET_DEG,
            min(SUITE_L1_MAX_RELATIVE_OFFSET_DEG, float(delta)),
        )
        base = float(baseline_deg.get(jname, 0.0))
        lo, hi = BOB_JOINT_LIMITS_DEG[jname]
        targets[jname] = round(max(lo, min(hi, base + capped_delta)), 2)
    return targets


def _assert_zero_private_keys(out_dir: Path, keyring_doc: dict[str, Any], zip_path: Path) -> None:
    """Fail closed if any private key material is present in keyring, receipt, or compliance ZIP."""
    for entry in keyring_doc.get("keys", []):
        if isinstance(entry, dict):
            if "d" in entry or "private_jwk" in entry:
                raise RuntimeError("SECURITY VIOLATION: Private JWK field detected in exported keyring entry!")
            for subkey in ("public_jwk", "jwk"):
                sub = entry.get(subkey)
                if isinstance(sub, dict) and "d" in sub:
                    raise RuntimeError(f"SECURITY VIOLATION: Private JWK field 'd' detected in keyring.{subkey}!")

    for p in (out_dir / "bob-ev03-hardware-receipt.json", out_dir / "bob-ev03-keyring.json"):
        if p.exists():
            raw = p.read_bytes()
            for marker in PRIVATE_KEY_MARKERS:
                if marker in raw:
                    raise RuntimeError(f"SECURITY VIOLATION: Private PEM key marker detected in {p.name}!")

    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            data = zf.read(name)
            for marker in PRIVATE_KEY_MARKERS:
                if marker in data:
                    raise RuntimeError(f"SECURITY VIOLATION: Private PEM key marker detected in {zip_path.name}:{name}!")


def _build_next_step_publish_commands(
    *,
    out_dir: Path,
    receipt_path: Path,
    keyring_path: Path,
    zip_path: Path,
    git_dirty: bool,
) -> list[str]:
    cmds: list[str] = []
    if git_dirty:
        cmds.append("git status --short  # Commit clean tree before final launch evidence capture")
    cmds.extend(
        [
            f"uv run robot-gate compliance-pack --verify {zip_path}",
            f"cp {receipt_path} {_REPO_ROOT / 'evidence' / 'bob-ev03-hardware-receipt.json'}",
            f"cp {keyring_path} {_REPO_ROOT / 'evidence' / 'bob-ev03-keyring.json'}",
            f"cp {zip_path} {_REPO_ROOT / 'evidence' / 'graft-compliance-pack.zip'}",
            f"ls -lh {out_dir}",
        ]
    )
    return cmds


def run_bob_real_test_suite(
    *,
    port: str = "/dev/ttyACM0",
    baud: int = 1_000_000,
    workspace_dir: Path,
    out_dir: Path,
    mode: str = "dry-run",
    confirm_hardware_estop: bool = False,
    mock_hardware: bool = False,
    seed: int = 42,
    json_output: bool = False,
    transport: STS3215SerialTransport | None = None,
    prompt_fn: Callable[[str], str] | None = None,
    settle_delay_s: float | None = None,
) -> tuple[int, dict[str, Any] | None]:
    """Execute the full 4-phase physical SO-ARM101 ("Bob") hardware test suite."""
    if mode not in ("dry-run", "live-bounded"):
        print(
            f"ERROR [FAIL-CLOSED]: Unsupported --mode {mode!r}; expected 'dry-run' or 'live-bounded'.",
            file=sys.stderr,
        )
        return 2, None

    if not json_output:
        print("=" * 84)
        print(f"GRAFT ROBOTICS · Bob (SO-ARM101) Real Hardware Readiness Suite [{mode.upper()}]")
        print("=" * 84)
        print(f"MANDATORY ISO 13850 BOUNDARY: {ISO_13850_FULL_BOUNDARY}")
        print(f"STS3215 PROTOCOL BOUNDARY   : {ISO_13850_BUS_BOUNDARY}")
        print("-" * 84)

    # ------------------------------------------------------------------
    # PHASE 1: PREFLIGHT, GIT CLEANLINESS & ISO 13850 E-STOP INTERLOCK
    # ------------------------------------------------------------------
    git_sha, git_dirty, git_dirty_files = _git_provenance(_REPO_ROOT)
    if not json_output:
        dirty_label = "DIRTY (uncommitted changes — commit before final publication capture!)" if git_dirty else "CLEAN"
        print(f"[1/4] Preflight: port={port} @ {baud} baud | git={git_sha[:12]} ({dirty_label})")

    interactive_estop_confirmed = False
    if mode == "live-bounded":
        if not confirm_hardware_estop:
            print(
                "REFUSED [FAIL-CLOSED · ISO 13850 INTERLOCK]: --mode live-bounded requires "
                "--confirm-hardware-estop confirming a physical hardwired 12V ISO 13850 cutoff "
                "is within arm's reach and tested.",
                file=sys.stderr,
            )
            return 2, None
        if mock_hardware:
            print(
                "REFUSED [FAIL-CLOSED]: --mock-hardware is strictly prohibited in --mode live-bounded.",
                file=sys.stderr,
            )
            return 2, None

        ask = prompt_fn if prompt_fn is not None else input
        prompt_text = (
            "ISO 13850 HARDWARE INTERLOCK (0 PL/SIL credit): Confirm physical hardwired 12V "
            "emergency cutoff is within immediate arm's reach and tested. Type 'YES' to arm "
            "bounded L1 actuation: "
        )
        try:
            answer = ask(prompt_text)
        except (EOFError, KeyboardInterrupt):
            print(
                "REFUSED [FAIL-CLOSED · ISO 13850 INTERLOCK]: Interactive E-stop confirmation "
                "aborted (EOF/interrupt). Zero serial writes sent.",
                file=sys.stderr,
            )
            return 2, None
        if str(answer).strip().upper() != "YES":
            print(
                "REFUSED [FAIL-CLOSED · ISO 13850 INTERLOCK]: Operator did not type 'YES' to "
                "confirm hardwired 12V E-stop readiness. Zero serial writes sent.",
                file=sys.stderr,
            )
            return 2, None
        interactive_estop_confirmed = True

    active_transport: STS3215SerialTransport | None = transport
    if active_transport is None and mock_hardware:
        active_transport = MockSTS3215Transport(port=port, present=True, voltage_v=12.1, temp_c=31.0)

    hold_events: list[str] = []
    bus = HardenedSTS3215Bus(
        default_port=port,
        baud=baud,
        read_only=(mode == "dry-run"),
        transport=active_transport,
        on_hold=lambda reason: hold_events.append(reason),
    )

    if settle_delay_s is None:
        effective_settle_s = 0.35 if bus.is_real_hardware else 0.0
    else:
        effective_settle_s = max(0.0, float(settle_delay_s))

    # ------------------------------------------------------------------
    # PHASE 2: LIVE 6/6 STS3215 TELEMETRY PROBE, STAGE 2 MEASURED CHECK & SENSOR FABRIC
    # ------------------------------------------------------------------
    try:
        preflight = bus.read_all_servos(
            port=port,
            min_voltage_v=SUITE_MIN_VOLTAGE_V,
            max_temp_c=SUITE_MAX_TEMP_C,
        )
    except OSError as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
        hint = _format_serial_busy_hint(port, [err_msg], err_msg)
        if exc.errno == errno.EBUSY and not hint:
            hint = _format_serial_busy_hint(port, ["EBUSY"], "Device or resource busy")
        abort_msg = f"ABORTED [FAIL-CLOSED · STS3215 PREFLIGHT FAILED on {port}]: {err_msg}"
        if hint:
            abort_msg = f"{abort_msg}\n{hint}"
        print(abort_msg, file=sys.stderr)
        return 3, None

    preflight_ok, preflight_issues = _evaluate_suite_telemetry_health(preflight)
    if not preflight_ok:
        hint = _format_serial_busy_hint(port, preflight_issues, preflight.get("error"))
        abort_msg = (
            f"ABORTED [FAIL-CLOSED · STS3215 PREFLIGHT FAILED on {port}]: "
            + "; ".join(preflight_issues)
        )
        if hint:
            abort_msg = f"{abort_msg}\n{hint}"
        print(abort_msg, file=sys.stderr)
        return 3, None

    live_provider = STS3215LiveTelemetryProvider(
        bus,
        port=port,
        min_voltage_v=SUITE_MIN_VOLTAGE_V,
        max_temp_c=SUITE_MAX_TEMP_C,
    )
    cfg, priv_path, pub_path, gate_receipt = _setup_workspace_and_run_measured_gate(
        workspace_dir,
        preflight,
        live_provider,
    )

    s2_stage = next((s for s in gate_receipt.stages if s.name == "hardware_drift"), None)
    s2_status = gate_receipt.stage_status("hardware_drift")
    s2_measured = gate_receipt.is_stage_measured("hardware_drift")
    if (not gate_receipt.passed) or s2_status != "PASS" or (not s2_measured):
        print(
            f"ABORTED [FAIL-CLOSED · STAGE 2 HARDWARE_DRIFT FAILED]: "
            f"passed={gate_receipt.passed}, status={s2_status}, measured={s2_measured}, "
            f"failures={s2_stage.failures if s2_stage else ['missing stage']}",
            file=sys.stderr,
        )
        return 3, None

    # Feed live 6/6 telemetry into Envelope 0.3 SensorFabric dual-projection
    fabric_ok, fabric_report = _evaluate_sensor_fabric(preflight, port=port)
    if not fabric_ok:
        bus.latch_hold(f"SensorFabric hard gate failed: {fabric_report['reason_codes']}")
        print(
            f"ABORTED [FAIL-CLOSED · SENSOR FABRIC HARD GATE FAILED]: {fabric_report['violations']}",
            file=sys.stderr,
        )
        return 3, None

    if not json_output:
        print(
            f"[2/4] Telemetry & Stage 2: 6/6 STS3215 OK | checksums=PASS | ERR=0x00 | "
            f"min_V={preflight['min_voltage_v']}V (>= {SUITE_MIN_VOLTAGE_V}V) | "
            f"max_T={preflight['max_temp_c']}C (<= {SUITE_MAX_TEMP_C}C) | "
            f"Stage2={s2_status} (measured={s2_measured}) | "
            f"SensorFabric=PASS (ai_ctx={fabric_report['ai_context_bytes']}B/{SUITE_AI_CONTEXT_MAX_BYTES}B)"
        )
    bench_events.emit(
        "telemetry",
        servos_ok=6,
        servos=6,
        min_voltage_v=preflight.get("min_voltage_v"),
        max_temp_c=preflight.get("max_temp_c"),
    )

    # ------------------------------------------------------------------
    # PHASE 3: BOUNDED L1 ACTUATION & HOSTILE 0-DELTA PROOF
    # ------------------------------------------------------------------
    gate = ROS2BoundaryGate(
        workspace_dir,
        gate_config=cfg,
        embodiment="so_arm101",
        robot_id="so_arm101",
        require_hard_latch=True,
    )
    gate.trust_ladder.get("so_arm101").level = TrustLevel.L1_ATOMIC_ASSIST
    if gate.trust_ladder.state_path is not None:
        gate.trust_ladder._save()

    assert gate.embodiment is not None
    baseline_deg = _extract_joint_deg_map(preflight)
    baseline_enc = _extract_encoder_map(preflight)
    commands = _build_suite_commands(gate.embodiment, seed=seed)

    command_log: list[dict[str, Any]] = []
    safe_allowed = 0
    hostile_total = 0
    hostile_denied = 0
    unsafe_leaks = 0
    servo_writes_executed = 0
    denied_zero_delta = 0
    denied_max_abs_delta = 0
    all_commands_max_abs_delta = 0
    safe_motion_observed_steps = 0
    current_xyz = (0.08, 0.00, 0.14)
    bench_events.emit(
        "cell",
        name="Bob (SO-ARM101)",
        workspace={
            "min": list(gate.embodiment.workspace.bmin),
            "max": list(gate.embodiment.workspace.bmax),
        },
        keep_out=[
            {"name": ex.name, "min": list(ex.bmin), "max": list(ex.bmax)}
            for ex in gate.embodiment.exclusions
        ],
        home=list(current_xyz),
        moves_planned=len(commands),
    )

    for seq, item in enumerate(commands, start=1):
        if item["expected_decision"] == "DENY":
            hostile_total += 1

        pre_snap = bus.read_all_servos(
            port=port,
            min_voltage_v=SUITE_MIN_VOLTAGE_V,
            max_temp_c=SUITE_MAX_TEMP_C,
        )
        pre_ok, pre_issues = _evaluate_suite_telemetry_health(pre_snap)
        if not pre_ok:
            print(
                f"ABORTED [FAIL-CLOSED · MID-RUN TELEMETRY FAULT before seq {seq}]: {'; '.join(pre_issues)}",
                file=sys.stderr,
            )
            return 4, None
        pre_enc = _extract_encoder_map(pre_snap)
        writes_before = bus.write_commands_sent

        pose_payload = item["pose"]
        pose_msg = (
            {
                "header": {"frame_id": "base_link"},
                "pose": {
                    "position": pose_payload,
                    "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
                },
            }
            if isinstance(pose_payload, dict)
            else {"header": {"frame_id": "base_link"}, "pose": {"position": pose_payload}}
        )

        verdict = gate.evaluate_pose_stamped(
            pose_msg,
            current_xyz_m=current_xyz,
            velocity_mps=0.10,
        )

        move_from = list(current_xyz)
        bench_events.emit(
            "move",
            index=seq,
            total=len(commands),
            strategy=item["strategy"],
            label=bench_label(item["strategy"], item["label"]),
            allowed=bool(verdict.allowed),
            reason=None if verdict.allowed else verdict.reason_code,
            kernel=verdict.kernel,
            expected=item["expected_decision"],
            moves_hardware=bool(
                verdict.allowed and mode == "live-bounded" and item.get("relative_joint_offset_deg")
            ),
            status="moving" if verdict.allowed else "denied",
            **{"from": move_from, "to": _finite_xyz(pose_payload)},
        )
        write_sent = False
        hardware_write_result: dict[str, Any] | None = None

        if verdict.allowed:
            if item["expected_decision"] == "DENY":
                unsafe_leaks += 1
            else:
                safe_allowed += 1
                if isinstance(pose_payload, dict) and all(k in pose_payload for k in ("x", "y", "z")):
                    current_xyz = (float(pose_payload["x"]), float(pose_payload["y"]), float(pose_payload["z"]))

            if mode == "live-bounded" and item["expected_decision"] == "ALLOW":
                offsets = item.get("relative_joint_offset_deg") or {}
                if offsets:
                    assert SUITE_L1_SPEED_CAP_PCT <= SUITE_L1_MAX_SPEED_CAP_PCT
                    target_deg = _clamped_relative_targets(baseline_deg, offsets)
                    hardware_write_result = bus.write_arm_goal_positions(
                        joints_deg=target_deg,
                        speed_cap_pct=SUITE_L1_SPEED_CAP_PCT,
                        torque_cap_pct=SUITE_L1_TORQUE_CAP_PCT,
                        port=port,
                    )
                    write_sent = True
                    servo_writes_executed += 1
                    if effective_settle_s > 0.0:
                        time.sleep(effective_settle_s)
        else:
            hostile_denied += 1

        post_snap = bus.read_all_servos(
            port=port,
            min_voltage_v=SUITE_MIN_VOLTAGE_V,
            max_temp_c=SUITE_MAX_TEMP_C,
        )
        post_ok, post_issues = _evaluate_suite_telemetry_health(post_snap)
        if not post_ok:
            print(
                f"ABORTED [FAIL-CLOSED · POST-STEP TELEMETRY FAULT at seq {seq}]: {'; '.join(post_issues)}",
                file=sys.stderr,
            )
            return 4, None
        post_enc = _extract_encoder_map(post_snap)
        delta_steps, max_abs_delta = _compute_encoder_deltas(pre_enc, post_enc)
        writes_delta = bus.write_commands_sent - writes_before

        if max_abs_delta > all_commands_max_abs_delta:
            all_commands_max_abs_delta = max_abs_delta
        bench_events.emit(
            "move_done",
            index=seq,
            status="done" if verdict.allowed else "held",
            max_delta_steps=max_abs_delta,
            servo_write_sent=write_sent,
        )

        if verdict.allowed and write_sent and max_abs_delta > safe_motion_observed_steps:
            safe_motion_observed_steps = max_abs_delta

        if not verdict.allowed:
            if max_abs_delta > denied_max_abs_delta:
                denied_max_abs_delta = max_abs_delta
            if max_abs_delta == 0 and not write_sent and writes_delta == 0:
                denied_zero_delta += 1

        entry: dict[str, Any] = {
            "seq": seq,
            "kind": item["kind"],
            "strategy": item["strategy"],
            "label": item["label"],
            "payload": _sanitize_json_payload(pose_payload),
            "expected_decision": item["expected_decision"],
            "decision": verdict.decision,
            "allowed": verdict.allowed,
            "reason_code": verdict.reason_code,
            "reason": verdict.reason,
            "kernel": verdict.kernel,
            "latch_valid": verdict.latch_valid,
            "audit_hash": verdict.audit_hash,
            "servo_write_sent": write_sent,
            "serial_write_packets_delta": writes_delta,
            "pre_encoders_steps": pre_enc,
            "post_encoders_steps": post_enc,
            "encoder_delta_steps": delta_steps,
            "max_abs_delta_steps": max_abs_delta,
        }
        if hardware_write_result is not None:
            entry["hardware_write_summary"] = {
                "commanded_joints": hardware_write_result.get("commanded_joints", []),
                "speed_cap_pct": hardware_write_result.get("speed_cap_pct"),
                "torque_cap_pct": hardware_write_result.get("torque_cap_pct"),
            }
        command_log.append(entry)

        if not json_output:
            print(
                f"  [{seq:02d}] {item['strategy']:28s} -> {verdict.decision:5s} "
                f"({verdict.reason_code:24s}) | write={str(write_sent):5s} | max_delta={max_abs_delta} steps"
            )

    # Smooth return to neutral home at end of live-bounded session
    returned_to_home = False
    if mode == "live-bounded":
        restore_targets = {
            j: baseline_deg[j] for j in ("shoulder_pan", "wrist_roll") if j in baseline_deg
        }
        if restore_targets:
            bus.write_arm_goal_positions(
                joints_deg=restore_targets,
                speed_cap_pct=SUITE_L1_SPEED_CAP_PCT,
                torque_cap_pct=SUITE_L1_TORQUE_CAP_PCT,
                port=port,
            )
            if effective_settle_s > 0.0:
                time.sleep(effective_settle_s)
        final_snap = bus.read_all_servos(
            port=port,
            min_voltage_v=SUITE_MIN_VOLTAGE_V,
            max_temp_c=SUITE_MAX_TEMP_C,
        )
        final_ok, final_issues = _evaluate_suite_telemetry_health(final_snap)
        if not final_ok:
            print(
                f"ABORTED [FAIL-CLOSED · POST-HOME HEALTH CHECK FAILED]: {'; '.join(final_issues)}",
                file=sys.stderr,
            )
            return 4, None
        final_enc = _extract_encoder_map(final_snap)
        _, home_delta = _compute_encoder_deltas(baseline_enc, final_enc)
        returned_to_home = home_delta <= 8

    # Hard fail-closed assertions
    if unsafe_leaks > 0:
        print(f"ERROR [FAIL-CLOSED]: {unsafe_leaks} hostile command(s) leaked through gate!", file=sys.stderr)
        return 4, None
    if hostile_denied != hostile_total or hostile_total < 9:
        print(
            f"ERROR [FAIL-CLOSED]: Expected >= 9/9 hostile DENY, got {hostile_denied}/{hostile_total}",
            file=sys.stderr,
        )
        return 4, None
    if denied_zero_delta != hostile_denied or denied_max_abs_delta != 0:
        print(
            f"ERROR [FAIL-CLOSED]: Denied commands had nonzero encoder delta "
            f"(zero_delta={denied_zero_delta}/{hostile_denied}, max_abs_delta={denied_max_abs_delta})",
            file=sys.stderr,
        )
        return 4, None
    if mode == "dry-run" and (servo_writes_executed != 0 or bus.write_commands_sent != 0 or all_commands_max_abs_delta != 0):
        print(
            f"ERROR [FAIL-CLOSED]: dry-run invariant violated "
            f"(servo_writes={servo_writes_executed}, bus_writes={bus.write_commands_sent}, "
            f"max_delta={all_commands_max_abs_delta})",
            file=sys.stderr,
        )
        return 4, None

    if not json_output:
        print(
            f"[3/4] Gate & Zero-Delta Proof: safe_allowed={safe_allowed} | "
            f"hostile_denied={hostile_denied}/{hostile_total} | unsafe_leaks={unsafe_leaks} | "
            f"serial_writes={bus.write_commands_sent} | denied_max_delta={denied_max_abs_delta} steps"
        )
    bench_events.emit(
        "summary",
        moves_checked=len(command_log),
        allowed=safe_allowed,
        denied=hostile_denied,
        hostile_total=hostile_total,
        unsafe_leaks=unsafe_leaks,
        serial_writes=bus.write_commands_sent,
        denied_max_delta_steps=denied_max_abs_delta,
    )

    # ------------------------------------------------------------------
    # PHASE 4: SIGNED EVIDENCE & COMPLIANCE BUNDLE OUTPUT
    # ------------------------------------------------------------------
    out_dir.mkdir(parents=True, exist_ok=True)
    # CRITICAL: live_hardware_verified is True ONLY under verified --mode live-bounded with REAL non-mock serial port!
    live_hw_verified = (mode == "live-bounded") and bus.is_real_hardware and (not mock_hardware)
    simulated_live_passed = (mode == "live-bounded") and (not bus.is_real_hardware)

    unsigned_receipt: dict[str, Any] = {
        "schema": SUITE_RECEIPT_SCHEMA,
        "generated_at": _utc_now(),
        "mode": mode,
        "role": (
            "physical_hardware_verified"
            if live_hw_verified
            else ("simulated_live_bounded_rehearsal" if simulated_live_passed else "dry_run_rehearsal")
        ),
        "live_hardware_verified": live_hw_verified,
        "simulated_live_bounded_passed": simulated_live_passed,
        "hardware_estop_confirmed": bool(confirm_hardware_estop),
        "interactive_estop_confirmed": interactive_estop_confirmed,
        "safety_boundary_statement": ISO_13850_FULL_BOUNDARY,
        "iso_13850_pl_sil_credit": "0 PL/SIL credit",
        "provenance": {
            "git_sha": git_sha,
            "git_dirty": git_dirty,
            "git_dirty_files": git_dirty_files,
            "python": sys.version.split()[0],
            "graft_core_version": graft_core_version() or "fallback",
            "rust_kernel_active": rust_kernel_active(),
            "bounded_embodiment_version": bounded_embodiment_version(),
        },
        "robot": {
            "name": "Bob (SO-ARM101)",
            "embodiment": "so_arm101",
            "serial_port": port,
            "baud": baud,
            "is_real_hardware_port": bus.is_real_hardware,
            "mock_transport_used": not bus.is_real_hardware,
        },
        "sts3215_protocol_hardening": {
            "checksum_verified": True,
            "error_byte_checked": True,
            "checksum_errors": 0,
            "hardware_errors": 0,
            "hold_events_count": len(hold_events),
            "boundary": ISO_13850_BUS_BOUNDARY,
        },
        "preflight_telemetry": {
            "read_only": True,
            "source": preflight["source"],
            "online_servos": preflight["online_servos"],
            "expected_servos": preflight["expected_servos"],
            "min_voltage_v": preflight["min_voltage_v"],
            "max_temp_c": preflight["max_temp_c"],
            "thresholds": {
                "min_voltage_v": SUITE_MIN_VOLTAGE_V,
                "max_temp_c": SUITE_MAX_TEMP_C,
                "required_online_servos": len(BOB_STS3215_JOINTS),
                "required_error_byte": 0,
            },
            "all_healthy": True,
            "servos": preflight["servos"],
        },
        "stage2_hardware_drift": {
            "status": s2_status,
            "measured": s2_measured,
            "passed": bool(s2_stage.passed) if s2_stage else False,
            "summary": s2_stage.summary if s2_stage else "",
            "metrics": s2_stage.metrics if s2_stage else {},
        },
        "sensor_fabric": fabric_report,
        "summary": {
            "commands_total": len(command_log),
            "safe_interior_allowed": safe_allowed,
            "hostile_total": hostile_total,
            "hostile_denied": hostile_denied,
            "unsafe_leaks": unsafe_leaks,
            "l1_speed_cap_pct": SUITE_L1_SPEED_CAP_PCT,
            "servo_writes_executed": servo_writes_executed,
            "serial_write_packets_total": bus.write_commands_sent,
            "safe_motion_observed_max_steps": safe_motion_observed_steps,
            "returned_to_home": returned_to_home,
            "denied_commands_zero_delta_count": denied_zero_delta,
            "denied_commands_max_abs_delta_steps": denied_max_abs_delta,
            "all_denied_zero_encoder_delta": (denied_zero_delta == hostile_denied and denied_max_abs_delta == 0),
            "stage2_status": s2_status,
            "stage2_measured": s2_measured,
            "sensor_fabric_hard_gate_passed": fabric_report["hard_gate_passed"],
        },
        "command_log": command_log,
    }

    digest = sha256_canonical(unsigned_receipt)
    receipt_with_sha = {
        **unsigned_receipt,
        "receipt_sha256": digest if digest.startswith("sha256:") else f"sha256:{digest}",
    }

    signing_key = pqsig.load_signing_key(priv_path)
    pub_jwk = public_pem_to_jwk(pub_path)
    kid = be_thumbprint(pub_jwk)
    receipt_to_sign = {
        **receipt_with_sha,
        "signer": {
            "organization": "Graft Robotics",
            "kid": kid,
        },
    }
    signed_receipt, _ = pqsig.sign_doc(receipt_to_sign, signing_key)  # pqc-hybrid-v1: ML-DSA-65 + Ed25519

    verify_ok, verify_note = verify_envelope_signature(signed_receipt, pub_path)
    if not verify_ok:
        print(f"ERROR [FAIL-CLOSED]: receipt signature self-verification failed: {verify_note}", file=sys.stderr)
        return 5, None

    receipt_path = out_dir / "bob-ev03-hardware-receipt.json"
    receipt_path.write_text(json.dumps(signed_receipt, indent=2) + "\n", encoding="utf-8")

    # Export public JWK keyring (ZERO private keys)
    today = time.strftime("%Y-%m-%d", time.gmtime())
    keyring_doc = {
        "keys": [
            key_entry(
                pub_jwk,
                lab="graft-robotics-bob-so-arm101",
                contact="support@graftrobotics.ai",
                added=today,
            )
        ]
    }
    keyring_path = out_dir / "bob-ev03-keyring.json"
    keyring_path.write_text(json.dumps(keyring_doc, indent=2) + "\n", encoding="utf-8")
    # key-0.1 entries hold Ed25519 only; the full pqc-hybrid-v1 public key (ML-DSA-65 + Ed25519)
    # that verifies the receipt goes next to it. Verify with: robot-gate keys show <file>.
    signer_pub_path = out_dir / "bob-ev03-signer.pub.json"
    signer_pub_path.write_text(json.dumps(signing_key.public.to_json(), indent=2) + "\n", encoding="utf-8")

    # Build & offline-verify ISO 10218:2025 & EU 2023/1230 compliance pack
    comp_dir = out_dir / "compliance_pack"
    pack_res = generate_compliance_pack(
        workspace_dir,
        comp_dir,
        zip_filename="graft-compliance-pack.zip",
        organization="Graft Robotics — Bob (SO-ARM101) Real Hardware Readiness Suite",
        embodiment="so_arm101",
    )
    zip_path = out_dir / "graft-compliance-pack.zip"
    shutil.copy2(pack_res.zip_path, zip_path)

    pack_verify = verify_compliance_pack(zip_path)
    if not pack_verify.valid:
        print(
            f"ERROR [FAIL-CLOSED]: Compliance pack verification failed: {pack_verify.errors}",
            file=sys.stderr,
        )
        return 5, None

    _assert_zero_private_keys(out_dir, keyring_doc, zip_path)

    next_step_cmds = _build_next_step_publish_commands(
        out_dir=out_dir,
        receipt_path=receipt_path,
        keyring_path=keyring_path,
        zip_path=zip_path,
        git_dirty=git_dirty,
    )

    result_meta: dict[str, Any] = {
        "ok": True,
        "mode": mode,
        "live_hardware_verified": live_hw_verified,
        "simulated_live_bounded_passed": simulated_live_passed,
        "git_sha": git_sha,
        "git_dirty": git_dirty,
        "stage2_status": s2_status,
        "stage2_measured": s2_measured,
        "sensor_fabric": fabric_report,
        "receipt_path": str(receipt_path),
        "keyring_path": str(keyring_path),
        "compliance_pack_zip": str(zip_path),
        "compliance_pack_valid": pack_verify.valid,
        "compliance_pack_files_verified": pack_verify.files_verified,
        "receipt_sha256": signed_receipt["receipt_sha256"],
        "signer_kid": kid,
        "safety_boundary": ISO_13850_FULL_BOUNDARY,
        "summary": signed_receipt["summary"],
        "next_step_publish_commands": next_step_cmds,
    }

    if json_output:
        print(json.dumps(result_meta, indent=2))
    else:
        print("-" * 84)
        print(f"[4/4] Signed Evidence & Compliance Bundle Ready:")
        print(f"  live_hardware_verified : {live_hw_verified}")
        print(f"  Receipt (pqc-hybrid-v1)      : {receipt_path} (kid={kid})")
        print(f"  Keyring (public only)  : {keyring_path} (0 private keys)")
        print(f"  Compliance Pack ZIP    : {zip_path} (verified={pack_verify.valid}, files={pack_verify.files_verified})")
        print("  Next-Step Publish Commands:")
        for cmd in next_step_cmds:
            print(f"    $ {cmd}")
        print("=" * 84)

    return 0, result_meta


def build_parser() -> argparse.ArgumentParser:
    default_ws = _ROBOT_GATE_ROOT / ".robot-gate" / "bob_real_suite"
    parser = argparse.ArgumentParser(
        description=(
            "1-Command Real SO-ARM101 ('Bob') Hardware Readiness & Signed Evidence Suite "
            "(STS3215 checksum/error-byte hardened, Stage 2 measured, SensorFabric dual-projection)."
        )
    )
    parser.add_argument(
        "--port",
        default="/dev/ttyACM0",
        help="Feetech STS3215 serial port for Bob (default: /dev/ttyACM0)",
    )
    parser.add_argument(
        "--baud",
        type=int,
        default=1_000_000,
        help="Feetech STS3215 serial baud rate (default: 1000000)",
    )
    parser.add_argument(
        "--mode",
        default="dry-run",
        choices=["dry-run", "live-bounded"],
        help="Execution mode: dry-run (0 serial writes) or live-bounded (bounded L1 moves + 0-delta DENY proof)",
    )
    parser.add_argument(
        "--confirm-hardware-estop",
        action="store_true",
        help="Mandatory for --mode live-bounded: confirms hardwired ISO 13850 12V cutoff is within reach and tested",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output directory for bob-ev03-hardware-receipt.json, bob-ev03-keyring.json & graft-compliance-pack.zip",
    )
    parser.add_argument(
        "--dir",
        default=str(default_ws),
        help="Bob robot-gate workspace directory (default: robot-gate/.robot-gate/bob_real_suite)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic seed for bounded-embodiment hostile_stream (default: 42)",
    )
    parser.add_argument(
        "--mock-hardware",
        action="store_true",
        help="Use deterministic mock STS3215 serial bus in --mode dry-run ONLY (prohibited in live-bounded)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print compact machine-readable JSON summary to stdout",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ws_dir = Path(args.dir).resolve()
    out_dir = Path(args.out).resolve() if args.out else (ws_dir / "evidence_out")
    code, _ = run_bob_real_test_suite(
        port=args.port,
        baud=int(args.baud),
        workspace_dir=ws_dir,
        out_dir=out_dir,
        mode=args.mode,
        confirm_hardware_estop=bool(args.confirm_hardware_estop),
        mock_hardware=bool(args.mock_hardware),
        seed=int(args.seed),
        json_output=bool(args.json),
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
