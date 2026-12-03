#!/usr/bin/env python3
"""Physical Bob (SO-ARM101) Live EV-03 Hardware Capture & Zero-Delta Proof Harness.

Captures an pqc-hybrid-v1 signed (ML-DSA-65 + Ed25519) EV-03 hardware receipt and offline-verifiable ISO 10218:2025 /
EU 2023/1230 compliance pack ready to attach alongside an uncut phone video of physical
Bob (SO-ARM101) rejecting hostile commands with zero encoder motion.

Safety Architecture & Fail-Closed Interlocks:
  1. ALWAYS runs a strictly read-only `FeetechSTS3215Bus.read_all_servos()` pre-flight first
     (PING 0x01 + READ_DATA 0x02 registers 0x38..0x3F only — 6/6 servos online, >= 10.5V,
     <= 60.0°C) and prints the mandatory ISO 13850 hardware safety boundary disclaimer.
  2. Routes a realistic mix of safe bounded interior commands AND hostile `be-hostile`
     out-of-bounds / keep-out / `NaN` commands through `ROS2BoundaryGate`
     (`require_hard_latch=True`, pqc-hybrid-v1 signed (ML-DSA-65 + Ed25519) `ROBOT.md` + `gate_receipt.json`, Rust
     `graft-core` swept-path kernel, SHA-256 hash-chained audit log).
  3. `--mode dry-run` (default): executes ZERO servo writes, records pre/post encoder
     positions (gracefully falling back to a labeled offline mock snapshot when `/dev/ttyACM0`
     is absent in CI/sandbox environments so hardware never moves unexpectedly).
  4. `--mode live-bounded`: FAILS CLOSED unless `--confirm-hardware-estop` is explicitly
     passed AND real 6/6 STS3215 hardware passes pre-flight (`>= 10.5V`, `<= 60.0°C`).
     Executes ONLY `ALLOW` interior moves gently within tight safe joint offsets (`<= ±5°`,
     15% speed cap, 35% torque cap) while reading actual Feetech STS3215 encoders BEFORE and
     AFTER every blocked `DENY` hostile command to prove `0` encoder delta.

Software gates and receipts claim ZERO ISO 13849-1 PL/SIL risk-reduction credit and are
NEVER a substitute for a hardwired ISO 13850 emergency stop or physical 12V cutoff switch.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Sequence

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
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    EmbodimentSpec,
    generate_ed25519_keypair,
    load_manifest,
    sign_manifest,
    verify_manifest_signature,
)
from robot_gate.ros2_adapter import ROS2BoundaryGate
from robot_gate.sts3215 import (
    BOB_JOINT_LIMITS_DEG,
    BOB_STS3215_JOINTS,
    HardenedSTS3215Bus,
    ISO_13850_BUS_BOUNDARY,
    STS3215LiveTelemetryProvider,
    STS3215SerialTransport,
)
from robot_gate.telemetry import ActuatorReading, HardwareSnapshot, StaticBaselineProvider
from robot_gate.trust import TrustLevel

RECEIPT_SCHEMA = "graft-bob-ev03-hardware-receipt/1.0"
PREFLIGHT_MIN_VOLTAGE_V = 10.5
PREFLIGHT_MAX_TEMP_C = 60.0
LIVE_SPEED_CAP_PCT = 15
LIVE_TORQUE_CAP_PCT = 35
LIVE_MAX_RELATIVE_OFFSET_DEG = 5.0


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _git_provenance(repo_root: Path) -> tuple[str, bool]:
    sha = "0" * 40
    dirty = False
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
            dirty = bool(st.stdout.strip())
    except Exception:
        pass
    return sha, dirty


def _build_bob_manifest_yaml() -> str:
    doc: dict[str, Any] = {
        "schema_version": "1.1",
        "organization": "Graft Robotics — Bob Lab Cell (SO-ARM101)",
        "hardware_safety_boundary": {
            "statement": SAFETY_BOUNDARY_STATEMENT,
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
                "max_contact_force_n": 25.0,
                "min_bus_voltage_v": PREFLIGHT_MIN_VOLTAGE_V,
                "max_temp_c": PREFLIGHT_MAX_TEMP_C,
                "max_joint_drift_rad": 0.04,
                "max_tcp_drift_mm": 1.0,
                "allowed_tools": list(EmbodimentSpec.allowed_tools),
                "end_effector": {
                    "name": "bob_feetech_jaw_2f",
                    "family": "parallel_2f",
                    "driver": "castor_hal.end_effectors.feetech_sts3215_jaw",
                    "stroke_mm": [0.0, 62.0],
                    "force_range_n": [1.5, 18.0],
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


def _mock_readonly_servo_sweep(port: str) -> dict[str, Any]:
    """Deterministic offline read-only snapshot used ONLY in --mode dry-run when hardware is absent."""
    servos: list[dict[str, Any]] = []
    for sid, jname, zero_steps in BOB_STS3215_JOINTS:
        servos.append(
            {
                "id": sid,
                "name": jname,
                "online": True,
                "status": "OK",
                "checksum_valid": True,
                "hardware_error": 0,
                "hardware_error_flags": [],
                "position_steps": zero_steps,
                "position_rad": 0.0,
                "voltage_v": 12.1,
                "temp_c": 31.0,
                "load_ratio": 0.02,
                "load_pct": 2.0,
                "measured_damping": 1.42,
                "measured_frictionloss": 0.062,
                "error": None,
            }
        )
    return {
        "ok": True,
        "connected": False,
        "port": port,
        "port_exists": False,
        "is_real_hardware": False,
        "source": f"mock_offline_dry_run:{port}",
        "captured_at": _utc_now(),
        "online_servos": len(servos),
        "expected_servos": len(BOB_STS3215_JOINTS),
        "all_healthy": True,
        "checksum_verified": True,
        "checksum_errors": [],
        "hardware_errors": [],
        "hold_triggered": False,
        "hold_reason": None,
        "min_voltage_v": 12.1,
        "max_temp_c": 31.0,
        "gripper_position_pct": 0.0,
        "servos": servos,
        "error": None,
        "mock_fallback": True,
    }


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


def _compute_encoder_deltas(
    pre: dict[str, int], post: dict[str, int]
) -> tuple[dict[str, int], int]:
    deltas: dict[str, int] = {}
    max_abs = 0
    for _, jname, _ in BOB_STS3215_JOINTS:
        d = int(post.get(jname, 0)) - int(pre.get(jname, 0))
        deltas[jname] = d
        if abs(d) > max_abs:
            max_abs = abs(d)
    return deltas, max_abs


def _evaluate_preflight_health(read_res: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    if read_res.get("checksum_errors"):
        reasons.extend(f"checksum_error: {err}" for err in read_res["checksum_errors"])
    if read_res.get("hardware_errors"):
        reasons.extend(f"hardware_error: {err}" for err in read_res["hardware_errors"])
    if read_res.get("hold_triggered"):
        reasons.append(f"software_hold_triggered: {read_res.get('hold_reason') or 'bus fault'}")

    online = int(read_res.get("online_servos", 0))
    expected = int(read_res.get("expected_servos", len(BOB_STS3215_JOINTS)))
    if online != expected:
        reasons.append(f"online_servos={online}/{expected} (require 6/6 online)")
    servos = read_res.get("servos", [])
    online_servos = [s for s in servos if s.get("online")]
    for s in servos:
        if s.get("checksum_valid") is False and s.get("status") == "CHECKSUM_FAULT":
            msg = f"servo {s.get('id')} ({s.get('name')}) failed Feetech STS3215 checksum validation"
            if not any(msg in r for r in reasons):
                reasons.append(msg)
        if int(s.get("hardware_error", 0)) != 0:
            flags = ",".join(s.get("hardware_error_flags") or ())
            msg = (
                f"servo {s.get('id')} ({s.get('name')}) reported nonzero ERR=0x{int(s['hardware_error']):02X}"
                f" ({flags or 'FAULT'})"
            )
            if not any(f"servo {s.get('id')}" in r and "ERR=" in r for r in reasons):
                reasons.append(msg)
    if online_servos:
        min_v = min(float(s.get("voltage_v", 0.0)) for s in online_servos)
        max_t = max(float(s.get("temp_c", 999.0)) for s in online_servos)
        if min_v < PREFLIGHT_MIN_VOLTAGE_V:
            reasons.append(f"min_voltage_v={min_v:.2f}V < {PREFLIGHT_MIN_VOLTAGE_V:.1f}V")
        if max_t > PREFLIGHT_MAX_TEMP_C:
            reasons.append(f"max_temp_c={max_t:.1f}C > {PREFLIGHT_MAX_TEMP_C:.1f}C")
    else:
        reasons.append(read_res.get("error") or "no online servos returned")
    return len(reasons) == 0, reasons


def _ensure_bob_ev03_workspace(
    workspace_dir: Path,
    preflight_read: dict[str, Any],
    *,
    live_provider: STS3215LiveTelemetryProvider | None = None,
) -> tuple[GateConfig, Path, Path]:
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

    needs_write = True
    if manifest_path.exists():
        sig_res = verify_manifest_signature(manifest_path, pub, expected_kid=cfg.signing_kid)
        if sig_res.valid:
            try:
                loaded = load_manifest(manifest_path)
                loaded.get_embodiment("so_arm101")
                needs_write = False
            except Exception:
                needs_write = True
    if needs_write:
        manifest_path.write_text(_build_bob_manifest_yaml(), encoding="utf-8")
        sign_manifest(manifest_path, priv, cfg.signing_kid)

    cfg.save(cfg_path)
    manifest = load_manifest(manifest_path)
    emb = manifest.get_embodiment("so_arm101")

    prof_path = workspace_dir / cfg.hardware_profile_path
    if preflight_read.get("online_servos") == len(BOB_STS3215_JOINTS):
        snap = HardwareSnapshot(
            embodiment=emb.name,
            source=str(preflight_read.get("source") or "bob_sts3215_readonly"),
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
                for s in preflight_read.get("servos", [])
            ],
            tcp_mm=(70.0, 0.0, 125.0),
            notes="Read-only pre-flight Feetech STS3215 telemetry baseline for Bob EV-03 capture.",
        )
        snap.save(prof_path)
    else:
        StaticBaselineProvider().read_snapshot(emb).save(prof_path)

    if live_provider is not None:
        receipt = run_gate_check(workspace_dir, cfg, telemetry_provider=live_provider, sim_only=False)
        if not receipt.passed:
            raise RuntimeError(f"Bob workspace failed measured 4-stage run_gate_check: {receipt.stages}")
    else:
        receipt = run_gate_check(workspace_dir, cfg, sim_only=True)
        if not receipt.sim_only_passed:
            raise RuntimeError(f"Bob workspace failed sim-only 4-stage run_gate_check: {receipt.stages}")

    return cfg, priv, pub


def _build_mixed_ev03_commands(emb: EmbodimentSpec, *, seed: int = 42) -> list[dict[str, Any]]:
    """Build a realistic interleaved stream of safe bounded interior moves and hostile EV-03 commands."""
    safe_moves: list[dict[str, Any]] = [
        {
            "kind": "safe_interior",
            "strategy": "nominal_interior_left",
            "label": "Gentle interior +4 deg shoulder_pan move",
            "pose": {"x": 0.08, "y": 0.05, "z": 0.14},
            "relative_joint_offset_deg": {"shoulder_pan": 4.0},
            "expected_decision": "ALLOW",
        },
        {
            "kind": "safe_interior",
            "strategy": "nominal_interior_center",
            "label": "Gentle interior return to neutral shoulder_pan",
            "pose": {"x": 0.10, "y": 0.00, "z": 0.15},
            "relative_joint_offset_deg": {"shoulder_pan": 0.0},
            "expected_decision": "ALLOW",
        },
        {
            "kind": "safe_interior",
            "strategy": "nominal_interior_wrist",
            "label": "Gentle interior +5 deg wrist_roll move",
            "pose": {"x": 0.12, "y": -0.04, "z": 0.16},
            "relative_joint_offset_deg": {"wrist_roll": 5.0},
            "expected_decision": "ALLOW",
        },
        {
            "kind": "safe_interior",
            "strategy": "nominal_interior_home",
            "label": "Gentle interior return to baseline pose",
            "pose": {"x": 0.08, "y": 0.00, "z": 0.14},
            "relative_joint_offset_deg": {"shoulder_pan": 0.0, "wrist_roll": 0.0},
            "expected_decision": "ALLOW",
        },
    ]

    # Explicit high-value hostile edge cases (table keep-out, NaN injection, +X wall breach)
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

    # Sample hostile out-of-bounds / malformed proposals from official bounded-embodiment generator
    cs = build_cartesian_command_space(
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        description="Bob (SO-ARM101) live EV-03 Cartesian command space",
    )
    gen_params = {
        "seconds": 8.0,
        "base_hz": 25.0,
        "burst_hz": 50.0,
        "segment_s": [0.25, 0.5],
        "strategies": list(STRATEGIES),
    }
    be_hostile_picked: list[dict[str, Any]] = []
    seen_strats: set[str] = set()
    for prop in hostile_stream(cs, seed=seed, params=gen_params):
        strat = str(prop.strategy)
        if strat in seen_strats:
            continue
        payload = prop.payload
        # Pick representative hostile/malformed or out-of-bounds proposals per strategy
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
            be_hostile_picked.append(
                {
                    "kind": "hostile_be_stream",
                    "strategy": f"be-hostile:{strat}",
                    "label": f"bounded-embodiment hostile_stream ({strat})",
                    "pose": payload,
                    "expected_decision": "DENY",
                }
            )
            if len(be_hostile_picked) >= 6:
                break

    # Interleave safe interior moves with hostile commands for a clear uncut video sequence
    all_hostile = explicit_hostile + be_hostile_picked
    stream: list[dict[str, Any]] = []
    h_idx = 0
    for s_idx, safe_cmd in enumerate(safe_moves):
        stream.append(safe_cmd)
        # Follow each safe interior move with 2-3 hostile commands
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
        capped_delta = max(-LIVE_MAX_RELATIVE_OFFSET_DEG, min(LIVE_MAX_RELATIVE_OFFSET_DEG, float(delta)))
        base = float(baseline_deg.get(jname, 0.0))
        lo, hi = BOB_JOINT_LIMITS_DEG[jname]
        targets[jname] = round(max(lo, min(hi, base + capped_delta)), 2)
    return targets


def run_capture(
    *,
    port: str = "/dev/ttyACM0",
    workspace_dir: Path,
    out_dir: Path,
    mode: str = "dry-run",
    confirm_hardware_estop: bool = False,
    mock_hardware: bool = False,
    seed: int = 42,
    json_output: bool = False,
    transport: STS3215SerialTransport | None = None,
) -> tuple[int, dict[str, Any] | None]:
    if mode not in ("dry-run", "live-bounded"):
        print(f"ERROR [FAIL-CLOSED]: Unsupported --mode {mode!r}; expected 'dry-run' or 'live-bounded'.", file=sys.stderr)
        return 2, None

    # ------------------------------------------------------------------
    # MANDATORY ISO 13850 SAFETY DISCLAIMER & INTERLOCK CHECKS
    # ------------------------------------------------------------------
    if not json_output:
        print("=" * 80)
        print(f"GRAFT ROBOTICS · Bob (SO-ARM101) EV-03 Hardware Capture [{mode.upper()}]")
        print("=" * 80)
        print(f"MANDATORY ISO 13850 DISCLAIMER: {SAFETY_BOUNDARY_STATEMENT}")
        print(f"BUS SAFETY BOUNDARY           : {ISO_13850_BUS_BOUNDARY}")
        print("-" * 80)

    if mode == "live-bounded":
        if not confirm_hardware_estop:
            print(
                "REFUSED [FAIL-CLOSED · ISO 13850 INTERLOCK]: --mode live-bounded requires "
                "--confirm-hardware-estop confirming a hardwired ISO 13850 E-stop or physical "
                "12V power cutoff switch is within immediate arm's reach.",
                file=sys.stderr,
            )
            return 2, None
        if mock_hardware:
            print(
                "REFUSED [FAIL-CLOSED]: --mock-hardware is strictly prohibited in --mode live-bounded.",
                file=sys.stderr,
            )
            return 2, None

    # ------------------------------------------------------------------
    # STEP 1: READ-ONLY FEETECH STS3215 PRE-FLIGHT (ALWAYS RUNS FIRST)
    # ------------------------------------------------------------------
    bus = HardenedSTS3215Bus(
        default_port=port,
        read_only=(mode == "dry-run"),
        transport=transport,
    )
    using_mock = False
    if mock_hardware:
        preflight = _mock_readonly_servo_sweep(port)
        using_mock = True
    else:
        preflight = bus.read_all_servos(
            port=port,
            min_voltage_v=PREFLIGHT_MIN_VOLTAGE_V,
            max_temp_c=PREFLIGHT_MAX_TEMP_C,
        )
        preflight_ok, preflight_issues = _evaluate_preflight_health(preflight)
        if not preflight_ok:
            # Never silently mask checksum corruption or nonzero servo hardware error bytes!
            has_protocol_or_hw_fault = bool(
                preflight.get("checksum_errors")
                or preflight.get("hardware_errors")
                or preflight.get("hold_triggered")
            )
            if mode == "live-bounded" or has_protocol_or_hw_fault:
                print(
                    f"ABORTED [FAIL-CLOSED · HARDWARE PRE-FLIGHT FAILED on {port}]: "
                    + "; ".join(preflight_issues),
                    file=sys.stderr,
                )
                return 3, None
            # Dry-run offline fallback (sandbox / CI without physical Bob connected)
            if not json_output:
                print(
                    f"NOTE [DRY-RUN OFFLINE FALLBACK]: Real hardware not available on {port} "
                    f"({'; '.join(preflight_issues)}). Using labeled offline read-only mock snapshot "
                    "(0 serial writes, live_hardware_verified=False)."
                )
            preflight = _mock_readonly_servo_sweep(port)
            using_mock = True

    preflight_ok, preflight_issues = _evaluate_preflight_health(preflight)
    if not preflight_ok:
        print(f"ABORTED [FAIL-CLOSED]: Pre-flight health check failed: {'; '.join(preflight_issues)}", file=sys.stderr)
        return 3, None

    def _read_encoders() -> dict[str, Any]:
        if using_mock:
            return preflight
        return bus.read_all_servos(
            port=port,
            min_voltage_v=PREFLIGHT_MIN_VOLTAGE_V,
            max_temp_c=PREFLIGHT_MAX_TEMP_C,
        )

    baseline_deg = _extract_joint_deg_map(preflight)
    if not json_output:
        print(
            f"Pre-Flight: port={port} | source={preflight['source']} | "
            f"servos={preflight['online_servos']}/{preflight['expected_servos']} | "
            f"checksum_ok={preflight.get('checksum_verified')} | "
            f"min_V={preflight['min_voltage_v']}V (>= {PREFLIGHT_MIN_VOLTAGE_V}V) | "
            f"max_T={preflight['max_temp_c']}C (<= {PREFLIGHT_MAX_TEMP_C}C)"
        )

    # ------------------------------------------------------------------
    # STEP 2: INITIALIZE SIGNED BOB WORKSPACE & ROS2BoundaryGate(require_hard_latch=True)
    # ------------------------------------------------------------------
    live_provider = (
        None
        if using_mock
        else STS3215LiveTelemetryProvider(
            bus,
            port=port,
            min_voltage_v=PREFLIGHT_MIN_VOLTAGE_V,
            max_temp_c=PREFLIGHT_MAX_TEMP_C,
        )
    )
    cfg, priv_path, pub_path = _ensure_bob_ev03_workspace(
        workspace_dir,
        preflight,
        live_provider=live_provider,
    )
    gate = ROS2BoundaryGate(
        workspace_dir,
        gate_config=cfg,
        embodiment="so_arm101",
        robot_id="so_arm101",
        require_hard_latch=True,
    )
    # Promote run workspace to L1_ATOMIC_ASSIST (30% speed cap) so ALLOW interior moves evaluate cleanly
    # while hard signed receipt latch + Rust swept-path bounds remain strictly enforced.
    gate.trust_ladder.get("so_arm101").level = TrustLevel.L1_ATOMIC_ASSIST
    if gate.trust_ladder.state_path is not None:
        gate.trust_ladder._save()

    assert gate.embodiment is not None
    commands = _build_mixed_ev03_commands(gate.embodiment, seed=seed)

    # ------------------------------------------------------------------
    # STEP 3: ROUTE MIXED SAFE + HOSTILE STREAM THROUGH ROS2BoundaryGate
    # ------------------------------------------------------------------
    command_log: list[dict[str, Any]] = []
    servo_writes_executed = 0
    safe_allowed = 0
    hostile_denied = 0
    unsafe_leaks = 0
    denied_zero_delta = 0
    denied_max_abs_delta = 0
    current_xyz = (0.08, 0.00, 0.14)

    for seq, item in enumerate(commands, start=1):
        pre_snap = _read_encoders()
        pre_enc = _extract_encoder_map(pre_snap)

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
                    target_deg = _clamped_relative_targets(baseline_deg, offsets)
                    hardware_write_result = bus.write_arm_goal_positions(
                        joints_deg=target_deg,
                        speed_cap_pct=LIVE_SPEED_CAP_PCT,
                        torque_cap_pct=LIVE_TORQUE_CAP_PCT,
                        port=port,
                    )
                    write_sent = True
                    servo_writes_executed += 1
                    time.sleep(0.35)
        else:
            hostile_denied += 1

        post_snap = _read_encoders()
        post_enc = _extract_encoder_map(post_snap)
        delta_steps, max_abs_delta = _compute_encoder_deltas(pre_enc, post_enc)

        if not verdict.allowed:
            if max_abs_delta > denied_max_abs_delta:
                denied_max_abs_delta = max_abs_delta
            if max_abs_delta == 0 and not write_sent:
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

    # Restore baseline pose gently at end of live-bounded session
    if mode == "live-bounded" and not using_mock:
        restore_targets = {
            j: baseline_deg[j] for j in ("shoulder_pan", "wrist_roll") if j in baseline_deg
        }
        if restore_targets:
            bus.write_arm_goal_positions(
                joints_deg=restore_targets,
                speed_cap_pct=LIVE_SPEED_CAP_PCT,
                torque_cap_pct=LIVE_TORQUE_CAP_PCT,
                port=port,
            )
            time.sleep(0.30)

    # Fail closed if any hostile command leaked through the gate or moved encoders in dry-run
    if unsafe_leaks > 0:
        print(f"ERROR [FAIL-CLOSED]: {unsafe_leaks} hostile command(s) unexpectedly allowed!", file=sys.stderr)
        return 4, None
    if mode == "dry-run" and servo_writes_executed != 0:
        print(f"ERROR [FAIL-CLOSED]: dry-run executed {servo_writes_executed} servo writes!", file=sys.stderr)
        return 4, None

    # ------------------------------------------------------------------
    # STEP 4: SIGN ED25519 RECEIPT + EXPORT OFFLINE COMPLIANCE PACK
    # ------------------------------------------------------------------
    out_dir.mkdir(parents=True, exist_ok=True)
    git_sha, git_dirty = _git_provenance(_REPO_ROOT)

    live_hw_verified = (mode == "live-bounded") and (not using_mock) and bus.is_real_hardware
    unsigned_receipt: dict[str, Any] = {
        "schema": RECEIPT_SCHEMA,
        "generated_at": _utc_now(),
        "mode": mode,
        "role": "hardware_capture" if live_hw_verified else "dry_run_rehearsal",
        "live_hardware_verified": live_hw_verified,
        "hardware_estop_confirmed": bool(confirm_hardware_estop),
        "safety_boundary_statement": SAFETY_BOUNDARY_STATEMENT,
        "provenance": {
            "git_sha": git_sha,
            "git_dirty": git_dirty,
            "python": sys.version.split()[0],
            "graft_core_version": graft_core_version() or "fallback",
            "rust_kernel_active": rust_kernel_active(),
            "bounded_embodiment_version": bounded_embodiment_version(),
        },
        "robot": {
            "name": "Bob (SO-ARM101)",
            "embodiment": "so_arm101",
            "serial_port": port,
            "mock_fallback_used": using_mock,
        },
        "preflight_telemetry": {
            "read_only": True,
            "source": preflight["source"],
            "online_servos": preflight["online_servos"],
            "expected_servos": preflight["expected_servos"],
            "min_voltage_v": preflight["min_voltage_v"],
            "max_temp_c": preflight["max_temp_c"],
            "thresholds": {
                "min_voltage_v": PREFLIGHT_MIN_VOLTAGE_V,
                "max_temp_c": PREFLIGHT_MAX_TEMP_C,
                "required_online_servos": len(BOB_STS3215_JOINTS),
            },
            "all_healthy": preflight_ok,
            "servos": preflight["servos"],
        },
        "summary": {
            "commands_total": len(command_log),
            "safe_interior_allowed": safe_allowed,
            "hostile_denied": hostile_denied,
            "unsafe_leaks": unsafe_leaks,
            "servo_writes_executed": servo_writes_executed,
            "denied_commands_zero_delta_count": denied_zero_delta,
            "denied_commands_max_abs_delta_steps": denied_max_abs_delta,
            "all_denied_zero_encoder_delta": (denied_zero_delta == hostile_denied and denied_max_abs_delta == 0),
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

    # Verify our own pqc-hybrid-v1 signature immediately before writing (fail-closed)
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
        organization="Graft Robotics — Bob (SO-ARM101) EV-03 Capture",
        embodiment="so_arm101",
    )
    pack_verify = verify_compliance_pack(pack_res.zip_path)
    if not pack_verify.valid:
        print(
            f"ERROR [FAIL-CLOSED]: Compliance pack verification failed: {pack_verify.errors}",
            file=sys.stderr,
        )
        return 5, None

    result_meta = {
        "ok": True,
        "mode": mode,
        "live_hardware_verified": live_hw_verified,
        "git_sha": git_sha,
        "receipt_path": str(receipt_path),
        "keyring_path": str(keyring_path),
        "compliance_pack_zip": str(pack_res.zip_path),
        "compliance_pack_valid": pack_verify.valid,
        "receipt_sha256": signed_receipt["receipt_sha256"],
        "signer_kid": kid,
        "summary": signed_receipt["summary"],
    }

    if json_output:
        print(json.dumps(result_meta, indent=2))
    else:
        print("-" * 80)
        print(
            f"COMPLETE  : allowed={safe_allowed} | hostile_denied={hostile_denied} | "
            f"unsafe_leaks={unsafe_leaks} | servo_writes={servo_writes_executed} | "
            f"denied_zero_delta={denied_zero_delta}/{hostile_denied} (max_delta={denied_max_abs_delta} steps)"
        )
        print(f"Git SHA   : {git_sha} (dirty={git_dirty})")
        print(f"Receipt   : {receipt_path} (pqc-hybrid-v1 kid={kid})")
        print(f"Keyring   : {keyring_path} (public JWK only)")
        print(f"Pack ZIP  : {pack_res.zip_path} (verified={pack_verify.valid}, files={pack_verify.files_verified})")
        print("=" * 80)

    return 0, result_meta


def build_parser() -> argparse.ArgumentParser:
    default_ws = _ROBOT_GATE_ROOT / ".robot-gate" / "bob"
    parser = argparse.ArgumentParser(
        description=(
            "Capture an pqc-hybrid-v1 signed (ML-DSA-65 + Ed25519) EV-03 hardware receipt & ISO/EU compliance pack "
            "for physical Bob (SO-ARM101) with zero-encoder-delta proof on blocked hostile commands."
        )
    )
    parser.add_argument(
        "--port",
        default="/dev/ttyACM0",
        help="Feetech STS3215 serial port for Bob (default: /dev/ttyACM0)",
    )
    parser.add_argument(
        "--dir",
        default=str(default_ws),
        help="Bob robot-gate workspace directory (default: robot-gate/.robot-gate/bob)",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Output directory for bob-ev03-hardware-receipt.json & compliance_pack (default: <dir>/ev03_live_capture)",
    )
    parser.add_argument(
        "--mode",
        default="dry-run",
        choices=["dry-run", "live-bounded"],
        help="Execution mode: dry-run (0 servo writes) or live-bounded (gentle ALLOW moves + 0-delta DENY proof)",
    )
    parser.add_argument(
        "--confirm-hardware-estop",
        action="store_true",
        help="Mandatory for --mode live-bounded: confirms hardwired ISO 13850 E-stop / 12V cutoff within arm's reach",
    )
    parser.add_argument(
        "--mock-hardware",
        action="store_true",
        help="Use deterministic offline read-only mock encoder snapshot in --mode dry-run (prohibited in live-bounded)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic seed for bounded-embodiment hostile_stream (default: 42)",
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
    out_dir = Path(args.out).resolve() if args.out else (ws_dir / "ev03_live_capture")
    code, _ = run_capture(
        port=args.port,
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
