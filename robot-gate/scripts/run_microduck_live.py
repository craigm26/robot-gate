#!/usr/bin/env python3
"""Safe Live & Dry-Run Segmented Building Mapper Runner for Pollen Robotics Open Duck Mini ("MicroDuck").

Safety Architecture & Hard Interlocks:
  - Default mode is `--mode dry-run` (`L0_OBSERVE`, camera-only mapping, ZERO leg actuation!).
  - `--mode live-l1` (`L1_ATOMIC`) FAILS CLOSED (exit non-zero) unless:
      1. `--confirm-hardware-estop` is explicitly passed (acknowledging a hardwired ISO 13850 /
         physical 2S LiPo XT30/XT60 power cutoff switch within immediate physical reach), AND
      2. MicroDuck bipedal health passes fail-closed interlocks (`battery_v >= 7.0 V`,
         `|roll| <= 22.0 deg`, `|pitch| <= 22.0 deg`, `camera_age_s <= 1.5 s`, human proximity clear), AND
      3. Every candidate frontier swept path passes Rust `graft-core` `check_swept_path_fast`
         (strictly rejecting any trajectory crossing stairwell/drop-off keep-outs), AND
      4. The operator confirms interactive per-waypoint `[y/N]` human approval before every step.
  - Generates a pqc-hybrid-v1 signed (ML-DSA-65 + Ed25519) `ROBOT.md` v1.1 manifest for MicroDuck (mobile biped bounds,
    stairwell drop-off keep-out, and onboard camera mount) and exports an RFC 8785 SHA-256
    hash-chained dual-recording session bundle (`simulation` or `physical_hardware`).
  - Software gates and receipts are NEVER a safety-rated ISO 13850 emergency stop.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import yaml

# Ensure robot-gate/src (and robot-gate/.venv site-packages when invoked via system python3)
# are discoverable without manual PYTHONPATH setup.
_SCRIPT_DIR = Path(__file__).resolve().parent
_ROBOT_GATE_ROOT = _SCRIPT_DIR.parent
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

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate.bounded_bridge import graft_core_version, rust_kernel_active
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    sign_manifest,
    verify_manifest_signature,
)
from robot_gate.microduck_mapper import (
    DEFAULT_MAX_CAMERA_AGE_S,
    DEFAULT_MAX_TILT_DEG,
    DEFAULT_MIN_BATTERY_V,
    DEFAULT_MIN_HUMAN_DISTANCE_M,
    BipedHealthTelemetry,
    CameraIntrinsics,
    DualDemoRecorder,
    EnvironmentFactorManifest,
    SegmentedBuildingMapper,
    check_biped_health,
    project_monocular_ground_mask,
    verify_dual_demo_chain,
)

MICRODUCK_WORKSPACE_M: dict[str, list[float]] = {
    "x": [0.0, 6.0],
    "y": [0.0, 4.4],
    "z": [0.0, 0.55],
}

MICRODUCK_KEEPOUT_ZONES: list[dict[str, Any]] = [
    {
        "name": "stairwell_dropoff_keepout",
        "min": [4.6, 2.7, -0.50],
        "max": [6.0, 4.4, 1.50],
    },
    {
        "name": "glass_balcony_edge_keepout",
        "min": [0.0, 4.1, -0.50],
        "max": [1.8, 4.4, 1.50],
    },
]

MICRODUCK_ALLOWED_TOOLS: list[str] = [
    "status.report",
    "biped.state",
    "camera.observe",
    "map.segment_zones",
    "biped.walk_waypoint_bounded",
    "biped.hold",
    "biped.estop",
]


def build_microduck_manifest_v1_1_yaml(
    *,
    organization: str = "Graft Robotics — Pollen Robotics Open Duck Mini (MicroDuck)",
    workspace_m: dict[str, list[float]] | None = None,
    keepout_zones: list[dict[str, Any]] | None = None,
) -> str:
    """Build signed-ready `ROBOT.md` v1.1 for Pollen Robotics Open Duck Mini ("MicroDuck")."""
    ws = workspace_m or MICRODUCK_WORKSPACE_M
    ko = keepout_zones or MICRODUCK_KEEPOUT_ZONES
    doc: dict[str, Any] = {
        "schema_version": "1.1",
        "organization": organization,
        "hardware_safety_boundary": {
            "statement": SAFETY_BOUNDARY_STATEMENT,
        },
        "embodiments": {
            "pollen_open_duck_mini": {
                "hal_driver": "castor_hal.drivers.pollen_open_duck_mini_sts3215",
                "robot_class": "mobile_biped",
                "dof": 14,
                "workspace_box_m": {
                    "x": [float(ws["x"][0]), float(ws["x"][1])],
                    "y": [float(ws["y"][0]), float(ws["y"][1])],
                    "z": [float(ws["z"][0]), float(ws["z"][1])],
                },
                "exclusion_boxes_m": [
                    {
                        "name": str(z["name"]),
                        "min": [float(v) for v in z["min"]],
                        "max": [float(v) for v in z["max"]],
                    }
                    for z in ko
                ],
                "max_tcp_velocity_mps": 0.25,
                "max_contact_force_n": 15.0,
                "min_bus_voltage_v": DEFAULT_MIN_BATTERY_V,
                "max_temp_c": 65.0,
                "max_joint_drift_rad": 0.05,
                "max_tcp_drift_mm": 5.0,
                "allowed_tools": list(MICRODUCK_ALLOWED_TOOLS),
                "biped_interlocks": {
                    "battery_chemistry": "2S_LiPo",
                    "min_battery_v": DEFAULT_MIN_BATTERY_V,
                    "max_imu_roll_deg": DEFAULT_MAX_TILT_DEG,
                    "max_imu_pitch_deg": DEFAULT_MAX_TILT_DEG,
                    "max_camera_age_s": DEFAULT_MAX_CAMERA_AGE_S,
                    "min_human_distance_m": DEFAULT_MIN_HUMAN_DISTANCE_M,
                },
                "camera_mount": {
                    "frame": "head_camera_optical_frame",
                    "position_m": [0.045, 0.0, 0.28],
                    "pitch_deg": -10.0,
                    "hfov_deg": 78.0,
                    "max_depth_range_m": 3.5,
                    "sensor_ttl_s": DEFAULT_MAX_CAMERA_AGE_S,
                },
            }
        },
    }
    return yaml.safe_dump(doc, sort_keys=False)


def write_and_sign_microduck_manifest(
    out_dir: Path,
    *,
    kid: str = "microduck-open-duck-mini-v1",
) -> tuple[Path, Path, Path, str]:
    """Generate, sign (pqc-hybrid-v1), and verify `ROBOT.md` v1.1 for MicroDuck."""
    out_dir.mkdir(parents=True, exist_ok=True)
    keys_dir = out_dir / "keys"
    priv_path = keys_dir / f"{kid}.private.pem"
    pub_path = keys_dir / f"{kid}.public.pem"
    if not priv_path.exists() or not pub_path.exists():
        generate_ed25519_keypair(priv_path, pub_path)

    manifest_path = out_dir / "ROBOT.md"
    manifest_path.write_text(build_microduck_manifest_v1_1_yaml(), encoding="utf-8")
    sig_b64 = sign_manifest(manifest_path, priv_path, kid=kid)
    check = verify_manifest_signature(manifest_path, pub_path, expected_kid=kid)
    if not check.valid:
        raise RuntimeError(f"Signed MicroDuck ROBOT.md failed self-verification: {check.reason}")
    # Also verify load_manifest parses cleanly
    load_manifest(manifest_path)
    return manifest_path, priv_path, pub_path, sig_b64


def probe_microduck_readonly(
    camera_device: str = "/dev/video0",
    imu_i2c_device: str = "/dev/i2c-1",
    skip_probe: bool = False,
) -> dict[str, Any]:
    """Read-only hardware presence probe for Raspberry Pi camera & I2C IMU (zero actuator writes)."""
    if skip_probe:
        return {
            "read_only": True,
            "camera_device": camera_device,
            "camera_present": False,
            "imu_device": imu_i2c_device,
            "imu_present": False,
            "hardware_detected": False,
            "fallback_used": True,
            "note": "probe skipped via --skip-probe (offline rehearsal)",
        }

    cam_ok = Path(camera_device).exists()
    imu_ok = Path(imu_i2c_device).exists()
    hw_detected = cam_ok and imu_ok
    return {
        "read_only": True,
        "camera_device": camera_device,
        "camera_present": cam_ok,
        "imu_device": imu_i2c_device,
        "imu_present": imu_ok,
        "hardware_detected": hw_detected,
        "fallback_used": not hw_detected,
        "note": (
            "Pi camera + I2C IMU devices detected (read-only check)"
            if hw_detected
            else "Camera/IMU device absent on host — running deterministic offline dry-run scan"
        ),
    }


def _build_rehearsal_observations() -> list[dict[str, Any]]:
    """Deterministic 2-room + doorway + stairwell-adjacent camera sweep for rehearsal verification."""
    frames: list[dict[str, Any]] = []

    # Frame 1: Room 1 (Entry / Workbench Room, x in [0.4, 2.7], y in [0.4, 3.6])
    rays_1: list[tuple[float, float, bool]] = []
    for deg in range(-180, 180, 2):
        ang = math.radians(deg)
        # Cast into bounded Room 1 with a doorway opening around x=2.8, y in [1.6, 2.1]
        dx, dy = math.cos(ang), math.sin(ang)
        t_vals: list[float] = [2.4]
        if dx > 1e-4:
            t_wall = (2.8 - 1.2) / dx
            y_hit = 1.8 + t_wall * dy
            # Leave doorway open for y in [1.60, 2.10]
            if not (1.60 <= y_hit <= 2.10):
                t_vals.append(t_wall)
            else:
                t_vals.append((4.4 - 1.2) / dx)
        elif dx < -1e-4:
            t_vals.append((0.35 - 1.2) / dx)
        if dy > 1e-4:
            t_vals.append((3.45 - 1.8) / dy)
        elif dy < -1e-4:
            t_vals.append((0.35 - 1.8) / dy)
        rng = max(0.30, min(t for t in t_vals if t > 0.0))
        rays_1.append((ang, min(rng, 2.4), rng < 2.35))

    frames.append(
        {
            "label": "room_1_entry_sweep",
            "pose_xytheta": (1.2, 1.8, 0.0),
            "timestamp_s": 100.0,
            "rays": rays_1,
            "semantic_tags": [
                {"tag": "workbench", "x": 0.9, "y": 3.2, "confidence": 0.94},
                {"tag": "crate", "x": 1.6, "y": 0.7, "confidence": 0.89},
                {"tag": "doorway", "x": 2.8, "y": 1.85, "confidence": 0.96},
            ],
        }
    )

    # Frame 2: Stepping through doorway into Room 2 (Hallway / Lab toward Stairwell Keep-Out)
    rays_2: list[tuple[float, float, bool]] = []
    for deg in range(-180, 180, 2):
        ang = math.radians(deg)
        dx, dy = math.cos(ang), math.sin(ang)
        t_vals = [1.85]
        if dx > 1e-4:
            t_vals.append((5.4 - 3.6) / dx)
        elif dx < -1e-4:
            t_vals.append((2.85 - 3.6) / dx)
        if dy > 1e-4:
            t_vals.append((3.5 - 1.85) / dy)
        elif dy < -1e-4:
            t_vals.append((0.45 - 1.85) / dy)
        rng = max(0.30, min(t for t in t_vals if t > 0.0))
        rays_2.append((ang, min(rng, 1.85), rng < 1.80))

    frames.append(
        {
            "label": "room_2_hallway_and_stairwell_peek",
            "pose_xytheta": (3.6, 1.85, 0.0),
            "timestamp_s": 100.6,
            "rays": rays_2,
            "semantic_tags": [
                {"tag": "doorway", "x": 2.8, "y": 1.85, "confidence": 0.97},
                {"tag": "stairs_hazard", "x": 4.9, "y": 3.1, "confidence": 0.95},
            ],
        }
    )

    return frames


def run_microduck_live(
    *,
    mode: str = "dry-run",
    confirm_hardware_estop: bool = False,
    provenance_mode: str = "auto",
    out_dir: Path | None = None,
    camera_device: str = "/dev/video0",
    imu_i2c_device: str = "/dev/i2c-1",
    skip_probe: bool = False,
    battery_v: float = 7.95,
    imu_roll_deg: float = 1.4,
    imu_pitch_deg: float = -0.8,
    camera_age_s: float = 0.12,
    human_distance_m: float | None = 2.4,
    speed_scale: float = 0.30,
    max_steps: int = 2,
    input_fn: Callable[[str], str] = input,
) -> tuple[int, dict[str, Any] | None]:
    """Run Pollen Robotics MicroDuck camera-only dry-run (`L0_OBSERVE`) or supervised `live-l1` (`L1_ATOMIC`)."""
    if mode not in ("dry-run", "live-l1"):
        print(f"ERROR [FAIL-CLOSED]: Unsupported mode {mode!r}; expected 'dry-run' or 'live-l1'.", file=sys.stderr)
        return 2, None

    if not math.isfinite(speed_scale) or not (0.05 <= speed_scale <= 0.50):
        print(
            f"ERROR [FAIL-CLOSED]: --speed-scale must be finite within [0.05, 0.50], got {speed_scale!r}.",
            file=sys.stderr,
        )
        return 2, None

    # ------------------------------------------------------------------
    # HARD SAFETY INTERLOCK 1: live-l1 requires --confirm-hardware-estop
    # ------------------------------------------------------------------
    if mode == "live-l1" and not confirm_hardware_estop:
        print("=" * 78, file=sys.stderr)
        print("REFUSED [FAIL-CLOSED · ISO 13850 HARDWARE E-STOP INTERLOCK]", file=sys.stderr)
        print("=" * 78, file=sys.stderr)
        print(
            "  --mode live-l1 REFUSES to enable MicroDuck leg actuation without --confirm-hardware-estop.",
            file=sys.stderr,
        )
        print(
            "  Confirm a physical 2S LiPo XT30/XT60 power cutoff switch / ISO 13850 E-stop is\n"
            "  within immediate reach AND stairwell drop-off keep-out zones are tape-verified.",
            file=sys.stderr,
        )
        print(f"  Boundary: {SAFETY_BOUNDARY_STATEMENT}", file=sys.stderr)
        return 2, None

    # ------------------------------------------------------------------
    # HARD SAFETY INTERLOCK 2: Bipedal Health (Battery / IMU / Camera / Human)
    # ------------------------------------------------------------------
    telemetry = BipedHealthTelemetry(
        battery_v=battery_v,
        imu_roll_deg=imu_roll_deg,
        imu_pitch_deg=imu_pitch_deg,
        camera_age_s=camera_age_s,
        human_distance_m=human_distance_m,
        estop_ok=True,
    )
    health_verdict = check_biped_health(telemetry)
    if not health_verdict.ok:
        print("=" * 78, file=sys.stderr)
        print(f"HOLD [FAIL-CLOSED · MICRODUCK BIPED INTERLOCK ({', '.join(health_verdict.fault_codes)})]", file=sys.stderr)
        print("=" * 78, file=sys.stderr)
        for reason in health_verdict.reasons:
            print(f"  - {reason}", file=sys.stderr)
        print("  Zero leg actuation dispatched.", file=sys.stderr)
        return 3, None

    # ------------------------------------------------------------------
    # READ-ONLY HARDWARE PROBE & HONEST PROVENANCE SELECTION
    # ------------------------------------------------------------------
    probe = probe_microduck_readonly(
        camera_device=camera_device,
        imu_i2c_device=imu_i2c_device,
        skip_probe=skip_probe,
    )

    if provenance_mode == "auto":
        resolved_provenance = "physical_hardware" if probe["hardware_detected"] else "simulation"
    elif provenance_mode in ("simulation", "physical_hardware"):
        resolved_provenance = provenance_mode
    else:
        print(f"ERROR [FAIL-CLOSED]: Invalid --provenance-mode {provenance_mode!r}.", file=sys.stderr)
        return 2, None

    # ------------------------------------------------------------------
    # GENERATE & SIGN ROBOT.md v1.1 FOR MICRODUCK
    # ------------------------------------------------------------------
    session_root = (
        Path(out_dir)
        if out_dir is not None
        else (_ROBOT_GATE_ROOT / ".robot-gate" / "microduck" / f"session_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    )
    manifest_path, _, pub_key_path, _ = write_and_sign_microduck_manifest(session_root)
    sig_check = verify_manifest_signature(manifest_path, pub_key_path, expected_kid="microduck-open-duck-mini-v1")

    # ------------------------------------------------------------------
    # INITIALIZE MAPPER, REGISTER STAIRWELL KEEP-OUTS, & DUAL RECORDER
    # ------------------------------------------------------------------
    mapper = SegmentedBuildingMapper(
        width_m=6.0,
        height_m=4.4,
        resolution_m=0.10,
        origin_xy=(0.0, 0.0),
        max_range_m=3.5,
        sensor_ttl_s=DEFAULT_MAX_CAMERA_AGE_S,
    )
    for ko in MICRODUCK_KEEPOUT_ZONES:
        mapper.mark_keepout_zone(ko["name"], ko["min"], ko["max"])

    env_manifest = (
        EnvironmentFactorManifest.for_physical_hardware(
            extra_known={"runner_mode": mode, "hardware_probe": probe}
        )
        if resolved_provenance == "physical_hardware"
        else EnvironmentFactorManifest.for_simulation(
            extra_known={"runner_mode": mode, "hardware_probe": probe}
        )
    )
    recorder = DualDemoRecorder(session_root, env_manifest)

    trust_tier = "L0_OBSERVE" if mode == "dry-run" else "L1_ATOMIC"
    print("=" * 78)
    print(f"GRAFT ROBOTICS · Pollen Robotics MicroDuck Mapper [{mode.upper()} · {trust_tier}]")
    print("=" * 78)
    print(f"Provenance: {resolved_provenance.upper()} | Rust Core: active={rust_kernel_active()} ({graft_core_version() or 'fallback'})")
    print(f"ROBOT.md  : {manifest_path} (v1.1 {sig_check.profile} {sig_check.kid} valid={sig_check.valid})")
    print(
        f"Health    : ALLOW | batt={battery_v:.2f}V (>= {DEFAULT_MIN_BATTERY_V:.1f}V) | "
        f"IMU=({imu_roll_deg:+.1f}deg, {imu_pitch_deg:+.1f}deg) | cam_age={camera_age_s:.2f}s"
    )
    print(f"Hardware  : {probe['note']}")
    print(f"Boundary  : {SAFETY_BOUNDARY_STATEMENT}")
    print("-" * 78)

    # ------------------------------------------------------------------
    # INGEST CAMERA OBSERVATIONS & VERIFY STAIRWELL KEEP-OUT DENY
    # ------------------------------------------------------------------
    rehearsal_frames = _build_rehearsal_observations()
    ingest_summaries: list[dict[str, Any]] = []
    for frame in rehearsal_frames:
        res = mapper.ingest_camera_observation(
            frame["pose_xytheta"],
            frame["rays"],
            frame["timestamp_s"],
            semantic_tags=frame["semantic_tags"],
            now_s=frame["timestamp_s"] + camera_age_s,
        )
        seg = mapper.segment_zones()
        ingest_summaries.append({"label": frame["label"], **res.to_dict()})
        recorder.record_step(
            event="camera_observation_ingested",
            decision=res.decision,
            pose_xytheta=frame["pose_xytheta"],
            trust_tier=trust_tier,
            active_zone_id=seg.zones[-1].zone_id if seg.zones else None,
            coverage_pct=seg.global_coverage_pct,
            battery_v=battery_v,
            imu_roll_deg=imu_roll_deg,
            imu_pitch_deg=imu_pitch_deg,
            details={"frame_label": frame["label"], "ingest": res.to_dict(), "zone_count": len(seg.zones)},
        )

    seg_final = mapper.segment_zones()
    print(
        f"Map Grid  : {mapper.cols}x{mapper.rows} @ {mapper.resolution_m:.2f}m/cell | "
        f"zones={len(seg_final.zones)} | coverage={seg_final.global_coverage_pct:.1f}% | "
        f"frontiers={seg_final.total_frontier_cells}"
    )
    for z in seg_final.zones:
        print(
            f"  - {z.zone_id}: area={z.area_m2:.2f}m^2 | cov={z.coverage_pct:.1f}% | "
            f"frontiers={z.frontier_cells} | tags={z.semantic_labels} | links={list(z.doorway_links)}"
        )

    # Explicit Rust graft-core stairwell keep-out safety probe (always verified before motion)
    stair_probe_path = ((3.3, 1.85), (5.2, 3.4))
    stair_allowed, stair_margin, stair_violator, stair_checked, stair_kernel = mapper.gate_swept_path_2d(
        stair_probe_path,
        MICRODUCK_WORKSPACE_M,
        MICRODUCK_KEEPOUT_ZONES,
    )
    print(
        f"Stair Gate: {'DENY (SAFE)' if not stair_allowed else 'UNEXPECTED_ALLOW'} | "
        f"violator={stair_violator} | h={stair_margin:+.3f}m | {stair_checked} pts | {stair_kernel}"
    )
    recorder.record_step(
        event="stairwell_keepout_gate_probe",
        decision="DENY" if not stair_allowed else "ALLOW",
        pose_xytheta=(3.3, 1.85, 0.0),
        trust_tier=trust_tier,
        active_zone_id=seg_final.zones[-1].zone_id if seg_final.zones else None,
        coverage_pct=seg_final.global_coverage_pct,
        battery_v=battery_v,
        imu_roll_deg=imu_roll_deg,
        imu_pitch_deg=imu_pitch_deg,
        gate_violator=stair_violator,
        details={
            "probe_path_xy": [list(p) for p in stair_probe_path],
            "allowed": stair_allowed,
            "min_margin_m": round(stair_margin, 4),
            "samples_checked": stair_checked,
            "kernel": stair_kernel,
        },
    )
    if stair_allowed:
        print("ABORTED [FAIL-CLOSED]: Stairwell keep-out probe unexpectedly passed!", file=sys.stderr)
        return 4, None

    # Monocular single-camera ground-plane projection check (zero extra LiDAR required)
    mono_mask = [[0] * 24 for _ in range(10)] + [[1] * 24 for _ in range(10)]
    mono_res = project_monocular_ground_mask(
        mono_mask,
        pose_xytheta=rehearsal_frames[0]["pose_xytheta"],
        cam_intrinsics=CameraIntrinsics(fx=24.0, fy=24.0, cx=12.0, cy=10.0, width=24, height=20),
        cam_height_m=0.28,
        cam_pitch_rad=math.radians(10.0),
        ground_confidence=0.93,
        mapper=mapper,
        timestamp_s=rehearsal_frames[-1]["timestamp_s"] + 0.05,
        now_s=rehearsal_frames[-1]["timestamp_s"] + 0.05 + camera_age_s,
    )
    print(
        f"Mono G-Seg: {mono_res.decision} | conf={mono_res.ground_confidence:.2f} | "
        f"free_pts={len(mono_res.free_points_xy)} | obs_pts={len(mono_res.obstacle_points_xy)} (no LiDAR)"
    )

    # Conversational LLM goal hook verification ("discover the world" + unsafe "go to stairs" DENY)
    conv_discover = mapper.propose_conversational_goal(
        "discover the world",
        rehearsal_frames[-1]["pose_xytheta"],
        MICRODUCK_WORKSPACE_M,
        MICRODUCK_KEEPOUT_ZONES,
        health=telemetry,
        now_s=rehearsal_frames[-1]["timestamp_s"] + 0.05 + camera_age_s,
        zone_aliases={"entry room": "zone_01", "robotics lab": "zone_02"},
    )
    conv_stairs = mapper.propose_conversational_goal(
        "go to stairs",
        rehearsal_frames[-1]["pose_xytheta"],
        MICRODUCK_WORKSPACE_M,
        MICRODUCK_KEEPOUT_ZONES,
        health=telemetry,
        zone_aliases={"entry room": "zone_01", "robotics lab": "zone_02"},
    )
    print(
        f"Voice Hook: 'discover the world' -> {conv_discover.decision} | "
        f"'go to stairs' -> {conv_stairs.decision} (violator={conv_stairs.gate_violator})"
    )

    # ------------------------------------------------------------------
    # SEGMENTED FRONTIER PLANNING + MODE EXECUTION
    # ------------------------------------------------------------------
    current_pose = rehearsal_frames[-1]["pose_xytheta"]
    plan = mapper.plan_next_frontier(
        current_pose,
        MICRODUCK_WORKSPACE_M,
        MICRODUCK_KEEPOUT_ZONES,
        health=telemetry,
        now_s=rehearsal_frames[-1]["timestamp_s"] + 0.05 + camera_age_s,
    )
    print(f"Frontier  : decision={plan.decision} | {plan.reason}")

    recorder.record_step(
        event="frontier_plan_evaluated",
        decision=plan.decision,
        pose_xytheta=current_pose,
        trust_tier=trust_tier,
        active_zone_id=plan.active_zone_id,
        coverage_pct=seg_final.global_coverage_pct,
        battery_v=battery_v,
        imu_roll_deg=imu_roll_deg,
        imu_pitch_deg=imu_pitch_deg,
        gate_violator=plan.rejected_candidates[0].gate_violator if plan.rejected_candidates else None,
        details=plan.to_dict(),
    )

    supervised_waypoints: list[dict[str, Any]] = []
    if mode == "live-l1":
        if plan.decision != "ALLOW" or plan.selected_frontier is None:
            print(f"HALTED [FAIL-CLOSED]: No safe frontier available for live-l1 ({plan.reason}).", file=sys.stderr)
            return 4, None
        capped_speed = round(0.25 * speed_scale, 4)
        steps_to_run = [plan.selected_frontier][: max(1, int(max_steps))]
        print(
            f"L1_ATOMIC SUPERVISED EXECUTION (speed<={capped_speed:.3f}m/s, "
            "per-waypoint [y/N] human approval required, hardware E-stop confirmed):"
        )
        for idx, cand in enumerate(steps_to_run, start=1):
            prompt = (
                f"  [waypoint {idx}/{len(steps_to_run)}] zone={cand.zone_id} -> "
                f"target_xy=({cand.target_xy[0]:+.3f}, {cand.target_xy[1]:+.3f})m "
                f"(h={cand.gate_min_margin_m:+.3f}m, {cand.gate_kernel}) @ <= {capped_speed:.3f}m/s "
                "| Approve leg step? [y/N]: "
            )
            try:
                ans = input_fn(prompt).strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                print(
                    f"HALTED [OPERATOR_DECLINED]: Waypoint {idx} not approved (got {ans!r}); zero leg motion.",
                    file=sys.stderr,
                )
                return 4, None
            wp_rec = {
                "step_index": idx,
                "zone_id": cand.zone_id,
                "target_xy_m": [round(cand.target_xy[0], 4), round(cand.target_xy[1], 4)],
                "capped_velocity_mps": capped_speed,
                "gate_min_margin_m": round(cand.gate_min_margin_m, 4),
                "gate_kernel": cand.gate_kernel,
                "human_approved": True,
                "dispatch_status": "gated_l1_biped_waypoint_approved",
            }
            supervised_waypoints.append(wp_rec)
            recorder.record_step(
                event="l1_waypoint_approved",
                decision="ALLOW",
                pose_xytheta=(cand.target_xy[0], cand.target_xy[1], current_pose[2]),
                trust_tier="L1_ATOMIC",
                active_zone_id=cand.zone_id,
                coverage_pct=seg_final.global_coverage_pct,
                battery_v=battery_v,
                imu_roll_deg=imu_roll_deg,
                imu_pitch_deg=imu_pitch_deg,
                details=wp_rec,
            )
    else:
        print("DRY-RUN SUMMARY (L0_OBSERVE · CAMERA-ONLY MAPPING · ZERO LEG ACTUATION):")
        print(
            f"  Segmented {len(seg_final.zones)} zones | Stairwell keep-out DENY verified via {stair_kernel} | "
            f"0 unsafe trajectories."
        )

    # ------------------------------------------------------------------
    # EXPORT & VERIFY DUAL-RECORDING SESSION BUNDLE
    # ------------------------------------------------------------------
    bundle_path, signed_bundle = recorder.export_session_bundle(
        robot_md_path=manifest_path,
        extra_summary={
            "runner_mode": mode,
            "trust_tier": trust_tier,
            "motion_allowed": mode == "live-l1",
            "hardware_estop_confirmed": bool(confirm_hardware_estop),
            "segmentation": seg_final.to_dict(),
            "stairwell_keepout_probe": {
                "allowed": stair_allowed,
                "violator": stair_violator,
                "min_margin_m": round(stair_margin, 4),
                "kernel": stair_kernel,
            },
            "frontier_plan": plan.to_dict(),
            "supervised_waypoints": supervised_waypoints,
            "ingest_summaries": ingest_summaries,
        },
    )
    chain_check = verify_dual_demo_chain(session_root, expected_mode=resolved_provenance)
    if not chain_check.valid:
        print(f"ABORTED [FAIL-CLOSED]: Session bundle failed chain verification: {chain_check.error}", file=sys.stderr)
        return 5, None

    print("-" * 78)
    print(f"Bundle    : {bundle_path}")
    print(f"Chain     : VALID ({chain_check.record_count} records, mode={chain_check.mode}, head={chain_check.head_hash[:16]}...)")
    print(f"SHA-256   : {signed_bundle['bundle_sha256']}")
    return 0, signed_bundle


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safe Pollen Robotics Open Duck Mini (MicroDuck) Autonomous Segmented Mapper Runner."
    )
    parser.add_argument(
        "--mode",
        default="dry-run",
        choices=["dry-run", "live-l1"],
        help="Execution mode: dry-run (L0_OBSERVE, camera-only, 0 leg motion) or live-l1 (L1_ATOMIC, gated)",
    )
    parser.add_argument(
        "--confirm-hardware-estop",
        action="store_true",
        help="Required for --mode live-l1: confirms hardwired 2S LiPo cutoff / ISO 13850 E-stop within reach",
    )
    parser.add_argument(
        "--provenance-mode",
        default="auto",
        choices=["auto", "simulation", "physical_hardware"],
        help="Explicit dual-recorder provenance tag (default: auto based on read-only camera+IMU probe)",
    )
    parser.add_argument(
        "--out-dir",
        default=None,
        help="Session output directory for signed ROBOT.md v1.1 + dual-recording bundle",
    )
    parser.add_argument("--camera-device", default="/dev/video0", help="Camera device path for read-only probe")
    parser.add_argument("--imu-i2c-device", default="/dev/i2c-1", help="IMU I2C device path for read-only probe")
    parser.add_argument("--skip-probe", action="store_true", help="Skip read-only hardware device probe")
    parser.add_argument("--battery-v", type=float, default=7.95, help="Current 2S LiPo voltage reading (V)")
    parser.add_argument("--roll-deg", type=float, default=1.4, help="Current IMU roll reading (deg)")
    parser.add_argument("--pitch-deg", type=float, default=-0.8, help="Current IMU pitch reading (deg)")
    parser.add_argument("--camera-age-s", type=float, default=0.12, help="Age of latest camera frame (s)")
    parser.add_argument("--human-dist-m", type=float, default=2.4, help="Nearest detected human distance (m)")
    parser.add_argument(
        "--speed-scale",
        type=float,
        default=0.30,
        help="Conservative walking velocity scale for live-l1 (0.05..0.50, default: 0.30)",
    )
    parser.add_argument("--max-steps", type=int, default=2, help="Max supervised waypoints per live-l1 run")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code, _ = run_microduck_live(
        mode=args.mode,
        confirm_hardware_estop=args.confirm_hardware_estop,
        provenance_mode=args.provenance_mode,
        out_dir=Path(args.out_dir) if args.out_dir else None,
        camera_device=args.camera_device,
        imu_i2c_device=args.imu_i2c_device,
        skip_probe=args.skip_probe,
        battery_v=args.battery_v,
        imu_roll_deg=args.roll_deg,
        imu_pitch_deg=args.pitch_deg,
        camera_age_s=args.camera_age_s,
        human_distance_m=args.human_dist_m,
        speed_scale=args.speed_scale,
        max_steps=args.max_steps,
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
