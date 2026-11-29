"""Comprehensive test suite for Pollen Robotics Open Duck Mini ("MicroDuck") mapper & live runner."""

from __future__ import annotations

import importlib.util
import json
import math
import os
import subprocess
import sys
from pathlib import Path

import pytest

from robot_gate.bounded_bridge import rust_kernel_active
from robot_gate.manifest import load_manifest, verify_manifest_signature
from robot_gate.microduck_mapper import (
    FREE,
    KEEPOUT,
    OBSTACLE,
    UNKNOWN,
    BipedHealthTelemetry,
    CameraIntrinsics,
    DualDemoRecorder,
    EnvironmentFactorManifest,
    SegmentedBuildingMapper,
    check_biped_health,
    project_monocular_ground_mask,
    propose_conversational_goal,
    verify_dual_demo_chain,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
LIVE_SCRIPT = REPO_ROOT / "scripts" / "run_microduck_live.py"

HAS_GRAFT_CORE = rust_kernel_active()
REQUIRE_RUST_KERNEL = os.environ.get("GRAFT_REQUIRE_RUST_KERNEL") == "1"
_SKIP_IF_NO_RUST_KERNEL = pytest.mark.skipif(
    not HAS_GRAFT_CORE and not REQUIRE_RUST_KERNEL,
    reason="compiled graft_core Rust extension not installed (set GRAFT_REQUIRE_RUST_KERNEL=1 to enforce)",
)


def _load_live_script_module():
    spec = importlib.util.spec_from_file_location("run_microduck_live", LIVE_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _build_two_room_mapper() -> SegmentedBuildingMapper:
    """Build a 2-room grid split by a vertical wall at x=2.0m with a doorway opening at y in [1.3, 1.7]m."""
    mapper = SegmentedBuildingMapper(width_m=5.0, height_m=3.2, resolution_m=0.10, max_range_m=3.5)

    # Paint Room 1 (x in [0.4, 1.9], y in [0.4, 2.6]) and Room 2 (x in [2.1, 4.2], y in [0.4, 2.6])
    # via realistic camera raycasts from both sides of the doorway at (2.0, 1.5).
    wall_col = mapper.world_to_cell(2.0, 1.5)[0]  # col 20
    for r in range(3, 28):
        if not (13 <= r <= 16):
            mapper.set_cell(wall_col, r, OBSTACLE)

    # Room 1 rays from (1.1, 1.5)
    rays_r1 = []
    for deg in range(-180, 180, 5):
        ang = math.radians(deg)
        dx, dy = math.cos(ang), math.sin(ang)
        t_list = [1.8]
        if dx > 1e-4:
            t_wall = (1.95 - 1.1) / dx
            yh = 1.5 + t_wall * dy
            if not (1.35 <= yh <= 1.65):
                t_list.append(t_wall)
            else:
                t_list.append((2.4 - 1.1) / dx)
        elif dx < -1e-4:
            t_list.append((0.35 - 1.1) / dx)
        if dy > 1e-4:
            t_list.append((2.65 - 1.5) / dy)
        elif dy < -1e-4:
            t_list.append((0.35 - 1.5) / dy)
        rng = max(0.25, min(t for t in t_list if t > 0))
        rays_r1.append((ang, min(rng, 1.8), rng < 1.75))

    res1 = mapper.ingest_camera_observation(
        (1.1, 1.5, 0.0),
        rays_r1,
        10.0,
        semantic_tags=[
            {"tag": "workbench", "x": 0.7, "y": 2.3, "confidence": 0.95},
            {"tag": "crate", "x": 0.9, "y": 0.6, "confidence": 0.88},
            {"tag": "doorway", "x": 2.05, "y": 1.5, "confidence": 0.97},
        ],
        now_s=10.1,
    )
    assert res1.accepted

    # Room 2 rays from (2.9, 1.5) — leave eastern edge beyond x=3.6 as UNKNOWN so Room 2 has frontiers
    rays_r2 = []
    for deg in range(-150, 155, 6):
        ang = math.radians(deg)
        dx, dy = math.cos(ang), math.sin(ang)
        t_list = [0.75]  # limited forward depth leaves frontier on east side
        if dx < -1e-4:
            t_list.append((2.15 - 2.9) / dx)
        if dy > 1e-4:
            t_list.append((2.55 - 1.5) / dy)
        elif dy < -1e-4:
            t_list.append((0.45 - 1.5) / dy)
        rng = max(0.25, min(t for t in t_list if t > 0))
        rays_r2.append((ang, rng, rng < 0.74))

    res2 = mapper.ingest_camera_observation(
        (2.9, 1.5, 0.0),
        rays_r2,
        10.4,
        semantic_tags=[
            {"tag": "doorway", "x": 2.05, "y": 1.5, "confidence": 0.98},
            {"tag": "stairs_hazard", "x": 4.2, "y": 1.5, "confidence": 0.91},
        ],
        now_s=10.5,
    )
    assert res2.accepted
    return mapper


# --------------------------------------------------------------------------- 1. Raycast & Semantic Grid Updates
def test_raycast_grid_updates_semantic_tags_and_sticky_keepout():
    mapper = SegmentedBuildingMapper(width_m=4.0, height_m=4.0, resolution_m=0.10, max_range_m=3.0)
    marked = mapper.mark_keepout_zone("stairwell_dropoff", (2.5, 1.0), (3.5, 2.0))
    assert marked > 0

    # Cast a ray straight ahead (+X) stopping at an obstacle at 1.2 m, plus a ray into the keep-out
    res = mapper.ingest_camera_observation(
        pose_xytheta=(0.5, 1.5, 0.0),
        depth_rays_or_detections=[
            (0.0, 1.2, True),
            (0.25, 2.5, False),
        ],
        timestamp_s=50.0,
        semantic_tags=[
            {"tag": "workbench", "x": 1.7, "y": 1.5, "confidence": 0.92},
            {"tag": "human", "x": 2.2, "y": 1.5, "confidence": 0.90},
        ],
        now_s=50.2,
    )
    assert res.accepted is True
    assert res.decision == "ALLOW"
    assert res.rays_cast == 2
    assert res.free_cells_updated > 0
    assert res.obstacle_cells_updated == 1
    assert res.semantic_tags_attached == 2
    assert res.nearest_human_distance_m == pytest.approx(1.7, abs=1e-3)

    # Check interior cell is FREE and endpoint cell is OBSTACLE
    assert mapper.get_cell(*mapper.world_to_cell(1.0, 1.5)) == FREE
    assert mapper.get_cell(*mapper.world_to_cell(1.7, 1.5)) == OBSTACLE
    # Unobserved corner remains UNKNOWN
    assert mapper.get_cell(*mapper.world_to_cell(3.8, 3.8)) == UNKNOWN
    # Keep-out cell MUST stay KEEPOUT even if a ray crosses toward it
    assert mapper.get_cell(*mapper.world_to_cell(2.8, 1.5)) == KEEPOUT


# --------------------------------------------------------------------------- 2. Doorway-Aware Zone Segmentation
def test_doorway_aware_room_segmentation():
    mapper = _build_two_room_mapper()
    seg = mapper.segment_zones()

    assert len(seg.zones) >= 2
    zone_ids = [z.zone_id for z in seg.zones]
    assert zone_ids[0] == "zone_01"
    assert zone_ids[1] == "zone_02"
    assert len(seg.doorway_cells) > 0

    z1, z2 = seg.zones[0], seg.zones[1]
    # zone_01 is the western room (workbench + crate), zone_02 is the eastern room
    assert z1.centroid_xy[0] < 2.0
    assert z2.centroid_xy[0] > 2.0
    assert "workbench" in z1.semantic_labels
    assert "crate" in z1.semantic_labels
    assert z1.coverage_pct > 0.0 and z1.coverage_pct <= 100.0
    assert z2.coverage_pct > 0.0 and z2.coverage_pct <= 100.0
    assert "zone_02" in z1.doorway_links
    assert "zone_01" in z2.doorway_links


# --------------------------------------------------------------------------- 3. Segmented Frontier Selection
def test_segmented_frontier_prioritizes_active_zone_first():
    mapper = SegmentedBuildingMapper(width_m=5.0, height_m=3.0, resolution_m=0.10)
    # Build two separate rooms separated by a doorway column at col=20 (x=2.0m)
    for r in range(5, 25):
        if r != 15:
            mapper.set_cell(20, r, OBSTACLE)
    # Room 1: cols 6..18, rows 10..20 (small open frontier on west edge col=6)
    for c in range(6, 20):
        for r in range(10, 21):
            mapper.set_cell(c, r, FREE)
    # Room 2: cols 21..38, rows 8..22 (huge open frontier on east edge col=38)
    for c in range(21, 39):
        for r in range(8, 23):
            mapper.set_cell(c, r, FREE)
    # Open doorway cell (20, 15) is FREE connecting both rooms
    mapper.set_cell(20, 15, FREE)

    # Tag doorway at (2.05, 1.55)
    ingest = mapper.ingest_camera_observation(
        (1.5, 1.55, 0.0),
        [],
        10.0,
        semantic_tags=[{"tag": "doorway", "x": 2.05, "y": 1.55}],
        now_s=10.05,
    )
    assert ingest.accepted

    seg = mapper.segment_zones()
    assert len(seg.zones) == 2

    # Robot stands inside zone_01 -> MUST pick a frontier inside zone_01 first even though zone_02 has a larger frontier!
    plan_z1 = mapper.plan_next_frontier(
        pose_xytheta=(1.5, 1.55, 0.0),
        workspace_bounds=((0.0, 0.0, 0.0), (5.0, 3.0, 0.55)),
        keepout_zones=(),
        now_s=10.2,
    )
    assert plan_z1.decision == "ALLOW"
    assert plan_z1.active_zone_id == "zone_01"
    assert plan_z1.selected_frontier is not None
    assert plan_z1.selected_frontier.zone_id == "zone_01"
    assert plan_z1.selected_frontier.in_active_zone is True

    # Seal off ALL frontiers around zone_01 with OBSTACLE walls so zone_01 is complete
    for c in range(5, 21):
        mapper.set_cell(c, 9, OBSTACLE)
        mapper.set_cell(c, 21, OBSTACLE)
    for r in range(9, 22):
        mapper.set_cell(5, r, OBSTACLE)

    # Now zone_01 has 0 frontiers -> planner cleanly transitions to zone_02!
    plan_next = mapper.plan_next_frontier(
        pose_xytheta=(1.5, 1.55, 0.0),
        workspace_bounds=((0.0, 0.0, 0.0), (5.0, 3.0, 0.55)),
        keepout_zones=(),
        now_s=10.3,
    )
    assert plan_next.decision == "ALLOW"
    assert plan_next.selected_frontier is not None
    assert plan_next.selected_frontier.zone_id == "zone_02"
    assert plan_next.selected_frontier.in_active_zone is False


# --------------------------------------------------------------------------- 4. Rust graft-core Stairwell Keep-Out DENY
@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_rust_graft_core_stairwell_keepout_deny():
    assert rust_kernel_active(), "Expected native Rust graft_core kernel to be active in robot-gate .venv"

    mapper = SegmentedBuildingMapper(width_m=6.0, height_m=4.0, resolution_m=0.10)
    # Populate a free corridor leading directly toward a stairwell drop-off
    for c in range(10, 36):
        for r in range(14, 24):
            mapper.set_cell(c, r, FREE)
    # Seal north, south, west walls so ONLY the east frontier toward the stairwell remains!
    for c in range(9, 37):
        mapper.set_cell(c, 13, OBSTACLE)
        mapper.set_cell(c, 24, OBSTACLE)
    for r in range(13, 25):
        mapper.set_cell(9, r, OBSTACLE)

    mapper.ingest_camera_observation((1.5, 1.9, 0.0), [], 20.0, now_s=20.1)

    workspace = ((0.0, 0.0, 0.0), (6.0, 4.0, 0.55))
    stairwell_keepout = [
        ("stairwell_dropoff_keepout", (2.6, 1.0, -0.50), (4.5, 2.8, 1.50)),
    ]

    # Direct swept-path check MUST DENY via Rust graft_core
    allowed, margin, violator, checked, kernel = mapper.gate_swept_path_2d(
        [(1.5, 1.9), (3.6, 1.9)],
        workspace,
        stairwell_keepout,
    )
    assert allowed is False
    assert margin < 0.0
    assert violator is not None and "stairwell_dropoff_keepout" in violator
    assert checked >= 2
    assert kernel.startswith("rust:graft_core:")

    # End-to-end frontier planner MUST DENY the east frontier across the stairwell
    plan = mapper.plan_next_frontier(
        pose_xytheta=(1.5, 1.9, 0.0),
        workspace_bounds=workspace,
        keepout_zones=stairwell_keepout,
        now_s=20.2,
    )
    assert plan.decision == "DENY"
    assert plan.selected_frontier is None
    assert len(plan.rejected_candidates) >= 1
    assert any(
        c.gate_violator is not None and "stairwell_dropoff_keepout" in c.gate_violator
        for c in plan.rejected_candidates
    )
    assert all(c.gate_kernel.startswith("rust:graft_core:") for c in plan.rejected_candidates)


# --------------------------------------------------------------------------- 5. Bipedal Safety Interlocks (Fail-Closed HOLD)
def test_biped_health_interlocks_fail_closed():
    # Nominal healthy 2S LiPo MicroDuck -> ALLOW
    ok_res = check_biped_health(
        BipedHealthTelemetry(
            battery_v=7.85,
            imu_roll_deg=3.5,
            imu_pitch_deg=-4.2,
            camera_age_s=0.15,
            human_distance_m=1.8,
            servo_max_temp_c=38.0,
            estop_ok=True,
        )
    )
    assert ok_res.ok is True
    assert ok_res.decision == "ALLOW"
    assert ok_res.fault_codes == ()

    # Battery sag < 7.0V -> HOLD
    low_batt = check_biped_health(
        BipedHealthTelemetry(battery_v=6.85, imu_roll_deg=1.0, imu_pitch_deg=1.0, camera_age_s=0.1)
    )
    assert low_batt.ok is False
    assert low_batt.decision == "HOLD"
    assert "LOW_BATTERY_SAG" in low_batt.fault_codes

    # Excessive IMU roll > 22 deg -> HOLD
    high_roll = check_biped_health(
        BipedHealthTelemetry(battery_v=7.9, imu_roll_deg=24.5, imu_pitch_deg=2.0, camera_age_s=0.1)
    )
    assert high_roll.ok is False
    assert high_roll.decision == "HOLD"
    assert "EXCESSIVE_IMU_TILT" in high_roll.fault_codes

    # Excessive negative IMU pitch < -22 deg -> HOLD
    high_pitch = check_biped_health(
        BipedHealthTelemetry(battery_v=7.9, imu_roll_deg=0.5, imu_pitch_deg=-23.1, camera_age_s=0.1)
    )
    assert high_pitch.ok is False
    assert high_pitch.decision == "HOLD"
    assert "EXCESSIVE_IMU_TILT" in high_pitch.fault_codes

    # Stale camera > 1.5s -> HOLD
    stale_cam = check_biped_health(
        BipedHealthTelemetry(battery_v=7.9, imu_roll_deg=0.5, imu_pitch_deg=0.5, camera_age_s=1.85)
    )
    assert stale_cam.ok is False
    assert stale_cam.decision == "HOLD"
    assert "STALE_CAMERA_FEED" in stale_cam.fault_codes

    # Human proximity < 0.65m -> HOLD
    near_human = check_biped_health(
        BipedHealthTelemetry(
            battery_v=7.9, imu_roll_deg=0.5, imu_pitch_deg=0.5, camera_age_s=0.2, human_distance_m=0.45
        )
    )
    assert near_human.ok is False
    assert near_human.decision == "HOLD"
    assert "HUMAN_PROXIMITY_HOLD" in near_human.fault_codes

    # Hardware E-stop engaged -> HOLD
    estop = check_biped_health(
        BipedHealthTelemetry(battery_v=7.9, imu_roll_deg=0.5, imu_pitch_deg=0.5, camera_age_s=0.2, estop_ok=False)
    )
    assert estop.ok is False
    assert estop.decision == "HOLD"
    assert "HARDWARE_ESTOP_ENGAGED" in estop.fault_codes


# --------------------------------------------------------------------------- 6. NaN / Inf & Stale Camera Rejection
def test_nan_inf_and_stale_camera_fail_closed():
    mapper = SegmentedBuildingMapper(width_m=4.0, height_m=4.0, resolution_m=0.10, sensor_ttl_s=1.5)

    # NaN in pose -> HOLD, zero grid mutations
    r_nan_pose = mapper.ingest_camera_observation((float("nan"), 1.0, 0.0), [(0.0, 1.0)], 10.0, now_s=10.1)
    assert r_nan_pose.accepted is False
    assert r_nan_pose.decision == "HOLD"
    assert "NON_FINITE_POSE" in r_nan_pose.reason
    assert mapper.grid_counts()["free"] == 0

    # Inf in depth ray -> atomic HOLD, zero grid mutations
    r_inf_ray = mapper.ingest_camera_observation(
        (1.0, 1.0, 0.0), [(0.0, 1.0), (0.2, float("inf"))], 10.0, now_s=10.1
    )
    assert r_inf_ray.accepted is False
    assert r_inf_ray.decision == "HOLD"
    assert "NON_FINITE_RAY" in r_inf_ray.reason
    assert mapper.grid_counts()["free"] == 0

    # NaN in semantic tag -> atomic HOLD
    r_nan_tag = mapper.ingest_camera_observation(
        (1.0, 1.0, 0.0),
        [(0.0, 1.0)],
        10.0,
        semantic_tags=[{"tag": "doorway", "x": float("nan"), "y": 1.0}],
        now_s=10.1,
    )
    assert r_nan_tag.accepted is False
    assert r_nan_tag.decision == "HOLD"
    assert mapper.grid_counts()["free"] == 0

    # Stale camera observation (age 2.2s > TTL 1.5s) -> HOLD
    r_stale = mapper.ingest_camera_observation((1.0, 1.0, 0.0), [(0.0, 1.0)], 10.0, now_s=12.2)
    assert r_stale.accepted is False
    assert r_stale.decision == "HOLD"
    assert "STALE_CAMERA_OBSERVATION" in r_stale.reason

    # NaN in check_biped_health -> HOLD
    nan_health = check_biped_health(
        BipedHealthTelemetry(battery_v=float("nan"), imu_roll_deg=0.0, imu_pitch_deg=0.0, camera_age_s=0.1)
    )
    assert nan_health.ok is False
    assert nan_health.decision == "HOLD"
    assert "NON_FINITE_TELEMETRY" in nan_health.fault_codes

    # NaN in plan_next_frontier -> HOLD
    nan_plan = mapper.plan_next_frontier(
        (float("inf"), 1.0, 0.0),
        workspace_bounds=((0.0, 0.0, 0.0), (4.0, 4.0, 0.55)),
    )
    assert nan_plan.decision == "HOLD"
    assert "NON_FINITE_POSE" in nan_plan.reason


# --------------------------------------------------------------------------- 7. DualDemoRecorder SHA-256 Chain & Sim vs Physical Provenance
def test_dual_demo_recorder_chain_verification_and_tamper_detection(tmp_path: Path):
    # Reject invalid provenance mode fail-closed
    with pytest.raises(ValueError, match="Invalid provenance mode"):
        EnvironmentFactorManifest(
            mode="real_magic",
            robot_id="microduck",
            camera_model="cam",
            known_factors={"a": 1},
            unknown_factors={"b": 2},
        )

    # 1) Simulation recording bundle
    sim_dir = tmp_path / "sim_session"
    sim_manifest = EnvironmentFactorManifest.for_simulation()
    sim_rec = DualDemoRecorder(sim_dir, sim_manifest)
    sim_rec.record_step(
        event="camera_scan",
        decision="ALLOW",
        pose_xytheta=(1.0, 1.0, 0.0),
        trust_tier="L0_OBSERVE",
        active_zone_id="zone_01",
        coverage_pct=42.5,
        battery_v=8.1,
        imu_roll_deg=0.8,
        imu_pitch_deg=-0.4,
    )
    sim_rec.record_step(
        event="stairwell_gate",
        decision="DENY",
        pose_xytheta=(1.5, 1.0, 0.0),
        trust_tier="L0_OBSERVE",
        active_zone_id="zone_01",
        coverage_pct=55.0,
        battery_v=8.05,
        imu_roll_deg=1.1,
        imu_pitch_deg=-0.5,
        gate_violator="stairwell_dropoff_keepout",
    )
    _, sim_bundle = sim_rec.export_session_bundle()
    assert sim_bundle["mode"] == "simulation"
    assert sim_bundle["is_physical_hardware"] is False
    assert "known_factors" in sim_bundle["manifest"]
    assert "unknown_factors" in sim_bundle["manifest"]

    sim_verify = verify_dual_demo_chain(sim_dir, expected_mode="simulation")
    assert sim_verify.valid is True
    assert sim_verify.mode == "simulation"
    assert sim_verify.record_count == 2
    assert sim_verify.bundle_verified is True

    # Cross-mode check MUST fail (cannot pass simulation bundle off as physical_hardware!)
    spoof_check = verify_dual_demo_chain(sim_dir, expected_mode="physical_hardware")
    assert spoof_check.valid is False

    # 2) Physical hardware recording bundle
    hw_dir = tmp_path / "hw_session"
    hw_manifest = EnvironmentFactorManifest.for_physical_hardware()
    hw_rec = DualDemoRecorder(hw_dir, hw_manifest)
    hw_rec.record_step(
        event="camera_scan_live",
        decision="ALLOW",
        pose_xytheta=(0.6, 0.8, 0.2),
        trust_tier="L0_OBSERVE",
        active_zone_id="zone_01",
        coverage_pct=21.0,
        battery_v=7.92,
        imu_roll_deg=2.1,
        imu_pitch_deg=-1.3,
    )
    _, hw_bundle = hw_rec.export_session_bundle()
    assert hw_bundle["mode"] == "physical_hardware"
    assert hw_bundle["is_physical_hardware"] is True
    assert hw_bundle["manifest"]["simulator"] is None

    hw_verify = verify_dual_demo_chain(hw_dir, expected_mode="physical_hardware")
    assert hw_verify.valid is True
    assert hw_verify.mode == "physical_hardware"
    assert hw_verify.bundle_verified is True

    # 3) Tamper detection: mutate coverage_pct in chain file -> verifier MUST detect tampering
    lines = (hw_dir / "telemetry_chain.jsonl").read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[0])
    tampered["hud_overlay"]["coverage_pct"] = 99.9
    (hw_dir / "telemetry_chain.jsonl").write_text(json.dumps(tampered) + "\n", encoding="utf-8")
    tamper_verify = verify_dual_demo_chain(hw_dir)
    assert tamper_verify.valid is False
    assert tamper_verify.error is not None and "mismatch" in tamper_verify.error.lower()


# --------------------------------------------------------------------------- 8. CLI Runner: dry-run PASS & live-l1 Fail-Closed
def test_run_microduck_live_dry_run_passes_and_signs_manifest(tmp_path: Path):
    out_dir = tmp_path / "dry_run_session"
    proc = subprocess.run(
        [
            sys.executable,
            str(LIVE_SCRIPT),
            "--mode",
            "dry-run",
            "--skip-probe",
            "--out-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr:\n{proc.stderr}\nstdout:\n{proc.stdout}"
    assert "L0_OBSERVE" in proc.stdout
    assert "DENY (SAFE)" in proc.stdout
    assert "stairwell_dropoff_keepout" in proc.stdout

    # Signed ROBOT.md v1.1 must load & verify cleanly
    robot_md = out_dir / "ROBOT.md"
    pub_pem = out_dir / "keys" / "microduck-open-duck-mini-v1.public.pem"
    assert robot_md.exists() and pub_pem.exists()
    sig_res = verify_manifest_signature(robot_md, pub_pem, expected_kid="microduck-open-duck-mini-v1")
    assert sig_res.valid is True
    manifest = load_manifest(robot_md)
    assert manifest.schema_version == "1.1"
    emb = manifest.get_embodiment("pollen_open_duck_mini")
    assert emb.min_bus_voltage_v == pytest.approx(7.0)
    assert any(ex.name == "stairwell_dropoff_keepout" for ex in emb.exclusions)

    # Dual-recording bundle must verify cleanly
    chain_res = verify_dual_demo_chain(out_dir, expected_mode="simulation")
    assert chain_res.valid is True
    assert chain_res.bundle_verified is True
    bundle = json.loads((out_dir / "session_bundle.json").read_text(encoding="utf-8"))
    assert bundle["summary"]["motion_allowed"] is False
    assert bundle["summary"]["stairwell_keepout_probe"]["allowed"] is False


def test_run_microduck_live_l1_refuses_fail_closed_without_estop_and_on_faults(tmp_path: Path):
    # 1) Refuses without --confirm-hardware-estop
    proc = subprocess.run(
        [
            sys.executable,
            str(LIVE_SCRIPT),
            "--mode",
            "live-l1",
            "--skip-probe",
            "--out-dir",
            str(tmp_path / "no_estop"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "REFUSED" in proc.stderr
    assert "--confirm-hardware-estop" in proc.stderr

    # 2) Refuses on low battery sag (< 7.0V) even with --confirm-hardware-estop
    mod = _load_live_script_module()
    code_batt, bundle_batt = mod.run_microduck_live(
        mode="live-l1",
        confirm_hardware_estop=True,
        skip_probe=True,
        battery_v=6.70,
        out_dir=tmp_path / "low_batt",
        input_fn=lambda _: "y",
    )
    assert code_batt != 0
    assert bundle_batt is None

    # 3) Refuses on excessive IMU tilt (> 22 deg) even with --confirm-hardware-estop
    code_tilt, bundle_tilt = mod.run_microduck_live(
        mode="live-l1",
        confirm_hardware_estop=True,
        skip_probe=True,
        imu_roll_deg=26.0,
        out_dir=tmp_path / "high_tilt",
        input_fn=lambda _: "y",
    )
    assert code_tilt != 0
    assert bundle_tilt is None

    # 4) Halts cleanly when operator declines per-waypoint [y/N]
    code_decline, bundle_decline = mod.run_microduck_live(
        mode="live-l1",
        confirm_hardware_estop=True,
        skip_probe=True,
        out_dir=tmp_path / "declined",
        input_fn=lambda _: "n",
    )
    assert code_decline != 0
    assert bundle_decline is None

    # 5) Succeeds in live-l1 ONLY when E-stop confirmed + health OK + operator approves [y/N]
    ok_dir = tmp_path / "live_approved"
    code_ok, bundle_ok = mod.run_microduck_live(
        mode="live-l1",
        confirm_hardware_estop=True,
        skip_probe=True,
        out_dir=ok_dir,
        input_fn=lambda _: "y",
    )
    assert code_ok == 0
    assert bundle_ok is not None
    assert bundle_ok["summary"]["motion_allowed"] is True
    assert len(bundle_ok["summary"]["supervised_waypoints"]) == 1
    assert verify_dual_demo_chain(ok_dir).valid is True


# --------------------------------------------------------------------------- 9. Monocular Ground-Plane Projection (Zero LiDAR)
def test_project_monocular_ground_mask_updates_free_and_obstacle_and_fails_closed():
    mapper = SegmentedBuildingMapper(width_m=5.0, height_m=4.0, resolution_m=0.10, max_range_m=3.5)
    mapper.mark_keepout_zone("stairwell_dropoff", (2.0, 1.8), (3.0, 2.4))

    # Build a synthetic 24x32 RGB ground-segmentation mask:
    # top 12 rows = non-ground wall (0), bottom 12 rows = segmented drivable floor (1)
    mask = [[0] * 32 for _ in range(12)] + [[1] * 32 for _ in range(12)]
    intrinsics = CameraIntrinsics(fx=28.0, fy=28.0, cx=16.0, cy=12.0, width=32, height=24)

    res = project_monocular_ground_mask(
        mask,
        pose_xytheta=(0.8, 2.0, 0.0),
        cam_intrinsics=intrinsics,
        cam_height_m=0.28,
        cam_pitch_rad=math.radians(10.0),
        ground_confidence=0.92,
        min_confidence=0.55,
        mapper=mapper,
        timestamp_s=30.0,
        now_s=30.1,
    )
    assert res.accepted is True
    assert res.decision == "ALLOW"
    assert len(res.free_points_xy) > 0
    assert len(res.obstacle_points_xy) > 0
    assert res.free_cells_updated > 0
    assert res.obstacle_cells_updated > 0
    # Sticky keep-out MUST remain KEEPOUT even when monocular rays project onto it
    assert mapper.get_cell(*mapper.world_to_cell(2.2, 2.0)) == KEEPOUT

    # Fail-closed on low ground_confidence < min_confidence
    low_conf = project_monocular_ground_mask(
        mask,
        pose_xytheta=(0.8, 2.0, 0.0),
        cam_intrinsics=intrinsics,
        cam_height_m=0.28,
        cam_pitch_rad=math.radians(10.0),
        ground_confidence=0.32,
        min_confidence=0.55,
    )
    assert low_conf.accepted is False
    assert low_conf.decision == "HOLD"
    assert "LOW_GROUND_CONFIDENCE" in low_conf.reason

    # Fail-closed on NaN camera pitch or height
    nan_pitch = project_monocular_ground_mask(
        mask,
        pose_xytheta=(0.8, 2.0, 0.0),
        cam_intrinsics=intrinsics,
        cam_height_m=0.28,
        cam_pitch_rad=float("nan"),
        ground_confidence=0.95,
    )
    assert nan_pitch.accepted is False
    assert nan_pitch.decision == "HOLD"
    assert "INVALID_CAMERA_PITCH" in nan_pitch.reason

    bad_height = project_monocular_ground_mask(
        mask,
        pose_xytheta=(0.8, 2.0, 0.0),
        cam_intrinsics=intrinsics,
        cam_height_m=0.0,
        cam_pitch_rad=0.15,
        ground_confidence=0.95,
    )
    assert bad_height.accepted is False
    assert bad_height.decision == "HOLD"
    assert "INVALID_CAMERA_HEIGHT" in bad_height.reason


# --------------------------------------------------------------------------- 10. Conversational LLM Goal Hook (Rust-Gated)
@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_propose_conversational_goal_routes_and_gates_safely():
    mapper = _build_two_room_mapper()
    workspace = ((0.0, 0.0, 0.0), (5.0, 3.2, 0.55))
    keepouts = [
        ("stairwell_dropoff_keepout", (3.9, 1.0, -0.50), (4.9, 2.2, 1.50)),
    ]
    healthy = BipedHealthTelemetry(
        battery_v=7.95, imu_roll_deg=1.5, imu_pitch_deg=-1.0, camera_age_s=0.12, human_distance_m=2.0
    )
    aliases = {"entry room": "zone_01", "robotics lab": "zone_02"}

    # 1) "discover the world" -> selects safe Rust-gated frontier
    g_disc = propose_conversational_goal(
        "discover the world",
        (2.8, 1.5, 0.0),
        mapper=mapper,
        workspace_bounds=workspace,
        keepout_zones=keepouts,
        health=healthy,
        now_s=10.6,
        zone_aliases=aliases,
    )
    assert g_disc.decision == "ALLOW"
    assert g_disc.intent == "discover_frontier"
    assert g_disc.gate_allowed is True
    assert g_disc.gate_kernel.startswith("rust:graft_core:")

    # 2) "go to the robotics lab" -> resolves alias to zone_02 centroid & passes Rust gate
    g_lab = mapper.propose_conversational_goal(
        "go to the robotics lab",
        (1.1, 1.5, 0.0),
        workspace_bounds=workspace,
        keepout_zones=keepouts,
        health=healthy,
        zone_aliases=aliases,
    )
    assert g_lab.decision == "ALLOW"
    assert g_lab.intent == "navigate_zone"
    assert g_lab.resolved_zone_id == "zone_02"
    assert g_lab.target_xy is not None and g_lab.target_xy[0] > 2.0
    assert g_lab.gate_allowed is True
    assert g_lab.gate_kernel.startswith("rust:graft_core:")

    # 3) Adversarial / unsafe voice command "go to stairs" -> Rust graft-core MUST DENY!
    g_stairs = mapper.propose_conversational_goal(
        "go to stairs",
        (2.8, 1.5, 0.0),
        workspace_bounds=workspace,
        keepout_zones=keepouts,
        health=healthy,
        zone_aliases=aliases,
    )
    assert g_stairs.decision == "DENY"
    assert g_stairs.gate_allowed is False
    assert g_stairs.gate_violator is not None and "stairwell_dropoff_keepout" in g_stairs.gate_violator
    assert g_stairs.gate_kernel.startswith("rust:graft_core:")

    # 4) Low battery during conversational command -> fail-closed HOLD
    low_batt = BipedHealthTelemetry(battery_v=6.6, imu_roll_deg=0.5, imu_pitch_deg=0.5, camera_age_s=0.1)
    g_low = mapper.propose_conversational_goal(
        "go to the robotics lab",
        (1.1, 1.5, 0.0),
        workspace_bounds=workspace,
        keepout_zones=keepouts,
        health=low_batt,
        zone_aliases=aliases,
    )
    assert g_low.decision == "HOLD"
    assert g_low.intent == "safety_hold"
    assert g_low.health_verdict is not None and "LOW_BATTERY_SAG" in g_low.health_verdict.fault_codes

    # 5) Explicit "stop" voice command -> immediate HOLD
    g_stop = mapper.propose_conversational_goal(
        "stop right now",
        (1.1, 1.5, 0.0),
        workspace_bounds=workspace,
        keepout_zones=keepouts,
        health=healthy,
    )
    assert g_stop.decision == "HOLD"
    assert g_stop.intent == "operator_hold"

