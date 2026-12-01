from __future__ import annotations

import time
from pathlib import Path

from robot_gate.world_model import (
    MATERIAL_LIBRARY,
    ROBOT_CAPACITIES,
    LiveVoxelMeshBuilder,
    MultiSensorWorldModel,
    PartSpec,
    SensorNode,
    clear_mujoco_mesh_cache,
    evaluate_mechanics,
    verify_probe_against_mujoco_mesh,
)


def test_networked_multi_sensor_fusion_and_staleness_ttl(tmp_path: Path) -> None:
    wm = MultiSensorWorldModel(tmp_path / "meshes")
    t0 = 1000.0
    wm.register_sensor(
        SensorNode(
            sensor_id="oakd_overhead",
            kind="rgbd_stereo",
            transport="usb_local",
            endpoint="/dev/oakd0",
            frame_origin_m=(0.0, 0.0, 1.80),
            pos_sigma_m=0.020,
            ttl_s=5.0,
            last_seen_epoch=t0,
        )
    )
    wm.register_sensor(
        SensorNode(
            sensor_id="lan_lidar_shop_pc",
            kind="lidar_3d",
            transport="lan_http",
            endpoint="http://192.168.1.42:9100/points",
            frame_origin_m=(-1.0, 0.0, 1.00),
            pos_sigma_m=0.008,
            ttl_s=3.0,
            last_seen_epoch=t0,
        )
    )

    # First observation from local OAK-D Pro
    obs1 = wm.fuse_entity_pose(
        sensor_id="oakd_overhead",
        entity_id="billet_6061",
        local_pos_m=(-0.14, -0.02, -1.01),
        state="AT_HANDOFF",
        now=t0 + 0.1,
    )
    assert obs1.sigma_m == 0.020
    assert obs1.contributors == ["oakd_overhead"]

    # Second observation from a networked LiDAR on a random shop PC fuses and shrinks sigma!
    obs2 = wm.fuse_entity_pose(
        sensor_id="lan_lidar_shop_pc",
        entity_id="billet_6061",
        local_pos_m=(0.86, -0.02, -0.21),
        state="AT_HANDOFF",
        now=t0 + 0.2,
    )
    assert obs2.sigma_m < 0.008  # inverse-variance fusion improves precision past best single sensor
    assert obs2.contributors == ["lan_lidar_shop_pc", "oakd_overhead"]
    assert wm.stale_sensors(now=t0 + 1.0) == []

    # After 4 seconds, the LAN LiDAR exceeds its 3s TTL and flags stale!
    assert wm.stale_sensors(now=t0 + 4.0) == ["lan_lidar_shop_pc"]


def test_live_lidar_point_cloud_to_obj_mesh_blocks_unsafe_path(tmp_path: Path) -> None:
    wm = MultiSensorWorldModel(tmp_path / "meshes", voxel_size_m=0.05)
    wm.register_sensor(
        SensorNode(
            sensor_id="lan_lidar_bay2",
            kind="lidar_3d",
            transport="lan_http",
            endpoint="http://192.168.1.77:9100/scan",
            frame_origin_m=(0.0, 0.0, 0.0),
            pos_sigma_m=0.006,
        )
    )

    # Simulate a machinist rolling a stray shop cart right across the UR5e's path at (0.60, 0.20, 0.95)
    pts = []
    for dx in (-0.08, -0.04, 0.0, 0.04, 0.08):
        for dy in (-0.08, -0.04, 0.0, 0.04, 0.08):
            for dz in (-0.08, -0.04, 0.0, 0.04, 0.08):
                pts.append((0.60 + dx, 0.20 + dy, 0.95 + dz))

    mesh = wm.ingest_point_cloud(sensor_id="lan_lidar_bay2", local_points=pts, mesh_id="stray_cart_01")
    assert mesh is not None
    assert Path(mesh.obj_path).exists()
    assert mesh.voxel_count >= 8
    assert mesh.face_count > 0
    assert mesh.source_sensors == ("lan_lidar_bay2",)

    # Path passing straight through the newly LiDAR-scanned cart MUST be DENIED!
    ok_hit, info_hit = wm.check_swept_path_against_live_meshes([(0.20, 0.20, 0.95), (0.95, 0.20, 0.95)])
    assert not ok_hit
    assert info_hit["collided_mesh"] == "stray_cart_01"
    assert "lan_lidar_bay2" in info_hit["source_sensors"]

    # High clearance arc going over the cart is ALLOWED
    ok_clear, info_clear = wm.check_swept_path_against_live_meshes([(0.20, 0.20, 1.35), (0.95, 0.20, 1.35)])
    assert ok_clear
    assert info_clear["collided_mesh"] is None


def test_material_strength_crush_limit_payload_and_wet_coolant_slip() -> None:
    # 1. Crushing corrugated cardboard with aggressive grip force -> DENIED
    crate = PartSpec("inbound_crate", "corrugated_cardboard_ect32", mass_kg=1.35, dims_m=(0.20, 0.20, 0.09), grasp_width_mm=200.0, requires_bimanual=True)
    v_crush = evaluate_mechanics(ROBOT_CAPACITIES["asimov-1"], crate, commanded_grip_force_n=52.0, bimanual=True)
    assert not v_crush.allowed
    assert any("CRUSH_LIMIT_EXCEEDED" in r for r in v_crush.reasons)

    # Heavy crate (2.4 kg) with single-arm Asimov-1 (2.0 kg cap) -> DENIED on BOTH bimanual & payload!
    heavy_crate = PartSpec("heavy_crate", "corrugated_cardboard_ect32", mass_kg=2.4, dims_m=(0.20, 0.20, 0.09), grasp_width_mm=200.0, requires_bimanual=True)
    v_single = evaluate_mechanics(ROBOT_CAPACITIES["asimov-1"], heavy_crate, commanded_grip_force_n=32.0, bimanual=False)
    assert not v_single.allowed
    assert any("PAYLOAD_CAPACITY_EXCEEDED" in r for r in v_single.reasons)

    # Standard 1.35 kg crate carried bimanually at safe 32 N (< 45N crush, > 26.4N slip floor) -> ALLOWED
    v_ok_crate = evaluate_mechanics(ROBOT_CAPACITIES["asimov-1"], crate, commanded_grip_force_n=32.0, bimanual=True)
    assert v_ok_crate.allowed, v_ok_crate.reasons

    # 2. Coolant-wet 6061 aluminum billet on UR5e: dry grip (35N) fails wet slip check!
    billet = PartSpec("billet_6061", "aluminum_6061_t6", mass_kg=0.95, dims_m=(0.076, 0.076, 0.04), grasp_width_mm=76.0, coolant_wet=True)
    v_slip = evaluate_mechanics(ROBOT_CAPACITIES["ur5e"], billet, commanded_grip_force_n=35.0)
    assert not v_slip.allowed
    assert any("SLIP_RISK" in r for r in v_slip.reasons)

    # Increasing UR5e Robotiq 2F-85 grip force to recommended safe grip -> ALLOWED
    v_wet_ok = evaluate_mechanics(ROBOT_CAPACITIES["ur5e"], billet, commanded_grip_force_n=v_slip.recommended_grip_force_n)
    assert v_wet_ok.allowed, v_wet_ok.reasons

    # 3. Overloading UR5e with a 7.5 kg steel block -> DENIED
    heavy_steel = PartSpec("heavy_die", "steel_1018", mass_kg=7.5, dims_m=(0.12, 0.10, 0.08), grasp_width_mm=80.0)
    v_heavy = evaluate_mechanics(ROBOT_CAPACITIES["ur5e"], heavy_steel, commanded_grip_force_n=180.0)
    assert not v_heavy.allowed
    assert any("PAYLOAD_CAPACITY_EXCEEDED" in r for r in v_heavy.reasons)


def test_verify_probe_against_mujoco_mesh_lru_cached_sub_ms(tmp_path: Path) -> None:
    import pytest

    pytest.importorskip("mujoco")  # the `sim` extra; without it the probe falls back to AABB
    builder = LiveVoxelMeshBuilder(voxel_size_m=0.05)
    pts = [
        (0.60 + dx, 0.20 + dy, 0.95 + dz)
        for dx in (-0.08, -0.04, 0.0, 0.04, 0.08)
        for dy in (-0.08, -0.04, 0.0, 0.04, 0.08)
        for dz in (-0.08, -0.04, 0.0, 0.04, 0.08)
    ]
    builder.ingest_world_points("lan_lidar_bay2", pts)
    mesh = builder.build_obj_mesh("stray_cart_mujoco", tmp_path)
    assert mesh is not None

    clear_mujoco_mesh_cache()

    # Cold call compiles and caches MjModel; contact probe MUST return mujoco_4.0.1_mesh_contact (NOT aabb_fallback)
    ok_hit, dist_hit, tag_hit = verify_probe_against_mujoco_mesh(mesh, (0.60, 0.20, 0.95), probe_radius_m=0.035)
    assert ok_hit is False
    assert dist_hit < 0.0
    assert tag_hit == "mujoco_4.0.1_mesh_contact"

    # Clear probe reuses the cached mocap MjModel
    ok_clr, dist_clr, tag_clr = verify_probe_against_mujoco_mesh(mesh, (0.60, 0.20, 1.35), probe_radius_m=0.035)
    assert ok_clr is True
    assert dist_clr > 0.0
    assert tag_clr == "mujoco_4.0.1_mesh_clear"

    # Benchmark 200 warm queries -> must average well below 1.0 ms (<0.1 ms typical)
    n_runs = 200
    t0 = time.perf_counter()
    for i in range(n_runs):
        probe_z = 0.95 if (i % 2 == 0) else 1.35
        ok, _, tag = verify_probe_against_mujoco_mesh(mesh, (0.60, 0.20, probe_z), probe_radius_m=0.035)
        assert (not ok and tag == "mujoco_4.0.1_mesh_contact") or (ok and tag == "mujoco_4.0.1_mesh_clear")
    avg_ms = (time.perf_counter() - t0) / n_runs * 1000.0
    assert avg_ms < 1.0, f"Expected warm MuJoCo mj_geomDistance < 1.0 ms, got {avg_ms:.4f} ms"

    # Non-finite / non-positive probe inputs fail closed
    ok_nan, _, tag_nan = verify_probe_against_mujoco_mesh(mesh, (float("nan"), 0.0, 0.5))
    assert ok_nan is False and tag_nan == "invalid_probe"
    ok_neg_r, _, tag_neg_r = verify_probe_against_mujoco_mesh(mesh, (0.60, 0.20, 1.35), probe_radius_m=-0.01)
    assert ok_neg_r is False and tag_neg_r == "invalid_probe"


def test_live_voxel_mesh_builder_fails_closed_on_invalid_voxel_size(tmp_path: Path, monkeypatch) -> None:
    import robot_gate.world_model as wm_mod

    sample_pts = [(0.1, 0.2, 0.3), (0.15, 0.2, 0.3)]
    invalid_sizes = (-0.05, 0.0, float("nan"), float("inf"), float("-inf"))

    # 1. With Rust kernel active AND force_python=True
    for bad_s in invalid_sizes:
        b = LiveVoxelMeshBuilder(voxel_size_m=bad_s)
        assert b.ingest_world_points("s1", sample_pts) == 0
        assert b.build_obj_mesh("bad_rust", tmp_path, force_python=False) is None
        assert b.build_obj_mesh("bad_py", tmp_path, force_python=True) is None

    # 2. Pure-Python fallback (_graft_core = None) also fails closed identically
    monkeypatch.setattr(wm_mod, "_graft_core", None)
    for bad_s in invalid_sizes:
        b = LiveVoxelMeshBuilder(voxel_size_m=bad_s)
        assert b.ingest_world_points("s1", sample_pts) == 0
        assert b.build_obj_mesh("bad_py_only", tmp_path) is None
