from __future__ import annotations

import json
from pathlib import Path

import pytest

from robot_gate.sensor_fabric import (
    ForceTactileSensorAdapter,
    ProcessIdentitySensorAdapter,
    SensorFabric,
    SensorSpec,
    Spatial3DSensorAdapter,
    ThermalPowerSensorAdapter,
    VisionAudioSensorAdapter,
    propose_robot_md_stanza,
)
from robot_gate.world_model import MultiSensorWorldModel


def test_spatial_3d_keepout_proximity_breach_and_10k_point_cloud_summary() -> None:
    fabric = SensorFabric()
    spec = SensorSpec(
        sensor_id="lidar_cell_north",
        modality="spatial_3d",
        frame_id="cell_north",
        freshness_ttl_ms=500,
        criticality="hard_gate",
        drift_bounds={"min_clearance_m": 0.30, "zone": "handoff_table_A"},
    )
    fabric.register_sensor(spec)

    # 10,000 raw LiDAR points positioned safely beyond 0.30 m clearance
    pts = [
        [0.80 + (i % 100) * 0.005, -0.25 + (i // 100) * 0.005, 0.50]
        for i in range(10_000)
    ]
    t0 = 100.0
    fabric.ingest("lidar_cell_north", {"points": pts}, now_monotonic=t0)

    gate = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.05)
    assert gate["passed"] is True
    assert gate["violations"] == []
    assert len(gate["dynamic_keepouts"]) == 1
    assert gate["dynamic_keepouts"][0]["point_count"] == 10_000
    assert "0 PL/SIL" in gate["iso_13850_safety_boundary"]["pl_sil_credit"]
    assert gate["iso_13850_safety_boundary"]["replaces_iso_13850_estop"] is False

    # Compact AI context MUST be well under 2 KB and NEVER dump raw points
    ai_ctx = fabric.to_ai_context(now_monotonic=t0 + 0.05)
    serialized = json.dumps(ai_ctx, separators=(",", ":"))
    assert len(serialized.encode("utf-8")) < 2048
    assert "points" not in serialized
    summary = ai_ctx["sensors"]["lidar_cell_north"]["summary"]
    assert summary["zone"] == "handoff_table_A"
    assert summary["occupied"] is True
    assert summary["obstacle_count"] == 1
    assert summary["nearest_m"] > 0.80
    assert summary["age_ms"] == pytest.approx(50.0, abs=0.5)

    # Now ingest an intruding obstacle box at 0.12 m (< 0.30 m min_clearance_m) -> ERR_PROXIMITY_BREACH
    fabric.ingest(
        "lidar_cell_north",
        {"boxes": [{"id": "intruder_hand", "bmin": [0.10, 0.0, 0.0], "bmax": [0.20, 0.10, 0.10]}]},
        now_monotonic=t0 + 0.10,
    )
    gate_breach = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.12)
    assert gate_breach["passed"] is False
    assert "ERR_PROXIMITY_BREACH" in gate_breach["reason_codes"]
    assert len(gate_breach["dynamic_keepouts"]) == 1


def test_force_tactile_force_cap_vacuum_loss_and_crush_limit() -> None:
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="wrist_ft_vac",
            modality="force_tactile",
            frame_id="tool0",
            freshness_ttl_ms=250,
            criticality="hard_gate",
            drift_bounds={
                "max_force_n": 120.0,
                "min_vacuum_kpa": 55.0,
                "max_crush_n": 65.0,
                "required_grip_force_n": 25.0,
            },
        )
    )
    t0 = 200.0

    # Nominal safe grasp
    fabric.ingest(
        "wrist_ft_vac",
        {"fx": 30.0, "fy": 40.0, "fz": 0.0, "vacuum_kpa": 72.0, "slip_detected": False},
        now_monotonic=t0,
    )
    gate_ok = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.02)
    assert gate_ok["passed"] is True
    ai_ok = fabric.to_ai_context(now_monotonic=t0 + 0.02)
    s = ai_ok["sensors"]["wrist_ft_vac"]["summary"]
    assert s["gripped"] is True
    assert s["force_n"] == pytest.approx(50.0, abs=0.01)
    assert s["vacuum_kpa"] == pytest.approx(72.0, abs=0.01)
    assert s["grip_sf"] == pytest.approx(2.0, abs=0.01)
    assert s["slip_detected"] is False

    # Vacuum loss -> ERR_VACUUM_LOSS
    fabric.ingest(
        "wrist_ft_vac",
        {"force_n": 40.0, "vacuum_kpa": 18.0, "slip_detected": True},
        now_monotonic=t0 + 0.05,
    )
    gate_vac = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.06)
    assert gate_vac["passed"] is False
    assert "ERR_VACUUM_LOSS" in gate_vac["reason_codes"]

    # Force cap + crush limit breach -> ERR_FORCE_CAP & ERR_CRUSH_LIMIT
    fabric.ingest(
        "wrist_ft_vac",
        {"force_n": 145.0, "vacuum_kpa": 75.0},
        now_monotonic=t0 + 0.10,
    )
    gate_over = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.11)
    assert gate_over["passed"] is False
    assert "ERR_FORCE_CAP" in gate_over["reason_codes"]
    assert "ERR_CRUSH_LIMIT" in gate_over["reason_codes"]


def test_thermal_power_limits_brownout_and_speed_derating() -> None:
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="servo_bus_mon",
            modality="thermal_power",
            frame_id="base_link",
            freshness_ttl_ms=1000,
            criticality="hard_gate",
            drift_bounds={"max_temp_c": 70.0, "min_bus_voltage_v": 44.0},
        )
    )
    t0 = 300.0

    # Nominal healthy reading
    fabric.ingest("servo_bus_mon", {"temp_c": 42.5, "bus_voltage_v": 48.1}, now_monotonic=t0)
    assert fabric.evaluate_hard_gates(now_monotonic=t0 + 0.1)["passed"] is True
    s_ok = fabric.to_ai_context(now_monotonic=t0 + 0.1)["sensors"]["servo_bus_mon"]["summary"]
    assert s_ok["temp_c"] == 42.5
    assert s_ok["bus_voltage_v"] == 48.1
    assert s_ok["recommended_speed_scale"] == 1.0

    # Warm warning band (> 85% of 70C) -> passes gate, AI recommends speed derating
    fabric.ingest("servo_bus_mon", {"temp_c": 65.0, "bus_voltage_v": 48.0}, now_monotonic=t0 + 0.2)
    assert fabric.evaluate_hard_gates(now_monotonic=t0 + 0.25)["passed"] is True
    s_warm = fabric.to_ai_context(now_monotonic=t0 + 0.25)["sensors"]["servo_bus_mon"]["summary"]
    assert 0.0 < s_warm["recommended_speed_scale"] < 1.0

    # Over-temp + bus brownout -> ERR_THERMAL_LIMIT + ERR_BUS_BROWNOUT + speed_scale == 0.0
    fabric.ingest("servo_bus_mon", {"temp_c": 82.0, "bus_voltage_v": 39.5}, now_monotonic=t0 + 0.3)
    gate_fail = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.35)
    assert gate_fail["passed"] is False
    assert "ERR_THERMAL_LIMIT" in gate_fail["reason_codes"]
    assert "ERR_BUS_BROWNOUT" in gate_fail["reason_codes"]
    s_fail = fabric.to_ai_context(now_monotonic=t0 + 0.35)["sensors"]["servo_bus_mon"]["summary"]
    assert s_fail["recommended_speed_scale"] == 0.0


def test_process_identity_spindle_rpm_6000_and_rfid_part_mismatch() -> None:
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="haas_vf2_plc",
            modality="process_identity",
            frame_id="cnc_bay_1",
            freshness_ttl_ms=500,
            criticality="hard_gate",
            drift_bounds={
                "require_spindle_stopped": True,
                "expected_part_sku": "SKU-6061-BILLET-A",
            },
            transport="modbus_tcp",
        )
    )
    t0 = 400.0

    # Spindle running at 6000 RPM -> ERR_SPINDLE_INTERLOCK
    fabric.ingest(
        "haas_vf2_plc",
        {"spindle_rpm": 6000, "cnc_door": "open", "part_sku": "SKU-6061-BILLET-A"},
        now_monotonic=t0,
    )
    gate_rpm = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.05)
    assert gate_rpm["passed"] is False
    assert gate_rpm["reason_codes"] == ["ERR_SPINDLE_INTERLOCK"]
    s_rpm = fabric.to_ai_context(now_monotonic=t0 + 0.05)["sensors"]["haas_vf2_plc"]["summary"]
    assert s_rpm["spindle_rpm"] == 6000.0
    assert s_rpm["cnc_door"] == "open"
    assert s_rpm["interlock_ok"] is False

    # Spindle stopped, but RFID reads wrong SKU -> ERR_PART_MISMATCH
    fabric.ingest(
        "haas_vf2_plc",
        {"spindle_rpm": 0, "cnc_door": "open", "part_sku": "SKU-304SS-WRONG"},
        now_monotonic=t0 + 0.1,
    )
    gate_sku = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.12)
    assert gate_sku["passed"] is False
    assert gate_sku["reason_codes"] == ["ERR_PART_MISMATCH"]

    # Both spindle stopped & SKU matched -> PASS
    fabric.ingest(
        "haas_vf2_plc",
        {"spindle_rpm": 0, "cnc_door": "open", "part_sku": "SKU-6061-BILLET-A"},
        now_monotonic=t0 + 0.2,
    )
    gate_ok = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.22)
    assert gate_ok["passed"] is True
    s_ok = fabric.to_ai_context(now_monotonic=t0 + 0.22)["sensors"]["haas_vf2_plc"]["summary"]
    assert s_ok["part_sku"] == "SKU-6061-BILLET-A"
    assert s_ok["interlock_ok"] is True


def test_vision_audio_advisory_only_and_ratchet_candidate() -> None:
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="overhead_rgb_mic",
            modality="vision_audio",
            frame_id="cell_overhead",
            freshness_ttl_ms=1000,
            criticality="advisory",
            transport="ros2_topic",
        )
    )
    t0 = 500.0

    # Raw huge image/audio blobs are passed but MUST NOT leak into AI context or block motion
    fabric.ingest(
        "overhead_rgb_mic",
        {
            "hazard_tags": ["coolant_puddle", "loose_cable"],
            "chatter_db": 91.4,
            "image_b64": "A" * 50_000,
            "audio_pcm": [0.1] * 10_000,
        },
        now_monotonic=t0,
    )

    gate = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.1)
    assert gate["passed"] is True
    assert gate["violations"] == []

    ai_ctx = fabric.to_ai_context(now_monotonic=t0 + 0.1)
    raw_json = json.dumps(ai_ctx, separators=(",", ":"))
    assert len(raw_json.encode("utf-8")) < 2048
    assert "image_b64" not in raw_json
    assert "audio_pcm" not in raw_json
    s = ai_ctx["sensors"]["overhead_rgb_mic"]["summary"]
    assert s["advisory_only"] is True
    assert s["hazard_tags"] == ["coolant_puddle", "loose_cable"]
    assert s["chatter_db"] == 91.4
    assert s["ratchet_candidate"] is True


def test_stale_hard_gate_fails_closed_vs_advisory_warns_only() -> None:
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="tof_guard",
            modality="spatial_3d",
            freshness_ttl_ms=200,
            criticality="hard_gate",
            drift_bounds={"min_clearance_m": 0.2},
        )
    )
    fabric.register_sensor(
        SensorSpec(
            sensor_id="shop_mic",
            modality="vision_audio",
            freshness_ttl_ms=200,
            criticality="advisory",
        )
    )
    t0 = 600.0

    # No readings yet: hard_gate fails closed with ERR_SENSOR_STALE, advisory warns only
    gate_empty = fabric.evaluate_hard_gates(now_monotonic=t0)
    assert gate_empty["passed"] is False
    assert gate_empty["reason_codes"] == ["ERR_SENSOR_STALE"]
    assert any(w["sensor_id"] == "shop_mic" for w in gate_empty["warnings"])

    # Ingest fresh readings for both
    fabric.ingest("tof_guard", {"distance_m": 1.2}, now_monotonic=t0)
    fabric.ingest("shop_mic", {"hazard_tags": [], "chatter_db": 62.0}, now_monotonic=t0)
    assert fabric.evaluate_hard_gates(now_monotonic=t0 + 0.10)["passed"] is True

    # Refresh only hard_gate sensor; advisory goes stale (>200ms) -> STILL PASSES with warning!
    fabric.ingest("tof_guard", {"distance_m": 1.2}, now_monotonic=t0 + 0.25)
    gate_adv_stale = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.30)
    assert gate_adv_stale["passed"] is True
    assert any(w["sensor_id"] == "shop_mic" and w["code"] == "WARN_ADVISORY_SENSOR_STALE" for w in gate_adv_stale["warnings"])

    # Now let hard_gate exceed its 200ms TTL -> FAILS CLOSED with ERR_SENSOR_STALE!
    gate_hg_stale = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.60)
    assert gate_hg_stale["passed"] is False
    assert "ERR_SENSOR_STALE" in gate_hg_stale["reason_codes"]


def test_manifest_sha256_detects_sensor_swap_and_propose_robot_md_stanza() -> None:
    f1 = SensorFabric()
    f2 = SensorFabric()

    s_a = SensorSpec(
        sensor_id="lidar_a",
        modality="spatial_3d",
        frame_id="base_link",
        extrinsic_xyz_rpy=(0.1, 0.0, 0.5, 0.0, 0.0, 0.0),
        freshness_ttl_ms=300,
        criticality="hard_gate",
        calibration_sha256="a" * 64,
        drift_bounds={"min_clearance_m": 0.25},
    )
    s_b = SensorSpec(
        sensor_id="plc_b",
        modality="process_identity",
        freshness_ttl_ms=500,
        criticality="hard_gate",
        calibration_sha256="b" * 64,
        drift_bounds={"require_spindle_stopped": True},
    )

    # Order-independent canonical RFC 8785 JCS SHA-256
    f1.register_sensor(s_a)
    f1.register_sensor(s_b)
    f2.register_sensor(s_b)
    f2.register_sensor(s_a)
    h_before = f1.manifest_sha256()
    assert h_before.startswith("sha256:")
    assert len(h_before) == 71
    assert h_before == f2.manifest_sha256()

    # Swapping calibration_sha256 (unapproved hardware swap) MUST change manifest_sha256
    s_a_swapped = SensorSpec(
        sensor_id="lidar_a",
        modality="spatial_3d",
        frame_id="base_link",
        extrinsic_xyz_rpy=(0.1, 0.0, 0.5, 0.0, 0.0, 0.0),
        freshness_ttl_ms=300,
        criticality="hard_gate",
        calibration_sha256="c" * 64,
        drift_bounds={"min_clearance_m": 0.25},
    )
    f1.register_sensor(s_a_swapped)
    assert f1.manifest_sha256() != h_before

    # ROBOT.md stanza proposal includes sensor fields + EU 2023/1230 Art. 3(16) Ed25519 re-sign reminder
    stanza = f1.propose_robot_md_stanza(s_a_swapped)
    assert stanza == propose_robot_md_stanza(s_a_swapped)
    assert "sensors:" in stanza
    assert "sensor_id: lidar_a" in stanza
    assert "modality: spatial_3d" in stanza
    assert "Art. 3(16)" in stanza
    assert "Ed25519" in stanza


def test_ai_context_strict_max_bytes_enforcement() -> None:
    fabric = SensorFabric()
    t0 = 700.0
    for i in range(25):
        sid = f"sensor_node_{i:02d}"
        fabric.register_sensor(
            SensorSpec(
                sensor_id=sid,
                modality="vision_audio" if i % 2 == 0 else "thermal_power",
                criticality="advisory" if i % 2 == 0 else "hard_gate",
                freshness_ttl_ms=500,
            )
        )
        if i % 2 == 0:
            fabric.ingest(sid, {"hazard_tags": [f"tag_{i}_{j}" for j in range(10)], "chatter_db": 88.0}, now_monotonic=t0)
        else:
            fabric.ingest(sid, {"temp_c": 45.0, "bus_voltage_v": 48.0}, now_monotonic=t0)

    ctx = fabric.to_ai_context(now_monotonic=t0 + 0.05, max_bytes=512)
    encoded = json.dumps(ctx, separators=(",", ":"), sort_keys=True).encode("utf-8")
    assert len(encoded) <= 512
    assert ctx["hard_gate_ok"] is True
    assert ctx["manifest_sha256"] == fabric.manifest_sha256()
    assert ctx.get("truncated") is True


def test_world_model_sensor_fabric_integration_backward_compatible(tmp_path: Path) -> None:
    wm = MultiSensorWorldModel(tmp_path / "meshes")
    assert isinstance(wm.sensor_fabric, SensorFabric)

    # With zero sensors registered in sensor_fabric, snapshot omits "sensor_fabric" for 100% compatibility
    snap_empty = wm.snapshot()
    assert "sensor_fabric" not in snap_empty

    # Register & ingest a hard-gate CNC interlock sensor into wm.sensor_fabric
    wm.sensor_fabric.register_sensor(
        SensorSpec(
            sensor_id="cnc_door_plc",
            modality="process_identity",
            freshness_ttl_ms=1000,
            criticality="hard_gate",
            drift_bounds={"require_spindle_stopped": True, "expected_part_sku": "SKU-AL-6061"},
        )
    )
    wm.sensor_fabric.ingest(
        "cnc_door_plc",
        {"spindle_rpm": 0, "cnc_door": "open", "part_sku": "SKU-AL-6061"},
    )

    snap_live = wm.snapshot()
    assert "sensor_fabric" in snap_live
    sf = snap_live["sensor_fabric"]
    assert sf["hard_gate_ok"] is True
    assert sf["manifest_sha256"] == wm.sensor_fabric.manifest_sha256()
    assert sf["sensors"]["cnc_door_plc"]["summary"]["part_sku"] == "SKU-AL-6061"


def test_exported_adapters_and_fail_closed_validation() -> None:
    # Verify all 5 concrete adapter classes are directly instantiable
    adapters = [
        Spatial3DSensorAdapter(),
        ForceTactileSensorAdapter(),
        ThermalPowerSensorAdapter(),
        ProcessIdentitySensorAdapter(),
        VisionAudioSensorAdapter(),
    ]
    assert len(adapters) == 5

    fabric = SensorFabric()
    with pytest.raises(KeyError):
        fabric.ingest("unknown_sensor", {"distance_m": 1.0})

    with pytest.raises(ValueError):
        fabric.register_sensor(SensorSpec(sensor_id="bad_mod", modality="quantum_flux"))

    with pytest.raises(ValueError):
        SensorSpec(sensor_id="bad_ttl", modality="spatial_3d", freshness_ttl_ms=0)

    with pytest.raises(ValueError):
        SensorSpec(sensor_id="bad_crit", modality="spatial_3d", criticality="maybe")

    with pytest.raises(ValueError):
        SensorSpec(sensor_id="bad_ext", modality="spatial_3d", extrinsic_xyz_rpy=(0.0, float("nan"), 0.0, 0.0, 0.0, 0.0))


def test_extrinsic_transform_and_non_finite_readings_fail_closed() -> None:
    fabric = SensorFabric()
    fabric.register_sensor(
        SensorSpec(
            sensor_id="lidar_offset",
            modality="spatial_3d",
            extrinsic_xyz_rpy=(1.0, 0.0, 0.0, 0.0, 0.0, 0.0),
            freshness_ttl_ms=500,
            drift_bounds={"min_clearance_m": 0.25},
        )
    )
    fabric.register_sensor(
        SensorSpec(
            sensor_id="ft_nan",
            modality="force_tactile",
            freshness_ttl_ms=500,
            drift_bounds={"max_force_n": 100.0},
        )
    )
    fabric.register_sensor(
        SensorSpec(
            sensor_id="therm_nan",
            modality="thermal_power",
            freshness_ttl_ms=500,
            drift_bounds={"max_temp_c": 70.0, "min_bus_voltage_v": 22.0},
        )
    )
    t0 = 800.0
    # Local point at (-0.9, 0, 0) + extrinsic (+1.0, 0, 0) => world (0.1, 0, 0) -> 0.1m < 0.25m breach!
    fabric.ingest("lidar_offset", {"points": [[-0.9, 0.0, 0.0]]}, now_monotonic=t0)
    fabric.ingest("ft_nan", {"force_n": float("nan")}, now_monotonic=t0)
    fabric.ingest("therm_nan", {"temp_c": float("inf"), "bus_voltage_v": float("nan")}, now_monotonic=t0)

    gate = fabric.evaluate_hard_gates(now_monotonic=t0 + 0.01)
    assert gate["passed"] is False
    assert set(gate["reason_codes"]) == {
        "ERR_PROXIMITY_BREACH",
        "ERR_FORCE_CAP",
        "ERR_THERMAL_LIMIT",
        "ERR_BUS_BROWNOUT",
    }
