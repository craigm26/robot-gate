"""Comprehensive pytest suite for the Universal 6-Family End-Effector & Hand HAL."""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
    verify_manifest_signature,
)
from robot_gate.mechanics import (
    MATERIAL_LIBRARY,
    EndEffectorConfig,
    FingerLimit,
    GraspIntent,
    KnownPartSpec,
    MaterialSpec,
    PartSpec,
    evaluate_grasp_intent,
    evaluate_mechanics,
)
from robot_gate.world_model import (
    ROBOT_CAPACITIES,
    KnownPartSpec as WMKnownPartSpec,
    MaterialSpec as WMMaterialSpec,
    MultiSensorWorldModel,
    evaluate_mechanics as wm_evaluate_mechanics,
)


# ==============================================================================
# 1. FAMILY 1: parallel_2f (Robotiq 2F-85, Feetech SO-ARM, SMC pneumatic)
# ==============================================================================
def test_parallel_2f_nominal_and_hazards() -> None:
    ee = EndEffectorConfig(
        family="parallel_2f",
        name="robotiq_2f85",
        driver="castor_hal.end_effectors.robotiq_2f85",
        max_payload_kg=5.0,
        max_accel_mps2=2.0,
        stroke_mm=(0.0, 85.0),
        force_range_n=(10.0, 235.0),
        slip_safety_factor=1.8,
        fragile_mode_cap_n=35.0,
    )

    # Nominal dry aluminum billet -> ALLOW
    v_ok = evaluate_grasp_intent(
        ee,
        GraspIntent(
            part_id="billet_6061",
            material="aluminum_6061_t6",
            mass_kg=1.0,
            grasp_width_mm=60.0,
            commanded_force_n=45.0,
            coolant_wet=False,
        ),
    )
    assert v_ok.allowed and v_ok.decision == "ALLOW", v_ok.reasons
    assert v_ok.verdict_sha256.startswith("sha256:")
    assert not v_ok.verdict_sha256.startswith("sha256:sha256:")
    assert v_ok.safety_factor >= 1.8

    # Coolant-wet billet with dry force -> DENY (SLIP_RISK), then recommended force -> ALLOW
    v_wet = evaluate_grasp_intent(
        ee,
        GraspIntent(
            part_id="billet_6061",
            material="aluminum_6061_t6",
            mass_kg=1.0,
            grasp_width_mm=60.0,
            commanded_force_n=45.0,
            coolant_wet=True,
        ),
    )
    assert not v_wet.allowed and v_wet.decision == "DENY"
    assert any("SLIP_RISK" in r for r in v_wet.reasons)

    v_wet_ok = evaluate_grasp_intent(
        ee,
        GraspIntent(
            part_id="billet_6061",
            material="aluminum_6061_t6",
            mass_kg=1.0,
            grasp_width_mm=60.0,
            commanded_force_n=v_wet.recommended_force_n,
            coolant_wet=True,
        ),
    )
    assert v_wet_ok.allowed, v_wet_ok.reasons

    # Jaw stroke exceeded -> DENY
    v_stroke = evaluate_grasp_intent(
        ee,
        GraspIntent(
            part_id="wide_block",
            material="aluminum_6061_t6",
            mass_kg=1.0,
            grasp_width_mm=110.0,
            commanded_force_n=60.0,
        ),
    )
    assert not v_stroke.allowed
    assert any("JAW_STROKE_EXCEEDED" in r for r in v_stroke.reasons)

    # Fragile crush cap exceeded (corrugated cardboard + fragile_mode_cap_n=35N) -> DENY
    v_crush = evaluate_grasp_intent(
        ee,
        GraspIntent(
            part_id="small_box",
            material="corrugated_cardboard_ect32",
            mass_kg=0.5,
            grasp_width_mm=70.0,
            commanded_force_n=40.0,
        ),
    )
    assert not v_crush.allowed
    assert any("FRAGILE_CRUSH_CAP_EXCEEDED" in r for r in v_crush.reasons)

    # Pneumatic SMC pressure range check -> DENY when out of range
    pneu_ee = EndEffectorConfig(
        family="parallel_2f",
        name="smc_mhz2",
        stroke_mm=(0.0, 40.0),
        force_range_n=(15.0, 120.0),
        pneumatic_pressure_range_bar=(4.0, 6.5),
    )
    v_pneu_bad = evaluate_grasp_intent(
        pneu_ee,
        GraspIntent(
            part_id="pin",
            material="steel_1018",
            mass_kg=0.5,
            grasp_width_mm=20.0,
            commanded_force_n=40.0,
            pneumatic_pressure_bar=2.1,
        ),
    )
    assert not v_pneu_bad.allowed
    assert any("PNEUMATIC_PRESSURE_OUT_OF_RANGE" in r for r in v_pneu_bad.reasons)


# ==============================================================================
# 2. FAMILY 2: concentric_3f (CNC 3-jaw chuck)
# ==============================================================================
def test_concentric_3f_nominal_and_hazards() -> None:
    chuck = EndEffectorConfig(
        family="concentric_3f",
        name="kitagawa_b208",
        driver="castor_hal.end_effectors.concentric_3f",
        max_payload_kg=15.0,
        bore_diameter_mm=(20.0, 140.0),
        jaw_force_range_n=(50.0, 2000.0),
        max_chuck_rpm=2500.0,
        min_chuck_pressure_bar=15.0,
        require_drawbar_locked=True,
        jaw_mass_kg=0.35,
        slip_safety_factor=1.8,
        torque_safety_factor=1.8,
    )

    # Nominal steel round billet with machining torque -> ALLOW
    v_ok = evaluate_grasp_intent(
        chuck,
        GraspIntent(
            part_id="steel_bar_60mm",
            material="steel_1018",
            mass_kg=3.0,
            part_diameter_mm=60.0,
            commanded_force_n=600.0,
            cutting_torque_nm=10.0,
            chuck_rpm=800.0,
            chuck_pressure_bar=22.0,
            drawbar_locked=True,
        ),
    )
    assert v_ok.allowed, v_ok.reasons

    # High cutting torque exceeds 3-jaw billet torque guard -> DENY
    v_torque = evaluate_grasp_intent(
        chuck,
        GraspIntent(
            part_id="steel_bar_60mm",
            material="steel_1018",
            mass_kg=3.0,
            part_diameter_mm=60.0,
            commanded_force_n=120.0,
            cutting_torque_nm=18.0,
            chuck_rpm=600.0,
            chuck_pressure_bar=22.0,
            drawbar_locked=True,
            coolant_wet=True,
        ),
    )
    assert not v_torque.allowed
    assert any("CHUCK_TORQUE_SLIP_RISK" in r for r in v_torque.reasons)

    # Bore diameter out of range + drawbar unlocked -> DENY
    v_bad = evaluate_grasp_intent(
        chuck,
        GraspIntent(
            part_id="oversized_ring",
            material="aluminum_6061_t6",
            mass_kg=2.0,
            part_diameter_mm=185.0,
            commanded_force_n=400.0,
            chuck_pressure_bar=20.0,
            drawbar_locked=False,
        ),
    )
    assert not v_bad.allowed
    assert any("CHUCK_DIAMETER_OUT_OF_RANGE" in r for r in v_bad.reasons)
    assert any("CHUCK_DRAWBAR_UNLOCKED" in r for r in v_bad.reasons)

    # Thin-wall ovalization crush on aluminum_thin_bracket -> DENY
    v_thin = evaluate_grasp_intent(
        chuck,
        GraspIntent(
            part_id="thin_sleeve",
            material="aluminum_thin_bracket",
            mass_kg=0.4,
            part_diameter_mm=50.0,
            commanded_force_n=80.0,  # 3 * 80 = 240N > 140N thin-wall limit
            chuck_pressure_bar=18.0,
            drawbar_locked=True,
        ),
    )
    assert not v_thin.allowed
    assert any("CHUCK_OVALIZATION_CRUSH_EXCEEDED" in r for r in v_thin.reasons)


# ==============================================================================
# 3. FAMILY 3: dexterous_5f (Asimov 1 / Shadow / Tesollo / Inspire / Ability)
# ==============================================================================
def test_dexterous_5f_nominal_and_hazards() -> None:
    hand = EndEffectorConfig(
        family="dexterous_5f",
        name="asimov_left_5f",
        driver="castor_hal.end_effectors.asimov_5f_hand",
        max_payload_kg=2.0,
        max_accel_mps2=1.5,
        allowed_primitives=("pinch", "tripod", "power", "hook"),
        max_total_crush_force_n=38.0,
        fragile_mode_cap_n=18.0,
        max_tendon_tension_n=22.0,
        max_tactile_normal_n=14.0,
        tactile_feedback_required=True,
        per_finger_limits={
            "thumb": FingerLimit(max_force_n=14.0, max_torque_nm=0.9, max_temp_c=55.0, max_tendon_tension_n=20.0),
            "index": FingerLimit(max_force_n=10.0, max_torque_nm=0.7, max_temp_c=55.0, max_tendon_tension_n=16.0),
            "middle": FingerLimit(max_force_n=10.0, max_torque_nm=0.7, max_temp_c=55.0, max_tendon_tension_n=16.0),
        },
    )

    # Nominal tripod grasp on HDPE part -> ALLOW
    v_ok = evaluate_grasp_intent(
        hand,
        GraspIntent(
            part_id="small_tote_handle",
            material="hdpe_shop_tote",
            mass_kg=0.35,
            primitive="tripod",
            finger_forces_n={"thumb": 10.0, "index": 8.0, "middle": 8.0},
            finger_tendon_tensions_n={"thumb": 14.0, "index": 11.0, "middle": 11.0},
            finger_torques_nm={"thumb": 0.6, "index": 0.4, "middle": 0.4},
            finger_temps_c={"thumb": 42.0, "index": 40.0, "middle": 39.0},
            tactile_contact_fingers=3,
            tactile_feedback_ok=True,
        ),
    )
    assert v_ok.allowed, v_ok.reasons

    # Per-finger tendon overload -> DENY
    v_tendon = evaluate_grasp_intent(
        hand,
        GraspIntent(
            part_id="small_tote_handle",
            material="hdpe_shop_tote",
            mass_kg=0.35,
            primitive="tripod",
            finger_forces_n={"thumb": 10.0, "index": 8.0, "middle": 8.0},
            finger_tendon_tensions_n={"thumb": 15.0, "index": 24.5, "middle": 11.0},
            tactile_contact_fingers=3,
        ),
    )
    assert not v_tendon.allowed
    assert any("FINGER_TENDON_OVERLOAD" in r for r in v_tendon.reasons)

    # Fragile glass part crush ceiling exceeded -> DENY
    v_fragile = evaluate_grasp_intent(
        hand,
        GraspIntent(
            part_id="glass_beaker",
            material="borosilicate_glass",
            mass_kg=0.25,
            primitive="tripod",
            finger_forces_n={"thumb": 9.0, "index": 7.0, "middle": 7.0},  # 23N > 18N fragile cap
            tactile_contact_fingers=3,
        ),
    )
    assert not v_fragile.allowed
    assert any("FRAGILE_CRUSH_CAP_EXCEEDED" in r for r in v_fragile.reasons)

    # Disallowed grasp primitive -> DENY
    v_prim = evaluate_grasp_intent(
        hand,
        GraspIntent(
            part_id="key",
            material="aluminum_6061_t6",
            mass_kg=0.1,
            primitive="lateral_key",
            finger_forces_n={"thumb": 6.0, "index": 6.0},
            tactile_contact_fingers=2,
        ),
    )
    assert not v_prim.allowed
    assert any("DISALLOWED_GRASP_PRIMITIVE" in r for r in v_prim.reasons)


# ==============================================================================
# 4. FAMILY 4: vacuum_suction (Piab / Schmalz / Bernoulli)
# ==============================================================================
def test_vacuum_suction_nominal_and_hazards() -> None:
    vac = EndEffectorConfig(
        family="vacuum_suction",
        name="piab_4cup",
        driver="castor_hal.end_effectors.piab_picobot",
        max_payload_kg=6.0,
        max_accel_mps2=2.0,
        cup_count=4,
        effective_area_cm2=19.6,
        min_vacuum_kpa=-62.0,
        slip_guard_drop_pct=15.0,
        slip_safety_factor=1.8,
    )

    # Nominal smooth aluminum plate at -72 kPa -> ALLOW
    v_ok = evaluate_grasp_intent(
        vac,
        GraspIntent(
            part_id="plate_6061",
            material="aluminum_6061_t6",
            mass_kg=3.0,
            measured_vacuum_kpa=-72.0,
            active_cup_count=4,
            leak_rate_kpa_s=0.6,
            vacuum_drop_pct=2.0,
        ),
    )
    assert v_ok.allowed, v_ok.reasons

    # Active vacuum-loss fail-closed guard (drop > 15% AND vacuum_loss_detected) -> DENY
    v_loss = evaluate_grasp_intent(
        vac,
        GraspIntent(
            part_id="plate_6061",
            material="aluminum_6061_t6",
            mass_kg=3.0,
            measured_vacuum_kpa=-65.0,
            active_cup_count=4,
            vacuum_drop_pct=21.0,
            vacuum_loss_detected=True,
        ),
    )
    assert not v_loss.allowed
    assert any("VACUUM_LOSS_DETECTED" in r for r in v_loss.reasons)
    assert any("VACUUM_LOSS_SLIP_GUARD" in r for r in v_loss.reasons)

    # Positive blow-off pressure (+5 kPa) instead of negative gauge vacuum -> DENY
    v_blowoff = evaluate_grasp_intent(
        vac,
        GraspIntent(
            part_id="plate_6061",
            material="aluminum_6061_t6",
            mass_kg=2.0,
            measured_vacuum_kpa=5.0,
        ),
    )
    assert not v_blowoff.allowed
    assert any("INSUFFICIENT_VACUUM_KPA" in r for r in v_blowoff.reasons)

    # Porous cardboard derating reduces effective holding force -> heavy box DENIED on suction SF
    v_porous = evaluate_grasp_intent(
        vac,
        GraspIntent(
            part_id="heavy_cardboard_box",
            material="corrugated_cardboard_ect32",
            mass_kg=4.2,
            measured_vacuum_kpa=-65.0,
            active_cup_count=4,
            leak_rate_kpa_s=8.5,  # also exceeds 6.0 kPa/s cardboard leak limit
        ),
    )
    assert not v_porous.allowed
    assert any("VACUUM_LEAK_RATE_EXCEEDED" in r for r in v_porous.reasons)
    assert any("VACUUM_SUCTION_SF_LOW" in r for r in v_porous.reasons)


# ==============================================================================
# 5. FAMILY 5: magnetic_atc (Electromagnetic gripper + Automatic Tool Changer)
# ==============================================================================
def test_magnetic_atc_nominal_and_hard_interlocks() -> None:
    mag = EndEffectorConfig(
        family="magnetic_atc",
        name="schunk_egm_ati_qc21",
        driver="castor_hal.end_effectors.schunk_egm",
        max_payload_kg=10.0,
        ferromagnetic_only=True,
        max_holding_force_n=480.0,
        min_airgap_derating_mm=0.5,
        max_airgap_mm=2.0,
        require_lock_pin_verified=True,
        require_spindle_zero_rpm=True,
        max_spindle_rpm_for_entry=0.0,
        dock_zone_box_m=((-0.55, -0.45, 0.12), (-0.35, -0.20, 0.35)),
    )

    # Nominal ferromagnetic steel with lock-pin LOCKED and spindle_rpm == 0 -> ALLOW
    v_ok = evaluate_grasp_intent(
        mag,
        GraspIntent(
            part_id="steel_plate",
            material="steel_1018",
            mass_kg=4.0,
            atc_lock_pin_verified=True,
            spindle_rpm=0.0,
            spindle_enabled=False,
            airgap_mm=0.1,
        ),
    )
    assert v_ok.allowed, v_ok.reasons

    # Spindle running (1200 RPM) -> HARD INTERLOCK DENY
    v_spindle = evaluate_grasp_intent(
        mag,
        GraspIntent(
            part_id="steel_plate",
            material="steel_1018",
            mass_kg=4.0,
            atc_lock_pin_verified=True,
            spindle_rpm=1200.0,
            spindle_enabled=True,
        ),
    )
    assert not v_spindle.allowed
    assert any("SPINDLE_ROTATING_INTERLOCK" in r for r in v_spindle.reasons)
    assert any("SPINDLE_ENABLED_INTERLOCK" in r for r in v_spindle.reasons)

    # Missing spindle RPM telemetry OR lock-pin open -> FAIL-CLOSED DENY
    v_lock = evaluate_grasp_intent(
        mag,
        GraspIntent(
            part_id="steel_plate",
            material="steel_1018",
            mass_kg=4.0,
            atc_lock_pin_verified=False,
            spindle_rpm=None,
        ),
    )
    assert not v_lock.allowed
    assert any("ATC_LOCK_PIN_OPEN" in r for r in v_lock.reasons)
    assert any("MISSING_SPINDLE_RPM_TELEMETRY" in r for r in v_lock.reasons)

    # Non-ferromagnetic aluminum 6061 on magnetic gripper -> DENY
    v_nonferro = evaluate_grasp_intent(
        mag,
        GraspIntent(
            part_id="alu_plate",
            material="aluminum_6061_t6",
            mass_kg=2.0,
            atc_lock_pin_verified=True,
            spindle_rpm=0.0,
        ),
    )
    assert not v_nonferro.allowed
    assert any("NON_FERROMAGNETIC_MATERIAL" in r for r in v_nonferro.reasons)

    # ATC swap attempted outside dock_zone_box_m -> DENY
    v_dock = evaluate_grasp_intent(
        mag,
        GraspIntent(
            part_id="steel_plate",
            material="steel_1018",
            mass_kg=2.0,
            atc_lock_pin_verified=True,
            spindle_rpm=0.0,
            atc_swap_requested=True,
            tcp_pos_m=(0.20, 0.10, 0.50),
        ),
    )
    assert not v_dock.allowed
    assert any("ATC_SWAP_OUTSIDE_DOCK_ZONE" in r for r in v_dock.reasons)


# ==============================================================================
# 6. FAMILY 6: bimanual_coordinated (Dual-arm shared payload & wrench-cone)
# ==============================================================================
def test_bimanual_coordinated_nominal_and_hazards() -> None:
    bi = EndEffectorConfig(
        family="bimanual_coordinated",
        name="asimov_bimanual",
        driver="castor_hal.end_effectors.bimanual_coordinator",
        max_accel_mps2=1.5,
        max_combined_payload_kg=5.0,
        max_single_arm_payload_kg=3.0,
        allowed_load_split_ratio=(0.35, 0.65),
        min_inter_arm_clearance_m=0.06,
        max_opposing_squeeze_n=42.0,
        max_sync_skew_ms=20.0,
        slip_safety_factor=1.8,
    )

    # Nominal symmetric cardboard crate lift -> ALLOW
    v_ok = evaluate_grasp_intent(
        bi,
        GraspIntent(
            part_id="inbound_ect32_crate",
            material="corrugated_cardboard_ect32",
            mass_kg=1.6,
            coordinated_primitive="bimanual_crate_lift",
            left_arm_ready=True,
            right_arm_ready=True,
            left_payload_kg=0.8,
            right_payload_kg=0.8,
            left_force_n=34.0,
            right_force_n=34.0,
            inter_arm_clearance_m=0.22,
            sync_skew_ms=4.5,
        ),
    )
    assert v_ok.allowed, v_ok.reasons

    # Opposing wrench-cone crush ceiling exceeded (58N > 42N ROBOT.md cap & > 45N cardboard crush) -> DENY
    v_crush = evaluate_grasp_intent(
        bi,
        GraspIntent(
            part_id="inbound_ect32_crate",
            material="corrugated_cardboard_ect32",
            mass_kg=1.6,
            coordinated_primitive="bimanual_crate_lift",
            commanded_force_n=58.0,
            left_arm_ready=True,
            right_arm_ready=True,
        ),
    )
    assert not v_crush.allowed
    assert any("BIMANUAL_SQUEEZE_EXCEEDED" in r for r in v_crush.reasons)
    assert any("CRUSH_LIMIT_EXCEEDED" in r for r in v_crush.reasons)

    # Load imbalance (85/15 split) + arm-pair not ready + sync skew + clearance violation -> DENY
    v_imbal = evaluate_grasp_intent(
        bi,
        GraspIntent(
            part_id="tote_heavy",
            material="hdpe_shop_tote",
            mass_kg=3.0,
            coordinated_primitive="bimanual_crate_lift",
            left_arm_ready=True,
            right_arm_ready=False,
            left_payload_kg=2.55,
            right_payload_kg=0.45,
            left_force_n=35.0,
            right_force_n=35.0,
            inter_arm_clearance_m=0.02,
            sync_skew_ms=45.0,
        ),
    )
    assert not v_imbal.allowed
    assert any("BIMANUAL_ARM_PAIR_NOT_READY" in r for r in v_imbal.reasons)
    assert any("BIMANUAL_LOAD_IMBALANCE" in r for r in v_imbal.reasons)
    assert any("BIMANUAL_SYNC_SKEW_EXCEEDED" in r for r in v_imbal.reasons)
    assert any("INTER_ARM_CLEARANCE_VIOLATION" in r for r in v_imbal.reasons)


# ==============================================================================
# 7. FAIL-CLOSED IEEE-754 NaN / Inf / UNKNOWN FAMILY / UNKNOWN MATERIAL
# ==============================================================================
@pytest.mark.parametrize("bad_val", [float("nan"), float("inf"), float("-inf"), True])
def test_ieee754_nan_inf_bool_fail_closed(bad_val: object) -> None:
    ee = EndEffectorConfig(family="parallel_2f")
    v1 = evaluate_grasp_intent(
        ee,
        GraspIntent(
            part_id="p1",
            material="aluminum_6061_t6",
            mass_kg=1.0,
            commanded_force_n=bad_val,  # type: ignore[arg-type]
        ),
    )
    assert not v1.allowed and v1.decision == "DENY"
    assert any("NON_FINITE_INPUT" in r for r in v1.reasons)
    assert v1.verdict_sha256.startswith("sha256:")

    # Also test NaN inside per-finger dictionary
    ee5 = EndEffectorConfig(family="dexterous_5f")
    v2 = evaluate_grasp_intent(
        ee5,
        GraspIntent(
            part_id="p2",
            material="hdpe_shop_tote",
            mass_kg=0.4,
            primitive="tripod",
            finger_tendon_tensions_n={"thumb": bad_val},  # type: ignore[dict-item]
        ),
    )
    assert not v2.allowed and any("NON_FINITE_INPUT" in r for r in v2.reasons)

    # Also test evaluate_mechanics legacy entrypoint fail-closed on NaN/Inf/bool
    billet = PartSpec("b", "aluminum_6061_t6", mass_kg=1.0, dims_m=(0.05, 0.05, 0.05), grasp_width_mm=50.0)
    vm = evaluate_mechanics(ROBOT_CAPACITIES["ur5e"], billet, commanded_grip_force_n=bad_val)  # type: ignore[arg-type]
    assert not vm.allowed and any("NON_FINITE_INPUT" in r for r in vm.reasons)


def test_unknown_family_and_unknown_material_fail_closed() -> None:
    v_fam = evaluate_grasp_intent(
        EndEffectorConfig(family="quantum_tractor_beam"),
        GraspIntent(part_id="p", material="steel_1018", mass_kg=1.0, commanded_force_n=50.0),
    )
    assert not v_fam.allowed and any("UNKNOWN_END_EFFECTOR_FAMILY" in r for r in v_fam.reasons)

    v_mat = evaluate_grasp_intent(
        EndEffectorConfig(family="parallel_2f"),
        GraspIntent(part_id="p", material="unobtanium_99", mass_kg=1.0, commanded_force_n=50.0),
    )
    assert not v_mat.allowed and any("UNKNOWN_MATERIAL" in r for r in v_mat.reasons)


# ==============================================================================
# 8. ROBOT.md v1.1 MANIFEST PARSING, ED25519 SIGNING & BACKWARDS COMPAT
# ==============================================================================
def test_robot_md_v11_single_and_atc_tool_bay_and_signing(tmp_path: Path) -> None:
    manifest_yaml = """schema_version: "1.1"
organization: "Sacramento Precision CNC"
embodiments:
  ur5e_cnc_cell:
    hal_driver: "castor_hal.drivers.ur_rtde"
    dof: 6
    workspace_box_m: { x: [-0.75, 0.75], y: [-0.65, 0.65], z: [0.05, 0.95] }
    exclusion_boxes_m:
      - { name: "haas_spindle_head", min: [0.32, -0.25, 0.55], max: [0.85, 0.25, 1.15] }
    max_tcp_velocity_mps: 0.50
    max_contact_force_n: 65.0
    end_effector:
      family: "magnetic_atc"
      atc:
        driver: "castor_hal.end_effectors.ati_qc21"
        dock_zone_box_m: { min: [-0.55, -0.45, 0.12], max: [-0.35, -0.20, 0.35] }
        require_lock_pin_sensor: "plc.atc_locked"
        require_spindle_zero_rpm_sensor: "haas.spindle_rpm"
        max_spindle_rpm_for_entry: 0.0
        tool_bay:
          tool_01_2f85:
            family: "parallel_2f"
            driver: "castor_hal.end_effectors.robotiq_2f85"
            stroke_mm: [0.0, 85.0]
            force_range_n: [10.0, 235.0]
            slip_safety_factor: 1.8
            tcp_offset_m: [0.0, 0.0, 0.162]
          tool_03_piab_vac:
            family: "vacuum_suction"
            driver: "castor_hal.end_effectors.piab_picobot"
            cup_count: 4
            effective_area_cm2: 19.6
            min_vacuum_kpa: -62.0
            slip_guard_drop_pct: 15.0
"""
    p = tmp_path / "ROBOT.md"
    p.write_text(manifest_yaml, encoding="utf-8")

    priv, pub = tmp_path / "k.pem", tmp_path / "k.pub.pem"
    generate_ed25519_keypair(priv, pub)
    sign_manifest(p, priv, kid="cnc-key-1")
    assert verify_manifest_signature(p, pub, expected_kid="cnc-key-1").valid

    m = load_manifest(p)
    assert m.schema_version == "1.1"
    emb = m.get_embodiment("ur5e_cnc_cell")
    assert emb.end_effector is not None
    assert emb.end_effector.family == "magnetic_atc"
    assert emb.end_effector.dock_zone_box_m == ((-0.55, -0.45, 0.12), (-0.35, -0.20, 0.35))
    assert "tool_01_2f85" in emb.end_effector.tool_bay
    assert emb.get_end_effector("tool_03_piab_vac") is not None
    assert emb.get_end_effector("tool_03_piab_vac").family == "vacuum_suction"  # type: ignore[union-attr]
    assert len(m.end_effectors) == 1

    # Tampering an end-effector limit invalidates Ed25519 signature!
    p.write_text(p.read_text(encoding="utf-8").replace("min_vacuum_kpa: -62.0", "min_vacuum_kpa: -10.0"), encoding="utf-8")
    assert not verify_manifest_signature(p, pub, expected_kid="cnc-key-1").valid


def test_robot_md_v11_bimanual_dict_extends_and_list_formats(tmp_path: Path) -> None:
    # 1. Named dict with `extends: left_hand` + `coordination`
    bimanual_md = """schema_version: "1.1"
organization: "Graft Humanoid Lab"
embodiments:
  asimov_1_bimanual:
    hal_driver: "castor_hal.drivers.menlo_asimov_radxa_pi5"
    dof: 25
    workspace_box_m: { x: [-0.80, 0.80], y: [-0.70, 0.70], z: [0.10, 1.35] }
    end_effectors:
      left_hand:
        family: "dexterous_5f"
        driver: "castor_hal.end_effectors.asimov_5f_hand"
        allowed_primitives: ["pinch", "tripod", "power", "hook"]
        max_total_crush_force_n: 38.0
        fragile_mode_cap_n: 12.0
        per_finger_limits:
          thumb: { max_force_n: 14.0, max_torque_nm: 0.9, max_temp_c: 55.0 }
          index: { max_force_n: 10.0, max_torque_nm: 0.7, max_temp_c: 55.0 }
      right_hand:
        extends: "left_hand"
      coordination:
        family: "bimanual_coordinated"
        max_combined_payload_kg: 5.0
        allowed_load_split_ratio: [0.35, 0.65]
        min_inter_arm_clearance_m: 0.06
        max_opposing_squeeze_n: 42.0
"""
    p1 = tmp_path / "ROBOT_bi.md"
    p1.write_text(bimanual_md, encoding="utf-8")
    m1 = load_manifest(p1)
    emb1 = m1.get_embodiment("asimov_1_bimanual")
    assert len(emb1.end_effectors) == 3
    right = emb1.get_end_effector("right_hand")
    coord = emb1.get_end_effector("coordination")
    assert right is not None and right.family == "dexterous_5f" and right.max_total_crush_force_n == 38.0
    assert coord is not None and coord.family == "bimanual_coordinated" and coord.max_opposing_squeeze_n == 42.0

    # 2. List-style `end_effectors:` YAML frontmatter
    list_md = """---
schema_version: "1.1"
robot_name: dual_tool_cell
workspace_box_m: { x: [-0.6, 0.6], y: [-0.6, 0.6], z: [0.05, 0.9] }
end_effectors:
  - name: jaw_primary
    family: parallel_2f
    stroke_mm: [0.0, 85.0]
    force_range_n: [10.0, 200.0]
  - name: chuck_aux
    family: concentric_3f
    bore_diameter_mm: [15.0, 100.0]
    jaw_force_range_n: [40.0, 1200.0]
---
# Dual Tool Cell
"""
    p2 = tmp_path / "ROBOT_list.md"
    p2.write_text(list_md, encoding="utf-8")
    m2 = load_manifest(p2)
    emb2 = m2.get_embodiment("dual_tool_cell")
    assert [e.family for e in emb2.end_effectors] == ["parallel_2f", "concentric_3f"]
    assert len(m2.end_effectors) == 2


def test_robot_md_v11_fail_closed_invalid_configs_and_v10_backwards_compat(tmp_path: Path) -> None:
    # Unknown end-effector family -> ValueError fail-closed on load
    bad_fam = """schema_version: "1.1"
robot_name: bad_cell
workspace_box_m: { x: [-0.5, 0.5], y: [-0.5, 0.5], z: [0.0, 0.8] }
end_effector:
  family: "laser_claw_9000"
"""
    p_bad = tmp_path / "ROBOT_bad.md"
    p_bad.write_text(bad_fam, encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported or missing family"):
        load_manifest(p_bad)

    # NaN limit in YAML -> ValueError fail-closed on load
    bad_nan = """schema_version: "1.1"
robot_name: nan_cell
workspace_box_m: { x: [-0.5, 0.5], y: [-0.5, 0.5], z: [0.0, 0.8] }
end_effector:
  family: "parallel_2f"
  force_range_n: [10.0, .nan]
"""
    p_nan = tmp_path / "ROBOT_nan.md"
    p_nan.write_text(bad_nan, encoding="utf-8")
    with pytest.raises(ValueError, match="finite number"):
        load_manifest(p_nan)

    # Existing v1.0 ROBOT.md omitting end_effector still loads cleanly
    p_v10 = tmp_path / "ROBOT_v10.md"
    p_v10.write_text(render_preset_manifest("ur5e"), encoding="utf-8")
    m_v10 = load_manifest(p_v10)
    emb_v10 = m_v10.get_embodiment("ur5e")
    assert emb_v10.end_effector is None
    assert emb_v10.end_effectors == ()
    assert m_v10.end_effectors == ()


def test_world_model_reexports_and_integration(tmp_path: Path) -> None:
    assert WMMaterialSpec is MaterialSpec
    assert WMKnownPartSpec is KnownPartSpec is PartSpec
    assert wm_evaluate_mechanics is evaluate_mechanics
    assert "steel_1018" in MATERIAL_LIBRARY and MATERIAL_LIBRARY["steel_1018"].ferromagnetic

    wm = MultiSensorWorldModel(tmp_path / "meshes")
    ee = EndEffectorConfig(family="parallel_2f")
    verdict = wm.evaluate_end_effector_grasp(
        ee,
        GraspIntent(part_id="p", material="steel_1018", mass_kg=1.0, grasp_width_mm=40.0, commanded_force_n=40.0),
    )
    assert verdict.allowed
