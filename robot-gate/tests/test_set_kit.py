"""Pytest suite for Portable RoboCurve SET Kit & Safe Bob (SO-ARM101) Live Runner.

Covers:
  1. 3-Datum SE(3) transform accuracy across rotated, translated, elevated, and tilted desks.
  2. Fail-closed rejection of collinear, coincident, NaN, Inf, and bool datums/points.
  3. All 5 arm presets validating all 6 portable SET tasks through Rust `graft-core`
     (`check_swept_path_fast`) + Envelope 0.2 + Hand HAL (`evaluate_grasp_intent`).
  4. Single-arm vs bimanual radical honesty metadata (`fixture_assisted` vs `bimanual_required`).
  5. Portable setup bundle export/load & RFC 8785 canonical SHA-256 tamper detection.
  6. `run_set_live_bob.py` CLI: `dry-run` PASS + signed rehearsal receipt, `live-l1`
     fail-closed refusal without `--confirm-hardware-estop`, refusal of `bimanual_required`
     tasks on single-arm Bob, and per-step `[y/N]` interactive human approval.
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate.bounded_bridge import rust_kernel_active, sha256_canonical
from robot_gate.set_kit import (
    ARM_SETUPS,
    SET_TASK_ORDER,
    SET_TASKS,
    DatumCalibration,
    export_set_bundle,
    load_set_bundle,
    validate_all_tasks_for_arm,
    validate_set_task_for_arm,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BOB_RUNNER = REPO_ROOT / "scripts" / "run_set_live_bob.py"


def _dist3(a: tuple[float, float, float], b: tuple[float, float, float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _det3(m: tuple[tuple[float, float, float], ...]) -> float:
    return (
        m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
        - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
        + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
    )


# ==============================================================================
# 1. 3-DATUM SE(3) CALIBRATION ACCURACY (ROTATED, ELEVATED, TILTED DESKS)
# ==============================================================================
class TestDatumCalibrationSE3:
    def test_rotated_and_elevated_desk_roundtrip_and_rigidity(self) -> None:
        """Desk rotated by 37 deg in yaw and elevated to z=0.78m preserves rigid SE(3) geometry."""
        yaw = math.radians(37.0)
        origin = (0.42, -0.31, 0.78)
        x_work = (origin[0] + 0.20 * math.cos(yaw), origin[1] + 0.20 * math.sin(yaw), 0.78)
        # Drop zone at (+0.05, +0.12) in table frame
        drop = (
            origin[0] + 0.05 * math.cos(yaw) - 0.12 * math.sin(yaw),
            origin[1] + 0.05 * math.sin(yaw) + 0.12 * math.cos(yaw),
            0.78,
        )
        cal = DatumCalibration(origin=origin, x_axis_work=x_work, drop_zone=drop)

        assert cal.x_axis_span_m == pytest.approx(0.20, abs=1e-6)
        assert cal.table_normal == pytest.approx((0.0, 0.0, 1.0), abs=1e-9)
        assert _det3(cal.rotation_matrix) == pytest.approx(1.0, abs=1e-12)

        # Verify datum landmarks map back cleanly
        assert cal.table_to_robot((0.0, 0.0, 0.0)) == pytest.approx(origin, abs=1e-12)
        assert cal.table_to_robot((0.20, 0.0, 0.0)) == pytest.approx(x_work, abs=1e-12)
        assert cal.robot_to_table(drop) == pytest.approx((0.05, 0.12, 0.0), abs=1e-9)

        # Verify rigid distance preservation & exact round-trip across 3D points above desk
        pts_table = [(0.02, 0.03, 0.05), (0.18, 0.11, 0.14), (0.10, -0.02, 0.09)]
        pts_robot = cal.transform_waypoints(pts_table)
        for pt_t, pt_r in zip(pts_table, pts_robot):
            assert pt_r[2] == pytest.approx(0.78 + pt_t[2], abs=1e-12)
            assert cal.robot_to_table(pt_r) == pytest.approx(pt_t, abs=1e-12)
        assert _dist3(pts_robot[0], pts_robot[1]) == pytest.approx(_dist3(pts_table[0], pts_table[1]), abs=1e-12)
        assert _dist3(pts_robot[1], pts_robot[2]) == pytest.approx(_dist3(pts_table[1], pts_table[2]), abs=1e-12)

    def test_tilted_3d_surface_preserves_orthonormal_se3(self) -> None:
        """Tilted workbench plane yields an exact orthonormal SO(3) rotation (R^T R = I, det=+1)."""
        origin = (0.10, 0.05, 0.25)
        x_work = (0.28, 0.12, 0.30)  # sloped +X
        drop = (0.04, 0.19, 0.28)  # sloped +Y
        cal = DatumCalibration(origin=origin, x_axis_work=x_work, drop_zone=drop)

        R = cal.rotation_matrix
        assert _det3(R) == pytest.approx(1.0, abs=1e-12)
        # Check R^T R == I
        for i in range(3):
            for j in range(3):
                dot = sum(R[k][i] * R[k][j] for k in range(3))
                assert dot == pytest.approx(1.0 if i == j else 0.0, abs=1e-12)

        sample = (0.123, -0.045, 0.088)
        assert cal.robot_to_table(cal.table_to_robot(sample)) == pytest.approx(sample, abs=1e-12)

    @pytest.mark.parametrize(
        "origin,x_work,drop",
        [
            # Exact collinear points along X
            ((0.0, 0.0, 0.0), (0.20, 0.0, 0.0), (0.40, 0.0, 0.0)),
            # Collinear in opposite direction
            ((0.1, 0.1, 0.05), (0.3, 0.1, 0.05), (-0.1, 0.1, 0.05)),
            # Coincident x_axis_work and origin
            ((0.1, 0.2, 0.05), (0.1, 0.2, 0.05), (0.1, 0.35, 0.05)),
            # Coincident drop_zone and origin
            ((0.1, 0.2, 0.05), (0.3, 0.2, 0.05), (0.1, 0.2, 0.05)),
            # NaN in origin
            ((float("nan"), 0.0, 0.0), (0.2, 0.0, 0.0), (0.0, 0.2, 0.0)),
            # +Inf in x_axis_work
            ((0.0, 0.0, 0.0), (float("inf"), 0.0, 0.0), (0.0, 0.2, 0.0)),
            # -Inf in drop_zone
            ((0.0, 0.0, 0.0), (0.2, 0.0, 0.0), (0.0, float("-inf"), 0.0)),
            # Bool masquerading as float
            ((True, 0.0, 0.0), (0.2, 0.0, 0.0), (0.0, 0.2, 0.0)),
        ],
    )
    def test_fail_closed_invalid_datums_rejected(self, origin, x_work, drop) -> None:
        with pytest.raises(ValueError):
            DatumCalibration(origin=origin, x_axis_work=x_work, drop_zone=drop)

    def test_fail_closed_non_finite_transform_points(self) -> None:
        cal = ARM_SETUPS["so_arm101_home"].default_calibration
        for bad in [
            (float("nan"), 0.0, 0.05),
            (0.05, float("inf"), 0.05),
            (0.05, 0.05, float("-inf")),
            (0.05, False, 0.05),
            (0.05, 0.05),  # wrong length
        ]:
            with pytest.raises(ValueError):
                cal.table_to_robot(bad)
            with pytest.raises(ValueError):
                cal.robot_to_table(bad)


# ==============================================================================
# 2. ALL 5 ARM PRESETS x ALL 6 PORTABLE SET TASKS (RUST GRAFT-CORE + HAND HAL)
# ==============================================================================
class TestArmPresetsAndSetTasks:
    def test_expected_6_tasks_and_5_arm_presets_registered(self) -> None:
        assert tuple(SET_TASKS.keys()) == ("bottle", "envelope", "padlock", "backpack", "container", "ziplock")
        assert set(ARM_SETUPS.keys()) == {
            "so_arm101_home",
            "yam_bimanual",
            "ur5e_table",
            "fairino_fr5_table",
            "xarm6_table",
        }

    @pytest.mark.parametrize(
        "preset_id",
        ["so_arm101_home", "yam_bimanual", "ur5e_table", "fairino_fr5_table", "xarm6_table"],
    )
    def test_all_6_tasks_pass_rust_swept_path_and_hand_hal_for_preset(self, preset_id: str) -> None:
        results = validate_all_tasks_for_arm(preset_id)
        assert len(results) == 6
        for tid in SET_TASK_ORDER:
            v = results[tid]
            assert v.envelope_doc_valid, f"{preset_id}/{tid}: {v.envelope_doc_detail}"
            assert v.swept_path_allowed, f"{preset_id}/{tid}: violator={v.swept_path_violator}"
            assert v.swept_path_min_margin_m > 0.0
            assert v.swept_path_samples_checked >= len(SET_TASKS[tid].waypoints_table_m)
            if rust_kernel_active():
                assert v.swept_path_engine.startswith("rust:graft_core:")
            assert v.hand_hal_verdict.allowed, f"{preset_id}/{tid}: {v.hand_hal_verdict.reasons}"
            assert v.hand_hal_verdict.decision == "ALLOW"
            assert v.speed_cap_ok and v.force_cap_ok
            assert v.preflight_safety_passed
            assert v.validation_sha256.startswith("sha256:")

    def test_single_arm_vs_bimanual_radical_honesty(self) -> None:
        fixture_tasks = {"bottle", "envelope", "padlock", "container"}
        bimanual_tasks = {"backpack", "ziplock"}

        for tid in fixture_tasks:
            assert SET_TASKS[tid].single_arm_feasibility == "fixture_assisted"
        for tid in bimanual_tasks:
            assert SET_TASKS[tid].single_arm_feasibility == "bimanual_required"

        # Single-arm Bob honestly flags backpack & ziplock as unsupported for live single-arm execution
        bob_res = validate_all_tasks_for_arm("so_arm101_home")
        for tid in fixture_tasks:
            assert bob_res[tid].supported_for_live_execution is True
            assert bob_res[tid].honesty_verdict == "SINGLE_ARM_FIXTURE_ASSISTED"
        for tid in bimanual_tasks:
            assert bob_res[tid].supported_for_live_execution is False
            assert bob_res[tid].honesty_verdict == "BIMANUAL_REQUIRED_UNSUPPORTED_SINGLE_ARM"

        # Bimanual YAM supports all 6/6 natively
        yam_res = validate_all_tasks_for_arm("yam_bimanual")
        for tid in SET_TASK_ORDER:
            assert yam_res[tid].supported_for_live_execution is True
            assert yam_res[tid].honesty_verdict == "NATIVE_BIMANUAL"

    def test_table_surface_keepout_and_exclusion_violations_detected_fail_closed(self) -> None:
        """Lowering desk below z=0.0 or raising into cnc_spindle_head must DENY in Rust graft-core."""
        bad_cal = DatumCalibration(
            origin=(0.12, 0.10, -0.05),
            x_axis_work=(0.12, -0.10, -0.05),
            drop_zone=(0.24, 0.10, -0.05),
        )
        v = validate_set_task_for_arm("envelope", "so_arm101_home", calibration=bad_cal)
        assert v.swept_path_allowed is False
        assert v.preflight_safety_passed is False
        assert v.swept_path_violator in ("WORKSPACE_BOUNDARY", "workspace_keep_in", "table_surface_keepout")

        # Elevating Fairino FR5 table directly into cnc_spindle_head keep-out (x in [0.32,0.85], z >= 0.55)
        spindle_cal = DatumCalibration(
            origin=(0.35, -0.08, 0.58),
            x_axis_work=(0.55, -0.08, 0.58),
            drop_zone=(0.35, 0.04, 0.58),
        )
        v_ex = validate_set_task_for_arm("bottle", "fairino_fr5_table", calibration=spindle_cal)
        assert v_ex.swept_path_allowed is False
        assert v_ex.preflight_safety_passed is False
        assert v_ex.swept_path_violator is not None and "cnc_spindle_head" in v_ex.swept_path_violator


# ==============================================================================
# 3. PORTABLE SETUP BUNDLE EXPORT / IMPORT & RFC 8785 SHA-256 INTEGRITY
# ==============================================================================
class TestPortableSetBundle:
    def test_export_load_roundtrip_and_sha256_integrity(self, tmp_path: Path) -> None:
        rmd = tmp_path / "ROBOT.md"
        rmd.write_text("schema_version: '1.1'\n", encoding="utf-8")
        bundle_file = tmp_path / "bob_set_bundle.json"

        custom_cal = DatumCalibration(
            origin=(0.13, 0.09, 0.012),
            x_axis_work=(0.13, -0.11, 0.012),
            drop_zone=(0.25, 0.09, 0.012),
            frame_name="custom_desk_mat",
        )
        exported = export_set_bundle(
            "so_arm101_home",
            calibration=custom_cal,
            out_path=bundle_file,
            robot_md_path=rmd,
        )
        assert bundle_file.exists()
        assert exported["bundle_sha256"].startswith("sha256:")
        assert exported["robot_md_ref"]["schema_version"] == "1.1"
        assert exported["robot_md_ref"]["sha256"].startswith("sha256:")
        assert "ISO 13850" in exported["safety_boundary_statement"]

        loaded = load_set_bundle(bundle_file, verify_hash=True)
        assert loaded.arm_setup.preset_id == "so_arm101_home"
        assert loaded.calibration.origin == pytest.approx(custom_cal.origin, abs=1e-6)
        assert loaded.arm_setup.end_effector.family == "parallel_2f"

        # Loaded bundle immediately validates all 6 tasks cleanly
        res = validate_all_tasks_for_arm(loaded.arm_setup, calibration=loaded.calibration)
        assert all(v.preflight_safety_passed for v in res.values())

    def test_tampered_bundle_fails_closed(self, tmp_path: Path) -> None:
        bundle_file = tmp_path / "tampered.json"
        exported = export_set_bundle("ur5e_table", out_path=bundle_file)

        # Tamper a datum coordinate without recomputing bundle_sha256
        exported["datum_calibration"]["origin"][0] += 0.05
        bundle_file.write_text(json.dumps(exported, indent=2), encoding="utf-8")
        with pytest.raises(ValueError, match="BUNDLE_INTEGRITY_ERROR"):
            load_set_bundle(bundle_file, verify_hash=True)

        # Missing bundle_sha256 also fails closed
        del exported["bundle_sha256"]
        bundle_file.write_text(json.dumps(exported, indent=2), encoding="utf-8")
        with pytest.raises(ValueError, match="BUNDLE_INTEGRITY_ERROR"):
            load_set_bundle(bundle_file, verify_hash=True)


# ==============================================================================
# 4. BOB SAFE LIVE RUNNER CLI (DRY-RUN PASS + LIVE-L1 FAIL-CLOSED INTERLOCKS)
# ==============================================================================
class TestBobSetLiveRunnerCLI:
    def test_dry_run_all_passes_and_writes_signed_rehearsal_receipt(self, tmp_path: Path) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(BOB_RUNNER),
                "--task",
                "all",
                "--mode",
                "dry-run",
                "--skip-probe",
                "--out-dir",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "L0_OBSERVE" in proc.stdout
        assert "ISO 13850" in proc.stdout
        assert "NOT a physical benchmark score" in proc.stdout

        latest = tmp_path / "latest_rehearsal_receipt.json"
        assert latest.exists()
        receipt = json.loads(latest.read_text(encoding="utf-8"))
        assert receipt["role"] == "rehearsal"
        assert receipt["is_physical_score"] is False
        assert receipt["motion_allowed"] is False
        assert receipt["trust_tier"] == "L0_OBSERVE"
        assert receipt["all_preflight_safety_passed"] is True
        assert receipt["safety_boundary_statement"] == SAFETY_BOUNDARY_STATEMENT
        assert len(receipt["validations"]) == 6
        assert set(receipt["single_arm_summary"]["fixture_assisted_tasks"]) == {
            "bottle",
            "envelope",
            "padlock",
            "container",
        }
        assert set(receipt["single_arm_summary"]["bimanual_required_tasks"]) == {
            "backpack",
            "ziplock",
        }

        # Independently verify RFC 8785 canonical SHA-256 of receipt
        declared = receipt["receipt_sha256"]
        payload = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
        recomputed = sha256_canonical(payload)
        recomputed_fmt = recomputed if recomputed.startswith("sha256:") else f"sha256:{recomputed}"
        assert declared == recomputed_fmt

    def test_live_l1_refuses_without_confirm_hardware_estop(self, tmp_path: Path) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(BOB_RUNNER),
                "--task",
                "bottle",
                "--mode",
                "live-l1",
                "--skip-probe",
                "--out-dir",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "ISO 13850" in proc.stderr
        assert "--confirm-hardware-estop" in proc.stderr
        assert not (tmp_path / "latest_rehearsal_receipt.json").exists()

    def test_live_l1_refuses_bimanual_required_task_on_single_arm_bob(self, tmp_path: Path) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(BOB_RUNNER),
                "--task",
                "backpack",
                "--mode",
                "live-l1",
                "--confirm-hardware-estop",
                "--skip-probe",
                "--out-dir",
                str(tmp_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "bimanual_required" in proc.stderr
        assert "--allow-partial-single-arm" in proc.stderr

    def test_live_l1_requires_interactive_per_step_approval(self, tmp_path: Path) -> None:
        # Operator declines first step -> fail-closed non-zero exit
        proc_deny = subprocess.run(
            [
                sys.executable,
                str(BOB_RUNNER),
                "--task",
                "bottle",
                "--mode",
                "live-l1",
                "--confirm-hardware-estop",
                "--skip-probe",
                "--out-dir",
                str(tmp_path),
            ],
            input="n\n",
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_deny.returncode != 0
        assert "OPERATOR_DECLINED" in proc_deny.stderr

        # Operator approves all steps interactively -> succeeds and logs supervised L1 receipt
        n_steps = len(SET_TASKS["bottle"].waypoints_table_m)
        proc_ok = subprocess.run(
            [
                sys.executable,
                str(BOB_RUNNER),
                "--task",
                "bottle",
                "--mode",
                "live-l1",
                "--confirm-hardware-estop",
                "--skip-probe",
                "--out-dir",
                str(tmp_path),
            ],
            input="y\n" * n_steps,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_ok.returncode == 0, proc_ok.stderr
        receipt = json.loads((tmp_path / "latest_rehearsal_receipt.json").read_text(encoding="utf-8"))
        assert receipt["mode"] == "live-l1"
        assert receipt["trust_tier"] == "L1_ATOMIC"
        assert receipt["hardware_estop_confirmed"] is True
        assert len(receipt["supervised_l1_steps"]) == n_steps
        assert all(s["human_approved"] is True for s in receipt["supervised_l1_steps"])
