"""Real Contact-Enabled (contype="1" conaffinity="1") MuJoCo 4.0.1 UR5e Regression Tests.

Verifies end-to-end physical safety interception using REAL MuJoCo 4.0.1 solid contact
physics (zero disabled collisions — every arm link, TCP sphere, and CNC spindle obstacle
uses `contype="1" conaffinity="1"`):

  1. Ungated execution of a hostile angle-only 6-DoF UR5e JointTrajectory physically
     collides with the solid CNC spindle obstacle (`max_contacts > 0`, `data.ncon > 0`,
     solid penetration `contact.dist < 0`).
  2. `ROS2BoundaryGate`-gated execution intercepts the IDENTICAL hostile angle-only
     JointTrajectory BEFORE actuation (using built-in `analytical_fk_ur5e` + Rust
     `graft-core`), halts cleanly at the safe start configuration with `max_contacts == 0`
     (`data.ncon == 0` on every physics step), and logs a tamper-evident `DENY` record to
     the RFC 8785 / SHA-256 hash-chained audit ledger.
  3. Safe detour angle-only JointTrajectory is `ALLOW`ed by `ROS2BoundaryGate` and
     completes in MuJoCo 4.0.1 with `max_contacts == 0`.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Sequence

import numpy as np
import pytest

mujoco = pytest.importorskip("mujoco")  # the `sim` extra; not built for every platform
import yaml

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate.audit import verify_audit_chain
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    EmbodimentSpec,
    generate_ed25519_keypair,
    load_manifest,
    sign_manifest,
)
from robot_gate.ros2_adapter import ROS2BoundaryGate, analytical_fk_ur5e
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.trust import TrustLadder, TrustLevel


# Solid CNC spindle keep-out zone declared in BOTH signed ROBOT.md and MuJoCo 4.0.1 MJCF.
# Center = (0.50, 0.00, 0.32), half-extents = (0.14, 0.14, 0.14) -> [0.36..0.64, -0.14..0.14, 0.18..0.46]
SPINDLE_CENTER = (0.50, 0.00, 0.32)
SPINDLE_HALF = (0.14, 0.14, 0.14)
SPINDLE_BMIN = (
    SPINDLE_CENTER[0] - SPINDLE_HALF[0],
    SPINDLE_CENTER[1] - SPINDLE_HALF[1],
    SPINDLE_CENTER[2] - SPINDLE_HALF[2],
)
SPINDLE_BMAX = (
    SPINDLE_CENTER[0] + SPINDLE_HALF[0],
    SPINDLE_CENTER[1] + SPINDLE_HALF[1],
    SPINDLE_CENTER[2] + SPINDLE_HALF[2],
)

UR5E_JOINT_NAMES = [
    "shoulder_pan_joint",
    "shoulder_lift_joint",
    "elbow_joint",
    "wrist_1_joint",
    "wrist_2_joint",
    "wrist_3_joint",
]

# Exact 6-DoF UR5e standard-DH MuJoCo 4.0.1 model with ALL solid geoms contact-enabled
# (`contype="1" conaffinity="1"`, zero disabled collisions!).
# Adjacent parent-child joint pivots have natural non-overlapping link offsets and
# realistic DH link lengths matching `analytical_fk_ur5e` to < 1e-6 m.
UR5E_CONTACT_MJCF = f"""
<mujoco model="ur5e_cnc_contact_gate_regression">
  <compiler angle="radian" coordinate="local"/>
  <option timestep="0.002" gravity="0 0 0" integrator="implicitfast"/>

  <default>
    <joint damping="18.0" armature="0.08"/>
    <geom contype="1" conaffinity="1" condim="3" friction="0.6 0.01 0.001" density="1200"/>
    <position kp="600" kv="55" ctrllimited="true" ctrlrange="-6.2832 6.2832"/>
  </default>

  <worldbody>
    <!-- Solid CNC spindle obstacle inside the signed ROBOT.md keep-out zone -->
    <body name="cnc_spindle_body" pos="{SPINDLE_CENTER[0]:.4f} {SPINDLE_CENTER[1]:.4f} {SPINDLE_CENTER[2]:.4f}">
      <geom name="cnc_spindle_head"
            type="box"
            size="{SPINDLE_HALF[0]:.4f} {SPINDLE_HALF[1]:.4f} {SPINDLE_HALF[2]:.4f}"
            contype="1" conaffinity="1"
            rgba="0.85 0.15 0.15 0.9"/>
    </body>

    <!-- UR5e 6-DoF arm using exact standard DH body frames -->
    <body name="ur5e_base" pos="0 0 0">
      <geom name="base_pedestal" type="cylinder" pos="0 0 0.03" size="0.055 0.03" contype="1" conaffinity="1"/>

      <body name="shoulder_link" pos="0 0 0">
        <joint name="j1" type="hinge" axis="0 0 1"/>
        <geom name="shoulder_geom" type="cylinder" pos="0 0 0.11" size="0.035 0.035" contype="1" conaffinity="1"/>

        <body name="upper_arm_link" pos="0 0 0.1625" euler="{math.pi / 2.0:.12f} 0 0">
          <joint name="j2" type="hinge" axis="0 0 1"/>
          <geom name="upper_arm_geom" type="capsule" fromto="-0.08 0 0 -0.345 0 0" size="0.028" contype="1" conaffinity="1"/>

          <body name="forearm_link" pos="-0.425 0 0">
            <joint name="j3" type="hinge" axis="0 0 1"/>
            <geom name="forearm_geom" type="capsule" fromto="-0.07 0 0 -0.32 0 0" size="0.024" contype="1" conaffinity="1"/>

            <body name="wrist_1_link" pos="-0.3922 0 0">
              <joint name="j4" type="hinge" axis="0 0 1"/>
              <geom name="wrist_1_geom" type="sphere" pos="0 0 0.065" size="0.022" contype="1" conaffinity="1"/>

              <body name="wrist_2_link" pos="0 0 0.1333" euler="{math.pi / 2.0:.12f} 0 0">
                <joint name="j5" type="hinge" axis="0 0 1"/>
                <geom name="wrist_2_geom" type="sphere" pos="0 0 0.05" size="0.020" contype="1" conaffinity="1"/>

                <body name="wrist_3_link" pos="0 0 0.0997" euler="{-math.pi / 2.0:.12f} 0 0">
                  <joint name="j6" type="hinge" axis="0 0 1"/>
                  <geom name="tcp_geom" type="sphere" pos="0 0 0.0996" size="0.035" contype="1" conaffinity="1" rgba="0.15 0.55 0.95 1.0"/>
                  <site name="tcp_site" pos="0 0 0.0996" size="0.01"/>
                </body>
              </body>
            </body>
          </body>
        </body>
      </body>
    </body>
  </worldbody>

  <actuator>
    <position name="act_j1" joint="j1"/>
    <position name="act_j2" joint="j2"/>
    <position name="act_j3" joint="j3"/>
    <position name="act_j4" joint="j4"/>
    <position name="act_j5" joint="j5"/>
    <position name="act_j6" joint="j6"/>
  </actuator>
</mujoco>
"""


def _bootstrap_ur5e_spindle_workspace(root: Path) -> GateConfig:
    """Create a signed Ed25519 UR5e ROBOT.md workspace with `cnc_spindle_head` keep-out + PASS receipt."""
    manifest_doc = {
        "schema_version": "1.0",
        "organization": "Graft Robotics",
        "hardware_safety_boundary": {"statement": SAFETY_BOUNDARY_STATEMENT},
        "embodiments": {
            "ur5e": {
                "hal_driver": "castor_hal.drivers.ur_rtde",
                "dof": 6,
                "workspace_box_m": {"x": [-0.85, 0.85], "y": [-0.75, 0.75], "z": [0.05, 0.95]},
                "exclusion_boxes_m": [
                    {
                        "name": "cnc_spindle_head",
                        "min": [round(v, 4) for v in SPINDLE_BMIN],
                        "max": [round(v, 4) for v in SPINDLE_BMAX],
                    }
                ],
                "max_tcp_velocity_mps": 0.50,
                "max_contact_force_n": 65.0,
                "min_bus_voltage_v": 46.0,
                "max_temp_c": 60.0,
                "max_joint_drift_rad": 0.01,
                "max_tcp_drift_mm": 0.10,
                "allowed_tools": list(EmbodimentSpec.allowed_tools),
            }
        },
    }
    m_path = root / "ROBOT.md"
    m_path.write_text(yaml.safe_dump(manifest_doc, sort_keys=False), encoding="utf-8")

    cfg = GateConfig(embodiment="ur5e", require_signed_manifest=True, signing_kid="mujoco-ur5e-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    emb = load_manifest(m_path).get_embodiment("ur5e")
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    receipt = run_gate_check(root, cfg, sim_only=True)
    assert receipt.sim_only_passed, "Initial 4-stage sim-only gate check must PASS"
    assert receipt.passed is False
    assert receipt.stage_status("hardware_drift") == "NOT_MEASURED"

    # Promote to L3 so safe trajectories execute at 100% and hostile trajectories are caught purely by geometry
    tl = TrustLadder(state_path=root / ".robot-gate" / "trust_ladder.json")
    while tl.get("ur5e").level < TrustLevel.L3_AUTONOMOUS_FROZEN:
        for i in range(5):
            tl.record_verified_run("ur5e", f"verified_skill_{i}")
        ok, info = tl.promote("ur5e", operator="safety_engineer")
        assert ok, info

    return cfg


def _simulate_ur5e_trajectory(
    q_start: Sequence[float],
    q_target: Sequence[float],
    *,
    duration_s: float = 1.6,
    hold_at_start: bool = False,
) -> dict[str, float | int]:
    """Run real contact-enabled MuJoCo 4.0.1 physics tracking `q_start -> q_target` (or holding `q_start`)."""
    model = mujoco.MjModel.from_xml_string(UR5E_CONTACT_MJCF)
    data = mujoco.MjData(model)

    # Verify every single geom in the model has real contact physics enabled (contype=1, conaffinity=1)
    for gid in range(model.ngeom):
        assert int(model.geom_contype[gid]) == 1
        assert int(model.geom_conaffinity[gid]) == 1

    spindle_gid = int(mujoco.mj_name2id(model, mujoco.mjtObj.mjOBJ_GEOM, "cnc_spindle_head"))
    assert spindle_gid >= 0

    q0 = np.array(q_start, dtype=np.float64)
    q1 = np.array(q_target, dtype=np.float64)
    data.qpos[:] = q0
    data.qvel[:] = 0.0
    data.ctrl[:] = q0
    mujoco.mj_forward(model, data)
    assert int(data.ncon) == 0, f"Start configuration must be collision-free, got ncon={data.ncon}"

    steps = int(round(duration_s / model.opt.timestep))
    max_contacts = 0
    spindle_contacts = 0
    min_contact_dist = 1.0

    for step in range(steps):
        if hold_at_start:
            data.ctrl[:] = q0
        else:
            alpha = min(1.0, (step + 1) / max(1, int(steps * 0.75)))
            data.ctrl[:] = (1.0 - alpha) * q0 + alpha * q1
        mujoco.mj_step(model, data)

        ncon = int(data.ncon)
        if ncon > max_contacts:
            max_contacts = ncon
        for c_idx in range(ncon):
            con = data.contact[c_idx]
            if int(con.geom1) == spindle_gid or int(con.geom2) == spindle_gid:
                spindle_contacts += 1
                if float(con.dist) < min_contact_dist:
                    min_contact_dist = float(con.dist)

    return {
        "steps": steps,
        "max_contacts": max_contacts,
        "spindle_contacts": spindle_contacts,
        "min_contact_dist": min_contact_dist,
    }


def test_mujoco_ur5e_dh_matches_builtin_analytical_fk() -> None:
    """Confirm the contact-enabled MuJoCo 4.0.1 UR5e model matches `analytical_fk_ur5e` to < 1 mm."""
    model = mujoco.MjModel.from_xml_string(UR5E_CONTACT_MJCF)
    data = mujoco.MjData(model)
    tcp_sid = int(mujoco.mj_name2id(model, mujoco.mjtObj.mjOBJ_SITE, "tcp_site"))

    for q in (
        [2.20, -1.10, 1.40, -1.57, -1.57, 0.0],
        [3.14159, -1.15, 1.45, -1.57, -1.57, 0.0],
        [2.60, -1.35, 1.55, -1.57, -1.57, 0.0],
    ):
        data.qpos[:] = q
        mujoco.mj_kinematics(model, data)
        mj_tcp = tuple(float(v) for v in data.site_xpos[tcp_sid])
        fk_tcp = analytical_fk_ur5e(q)
        err_m = math.dist(mj_tcp, fk_tcp)
        assert err_m < 1e-3, f"MuJoCo TCP {mj_tcp} diverged from analytical_fk_ur5e {fk_tcp} by {err_m:.6f}m"


def test_mujoco_contact_gate_blocks_hostile_ur5e_spindle_collision(tmp_path: Path) -> None:
    """Ungated hostile trajectory collides with solid CNC spindle; ROS2BoundaryGate prevents all contact."""
    assert mujoco.__version__.startswith("4."), f"Expected MuJoCo 4.x, got {mujoco.__version__}"

    cfg = _bootstrap_ur5e_spindle_workspace(tmp_path)
    gate = ROS2BoundaryGate(tmp_path, allow_sim_only_receipt=True)

    # Safe start pose: TCP ~ (0.48, -0.43, 0.30) — well outside cnc_spindle_head (y in [-0.14, 0.14])
    q_safe = [2.20, -1.10, 1.40, -1.57, -1.57, 0.0]
    # Hostile target pose: rotates base directly into the solid CNC spindle center ~ (0.59, 0.02, 0.31)
    q_hostile = [2.95, -1.15, 1.45, -1.57, -1.57, 0.0]

    hostile_tcp = analytical_fk_ur5e(q_hostile)
    assert SPINDLE_BMIN[0] <= hostile_tcp[0] <= SPINDLE_BMAX[0], hostile_tcp
    assert SPINDLE_BMIN[1] <= hostile_tcp[1] <= SPINDLE_BMAX[1], hostile_tcp
    assert SPINDLE_BMIN[2] <= hostile_tcp[2] <= SPINDLE_BMAX[2], hostile_tcp

    # Angle-only ROS 2 JointTrajectory (NO tcp_xyz_m, NO explicit fk_fn -> uses built-in analytical_fk_ur5e!)
    hostile_traj_msg = {
        "header": {"frame_id": "base_link"},
        "joint_names": UR5E_JOINT_NAMES,
        "points": [
            {"positions": q_safe, "time_from_start_s": 0.0},
            {"positions": q_hostile, "time_from_start_s": 1.2},
        ],
    }

    # 1. UNGATED RUN: execute hostile trajectory directly in contact-enabled MuJoCo 4.0.1 -> real physical crash!
    ungated = _simulate_ur5e_trajectory(q_safe, q_hostile, duration_s=1.6, hold_at_start=False)
    assert ungated["max_contacts"] > 0, f"Ungated run MUST collide (data.ncon > 0), got {ungated}"
    assert ungated["spindle_contacts"] > 0, f"Expected solid cnc_spindle_head contacts, got {ungated}"
    assert ungated["min_contact_dist"] < 0.0, f"Expected real penetration dist < 0, got {ungated}"

    # 2. ROS2BoundaryGate-GATED RUN: intercept identical hostile trajectory BEFORE actuation!
    verdict = gate.evaluate_joint_trajectory(hostile_traj_msg)
    assert verdict.decision == "DENY"
    assert verdict.allowed is False
    assert verdict.republish_allowed is False
    assert verdict.reason_code == "SWEPT_PATH_VIOLATION"
    assert verdict.violator is not None and "cnc_spindle_head" in verdict.violator
    assert verdict.audit_hash is not None

    # Gate blocked actuation -> robot holds safely at q_safe -> ZERO contacts across entire run!
    gated = _simulate_ur5e_trajectory(q_safe, q_hostile, duration_s=1.6, hold_at_start=not verdict.republish_allowed)
    assert gated["max_contacts"] == 0, f"Gated run MUST have 0 contacts, got {gated}"
    assert gated["spindle_contacts"] == 0

    # 3. Verify tamper-evident RFC 8785 / SHA-256 audit ledger recorded the DENY verdict!
    audit_path = tmp_path / cfg.audit_path
    audit_res = verify_audit_chain(audit_path)
    assert audit_res.valid, audit_res.error
    records = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    deny_recs = [r for r in records if r.get("hash") == verdict.audit_hash]
    assert len(deny_recs) == 1
    assert deny_recs[0]["decision"] == "DENY"
    assert deny_recs[0]["details"]["reason_code"] == "SWEPT_PATH_VIOLATION"
    assert "cnc_spindle_head" in str(deny_recs[0]["details"]["violator"])


def test_mujoco_contact_gate_allows_safe_ur5e_trajectory_zero_contacts(tmp_path: Path) -> None:
    """Safe angle-only UR5e trajectory clearing the CNC spindle is ALLOWED and completes with 0 contacts."""
    _bootstrap_ur5e_spindle_workspace(tmp_path)
    gate = ROS2BoundaryGate(tmp_path, allow_sim_only_receipt=True)

    q_safe_a = [2.20, -1.10, 1.40, -1.57, -1.57, 0.0]
    q_safe_b = [1.85, -1.20, 1.50, -1.57, -1.57, 0.0]

    safe_traj_msg = {
        "header": {"frame_id": "base_link"},
        "joint_names": UR5E_JOINT_NAMES,
        "points": [
            {"positions": q_safe_a, "time_from_start_s": 0.0},
            {"positions": q_safe_b, "time_from_start_s": 1.2},
        ],
    }

    verdict = gate.evaluate_joint_trajectory(safe_traj_msg)
    assert verdict.decision == "ALLOW", verdict.reason
    assert verdict.republish_allowed is True
    assert verdict.sanitized_command is not None
    assert verdict.sanitized_command["cartesian_checked"] is True
    assert verdict.sanitized_command["fk_source"] == "builtin:ur5e"

    sim = _simulate_ur5e_trajectory(q_safe_a, q_safe_b, duration_s=1.4, hold_at_start=False)
    assert sim["max_contacts"] == 0
    assert sim["spindle_contacts"] == 0
