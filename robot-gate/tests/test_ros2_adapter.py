from __future__ import annotations

import ast
import base64
import hashlib
import json
import math
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate.audit import verify_audit_chain
from robot_gate.gate import GateConfig, GateReceipt, _canonical_receipt_bytes, run_gate_check
from robot_gate.manifest import (
    Box3D,
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.ros2_adapter import (
    DEFAULT_IN_POSE_TOPIC,
    DEFAULT_IN_TRAJECTORY_TOPIC,
    DEFAULT_IN_TWIST_TOPIC,
    DEFAULT_OUT_POSE_TOPIC,
    DEFAULT_OUT_TRAJECTORY_TOPIC,
    DEFAULT_OUT_TWIST_TOPIC,
    DEFAULT_VERDICT_TOPIC,
    ROS2BoundaryGate,
    ROS2GateNode,
    analytical_fk_fairino_fr5,
    analytical_fk_so_arm101,
    analytical_fk_ur5e,
    generate_ros2_launch_bundle,
    load_ros2_gate_config_from_params,
    rclpy_available,
    resolve_default_fk,
)
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider, TelemetryProvider
from robot_gate.trust import TrustLadder, TrustLevel


class _MockLiveTelemetryProvider(TelemetryProvider):
    def __init__(self, snap: HardwareSnapshot) -> None:
        self._snap = snap

    def read_snapshot(self, embodiment) -> HardwareSnapshot:
        return replace(self._snap, source="mock_live_bus")


# --------------------------------------------------------------------------- Helpers & Fake ROS 2 Messages
def _bootstrap_workspace(
    root: Path,
    *,
    preset: str = "fairino-fr5",
    run_check: bool = True,
    sim_only: bool = False,
    trust_level: TrustLevel = TrustLevel.L0_OBSERVE,
) -> tuple[GateConfig, GateReceipt | None]:
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest(preset), encoding="utf-8")
    emb_name = preset.replace("-", "_")
    cfg = GateConfig(embodiment=emb_name, require_signed_manifest=True, signing_kid="ros2-test-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    snap = StaticBaselineProvider().read_snapshot(emb)
    snap.save(root / cfg.hardware_profile_path)

    if run_check:
        if sim_only:
            receipt = run_gate_check(root, cfg, sim_only=True)
            assert receipt.sim_only_passed
            assert receipt.passed is False
        else:
            receipt = run_gate_check(root, cfg, telemetry_provider=_MockLiveTelemetryProvider(snap), sim_only=False)
            assert receipt.passed
    else:
        receipt = None

    if trust_level > TrustLevel.L0_OBSERVE:
        _promote_workspace_trust(root, emb_name, trust_level)

    return cfg, receipt


def _promote_workspace_trust(root: Path, robot_id: str, target_level: TrustLevel) -> None:
    tl = TrustLadder(state_path=root / ".robot-gate" / "trust_ladder.json")
    while tl.get(robot_id).level < target_level:
        for i in range(5):
            tl.record_verified_run(robot_id, f"verified_skill_{i}")
        ok, info = tl.promote(robot_id, operator="safety_engineer")
        assert ok, info


@dataclass
class _FakeVec3:
    x: float = 0.0
    y: float = 0.0
    z: float = 0.0


@dataclass
class _FakeQuat:
    x: float = 0.0
    y: float = 0.0
    z: float = 0.0
    w: float = 1.0


@dataclass
class _FakeHeader:
    frame_id: str = "base_link"


@dataclass
class _FakePose:
    position: _FakeVec3 = field(default_factory=_FakeVec3)
    orientation: _FakeQuat = field(default_factory=_FakeQuat)


@dataclass
class _FakePoseStamped:
    header: _FakeHeader = field(default_factory=_FakeHeader)
    pose: _FakePose = field(default_factory=_FakePose)


@dataclass
class _FakeTwist:
    linear: _FakeVec3 = field(default_factory=_FakeVec3)
    angular: _FakeVec3 = field(default_factory=_FakeVec3)


@dataclass
class _FakeDuration:
    sec: int = 0
    nanosec: int = 0


@dataclass
class _FakeTrajPoint:
    positions: list[float] = field(default_factory=list)
    velocities: list[float] = field(default_factory=list)
    accelerations: list[float] = field(default_factory=list)
    effort: list[float] = field(default_factory=list)
    time_from_start: _FakeDuration = field(default_factory=_FakeDuration)


@dataclass
class _FakeJointTrajectory:
    header: _FakeHeader = field(default_factory=_FakeHeader)
    joint_names: list[str] = field(default_factory=list)
    points: list[_FakeTrajPoint] = field(default_factory=list)


@dataclass
class _FakeString:
    data: str = ""


class _FakePublisher:
    def __init__(self, topic: str) -> None:
        self.topic = topic
        self.published: list[Any] = []

    def publish(self, msg: Any) -> None:
        self.published.append(msg)


class _FakeROS2Node:
    """In-memory test double for `rclpy.node.Node`."""

    def __init__(self) -> None:
        self.publishers: dict[str, _FakePublisher] = {}
        self.subscriptions: dict[str, Any] = {}

    def create_publisher(self, msg_type: Any, topic: str, qos_depth: int) -> _FakePublisher:
        pub = _FakePublisher(topic)
        self.publishers[topic] = pub
        return pub

    def create_subscription(self, msg_type: Any, topic: str, callback: Any, qos_depth: int) -> Any:
        self.subscriptions[topic] = callback
        return callback


# --------------------------------------------------------------------------- 1. Nominal PoseStamped ALLOW & Trust Scaling
def test_nominal_pose_stamped_allow_and_trust_scaling(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L1_ATOMIC_ASSIST)
    gate = ROS2BoundaryGate(tmp_path, expected_frame_id="base_link")

    # Dict PoseStamped at L1 (30% speed scale)
    pose_dict = {
        "header": {"frame_id": "base_link"},
        "pose": {
            "position": {"x": 0.10, "y": 0.0, "z": 0.35},
            "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
        },
    }
    v_l1 = gate.evaluate_pose_stamped(pose_dict, velocity_mps=0.40, force_n=10.0)
    assert v_l1.decision == "ALLOW"
    assert v_l1.allowed is True
    assert v_l1.republish_allowed is True
    assert v_l1.reason_code == "OK"
    assert v_l1.min_margin_m is not None and v_l1.min_margin_m > 0.0
    assert v_l1.trust_level == "L1_ATOMIC_ASSIST"
    assert v_l1.speed_scale == pytest.approx(0.30)
    assert v_l1.clamped is True
    assert v_l1.sanitized_command is not None
    assert v_l1.sanitized_command["velocity_mps"] == pytest.approx(0.15)
    assert v_l1.safety_boundary == SAFETY_BOUNDARY_STATEMENT
    assert v_l1.audit_hash is not None

    # Promote to L2 (60%) and test ROS-like object
    _promote_workspace_trust(tmp_path, "fairino_fr5", TrustLevel.L2_SUPERVISED_CHAIN)
    pose_obj = _FakePoseStamped(
        header=_FakeHeader(frame_id="base_link"),
        pose=_FakePose(position=_FakeVec3(0.05, 0.10, 0.40)),
    )
    v_l2 = gate.evaluate_pose_stamped(pose_obj, velocity_mps=0.40)
    assert v_l2.decision == "ALLOW"
    assert v_l2.trust_level == "L2_SUPERVISED_CHAIN"
    assert v_l2.speed_scale == pytest.approx(0.60)
    assert v_l2.clamped is True
    assert v_l2.sanitized_command is not None
    assert v_l2.sanitized_command["velocity_mps"] == pytest.approx(0.30)

    # Promote to L3 (100%)
    _promote_workspace_trust(tmp_path, "fairino_fr5", TrustLevel.L3_AUTONOMOUS_FROZEN)
    v_l3 = gate.evaluate_pose_stamped(pose_obj, velocity_mps=0.40)
    assert v_l3.decision == "ALLOW"
    assert v_l3.trust_level == "L3_AUTONOMOUS_FROZEN"
    assert v_l3.speed_scale == pytest.approx(1.00)
    assert v_l3.clamped is False
    assert v_l3.sanitized_command is not None
    assert v_l3.sanitized_command["velocity_mps"] == pytest.approx(0.40)

    audit = verify_audit_chain(tmp_path / ".robot-gate" / "audit_log.jsonl")
    assert audit.valid and audit.record_count >= 4


# --------------------------------------------------------------------------- 2. Keep-Out & Out-of-Bounds DENY
def test_pose_stamped_keepout_oob_and_swept_segment_deny(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    gate = ROS2BoundaryGate(tmp_path, expected_frame_id="base_link")

    # Inside fairino-fr5 `cnc_spindle_head` keepout: [0.32..0.85, -0.25..0.25, 0.55..1.15]
    v_ko = gate.evaluate_pose_stamped({"position": [0.55, 0.0, 0.70]})
    assert v_ko.decision == "DENY"
    assert v_ko.republish_allowed is False
    assert v_ko.reason_code == "KEEPOUT_VIOLATION"
    assert v_ko.violator is not None and "cnc_spindle_head" in v_ko.violator
    assert v_ko.sanitized_command is None

    # Outside workspace bounds (x_max = 0.85)
    v_oob = gate.evaluate_pose_stamped({"position": [1.10, 0.0, 0.40]})
    assert v_oob.decision == "DENY"
    assert v_oob.republish_allowed is False
    assert v_oob.reason_code == "WORKSPACE_VIOLATION"
    assert v_oob.sanitized_command is None

    # Swept segment: BOTH start (0.50, -0.40, 0.70) and target (0.50, 0.40, 0.70) are outside keepout,
    # but the straight-line segment cuts directly through `cnc_spindle_head`!
    v_swept = gate.evaluate_pose_stamped(
        {"position": [0.50, 0.40, 0.70]},
        current_xyz_m=(0.50, -0.40, 0.70),
    )
    assert v_swept.decision == "DENY"
    assert v_swept.republish_allowed is False
    assert v_swept.reason_code == "KEEPOUT_VIOLATION"
    assert v_swept.violator is not None and "cnc_spindle_head" in v_swept.violator

    # Frame mismatch fails closed
    v_frame = gate.evaluate_pose_stamped(
        {"header": {"frame_id": "camera_optical_frame"}, "pose": {"position": {"x": 0.1, "y": 0.0, "z": 0.3}}}
    )
    assert v_frame.decision == "DENY"
    assert v_frame.reason_code == "FRAME_MISMATCH"


# --------------------------------------------------------------------------- 3. NaN / Inf / Inverted Box Fail-Closed
def test_nan_inf_and_inverted_box_fail_closed_deny(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    gate = ROS2BoundaryGate(tmp_path)

    for bad_val in (float("nan"), float("inf"), float("-inf"), True):
        v_pose = gate.evaluate_pose_stamped({"position": [bad_val, 0.0, 0.35]})
        assert v_pose.decision == "DENY"
        assert v_pose.republish_allowed is False
        assert v_pose.reason_code == "NON_FINITE_COMMAND"

        v_twist = gate.evaluate_twist({"linear": [bad_val, 0.0, 0.0], "angular": [0.0, 0.0, 0.0]})
        assert v_twist.decision == "DENY"
        assert v_twist.republish_allowed is False
        assert v_twist.reason_code == "NON_FINITE_COMMAND"

    # Degenerate zero-norm quaternion rejected
    v_quat = gate.evaluate_pose_stamped(
        {
            "pose": {
                "position": {"x": 0.1, "y": 0.0, "z": 0.35},
                "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 0.0},
            }
        }
    )
    assert v_quat.decision == "DENY"
    assert v_quat.reason_code == "NON_FINITE_COMMAND"

    # NaN in JointTrajectory & MoveItWaypoints
    v_traj = gate.evaluate_joint_trajectory(
        {"joint_names": ["j1", "j2"], "points": [{"positions": [0.0, float("nan")], "time_from_start_s": 0.5}]}
    )
    assert v_traj.decision == "DENY"
    assert v_traj.reason_code == "NON_FINITE_COMMAND"

    v_wp = gate.evaluate_moveit_waypoints([(0.1, 0.0, 0.3), (0.1, float("inf"), 0.3)])
    assert v_wp.decision == "DENY"
    assert v_wp.reason_code == "NON_FINITE_COMMAND"

    # Inverted exclusion box fails closed even for safe interior coordinates & Twist
    assert gate.embodiment is not None
    bad_ex = Box3D(name="inverted_keepout", bmin=(0.5, 0.5, 0.5), bmax=(0.1, 0.1, 0.1))
    gate.embodiment = replace(gate.embodiment, exclusions=(bad_ex,))

    v_inv_pose = gate.evaluate_pose_stamped({"position": [0.0, 0.0, 0.30]})
    assert v_inv_pose.decision == "DENY"
    assert v_inv_pose.reason_code == "INVALID_ENVELOPE_BOX"

    v_inv_twist = gate.evaluate_twist({"linear": [0.05, 0.0, 0.0], "angular": [0.0, 0.0, 0.0]})
    assert v_inv_twist.decision == "DENY"
    assert v_inv_twist.reason_code == "INVALID_ENVELOPE_BOX"

    # Audit ledger MUST remain RFC 8785 / SHA-256 valid after NaN/Inf/inverted denials!
    audit = verify_audit_chain(tmp_path / ".robot-gate" / "audit_log.jsonl")
    assert audit.valid, audit.error


# --------------------------------------------------------------------------- 4. L0_OBSERVE Shadow Mode (0 Physical Republish)
def test_l0_observe_shadow_mode_blocks_all_physical_republish(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="ur5e", trust_level=TrustLevel.L0_OBSERVE)
    gate = ROS2BoundaryGate(tmp_path)
    assert gate.current_trust_level() == TrustLevel.L0_OBSERVE

    v_pose = gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.35]})
    assert v_pose.decision == "DENY"
    assert v_pose.republish_allowed is False
    assert v_pose.sanitized_command is None
    assert v_pose.reason_code == "L0_OBSERVE_SHADOW_DENY"
    assert v_pose.shadow_would_allow is True
    assert v_pose.speed_scale == 0.0

    v_twist = gate.evaluate_twist({"linear": [0.10, 0.0, 0.0], "angular": [0.0, 0.0, 0.1]})
    assert v_twist.decision == "DENY"
    assert v_twist.republish_allowed is False
    assert v_twist.reason_code == "L0_OBSERVE_SHADOW_DENY"
    assert v_twist.shadow_would_allow is True

    v_traj = gate.evaluate_joint_trajectory(
        {
            "joint_names": ["j1", "j2"],
            "points": [
                {"positions": [0.0, 0.0], "time_from_start_s": 0.0, "tcp_xyz_m": [0.1, 0.0, 0.3]},
                {"positions": [0.2, 0.2], "time_from_start_s": 1.0, "tcp_xyz_m": [0.2, 0.0, 0.4]},
            ],
        }
    )
    assert v_traj.decision == "DENY"
    assert v_traj.republish_allowed is False
    assert v_traj.reason_code == "L0_OBSERVE_SHADOW_DENY"
    assert v_traj.shadow_would_allow is True

    v_wp = gate.evaluate_moveit_waypoints([(0.1, 0.0, 0.3), (0.2, 0.1, 0.4)])
    assert v_wp.decision == "DENY"
    assert v_wp.republish_allowed is False
    assert v_wp.reason_code == "L0_OBSERVE_SHADOW_DENY"
    assert v_wp.shadow_would_allow is True

    # Unsafe pose in L0 shadow mode reports shadow_would_allow=False
    v_bad = gate.evaluate_pose_stamped({"position": [2.5, 0.0, 0.35]})
    assert v_bad.decision == "DENY"
    assert v_bad.shadow_would_allow is False

    # ROS2GateNode at L0_OBSERVE must publish 0 messages to /graft/out/* while emitting verdicts!
    fake_node = _FakeROS2Node()
    ros_node = ROS2GateNode(
        gate,
        node=fake_node,
        msg_types={"PoseStamped": _FakePoseStamped, "JointTrajectory": _FakeJointTrajectory, "Twist": _FakeTwist, "String": _FakeString},
    )
    ros_node.on_pose_cmd(_FakePoseStamped(pose=_FakePose(position=_FakeVec3(0.1, 0.0, 0.35))))
    ros_node.on_twist_cmd(_FakeTwist(linear=_FakeVec3(0.1, 0.0, 0.0)))
    assert len(fake_node.publishers[DEFAULT_OUT_POSE_TOPIC].published) == 0
    assert len(fake_node.publishers[DEFAULT_OUT_TWIST_TOPIC].published) == 0
    assert len(fake_node.publishers[DEFAULT_VERDICT_TOPIC].published) == 2


# --------------------------------------------------------------------------- 5. Twist Velocity Limit DENY & Trust Clamping
def test_twist_velocity_limit_deny_and_trust_clamping(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L1_ATOMIC_ASSIST)
    gate = ROS2BoundaryGate(tmp_path, max_angular_velocity_radps=1.2)

    # Exceeds fairino-fr5 max_tcp_velocity_mps (0.50 m/s) -> DENY
    v_lin_over = gate.evaluate_twist({"linear": [0.45, 0.45, 0.0], "angular": [0.0, 0.0, 0.0]})
    assert v_lin_over.decision == "DENY"
    assert v_lin_over.republish_allowed is False
    assert v_lin_over.reason_code == "TWIST_LINEAR_VELOCITY_EXCEEDED"

    # Exceeds max_angular_velocity_radps (1.2 rad/s) -> DENY
    v_ang_over = gate.evaluate_twist({"linear": [0.05, 0.0, 0.0], "angular": [0.0, 0.0, 1.5]})
    assert v_ang_over.decision == "DENY"
    assert v_ang_over.republish_allowed is False
    assert v_ang_over.reason_code == "TWIST_ANGULAR_VELOCITY_EXCEEDED"

    # Within ROBOT.md ceiling (0.40 <= 0.50), exceeds L1 cap (0.15) -> ALLOW + clamped proportionally!
    v_l1_clamp = gate.evaluate_twist({"linear": [0.32, 0.24, 0.0], "angular": [0.0, 0.0, 0.90]})
    assert v_l1_clamp.decision == "ALLOW"
    assert v_l1_clamp.republish_allowed is True
    assert v_l1_clamp.clamped is True
    assert v_l1_clamp.sanitized_command is not None
    lin_out = v_l1_clamp.sanitized_command["linear"]
    ang_out = v_l1_clamp.sanitized_command["angular"]
    assert math.hypot(lin_out["x"], lin_out["y"]) == pytest.approx(0.15, abs=1e-6)
    assert lin_out["x"] / lin_out["y"] == pytest.approx(0.32 / 0.24, abs=1e-6)
    assert ang_out["z"] == pytest.approx(0.36, abs=1e-6)  # 1.2 * 0.30

    # Within L1 cap -> ALLOW unclamped
    v_l1_ok = gate.evaluate_twist({"linear": [0.10, 0.0, 0.0], "angular": [0.0, 0.0, 0.20]})
    assert v_l1_ok.decision == "ALLOW"
    assert v_l1_ok.clamped is False


# --------------------------------------------------------------------------- 6. JointTrajectory Swept Path & Velocity Checks
def test_joint_trajectory_swept_path_and_velocity_checks(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L1_ATOMIC_ASSIST)
    gate = ROS2BoundaryGate(tmp_path, max_joint_velocity_radps=2.0)

    # Nominal trajectory with safe Cartesian waypoints -> ALLOW + L1 time-scaling (1 / 0.30)
    safe_traj = {
        "header": {"frame_id": "base_link"},
        "joint_names": ["j1", "j2", "j3"],
        "points": [
            {"positions": [0.0, 0.0, 0.0], "velocities": [0.3, 0.0, 0.0], "time_from_start_s": 0.0, "tcp_xyz_m": [0.0, -0.2, 0.3]},
            {"positions": [0.3, 0.2, 0.1], "velocities": [0.3, 0.2, 0.1], "time_from_start_s": 1.0, "tcp_xyz_m": [0.1, 0.2, 0.4]},
        ],
    }
    v_ok = gate.evaluate_joint_trajectory(safe_traj)
    assert v_ok.decision == "ALLOW"
    assert v_ok.republish_allowed is True
    assert v_ok.clamped is True
    assert v_ok.min_margin_m is not None and v_ok.min_margin_m > 0.0
    assert v_ok.sanitized_command is not None
    pts = v_ok.sanitized_command["points"]
    assert pts[1]["time_from_start_s"] == pytest.approx(1.0 / 0.30, rel=1e-4)
    assert pts[1]["velocities"][0] == pytest.approx(0.09, rel=1e-4)

    # Swept-path violation through `cnc_spindle_head` keepout ([0.32..0.85, -0.25..0.25, 0.55..1.15])
    bad_swept_traj = {
        "joint_names": ["j1", "j2"],
        "points": [
            {"positions": [0.0, 0.0], "time_from_start_s": 0.0, "tcp_xyz_m": [0.50, -0.40, 0.75]},
            {"positions": [0.4, 0.1], "time_from_start_s": 1.0, "tcp_xyz_m": [0.50, 0.40, 0.75]},
        ],
    }
    v_swept = gate.evaluate_joint_trajectory(bad_swept_traj)
    assert v_swept.decision == "DENY"
    assert v_swept.republish_allowed is False
    assert v_swept.reason_code == "SWEPT_PATH_VIOLATION"
    assert v_swept.violator is not None and "cnc_spindle_head" in v_swept.violator

    # Also verify fk_fn path catches swept-path violation
    v_fk = gate.evaluate_joint_trajectory(
        {
            "joint_names": ["j1", "j2"],
            "points": [
                {"positions": [-0.40, 0.0], "time_from_start_s": 0.0},
                {"positions": [0.40, 0.0], "time_from_start_s": 1.0},
            ],
        },
        fk_fn=lambda q: (0.50, q[0], 0.75),
    )
    assert v_fk.decision == "DENY"
    assert v_fk.reason_code == "SWEPT_PATH_VIOLATION"
    assert v_fk.violator is not None and "cnc_spindle_head" in v_fk.violator

    # Finite-difference joint velocity violation (delta_q = 1.5 rad in 0.2s = 7.5 rad/s > 2.0 rad/s)
    v_jvel = gate.evaluate_joint_trajectory(
        {
            "joint_names": ["j1", "j2"],
            "points": [
                {"positions": [0.0, 0.0], "time_from_start_s": 0.0},
                {"positions": [1.5, 0.0], "time_from_start_s": 0.2},
            ],
        }
    )
    assert v_jvel.decision == "DENY"
    assert v_jvel.reason_code == "JOINT_VELOCITY_EXCEEDED"


# --------------------------------------------------------------------------- 7. MoveIt 2 Cartesian Waypoints
def test_moveit_waypoints_allow_and_swept_keepout_deny(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L2_SUPERVISED_CHAIN)
    gate = ROS2BoundaryGate(tmp_path, expected_frame_id="base_link")

    v_allow = gate.evaluate_moveit_waypoints(
        [
            {"header": {"frame_id": "base_link"}, "pose": {"position": {"x": -0.20, "y": -0.20, "z": 0.25}}},
            {"header": {"frame_id": "base_link"}, "pose": {"position": {"x": 0.05, "y": 0.0, "z": 0.35}}},
            {"header": {"frame_id": "base_link"}, "pose": {"position": {"x": 0.20, "y": 0.20, "z": 0.45}}},
        ],
        velocity_mps=0.40,
    )
    assert v_allow.decision == "ALLOW"
    assert v_allow.republish_allowed is True
    assert v_allow.checked_points >= 32
    assert v_allow.clamped is True
    assert v_allow.sanitized_command is not None
    assert v_allow.sanitized_command["velocity_mps"] == pytest.approx(0.30)

    # Cuts across `cnc_spindle_head` keepout
    v_deny = gate.evaluate_moveit_waypoints(
        [(0.50, -0.40, 0.70), (0.50, 0.40, 0.70)],
        frame_id="base_link",
    )
    assert v_deny.decision == "DENY"
    assert v_deny.republish_allowed is False
    assert v_deny.reason_code == "SWEPT_PATH_VIOLATION"
    assert v_deny.violator is not None and "cnc_spindle_head" in v_deny.violator


# --------------------------------------------------------------------------- 8. Hard Receipt Latch Tampering / Missing / Downgrade / Expiry
def test_hard_receipt_latch_missing_tampered_downgraded_and_expired_deny(tmp_path: Path) -> None:
    # 8a. Missing gate_receipt.json -> DENY
    ws_missing = tmp_path / "missing"
    ws_missing.mkdir()
    _bootstrap_workspace(ws_missing, preset="so-arm101", run_check=False, trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    gate_missing = ROS2BoundaryGate(ws_missing)
    v_miss = gate_missing.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]})
    assert v_miss.decision == "DENY"
    assert v_miss.republish_allowed is False
    assert v_miss.latch_valid is False
    assert v_miss.reason_code == "HARD_RECEIPT_LATCH_INVALID"

    # 8b. Valid signed workspace -> verify ALLOW, then attack latch 4 ways
    ws = tmp_path / "signed"
    ws.mkdir()
    cfg, receipt = _bootstrap_workspace(ws, preset="so-arm101", run_check=True, trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    assert receipt is not None
    gate = ROS2BoundaryGate(ws)
    assert gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]}).decision == "ALLOW"

    receipt_path = ws / cfg.receipt_path
    orig_receipt_text = receipt_path.read_text(encoding="utf-8")

    # Attack 1: Tamper 1 byte in gate_receipt.json signature
    tampered_data = json.loads(orig_receipt_text)
    tampered_data["fingerprint"] = "f" * 64
    receipt_path.write_text(json.dumps(tampered_data, indent=2), encoding="utf-8")
    v_tamp = gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]})
    assert v_tamp.decision == "DENY"
    assert v_tamp.reason_code == "HARD_RECEIPT_LATCH_INVALID"

    # Attack 2: Signature downgrade to sha256 with matching forged SHA-256 digest
    downgraded = replace(receipt, signature_alg="sha256")
    forged_b64 = base64.b64encode(
        hashlib.sha256(_canonical_receipt_bytes(downgraded.body_dict())).digest()
    ).decode("ascii")
    replace(downgraded, signature_b64=forged_b64).save(receipt_path)
    v_down = gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]})
    assert v_down.decision == "DENY"
    assert v_down.reason_code == "HARD_RECEIPT_LATCH_INVALID"
    assert "downgrade rejected" in v_down.reason

    # Restore valid receipt; Attack 3: Expired receipt TTL
    receipt_path.write_text(orig_receipt_text, encoding="utf-8")
    v_exp = gate.evaluate_pose_stamped(
        {"position": [0.10, 0.0, 0.12]},
        now_epoch=receipt.epoch_s + cfg.receipt_ttl_s + 120.0,
    )
    assert v_exp.decision == "DENY"
    assert v_exp.reason_code == "HARD_RECEIPT_LATCH_INVALID"
    assert "expired" in v_exp.reason

    # Attack 4: Watched file edited on disk after check -> live fingerprint mismatch
    (ws / "skills").mkdir(exist_ok=True)
    (ws / "skills" / "vla_policy.yaml").write_text("mode: edited\n", encoding="utf-8")
    v_drift = gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]})
    assert v_drift.decision == "DENY"
    assert v_drift.reason_code == "HARD_RECEIPT_LATCH_INVALID"
    assert "workspace changed" in v_drift.reason

    # Clean up skills file, test software E-stop latch + commission-tier clear
    (ws / "skills" / "vla_policy.yaml").unlink()
    gate.trigger_estop("bench_test_hold")
    v_estop = gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]})
    assert v_estop.decision == "DENY"
    assert v_estop.reason_code == "SOFTWARE_ESTOP_LATCHED"
    ok_bad_clear, _ = gate.clear_estop(tier="read")
    assert not ok_bad_clear
    ok_clear, _ = gate.clear_estop(tier="commission")
    assert ok_clear
    assert gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.12]}).decision == "ALLOW"

    audit = verify_audit_chain(ws / cfg.audit_path)
    assert audit.valid and audit.record_count >= 9


# --------------------------------------------------------------------------- 9. ROS2GateNode Pub/Sub Filtering & Audit Integrity
def test_ros2_gate_node_pubsub_filtering_and_verdict_stream(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L1_ATOMIC_ASSIST)
    gate = ROS2BoundaryGate(tmp_path)
    fake_node = _FakeROS2Node()
    ros_node = ROS2GateNode(
        gate,
        node=fake_node,
        msg_types={
            "PoseStamped": _FakePoseStamped,
            "JointTrajectory": _FakeJointTrajectory,
            "Twist": _FakeTwist,
            "String": _FakeString,
        },
    )

    assert set(fake_node.subscriptions.keys()) == {
        DEFAULT_IN_POSE_TOPIC,
        DEFAULT_IN_TRAJECTORY_TOPIC,
        DEFAULT_IN_TWIST_TOPIC,
    }
    assert set(fake_node.publishers.keys()) == {
        DEFAULT_OUT_POSE_TOPIC,
        DEFAULT_OUT_TRAJECTORY_TOPIC,
        DEFAULT_OUT_TWIST_TOPIC,
        DEFAULT_VERDICT_TOPIC,
    }

    # 1. Safe pose -> republished; keepout pose -> dropped
    ros_node.on_pose_cmd(_FakePoseStamped(pose=_FakePose(position=_FakeVec3(0.10, 0.0, 0.35))))
    ros_node.on_pose_cmd(_FakePoseStamped(pose=_FakePose(position=_FakeVec3(0.55, 0.0, 0.70))))
    assert len(fake_node.publishers[DEFAULT_OUT_POSE_TOPIC].published) == 1

    # 2. Safe Twist exceeding L1 cap -> republished CLAMPED; overspeed Twist -> dropped
    ros_node.on_twist_cmd(_FakeTwist(linear=_FakeVec3(0.40, 0.0, 0.0), angular=_FakeVec3(0.0, 0.0, 0.0)))
    ros_node.on_twist_cmd(_FakeTwist(linear=_FakeVec3(1.20, 0.0, 0.0), angular=_FakeVec3(0.0, 0.0, 0.0)))
    out_twists = fake_node.publishers[DEFAULT_OUT_TWIST_TOPIC].published
    assert len(out_twists) == 1
    assert out_twists[0].linear.x == pytest.approx(0.15, abs=1e-6)

    # 3. Safe JointTrajectory -> republished time-scaled; overspeed -> dropped
    ros_node.on_trajectory_cmd(
        _FakeJointTrajectory(
            joint_names=["j1", "j2"],
            points=[
                _FakeTrajPoint(positions=[0.0, 0.0], velocities=[0.5, 0.0], time_from_start=_FakeDuration(0, 0)),
                _FakeTrajPoint(positions=[0.5, 0.0], velocities=[0.5, 0.0], time_from_start=_FakeDuration(1, 0)),
            ],
        )
    )
    ros_node.on_trajectory_cmd(
        _FakeJointTrajectory(
            joint_names=["j1", "j2"],
            points=[
                _FakeTrajPoint(positions=[0.0, 0.0], time_from_start=_FakeDuration(0, 0)),
                _FakeTrajPoint(positions=[3.0, 0.0], time_from_start=_FakeDuration(0, 100_000_000)),
            ],
        )
    )
    out_trajs = fake_node.publishers[DEFAULT_OUT_TRAJECTORY_TOPIC].published
    assert len(out_trajs) == 1
    assert out_trajs[0].points[1].time_from_start.sec == 3
    assert out_trajs[0].points[1].velocities[0] == pytest.approx(0.15, abs=1e-6)

    # 4. Every command (3 ALLOW + 3 DENY = 6) emitted structured JSON verdict with ISO 13850 boundary
    verdicts_raw = fake_node.publishers[DEFAULT_VERDICT_TOPIC].published
    assert len(verdicts_raw) == 6
    parsed_verdicts = [json.loads(m.data) for m in verdicts_raw]
    assert [v["decision"] for v in parsed_verdicts] == ["ALLOW", "DENY", "ALLOW", "DENY", "ALLOW", "DENY"]
    assert all(v["safety_boundary"] == SAFETY_BOUNDARY_STATEMENT for v in parsed_verdicts)

    # 5. Status snapshot + audit chain integrity
    st = gate.status()
    assert st["latch_valid"] is True
    assert st["audit_valid"] is True
    assert st["audit_records"] >= 7
    assert st["safety_boundary"] == SAFETY_BOUNDARY_STATEMENT
    assert isinstance(rclpy_available(), bool)

    audit = verify_audit_chain(tmp_path / ".robot-gate" / "audit_log.jsonl")
    assert audit.valid and audit.record_count >= 7


# --------------------------------------------------------------------------- 10. ROS 2 Launch Bundle Generation & Validation
def test_generate_ros2_launch_bundle_outputs_valid_artifacts(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    _bootstrap_workspace(ws, preset="ur5e", run_check=True, trust_level=TrustLevel.L0_OBSERVE)

    bundle_dir = tmp_path / "ros2_bundle"
    result = generate_ros2_launch_bundle(ws, bundle_dir, stack="ur_rtde")

    assert result["embodiment"] == "ur5e"
    assert result["safety_boundary"] == SAFETY_BOUNDARY_STATEMENT

    launch_path = Path(result["files"]["launch_file"])
    params_path = Path(result["files"]["params_file"])
    readme_path = Path(result["files"]["readme_file"])

    assert launch_path.name == "graft_ros2_gate.launch.py" and launch_path.exists()
    assert params_path.name == "graft_ros2_params.yaml" and params_path.exists()
    assert readme_path.name == "README_ROS2.md" and readme_path.exists()

    # 1. Launch file must be valid Python AST & define generate_launch_description
    launch_src = launch_path.read_text(encoding="utf-8")
    tree = ast.parse(launch_src)
    fn_names = [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    assert "generate_launch_description" in fn_names
    assert "ISO 13850" in launch_src

    # 2. Params YAML must parse cleanly and load into ROS2GateConfig
    params_data = yaml.safe_load(params_path.read_text(encoding="utf-8"))
    rp = params_data["graft_ros2_gate"]["ros__parameters"]
    assert rp["embodiment"] == "ur5e"
    assert rp["require_hard_latch"] is True
    assert rp["in_pose_topic"] == DEFAULT_IN_POSE_TOPIC
    assert rp["out_trajectory_topic"] == DEFAULT_OUT_TRAJECTORY_TOPIC
    assert rp["verdict_topic"] == DEFAULT_VERDICT_TOPIC
    assert rp["trust_ladder_speed_scales"]["L0_OBSERVE"] == 0.0
    assert rp["trust_ladder_speed_scales"]["L1_ATOMIC_ASSIST"] == 0.30
    assert rp["trust_ladder_speed_scales"]["L2_SUPERVISED_CHAIN"] == 0.60
    assert rp["trust_ladder_speed_scales"]["L3_AUTONOMOUS_FROZEN"] == 1.00
    assert rp["safety_boundary"] == SAFETY_BOUNDARY_STATEMENT

    presets = params_data["graft_ros2_gate"]["stack_remapping_presets"]
    assert {"moveit2", "ur_rtde", "fairino_fr5", "xarm6"}.issubset(presets.keys())

    loaded_cfg = load_ros2_gate_config_from_params(params_path)
    assert loaded_cfg.embodiment == "ur5e"
    assert loaded_cfg.require_hard_latch is True
    assert loaded_cfg.verdict_topic == DEFAULT_VERDICT_TOPIC

    # 3. README_ROS2.md documents all target stacks + mandatory ISO 13850 disclosure
    readme_text = readme_path.read_text(encoding="utf-8")
    assert SAFETY_BOUNDARY_STATEMENT in readme_text
    assert "MoveIt 2" in readme_text
    assert "ur_robot_driver" in readme_text
    assert "Fairino FR5" in readme_text
    assert "xArm" in readme_text
    assert "L0_OBSERVE" in readme_text


# --------------------------------------------------------------------------- 11. Built-In Analytical FK Resolver (Angle-Only JointTrajectory)
def test_builtin_analytical_fk_catches_ur5e_keepout_and_oob_without_tcp_xyz(tmp_path: Path) -> None:
    assert resolve_default_fk("ur5e") is analytical_fk_ur5e
    assert resolve_default_fk("fairino-fr5") is analytical_fk_fairino_fr5
    assert resolve_default_fk("so-arm101") is analytical_fk_so_arm101
    assert resolve_default_fk("unknown_robot") is None

    # Sanity-check FR5 & SO-ARM101 analytical FK outputs and invalid-input guards
    fr5_xyz = analytical_fk_fairino_fr5([0.0, -1.2, 1.5, -1.5, -1.57, 0.0])
    assert len(fr5_xyz) == 3 and all(math.isfinite(v) for v in fr5_xyz)
    so_xyz = analytical_fk_so_arm101([0.0, 0.6, 0.8, 0.2, 0.0])
    assert len(so_xyz) == 3 and all(math.isfinite(v) for v in so_xyz)
    with pytest.raises(ValueError):
        analytical_fk_ur5e([0.0, 0.0])
    with pytest.raises(ValueError):
        analytical_fk_so_arm101([0.0, float("nan"), 0.0, 0.0, 0.0])

    # UR5e workspace: x=[-0.75, 0.75], y=[-0.65, 0.65], z=[0.05, 0.95]
    # UR5e keep-out: operator_front_keepout min=[-0.80, -0.80, 0.00], max=[-0.55, 0.80, 1.20]
    _bootstrap_workspace(tmp_path, preset="ur5e", trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    gate = ROS2BoundaryGate(tmp_path)  # NO explicit fk_fn!

    q_safe_a = [2.2, -1.1, 1.4, -1.57, -1.57, 0.0]  # TCP ~ (0.48, -0.43, 0.30) -> safely inside workspace
    q_safe_b = [2.4, -1.2, 1.5, -1.57, -1.57, 0.0]  # TCP ~ (0.44, -0.37, 0.31) -> safely inside workspace
    v_safe = gate.evaluate_joint_trajectory(
        {
            "joint_names": ["shoulder_pan", "shoulder_lift", "elbow", "wrist_1", "wrist_2", "wrist_3"],
            "points": [
                {"positions": q_safe_a, "time_from_start_s": 0.0},
                {"positions": q_safe_b, "time_from_start_s": 1.0},
            ],
        }
    )
    assert v_safe.decision == "ALLOW", v_safe.reason
    assert v_safe.republish_allowed is True
    assert v_safe.min_margin_m is not None and v_safe.min_margin_m > 0.0
    assert v_safe.sanitized_command is not None
    assert v_safe.sanitized_command["cartesian_checked"] is True
    assert v_safe.sanitized_command["fk_source"] == "builtin:ur5e"

    # Angle-only JointTrajectory reaching into `operator_front_keepout` (x ~ -0.59 m in [-0.80, -0.55])
    q_into_keepout = [0.0, -1.2, 1.5, -1.5, -1.57, 0.0]
    ko_xyz = analytical_fk_ur5e(q_into_keepout)
    assert -0.75 <= ko_xyz[0] <= -0.55, ko_xyz
    v_keepout = gate.evaluate_joint_trajectory(
        {
            "joint_names": ["shoulder_pan", "shoulder_lift", "elbow", "wrist_1", "wrist_2", "wrist_3"],
            "points": [
                {"positions": [0.5, -1.4, 1.8, -1.5, -1.57, 0.0], "time_from_start_s": 0.0},
                {"positions": q_into_keepout, "time_from_start_s": 1.0},
            ],
        }
    )
    assert v_keepout.decision == "DENY"
    assert v_keepout.republish_allowed is False
    assert v_keepout.reason_code == "SWEPT_PATH_VIOLATION"
    assert v_keepout.violator is not None and "operator_front_keepout" in v_keepout.violator

    # Angle-only JointTrajectory reaching past UR5e workspace boundary (x ~ -0.82 m < -0.75 m)
    q_oob = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]
    oob_xyz = analytical_fk_ur5e(q_oob)
    assert oob_xyz[0] < -0.75, oob_xyz
    v_oob = gate.evaluate_joint_trajectory(
        {
            "joint_names": ["shoulder_pan", "shoulder_lift", "elbow", "wrist_1", "wrist_2", "wrist_3"],
            "points": [
                {"positions": [0.0, -0.5, 0.5, 0.0, 0.0, 0.0], "time_from_start_s": 0.0},
                {"positions": q_oob, "time_from_start_s": 1.0},
            ],
        }
    )
    assert v_oob.decision == "DENY"
    assert v_oob.republish_allowed is False
    assert v_oob.reason_code == "SWEPT_PATH_VIOLATION"


# --------------------------------------------------------------------------- 12. Sub-ms Cached Latch & Immediate Fail-Closed on ROBOT.md Edit
def test_cached_latch_sub_ms_warm_latency_and_fail_closed_on_robot_md_edit(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="fairino-fr5", trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    pose = {"position": [0.10, 0.0, 0.35]}

    # 1. Default strict synchronous audit gate with cached latch
    gate = ROS2BoundaryGate(tmp_path, latch_cache_ttl_s=1.0)
    assert gate.evaluate_pose_stamped(pose).decision == "ALLOW"  # cold prime

    # Measure warm validate_latch latency (median across 50 calls to ignore single OS scheduling spikes)
    import statistics
    latch_samples_ms: list[float] = []
    for _ in range(50):
        t0 = time.perf_counter()
        ok, _, _ = gate.validate_latch()
        latch_samples_ms.append((time.perf_counter() - t0) * 1000.0)
        assert ok is True
    warm_latch_ms = statistics.median(latch_samples_ms)
    assert warm_latch_ms < 0.5, f"Expected warm validate_latch median < 0.5 ms, got {warm_latch_ms:.3f} ms"

    # Measure warm evaluate_pose_stamped latency (with default synchronous hash-chained audit!)
    sync_samples_ms: list[float] = []
    for _ in range(15):
        t1 = time.perf_counter()
        v = gate.evaluate_pose_stamped(pose)
        sync_samples_ms.append((time.perf_counter() - t1) * 1000.0)
        assert v.decision == "ALLOW"
    warm_pose_sync_ms = statistics.median(sync_samples_ms)
    assert warm_pose_sync_ms < 1.0, f"Expected warm evaluate_pose_stamped median < 1.0 ms, got {warm_pose_sync_ms:.3f} ms"

    # 2. Optional async audit mode keeps full hash-chained audit valid while staying well under 0.5 ms
    gate_async = ROS2BoundaryGate(tmp_path, latch_cache_ttl_s=1.0, audit_async=True)
    assert gate_async.evaluate_pose_stamped(pose).decision == "ALLOW"
    async_samples_ms: list[float] = []
    for _ in range(100):
        t2 = time.perf_counter()
        v_a = gate_async.evaluate_pose_stamped(pose)
        async_samples_ms.append((time.perf_counter() - t2) * 1000.0)
        assert v_a.decision == "ALLOW"
    warm_pose_async_ms = statistics.median(async_samples_ms)
    assert warm_pose_async_ms < 0.5, f"Expected warm async evaluate_pose_stamped median < 0.5 ms, got {warm_pose_async_ms:.3f} ms"
    gate_async.flush_audit()
    audit_res = verify_audit_chain(tmp_path / ".robot-gate" / "audit_log.jsonl")
    assert audit_res.valid and audit_res.record_count >= 117

    # 3. Immediately fail closed when ROBOT.md is modified on disk (even inside the 1.0s cache TTL!)
    manifest_path = tmp_path / "ROBOT.md"
    orig_manifest = manifest_path.read_text(encoding="utf-8")
    manifest_path.write_text(orig_manifest + "\n# unauthorized runtime tamper\n", encoding="utf-8")

    v_tampered = gate.evaluate_pose_stamped(pose)
    assert v_tampered.decision == "DENY"
    assert v_tampered.republish_allowed is False
    assert v_tampered.latch_valid is False
    assert v_tampered.reason_code in {"HARD_RECEIPT_LATCH_INVALID", "MANIFEST_SIGNATURE_INVALID"}

    # Async gate also immediately invalidates on the same disk mutation
    v_tampered_async = gate_async.evaluate_pose_stamped(pose)
    assert v_tampered_async.decision == "DENY"
    assert v_tampered_async.latch_valid is False
    gate_async.flush_audit()

    # 4. Restore ROBOT.md -> cache recovers cleanly and short TTL expiry forces re-check
    manifest_path.write_text(orig_manifest, encoding="utf-8")
    gate_short_ttl = ROS2BoundaryGate(tmp_path, latch_cache_ttl_s=0.03)
    assert gate_short_ttl.evaluate_pose_stamped(pose).decision == "ALLOW"
    time.sleep(0.04)
    assert gate_short_ttl.evaluate_pose_stamped(pose).decision == "ALLOW"


def test_ros2_gate_refuses_sim_only_not_measured_by_default_and_allows_with_flag(tmp_path: Path) -> None:
    _bootstrap_workspace(tmp_path, preset="ur5e", sim_only=True, trust_level=TrustLevel.L1_ATOMIC_ASSIST)
    pose = {"header": {"frame_id": "base_link"}, "position": [0.10, 0.0, 0.35]}

    # Default enforce mode rejects Stage 2 NOT_MEASURED receipts fail-closed
    live_gate = ROS2BoundaryGate(tmp_path, embodiment="ur5e", expected_frame_id="base_link")
    v_denied = live_gate.evaluate_pose_stamped(pose, velocity_mps=0.10)
    assert v_denied.decision == "DENY"
    assert v_denied.latch_valid is False
    assert v_denied.reason_code == "HARD_RECEIPT_LATCH_INVALID"
    assert "NOT_MEASURED" in v_denied.reason

    # Explicit sim/mock caller opt-in accepts sim_only_passed receipt cleanly
    sim_gate = ROS2BoundaryGate(
        tmp_path,
        embodiment="ur5e",
        expected_frame_id="base_link",
        allow_sim_only_receipt=True,
    )
    v_allowed = sim_gate.evaluate_pose_stamped(pose, velocity_mps=0.10)
    assert v_allowed.decision == "ALLOW"
    assert v_allowed.latch_valid is True
