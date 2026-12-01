"""ROS 2 Pre-Flight Boundary Interceptor (`ROS2BoundaryGate` & `ROS2GateNode`).

Deterministic software boundary adapter that drops Graft Robotics directly between
AI/VLA planners (MoveIt 2, OpenVLA, pi0, Isaac ROS, custom policies) and ROS 2
robot command topics (`ros2_control`, UR RTDE, Fairino FR5, uFactory xArm, SO-ARM101)
without replacing ROS 2.

Dual-mode architecture:
  1. Pure-Python zero-ROS-dependency interceptor (`ROS2BoundaryGate`):
     `evaluate_pose_stamped()`, `evaluate_joint_trajectory()`, `evaluate_twist()`,
     `evaluate_moveit_waypoints()` — runs and tests on any Python 3.11+ host.
  2. Native ROS 2 `rclpy` node wrapper (`ROS2GateNode` & `run_ros2_gate_node()`):
     Subscribes to `/graft/in/pose_cmd`, `/graft/in/trajectory_cmd`, `/graft/in/twist_cmd`,
     republishes ONLY verified safe messages to `/graft/out/...`, and emits structured
     verdicts to `/graft/verdict`.

Safety invariants enforced on every command (default-deny / fail-closed):
  - Signed `ROBOT.md` + Envelope 0.2 workspace bounds & keep-outs via Rust `graft-core`
    (`check_swept_path_fast`), failing closed on NaN/Inf/inverted boxes.
  - Hard Receipt Latch (`gate_receipt.json` Ed25519 signature, PASS status, TTL, and
    live workspace SHA-256 fingerprint re-verification on every command).
  - Progressive Trust Ladder speed scaling (`L0_OBSERVE` = 0% shadow-only deny,
    `L1` = 30%, `L2` = 60%, `L3` = 100%).
  - Linear & angular velocity ceilings + Trust Ladder proportional clamping on `Twist`;
    joint-velocity & Cartesian swept-path verification on `JointTrajectory` / `PoseStamped`.
  - Tamper-evident RFC 8785 JCS / SHA-256 hash-chained audit logging on every verdict.
  - Mandatory ISO 13850 / ISO 13849-1 hardware safety boundary disclosure.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import os
import queue
import stat
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import SAFETY_BOUNDARY_STATEMENT, __version__
from .audit import _AUDIT_THREAD_LOCK, GENESIS_HASH, append_audit_record, verify_audit_chain
from .bounded_bridge import (
    build_envelope_doc,
    check_swept_path_fast,
    rust_kernel_active,
    sha256_canonical,
    validate_envelope_doc,
)
from .fingerprint import compute_fingerprint
from .gate import GateConfig, GateReceipt, verify_receipt_signature
from .manifest import EmbodimentSpec, RobotManifest, load_manifest, verify_manifest_signature
from .trust import TRUST_POLICIES, TrustLadder, TrustLevel

try:  # Optional native ROS 2 runtime (Ubuntu / Jetson / IPC with ROS 2 Humble/Iron/Jazzy)
    import rclpy  # type: ignore[import-not-found]
    from geometry_msgs.msg import PoseStamped as _RosPoseStamped  # type: ignore[import-not-found]
    from geometry_msgs.msg import Twist as _RosTwist  # type: ignore[import-not-found]
    from std_msgs.msg import String as _RosString  # type: ignore[import-not-found]
    from trajectory_msgs.msg import JointTrajectory as _RosJointTrajectory  # type: ignore[import-not-found]

    _RCLPY_AVAILABLE = True
except ImportError:
    rclpy = None  # type: ignore[assignment]
    _RosPoseStamped = None
    _RosTwist = None
    _RosString = None
    _RosJointTrajectory = None
    _RCLPY_AVAILABLE = False


DEFAULT_IN_POSE_TOPIC = "/graft/in/pose_cmd"
DEFAULT_IN_TRAJECTORY_TOPIC = "/graft/in/trajectory_cmd"
DEFAULT_IN_TWIST_TOPIC = "/graft/in/twist_cmd"

DEFAULT_OUT_POSE_TOPIC = "/graft/out/pose_cmd"
DEFAULT_OUT_TRAJECTORY_TOPIC = "/graft/out/trajectory_cmd"
DEFAULT_OUT_TWIST_TOPIC = "/graft/out/twist_cmd"
DEFAULT_VERDICT_TOPIC = "/graft/verdict"

DEFAULT_MAX_ANGULAR_VELOCITY_RADPS = 1.50
DEFAULT_MAX_JOINT_VELOCITY_RADPS = 2.00
DEFAULT_SWEPT_SAMPLES_PER_SEGMENT = 16
DEFAULT_LATCH_CACHE_TTL_S = 1.0


# --------------------------------------------------------------------------- Built-in Analytical Forward Kinematics
def _mat4_mul(
    a: tuple[tuple[float, float, float, float], ...],
    b: tuple[tuple[float, float, float, float], ...],
) -> tuple[tuple[float, float, float, float], ...]:
    return tuple(
        tuple(
            a[r][0] * b[0][c] + a[r][1] * b[1][c] + a[r][2] * b[2][c] + a[r][3] * b[3][c]
            for c in range(4)
        )
        for r in range(4)
    )


def _dh_standard_matrix(
    a: float, alpha: float, d: float, theta: float
) -> tuple[tuple[float, float, float, float], ...]:
    ct = math.cos(theta)
    st = math.sin(theta)
    ca = math.cos(alpha)
    sa = math.sin(alpha)
    return (
        (ct, -st * ca, st * sa, a * ct),
        (st, ct * ca, -ct * sa, a * st),
        (0.0, sa, ca, d),
        (0.0, 0.0, 0.0, 1.0),
    )


def _dh_chain_tcp(
    q: Sequence[float],
    *,
    a_params: tuple[float, ...],
    alpha_params: tuple[float, ...],
    d_params: tuple[float, ...],
    robot_label: str,
) -> tuple[float, float, float]:
    n = len(d_params)
    if len(q) < n:
        raise ValueError(f"{robot_label} analytical FK requires at least {n} joint angles, got {len(q)}")
    angles = [float(q[i]) for i in range(n)]
    if not all(math.isfinite(v) for v in angles):
        raise ValueError(f"{robot_label} analytical FK received non-finite joint angle")
    t: tuple[tuple[float, float, float, float], ...] = (
        (1.0, 0.0, 0.0, 0.0),
        (0.0, 1.0, 0.0, 0.0),
        (0.0, 0.0, 1.0, 0.0),
        (0.0, 0.0, 0.0, 1.0),
    )
    for i in range(n):
        t = _mat4_mul(t, _dh_standard_matrix(a_params[i], alpha_params[i], d_params[i], angles[i]))
    return (t[0][3], t[1][3], t[2][3])


def analytical_fk_ur5e(q: Sequence[float]) -> tuple[float, float, float]:
    """Analytical standard-DH forward kinematics for Universal Robots UR5e (base_link -> flange TCP, meters)."""
    return _dh_chain_tcp(
        q,
        a_params=(0.0, -0.425, -0.3922, 0.0, 0.0, 0.0),
        alpha_params=(math.pi / 2.0, 0.0, 0.0, math.pi / 2.0, -math.pi / 2.0, 0.0),
        d_params=(0.1625, 0.0, 0.0, 0.1333, 0.0997, 0.0996),
        robot_label="ur5e",
    )


def analytical_fk_fairino_fr5(q: Sequence[float]) -> tuple[float, float, float]:
    """Analytical standard-DH forward kinematics for Fairino FR5 (base_link -> flange TCP, meters)."""
    return _dh_chain_tcp(
        q,
        a_params=(0.0, -0.425, -0.395, 0.0, 0.0, 0.0),
        alpha_params=(math.pi / 2.0, 0.0, 0.0, math.pi / 2.0, -math.pi / 2.0, 0.0),
        d_params=(0.152, 0.0, 0.0, 0.102, 0.102, 0.100),
        robot_label="fairino_fr5",
    )


def analytical_fk_so_arm101(q: Sequence[float]) -> tuple[float, float, float]:
    """Analytical forward kinematics for LeRobot SO-ARM101 5-DoF arm (+ optional 6th gripper joint, meters).

    Joint convention:
      q[0]: base yaw (rad)
      q[1]: shoulder pitch from vertical +Z toward +radial (rad)
      q[2]: elbow pitch (rad)
      q[3]: wrist pitch (rad)
      q[4]: wrist roll (rad, leaves TCP center invariant)
    """
    if len(q) < 5:
        raise ValueError(f"so_arm101 analytical FK requires at least 5 joint angles, got {len(q)}")
    angles = [float(q[i]) for i in range(5)]
    if not all(math.isfinite(v) for v in angles):
        raise ValueError("so_arm101 analytical FK received non-finite joint angle")

    q0, q1, q2, q3 = angles[0], angles[1], angles[2], angles[3]
    d1 = 0.062
    a1 = 0.0388
    l1 = 0.116
    l2 = 0.135
    l3 = 0.061

    th1 = q1
    th12 = q1 + q2
    th123 = q1 + q2 + q3

    r = a1 + l1 * math.sin(th1) + l2 * math.sin(th12) + l3 * math.sin(th123)
    z = d1 + l1 * math.cos(th1) + l2 * math.cos(th12) + l3 * math.cos(th123)
    x = r * math.cos(q0)
    y = r * math.sin(q0)
    return (x, y, z)


_DEFAULT_FK_REGISTRY: dict[str, tuple[Callable[[Sequence[float]], tuple[float, float, float]], int]] = {
    "ur5e": (analytical_fk_ur5e, 6),
    "ur5": (analytical_fk_ur5e, 6),
    "ur_5e": (analytical_fk_ur5e, 6),
    "fairino_fr5": (analytical_fk_fairino_fr5, 6),
    "fr5": (analytical_fk_fairino_fr5, 6),
    "so_arm101": (analytical_fk_so_arm101, 5),
    "so101": (analytical_fk_so_arm101, 5),
    "so_101": (analytical_fk_so_arm101, 5),
}


def resolve_default_fk(
    embodiment_name: str | None,
) -> Callable[[Sequence[float]], tuple[float, float, float]] | None:
    """Resolve the built-in analytical FK function for a known robot embodiment, or None."""
    if not embodiment_name:
        return None
    norm = embodiment_name.strip().lower().replace("-", "_")
    entry = _DEFAULT_FK_REGISTRY.get(norm)
    return entry[0] if entry is not None else None


def _default_fk_min_dof(embodiment_name: str | None) -> int:
    if not embodiment_name:
        return 6
    norm = embodiment_name.strip().lower().replace("-", "_")
    entry = _DEFAULT_FK_REGISTRY.get(norm)
    return entry[1] if entry is not None else 6


def rclpy_available() -> bool:
    """Return True when native ROS 2 (`rclpy` + standard message packages) is importable."""
    return _RCLPY_AVAILABLE


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _safe_json_float(value: float | None) -> float | None:
    if value is None:
        return None
    if not _is_finite_number(value):
        return None
    return round(float(value), 6)


def _valid_box3d(bmin: Sequence[float], bmax: Sequence[float]) -> bool:
    if len(bmin) < 3 or len(bmax) < 3:
        return False
    for i in range(3):
        if not (_is_finite_number(bmin[i]) and _is_finite_number(bmax[i])):
            return False
        if float(bmin[i]) > float(bmax[i]):
            return False
    return True


def _extract_attr_or_key(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _extract_vec3(obj: Any) -> tuple[float, float, float] | None:
    """Parse a 3D vector from a ROS Vector3/Point, dict `{x,y,z}`, or 3-sequence.

    Returns None on missing fields, booleans, or non-finite values (fail-closed).
    """
    if obj is None:
        return None
    if isinstance(obj, Mapping):
        if not all(k in obj for k in ("x", "y", "z")):
            return None
        vals = (obj["x"], obj["y"], obj["z"])
    elif isinstance(obj, (list, tuple)):
        if len(obj) != 3:
            return None
        vals = (obj[0], obj[1], obj[2])
    else:
        if not all(hasattr(obj, k) for k in ("x", "y", "z")):
            return None
        vals = (getattr(obj, "x"), getattr(obj, "y"), getattr(obj, "z"))

    if not all(_is_finite_number(v) for v in vals):
        return None
    return (float(vals[0]), float(vals[1]), float(vals[2]))


def _extract_quaternion(obj: Any) -> tuple[float, float, float, float] | None:
    """Parse a quaternion from ROS Quaternion, dict `{x,y,z,w}`, or 4-sequence."""
    if obj is None:
        return (0.0, 0.0, 0.0, 1.0)
    if isinstance(obj, Mapping):
        if not all(k in obj for k in ("x", "y", "z", "w")):
            return None
        vals = (obj["x"], obj["y"], obj["z"], obj["w"])
    elif isinstance(obj, (list, tuple)):
        if len(obj) != 4:
            return None
        vals = (obj[0], obj[1], obj[2], obj[3])
    else:
        if not all(hasattr(obj, k) for k in ("x", "y", "z", "w")):
            return None
        vals = (
            getattr(obj, "x"),
            getattr(obj, "y"),
            getattr(obj, "z"),
            getattr(obj, "w"),
        )
    if not all(_is_finite_number(v) for v in vals):
        return None
    q = (float(vals[0]), float(vals[1]), float(vals[2]), float(vals[3]))
    norm = math.sqrt(q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3])
    if not math.isfinite(norm) or norm < 1e-6:
        return None
    return q


def _extract_frame_id(msg: Any) -> str:
    header = _extract_attr_or_key(msg, "header")
    if header is not None:
        fid = _extract_attr_or_key(header, "frame_id", "")
        if isinstance(fid, str):
            return fid.strip()
    fid = _extract_attr_or_key(msg, "frame_id", "")
    return fid.strip() if isinstance(fid, str) else ""


def _extract_time_from_start_s(point: Any) -> float | None:
    """Extract ROS `builtin_interfaces/Duration` or numeric `time_from_start_s` in seconds."""
    if isinstance(point, Mapping) and "time_from_start_s" in point:
        raw = point["time_from_start_s"]
        return float(raw) if _is_finite_number(raw) else None
    tfs = _extract_attr_or_key(point, "time_from_start")
    if tfs is None:
        return 0.0
    if _is_finite_number(tfs):
        return float(tfs)
    sec = _extract_attr_or_key(tfs, "sec")
    nanosec = _extract_attr_or_key(tfs, "nanosec", 0)
    if not (_is_finite_number(sec) and _is_finite_number(nanosec)):
        return None
    val = float(sec) + float(nanosec) * 1e-9
    return val if math.isfinite(val) else None


def _seconds_to_duration_dict(seconds: float) -> dict[str, int]:
    whole = int(math.floor(seconds))
    nanosec = int(round((seconds - whole) * 1_000_000_000))
    if nanosec >= 1_000_000_000:
        whole += 1
        nanosec -= 1_000_000_000
    return {"sec": whole, "nanosec": max(0, nanosec)}


@dataclass(frozen=True)
class ROS2GateConfig:
    """Configuration for `ROS2BoundaryGate` and `ROS2GateNode`."""

    workspace_dir: Path
    embodiment: str | None = None
    robot_id: str | None = None
    expected_frame_id: str | None = None
    require_hard_latch: bool = True
    allow_sim_only_receipt: bool = False
    require_signed_manifest: bool | None = None
    max_angular_velocity_radps: float = DEFAULT_MAX_ANGULAR_VELOCITY_RADPS
    max_joint_velocity_radps: float = DEFAULT_MAX_JOINT_VELOCITY_RADPS
    swept_samples_per_segment: int = DEFAULT_SWEPT_SAMPLES_PER_SEGMENT
    require_fk_for_joint_trajectory: bool = False
    latch_cache_ttl_s: float = DEFAULT_LATCH_CACHE_TTL_S
    audit_async: bool = False
    in_pose_topic: str = DEFAULT_IN_POSE_TOPIC
    in_trajectory_topic: str = DEFAULT_IN_TRAJECTORY_TOPIC
    in_twist_topic: str = DEFAULT_IN_TWIST_TOPIC
    out_pose_topic: str = DEFAULT_OUT_POSE_TOPIC
    out_trajectory_topic: str = DEFAULT_OUT_TRAJECTORY_TOPIC
    out_twist_topic: str = DEFAULT_OUT_TWIST_TOPIC
    verdict_topic: str = DEFAULT_VERDICT_TOPIC


@dataclass(frozen=True)
class ROS2Verdict:
    """Deterministic ALLOW/DENY verdict produced by `ROS2BoundaryGate`."""

    decision: str
    allowed: bool
    republish_allowed: bool
    command_type: str
    topic_in: str
    topic_out: str | None
    reason: str
    reason_code: str
    min_margin_m: float | None = None
    violator: str | None = None
    checked_points: int = 0
    kernel: str = "uninitialized"
    trust_level: str = TrustLevel.L0_OBSERVE.name
    speed_scale: float = 0.0
    clamped: bool = False
    sanitized_command: dict[str, Any] | None = None
    latch_valid: bool = False
    receipt_fingerprint: str | None = None
    audit_hash: str | None = None
    shadow_would_allow: bool | None = None
    ts_utc: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    safety_boundary: str = SAFETY_BOUNDARY_STATEMENT

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        raw["min_margin_m"] = _safe_json_float(self.min_margin_m)
        raw["speed_scale"] = _safe_json_float(self.speed_scale) or 0.0
        return raw


class ROS2BoundaryGate:
    """Zero-ROS-dependency deterministic ROS 2 pre-flight boundary interceptor.

    Evaluates `PoseStamped`, `JointTrajectory`, `Twist`, and MoveIt 2 Cartesian
    waypoint commands against:
      - Signed `ROBOT.md` & Envelope 0.2 workspace + keep-outs via Rust `graft-core`
      - Hard Receipt Latch (`gate_receipt.json` Ed25519 + live workspace fingerprint)
      - Progressive Trust Ladder (`L0_OBSERVE` 0% shadow deny -> `L3` 100%)
      - Linear, angular, and joint velocity limits + Trust Ladder clamping/time-scaling
      - RFC 8785 / SHA-256 hash-chained audit logging on every ALLOW/DENY verdict
    """

    def __init__(
        self,
        workspace_dir: str | Path,
        *,
        gate_config: GateConfig | None = None,
        ros_config: ROS2GateConfig | None = None,
        embodiment: str | None = None,
        robot_id: str | None = None,
        expected_frame_id: str | None = None,
        require_hard_latch: bool = True,
        allow_sim_only_receipt: bool = False,
        require_signed_manifest: bool | None = None,
        max_angular_velocity_radps: float = DEFAULT_MAX_ANGULAR_VELOCITY_RADPS,
        max_joint_velocity_radps: float = DEFAULT_MAX_JOINT_VELOCITY_RADPS,
        swept_samples_per_segment: int = DEFAULT_SWEPT_SAMPLES_PER_SEGMENT,
        require_fk_for_joint_trajectory: bool = False,
        fk_fn: Callable[[Sequence[float]], Sequence[float]] | None = None,
        latch_cache_ttl_s: float = DEFAULT_LATCH_CACHE_TTL_S,
        audit_async: bool = False,
    ) -> None:
        self.root = Path(workspace_dir).resolve()
        self._lock = threading.RLock()
        self.fk_fn = fk_fn

        if gate_config is not None:
            self.gate_config = gate_config
        else:
            cfg_path = self.root / "gate.yaml"
            self.gate_config = GateConfig.load(cfg_path) if cfg_path.exists() else GateConfig()

        if ros_config is not None:
            self.ros_config = ros_config
        else:
            self.ros_config = ROS2GateConfig(
                workspace_dir=self.root,
                embodiment=embodiment or self.gate_config.embodiment,
                robot_id=robot_id,
                expected_frame_id=expected_frame_id,
                require_hard_latch=require_hard_latch,
                allow_sim_only_receipt=bool(allow_sim_only_receipt),
                require_signed_manifest=require_signed_manifest,
                max_angular_velocity_radps=float(max_angular_velocity_radps),
                max_joint_velocity_radps=float(max_joint_velocity_radps),
                swept_samples_per_segment=int(swept_samples_per_segment),
                require_fk_for_joint_trajectory=bool(require_fk_for_joint_trajectory),
                latch_cache_ttl_s=float(latch_cache_ttl_s),
                audit_async=bool(audit_async),
            )

        self.estop_latched: bool = False
        self.estop_reason: str | None = None
        self._last_approved_xyz_m: tuple[float, float, float] | None = None
        self._trust_file_sig: tuple[Path, int, int] | None = None
        self.trust_ladder: TrustLadder = self._load_trust_ladder()

        # Pre-resolved string paths for zero-allocation hot-path stat checks
        self._receipt_str_path: str = str(self.root / self.gate_config.receipt_path)
        self._manifest_str_path: str = str(self.root / self.gate_config.manifest_path)
        self._pub_str_path: str | None = (
            str(self.root / self.gate_config.public_key_path)
            if self.gate_config.public_key_path
            else None
        )
        self._watched_str_paths: tuple[str, ...] = tuple(
            str(Path(raw_p) if Path(raw_p).is_absolute() else (self.root / raw_p))
            for raw_p in self.gate_config.watched_paths
        )
        self._trust_paths: tuple[Path, Path] = self._resolve_trust_path()
        self._trust_str_paths: tuple[str, str] = (str(self._trust_paths[0]), str(self._trust_paths[1]))

        # Sub-ms cached latch & embodiment geometry caches (fail-closed on any stat/key change or TTL expiry)
        self._latch_cache_sig: tuple[Any, ...] | None = None
        self._latch_cache_monotonic: float = 0.0
        self._latch_cache_receipt: GateReceipt | None = None
        self._validated_geom_key: tuple[Any, ...] | None = None

        # Optional asynchronous hash-chained audit writer (disabled by default; default is strict synchronous)
        self._audit_queue: queue.Queue[tuple[Path, str, str, dict[str, Any]] | None] | None = None
        self._audit_thread: threading.Thread | None = None
        self._audit_worker_error: Exception | None = None
        if self.ros_config.audit_async:
            self._start_async_audit_worker()

        self.manifest: RobotManifest | None = None
        self.embodiment: EmbodimentSpec | None = None
        self._manifest_error: str | None = None
        self.reload_manifest()

    @property
    def audit_path(self) -> Path:
        return self.root / self.gate_config.audit_path

    @property
    def receipt_path(self) -> Path:
        return self.root / self.gate_config.receipt_path

    @property
    def manifest_path(self) -> Path:
        return self.root / self.gate_config.manifest_path

    @property
    def active_robot_id(self) -> str:
        if self.ros_config.robot_id:
            return self.ros_config.robot_id
        if self.embodiment is not None:
            return self.embodiment.name
        return self.ros_config.embodiment or self.gate_config.embodiment or "robot"

    def _require_signed_manifest(self) -> bool:
        if self.ros_config.require_signed_manifest is not None:
            return bool(self.ros_config.require_signed_manifest)
        return bool(self.gate_config.require_signed_manifest)

    def _resolve_trust_path(self) -> tuple[Path, Path]:
        state_dir = self.root / ".robot-gate"
        return state_dir / "trust_ladder.json", state_dir / "trust_state.json"

    def _load_trust_ladder(self) -> TrustLadder:
        trust_path, legacy_path = self._resolve_trust_path()
        active_path = trust_path if trust_path.exists() or not legacy_path.exists() else legacy_path
        if active_path.exists():
            st = active_path.stat()
            self._trust_file_sig = (active_path, st.st_mtime_ns, st.st_size)
        else:
            self._trust_file_sig = None

        if not trust_path.exists() and legacy_path.exists():
            tl = TrustLadder(state_path=legacy_path)
            tl.state_path = trust_path
            return tl
        return TrustLadder(state_path=trust_path)

    def _refresh_trust_ladder_if_changed(self) -> None:
        p0_str, p1_str = self._trust_str_paths
        try:
            st = os.stat(p0_str)
            active_path = self._trust_paths[0]
        except OSError:
            try:
                st = os.stat(p1_str)
                active_path = self._trust_paths[1]
            except OSError:
                return
        sig = (active_path, st.st_mtime_ns, st.st_size)
        if sig != self._trust_file_sig:
            self.trust_ladder = self._load_trust_ladder()

    def current_trust_level(self) -> TrustLevel:
        with self._lock:
            self._refresh_trust_ladder_if_changed()
            return self.trust_ladder.get(self.active_robot_id).level

    def _start_async_audit_worker(self) -> None:
        q: queue.Queue[tuple[Path, str, str, dict[str, Any]] | None] = queue.Queue()
        self._audit_queue = q
        self._audit_worker_error = None

        def _worker() -> None:
            try:
                import fcntl as _fcntl
            except ImportError:
                _fcntl = None  # type: ignore[assignment]
            tail_cache: dict[Path, tuple[int, int, int, str]] = {}

            while True:
                first = q.get()
                if first is None:
                    q.task_done()
                    return
                batch = [first]
                stop_after = False
                while len(batch) < 256:
                    try:
                        nxt = q.get_nowait()
                    except queue.Empty:
                        break
                    if nxt is None:
                        stop_after = True
                        break
                    batch.append(nxt)
                try:
                    by_path: dict[Path, list[tuple[str, str, dict[str, Any]]]] = {}
                    for a_path, ev, dec, det in batch:
                        by_path.setdefault(a_path.resolve(), []).append((ev, dec, det))
                    for a_path, items in by_path.items():
                        a_path.parent.mkdir(parents=True, exist_ok=True)
                        with _AUDIT_THREAD_LOCK:
                            with a_path.open("a+", encoding="utf-8") as f:
                                if _fcntl is not None:
                                    _fcntl.flock(f.fileno(), _fcntl.LOCK_EX)
                                try:
                                    st_before = os.fstat(f.fileno())
                                    cached_tail = tail_cache.get(a_path)
                                    if st_before.st_size == 0:
                                        prev_hash = GENESIS_HASH
                                    elif (
                                        cached_tail is not None
                                        and cached_tail[0] == st_before.st_ino
                                        and cached_tail[1] == st_before.st_size
                                        and cached_tail[2] == st_before.st_mtime_ns
                                    ):
                                        prev_hash = cached_tail[3]
                                    else:
                                        f.seek(0)
                                        prev_hash = GENESIS_HASH
                                        for line in f.read().splitlines():
                                            if not line.strip():
                                                continue
                                            rec = json.loads(line)
                                            prev_hash = str(rec.get("hash", GENESIS_HASH))
                                    f.seek(0, os.SEEK_END)
                                    lines_out: list[str] = []
                                    ts_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                                    for ev, dec, det in items:
                                        payload = {
                                            "ts": ts_now,
                                            "event": ev,
                                            "decision": dec,
                                            "prev_hash": prev_hash,
                                            "details": det,
                                        }
                                        rec_hash = sha256_canonical(payload)
                                        record = {**payload, "hash": rec_hash}
                                        lines_out.append(
                                            json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
                                        )
                                        prev_hash = rec_hash
                                    f.writelines(lines_out)
                                    f.flush()
                                    st_after = os.fstat(f.fileno())
                                    tail_cache[a_path] = (
                                        st_after.st_ino,
                                        st_after.st_size,
                                        st_after.st_mtime_ns,
                                        prev_hash,
                                    )
                                finally:
                                    if _fcntl is not None:
                                        _fcntl.flock(f.fileno(), _fcntl.LOCK_UN)
                except Exception as exc:  # pragma: no cover - defensive worker guard
                    self._audit_worker_error = exc
                    tail_cache.clear()
                finally:
                    for _ in batch:
                        q.task_done()
                    if stop_after:
                        q.task_done()
                        return

        t = threading.Thread(target=_worker, name="graft-ros2-audit-writer", daemon=True)
        t.start()
        self._audit_thread = t

    def flush_audit(self, timeout_s: float = 5.0) -> None:
        """Wait for any queued asynchronous audit records to finish flushing to disk."""
        q = self._audit_queue
        if q is None:
            return
        deadline = time.monotonic() + max(0.0, float(timeout_s))
        with q.all_tasks_done:
            while q.unfinished_tasks > 0:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                q.all_tasks_done.wait(timeout=rem)

    def close(self, timeout_s: float = 5.0) -> None:
        """Flush all pending async audit records and cleanly stop the background writer thread."""
        q = self._audit_queue
        t = self._audit_thread
        if q is None:
            return
        self.flush_audit(timeout_s=timeout_s)
        if t is not None and t.is_alive():
            q.put(None)
            t.join(timeout=max(0.0, float(timeout_s)))
        self._audit_queue = None
        self._audit_thread = None

    def __enter__(self) -> "ROS2BoundaryGate":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def invalidate_latch_cache(self) -> None:
        """Immediately invalidate the cached latch and geometry validation state."""
        with self._lock:
            self._latch_cache_sig = None
            self._latch_cache_monotonic = 0.0
            self._latch_cache_receipt = None
            self._validated_geom_key = None

    def reload_manifest(self) -> tuple[bool, str]:
        """Reload `ROBOT.md` and validate its workspace/exclusion boxes and Envelope 0.2."""
        with self._lock:
            self.manifest = None
            self.embodiment = None
            self._manifest_error = None
            self._validated_geom_key = None
            self._latch_cache_sig = None
            self._latch_cache_receipt = None
            if not self.manifest_path.exists():
                self._manifest_error = f"ROBOT.md not found at {self.manifest_path}"
                return False, self._manifest_error
            try:
                manifest = load_manifest(self.manifest_path)
                emb = manifest.get_embodiment(self.ros_config.embodiment or self.gate_config.embodiment)
            except Exception as exc:
                self._manifest_error = f"failed to parse ROBOT.md: {exc}"
                return False, self._manifest_error

            self.manifest = manifest
            self.embodiment = emb
            ok_env, msg_env = self._validate_embodiment_geometry(emb)
            if not ok_env:
                self._manifest_error = msg_env
                return False, msg_env
            return True, f"loaded {emb.name}"

    def _validate_embodiment_geometry(self, emb: EmbodimentSpec) -> tuple[bool, str]:
        geom_key = (
            emb.name,
            emb.workspace,
            emb.exclusions,
            emb.max_tcp_velocity_mps,
            emb.max_contact_force_n,
            self.ros_config.expected_frame_id,
        )
        if self._validated_geom_key == geom_key:
            return True, "ok"
        if not _valid_box3d(emb.workspace.bmin, emb.workspace.bmax):
            self._validated_geom_key = None
            return False, "INVALID_ENVELOPE_BOX: workspace box has non-finite or inverted bounds"
        for ex in emb.exclusions:
            if not _valid_box3d(ex.bmin, ex.bmax):
                self._validated_geom_key = None
                return False, f"INVALID_ENVELOPE_BOX: keepout '{ex.name}' has non-finite or inverted bounds"
        if not (_is_finite_number(emb.max_tcp_velocity_mps) and emb.max_tcp_velocity_mps > 0.0):
            self._validated_geom_key = None
            return False, "INVALID_ENVELOPE_BOX: max_tcp_velocity_mps must be finite and > 0"
        if not (_is_finite_number(emb.max_contact_force_n) and emb.max_contact_force_n > 0.0):
            self._validated_geom_key = None
            return False, "INVALID_ENVELOPE_BOX: max_contact_force_n must be finite and > 0"
        try:
            env_doc = build_envelope_doc(
                machine_id=emb.name,
                workspace_min=emb.workspace.bmin,
                workspace_max=emb.workspace.bmax,
                exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
                max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
                max_contact_force_n=emb.max_contact_force_n,
                frame=self.ros_config.expected_frame_id or "base_link",
            )
            env_ok, env_note = validate_envelope_doc(env_doc)
            if not env_ok:
                self._validated_geom_key = None
                return False, f"INVALID_ENVELOPE_BOX: {env_note}"
        except Exception as exc:
            self._validated_geom_key = None
            return False, f"INVALID_ENVELOPE_BOX: {exc}"
        self._validated_geom_key = geom_key
        return True, "ok"

    def trigger_estop(self, reason: str = "operator_ros2_hold") -> dict[str, Any]:
        """Latch software gateway hold (does NOT replace hardwired ISO 13850 E-stop)."""
        with self._lock:
            self.estop_latched = True
            self.estop_reason = reason
            self.flush_audit()
            rec = append_audit_record(
                self.audit_path,
                event="ros2.estop.latch",
                decision="HOLD",
                details={
                    "robot_id": self.active_robot_id,
                    "reason": reason,
                    "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
                },
            )
            return {"estop_latched": True, "reason": reason, "audit_hash": rec["hash"]}

    def clear_estop(self, *, tier: str) -> tuple[bool, str]:
        """Clear software gateway hold; requires explicit `tier='commission'`."""
        with self._lock:
            self.flush_audit()
            if tier != "commission":
                append_audit_record(
                    self.audit_path,
                    event="ros2.estop.clear",
                    decision="DENY",
                    details={"robot_id": self.active_robot_id, "tier": tier, "reason": "insufficient_tier"},
                )
                return False, "clearing software hold requires explicit tier='commission'"
            self.estop_latched = False
            self.estop_reason = None
            append_audit_record(
                self.audit_path,
                event="ros2.estop.clear",
                decision="ALLOW",
                details={"robot_id": self.active_robot_id, "tier": tier},
            )
            return True, "software hold cleared"

    @staticmethod
    def _stat_str_sig(path_str: str) -> tuple[int, int, int, int] | None:
        try:
            st = os.stat(path_str)
        except OSError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)

    def _collect_watched_files_stat_sig(self) -> tuple[Any, ...]:
        """Collect fast (path, ino, mtime_ns, ctime_ns, size) signature for all watched files/dirs."""
        entries: list[tuple[Any, ...]] = []
        s_isdir = stat.S_ISDIR

        def _scan_dir(dir_str: str, dir_st: os.stat_result) -> None:
            entries.append((dir_str, dir_st.st_ino, dir_st.st_mtime_ns, dir_st.st_ctime_ns, dir_st.st_size))
            try:
                with os.scandir(dir_str) as it:
                    children = sorted(it, key=lambda e: e.name)
            except OSError:
                entries.append((dir_str, "unreadable"))
                return
            for child in children:
                if child.name == "__pycache__":
                    continue
                try:
                    cst = child.stat(follow_symlinks=True)
                except OSError:
                    entries.append((child.path, None))
                    continue
                if s_isdir(cst.st_mode):
                    _scan_dir(child.path, cst)
                else:
                    entries.append((child.path, cst.st_ino, cst.st_mtime_ns, cst.st_ctime_ns, cst.st_size))

        for path_str in self._watched_str_paths:
            try:
                st = os.stat(path_str)
            except OSError:
                entries.append((path_str, None))
                continue
            if s_isdir(st.st_mode):
                _scan_dir(path_str, st)
            else:
                entries.append((path_str, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size))
        return tuple(entries)

    def _build_latch_cache_key(self) -> tuple[Any, ...]:
        receipt_sig = self._stat_str_sig(self._receipt_str_path)
        manifest_sig = self._stat_str_sig(self._manifest_str_path)
        pub_sig = self._stat_str_sig(self._pub_str_path) if self._pub_str_path is not None else None
        watched_sig = self._collect_watched_files_stat_sig()
        return (
            receipt_sig,
            manifest_sig,
            pub_sig,
            watched_sig,
            self._require_signed_manifest(),
            self.gate_config.signing_kid,
            self.gate_config.receipt_ttl_s,
        )

    def validate_latch(self, *, now_epoch: float | None = None) -> tuple[bool, str, GateReceipt | None]:
        """Verify signed `gate_receipt.json`, PASS stages, TTL, live fingerprint, and `ROBOT.md` signature.

        Uses a fail-closed stat-keyed cache (`latch_cache_ttl_s`, default 1.0s) keyed by
        receipt stat (inode/mtime_ns/ctime_ns/size), manifest & public key stat, and watched
        workspace files stat signature. Any file modification, creation, deletion, or TTL
        expiry immediately invalidates the cache and triggers full cryptographic verification.
        """
        now = time.time() if now_epoch is None else float(now_epoch)
        cache_ttl = float(self.ros_config.latch_cache_ttl_s)
        cache_key: tuple[Any, ...] | None = None
        if cache_ttl > 0.0:
            cache_key = self._build_latch_cache_key()
            mono_now = time.monotonic()
            if (
                self._latch_cache_sig is not None
                and self._latch_cache_receipt is not None
                and cache_key == self._latch_cache_sig
                and (mono_now - self._latch_cache_monotonic) <= cache_ttl
            ):
                cached_receipt = self._latch_cache_receipt
                age_s = now - cached_receipt.epoch_s
                if -60.0 <= age_s <= self.gate_config.receipt_ttl_s:
                    return True, "latch_verified", cached_receipt

        # Cache miss, stat change, or TTL expiry -> invalidate & run full verification (fail-closed)
        self._latch_cache_sig = None
        self._latch_cache_receipt = None

        if not self.receipt_path.exists():
            return (
                False,
                "HARD_RECEIPT_LATCH_INVALID: no gate_receipt.json found; run `robot-gate check` first",
                None,
            )
        try:
            receipt = GateReceipt.load(self.receipt_path)
        except Exception as exc:
            return False, f"HARD_RECEIPT_LATCH_INVALID: gate_receipt.json unreadable ({exc})", None

        require_signed = self._require_signed_manifest()
        pub_path = (
            (self.root / self.gate_config.public_key_path)
            if self.gate_config.public_key_path
            else None
        )
        if require_signed and (pub_path is None or not pub_path.exists()):
            return (
                False,
                f"HARD_RECEIPT_LATCH_INVALID: public key required for signed verification ({pub_path})",
                receipt,
            )
        if pub_path is not None and not require_signed and not pub_path.exists():
            pub_path = None

        sig_ok, sig_msg = verify_receipt_signature(receipt, pub_path)
        if not sig_ok:
            return False, f"HARD_RECEIPT_LATCH_INVALID: receipt signature failed ({sig_msg})", receipt

        allow_sim_only = bool(getattr(self.ros_config, "allow_sim_only_receipt", False))
        receipt_ok = bool(receipt.passed or (allow_sim_only and getattr(receipt, "sim_only_passed", False)))
        if not receipt_ok:
            if not receipt.passed and receipt.stage_status("hardware_drift") == "NOT_MEASURED":
                return (
                    False,
                    "HARD_RECEIPT_LATCH_INVALID: Stage 2 hardware_drift is NOT_MEASURED — run 'robot-gate check --live' before arming live motion",
                    receipt,
                )
            failed = [s.name for s in receipt.stages if not s.passed]
            return (
                False,
                f"HARD_RECEIPT_LATCH_INVALID: latest gate receipt FAILED stages: {', '.join(failed)}",
                receipt,
            )

        if not _is_finite_number(receipt.epoch_s):
            return False, "HARD_RECEIPT_LATCH_INVALID: receipt epoch_s is non-finite", receipt
        age_s = now - receipt.epoch_s
        if age_s > self.gate_config.receipt_ttl_s:
            return (
                False,
                f"HARD_RECEIPT_LATCH_INVALID: gate receipt expired ({int(age_s)}s > TTL {self.gate_config.receipt_ttl_s}s)",
                receipt,
            )
        if age_s < -60.0:
            return (
                False,
                f"HARD_RECEIPT_LATCH_INVALID: gate receipt timestamp is in the future ({int(-age_s)}s ahead)",
                receipt,
            )

        live_fp = compute_fingerprint(
            self.root, [Path(p) for p in self.gate_config.watched_paths]
        ).digest
        if live_fp != receipt.fingerprint:
            return (
                False,
                f"HARD_RECEIPT_LATCH_INVALID: workspace changed since check (live={live_fp[:12]} != receipt={receipt.fingerprint[:12]})",
                receipt,
            )

        if require_signed:
            msig = verify_manifest_signature(
                self.manifest_path,
                pub_path,
                expected_kid=self.gate_config.signing_kid,
            )
            if not msig.valid:
                return (
                    False,
                    f"MANIFEST_SIGNATURE_INVALID: ROBOT.md Ed25519 signature failed ({msig.reason})",
                    receipt,
                )

        if cache_ttl > 0.0:
            self._latch_cache_sig = cache_key if cache_key is not None else self._build_latch_cache_key()
            self._latch_cache_monotonic = time.monotonic()
            self._latch_cache_receipt = receipt

        return True, "latch_verified", receipt

    def _emit_verdict(
        self,
        *,
        decision: str,
        republish_allowed: bool,
        command_type: str,
        topic_in: str,
        topic_out: str | None,
        reason: str,
        reason_code: str,
        min_margin_m: float | None,
        violator: str | None,
        checked_points: int,
        kernel: str,
        trust_level: TrustLevel,
        speed_scale: float,
        clamped: bool,
        sanitized_command: dict[str, Any] | None,
        latch_valid: bool,
        receipt_fingerprint: str | None,
        shadow_would_allow: bool | None = None,
        extra_audit: dict[str, Any] | None = None,
    ) -> ROS2Verdict:
        audit_details: dict[str, Any] = {
            "robot_id": self.active_robot_id,
            "command_type": command_type,
            "topic_in": topic_in,
            "topic_out": topic_out if republish_allowed else None,
            "republish_allowed": bool(republish_allowed),
            "reason_code": reason_code,
            "reason": reason,
            "min_margin_m": _safe_json_float(min_margin_m),
            "violator": violator,
            "checked_points": int(checked_points),
            "kernel": kernel,
            "trust_level": trust_level.name,
            "speed_scale": _safe_json_float(speed_scale) or 0.0,
            "clamped": bool(clamped),
            "latch_valid": bool(latch_valid),
            "receipt_fingerprint": receipt_fingerprint[:16] if receipt_fingerprint else None,
            "shadow_would_allow": shadow_would_allow,
            "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
        }
        if extra_audit:
            for k, v in extra_audit.items():
                if isinstance(v, float) and not math.isfinite(v):
                    audit_details[k] = None
                else:
                    audit_details[k] = v

        if self.ros_config.audit_async and self._audit_queue is not None:
            event_name = f"ros2.{command_type.lower()}"
            audit_hash = hashlib.sha256(
                json.dumps(
                    {"event": event_name, "decision": decision, "details": audit_details},
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            self._audit_queue.put((self.audit_path, event_name, decision, audit_details))
        else:
            rec = append_audit_record(
                self.audit_path,
                event=f"ros2.{command_type.lower()}",
                decision=decision,
                details=audit_details,
            )
            audit_hash = rec["hash"]
        return ROS2Verdict(
            decision=decision,
            allowed=(decision == "ALLOW"),
            republish_allowed=bool(republish_allowed),
            command_type=command_type,
            topic_in=topic_in,
            topic_out=topic_out if republish_allowed else None,
            reason=reason,
            reason_code=reason_code,
            min_margin_m=_safe_json_float(min_margin_m),
            violator=violator,
            checked_points=int(checked_points),
            kernel=kernel,
            trust_level=trust_level.name,
            speed_scale=float(speed_scale),
            clamped=bool(clamped),
            sanitized_command=sanitized_command if republish_allowed else None,
            latch_valid=bool(latch_valid),
            receipt_fingerprint=receipt_fingerprint,
            audit_hash=audit_hash,
            shadow_would_allow=shadow_would_allow,
            safety_boundary=SAFETY_BOUNDARY_STATEMENT,
        )

    def _preflight_common(
        self,
        *,
        command_type: str,
        topic_in: str,
        now_epoch: float | None = None,
    ) -> tuple[
        ROS2Verdict | None,
        EmbodimentSpec | None,
        TrustLevel,
        float,
        bool,
        str | None,
    ]:
        """Run E-stop, manifest/envelope validity, hard receipt latch, and trust lookup."""
        self._refresh_trust_ladder_if_changed()
        trust_rec = self.trust_ladder.get(self.active_robot_id)
        trust_lvl = trust_rec.level
        speed_scale = float(TRUST_POLICIES[trust_lvl].speed_scale)
        default_kernel = "rust:graft_core" if rust_kernel_active() else "python:bounded_embodiment"

        if self.estop_latched:
            verdict = self._emit_verdict(
                decision="DENY",
                republish_allowed=False,
                command_type=command_type,
                topic_in=topic_in,
                topic_out=None,
                reason=f"SOFTWARE_ESTOP_LATCHED: {self.estop_reason or 'hold active'}",
                reason_code="SOFTWARE_ESTOP_LATCHED",
                min_margin_m=None,
                violator="software_estop",
                checked_points=0,
                kernel=default_kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=False,
                sanitized_command=None,
                latch_valid=False,
                receipt_fingerprint=None,
            )
            return verdict, None, trust_lvl, speed_scale, False, None

        if self.embodiment is None or self._manifest_error is not None:
            verdict = self._emit_verdict(
                decision="DENY",
                republish_allowed=False,
                command_type=command_type,
                topic_in=topic_in,
                topic_out=None,
                reason=self._manifest_error or "ROBOT.md manifest not loaded",
                reason_code="INVALID_ENVELOPE_BOX",
                min_margin_m=None,
                violator="manifest",
                checked_points=0,
                kernel=default_kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=False,
                sanitized_command=None,
                latch_valid=False,
                receipt_fingerprint=None,
            )
            return verdict, None, trust_lvl, speed_scale, False, None

        # Re-check geometry validity in case caller mutated embodiment in memory
        geom_ok, geom_msg = self._validate_embodiment_geometry(self.embodiment)
        if not geom_ok:
            verdict = self._emit_verdict(
                decision="DENY",
                republish_allowed=False,
                command_type=command_type,
                topic_in=topic_in,
                topic_out=None,
                reason=geom_msg,
                reason_code="INVALID_ENVELOPE_BOX",
                min_margin_m=None,
                violator="envelope_box",
                checked_points=0,
                kernel=default_kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=False,
                sanitized_command=None,
                latch_valid=False,
                receipt_fingerprint=None,
            )
            return verdict, None, trust_lvl, speed_scale, False, None

        latch_valid = True
        receipt_fp: str | None = None
        if self.ros_config.require_hard_latch:
            latch_ok, latch_msg, receipt = self.validate_latch(now_epoch=now_epoch)
            latch_valid = latch_ok
            receipt_fp = receipt.fingerprint if receipt is not None else None
            if not latch_ok:
                code = (
                    "MANIFEST_SIGNATURE_INVALID"
                    if latch_msg.startswith("MANIFEST_SIGNATURE_INVALID")
                    else "HARD_RECEIPT_LATCH_INVALID"
                )
                verdict = self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type=command_type,
                    topic_in=topic_in,
                    topic_out=None,
                    reason=latch_msg,
                    reason_code=code,
                    min_margin_m=None,
                    violator="hard_receipt_latch",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=False,
                    receipt_fingerprint=receipt_fp,
                )
                return verdict, None, trust_lvl, speed_scale, False, receipt_fp

        return None, self.embodiment, trust_lvl, speed_scale, latch_valid, receipt_fp

    def _exclusions_tuples(
        self, emb: EmbodimentSpec
    ) -> list[tuple[str, tuple[float, float, float], tuple[float, float, float]]]:
        return [(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions]

    def _check_frame(self, frame_id: str) -> tuple[bool, str]:
        expected = self.ros_config.expected_frame_id
        if expected and frame_id and frame_id != expected:
            return False, f"FRAME_MISMATCH: command frame '{frame_id}' != expected '{expected}'"
        return True, "ok"

    # ------------------------------------------------------------------ 1. PoseStamped
    def evaluate_pose_stamped(
        self,
        pose_msg: Any,
        *,
        current_xyz_m: Sequence[float] | None = None,
        velocity_mps: float | None = None,
        force_n: float = 0.0,
        tool_name: str = "arm.move_bounded",
        samples_per_segment: int | None = None,
        topic_in: str | None = None,
        now_epoch: float | None = None,
    ) -> ROS2Verdict:
        """Evaluate a ROS 2 `geometry_msgs/PoseStamped` (native object or dict)."""
        with self._lock:
            tin = topic_in or self.ros_config.in_pose_topic
            tout = self.ros_config.out_pose_topic
            early, emb, trust_lvl, speed_scale, latch_valid, receipt_fp = self._preflight_common(
                command_type="PoseStamped", topic_in=tin, now_epoch=now_epoch
            )
            if early is not None:
                return early
            assert emb is not None
            default_kernel = "rust:graft_core" if rust_kernel_active() else "python:bounded_embodiment"

            frame_id = _extract_frame_id(pose_msg)
            frame_ok, frame_msg = self._check_frame(frame_id)
            if not frame_ok:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason=frame_msg,
                    reason_code="FRAME_MISMATCH",
                    min_margin_m=None,
                    violator="frame_id",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if tool_name not in emb.allowed_tools:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason=f"TOOL_NOT_ALLOWED: '{tool_name}' not in ROBOT.md allowed_tools",
                    reason_code="TOOL_NOT_ALLOWED",
                    min_margin_m=None,
                    violator=tool_name,
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            pose_obj = _extract_attr_or_key(pose_msg, "pose")
            if pose_obj is not None:
                pos_raw = _extract_attr_or_key(pose_obj, "position")
                ori_raw = _extract_attr_or_key(pose_obj, "orientation")
            else:
                pos_raw = _extract_attr_or_key(pose_msg, "position", pose_msg)
                ori_raw = _extract_attr_or_key(pose_msg, "orientation")

            target_xyz = _extract_vec3(pos_raw)
            quat = _extract_quaternion(ori_raw)
            if target_xyz is None or quat is None or not _is_finite_number(force_n):
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason="NON_FINITE_COMMAND: PoseStamped position, orientation, or force is malformed/non-finite",
                    reason_code="NON_FINITE_COMMAND",
                    min_margin_m=None,
                    violator="non_finite_pose",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if velocity_mps is not None and not _is_finite_number(velocity_mps):
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason="NON_FINITE_COMMAND: velocity_mps is non-finite",
                    reason_code="NON_FINITE_COMMAND",
                    min_margin_m=None,
                    violator="non_finite_velocity",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if float(force_n) < 0.0 or float(force_n) > emb.max_contact_force_n:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason=f"FORCE_LIMIT_EXCEEDED: {float(force_n):.2f}N outside [0, {emb.max_contact_force_n:.2f}]N",
                    reason_code="FORCE_LIMIT_EXCEEDED",
                    min_margin_m=None,
                    violator="contact_force",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if velocity_mps is not None and (
                float(velocity_mps) < 0.0 or float(velocity_mps) > emb.max_tcp_velocity_mps + 1e-9
            ):
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        f"VELOCITY_LIMIT_EXCEEDED: {float(velocity_mps):.3f}m/s exceeds "
                        f"ROBOT.md limit {emb.max_tcp_velocity_mps:.3f}m/s"
                    ),
                    reason_code="VELOCITY_LIMIT_EXCEEDED",
                    min_margin_m=None,
                    violator="tcp_velocity",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            waypoints: list[tuple[float, float, float]] = []
            if current_xyz_m is not None:
                start_xyz = _extract_vec3(current_xyz_m)
                if start_xyz is None:
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="PoseStamped",
                        topic_in=tin,
                        topic_out=None,
                        reason="NON_FINITE_COMMAND: current_xyz_m is malformed/non-finite",
                        reason_code="NON_FINITE_COMMAND",
                        min_margin_m=None,
                        violator="current_xyz_m",
                        checked_points=0,
                        kernel=default_kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                    )
                waypoints.append(start_xyz)
            waypoints.append(target_xyz)

            samples = int(samples_per_segment or self.ros_config.swept_samples_per_segment)
            ok, min_margin, violator, checked, kernel = check_swept_path_fast(
                waypoints,
                emb.workspace.bmin,
                emb.workspace.bmax,
                self._exclusions_tuples(emb),
                samples_per_segment=samples,
            )

            if not ok:
                is_ws = violator in ("workspace_keep_in", "WORKSPACE_BOUNDARY")
                reason_code = "WORKSPACE_VIOLATION" if is_ws else "KEEPOUT_VIOLATION"
                if violator and violator.startswith("INVALID_"):
                    reason_code = "INVALID_ENVELOPE_BOX"
                elif violator == "NON_FINITE_COORDINATE":
                    reason_code = "NON_FINITE_COMMAND"
                shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason=f"{reason_code}: target {target_xyz} rejected by '{violator}' (h={min_margin:.4f}m)",
                    reason_code=reason_code,
                    min_margin_m=min_margin,
                    violator=violator,
                    checked_points=checked,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=shadow,
                )

            if trust_lvl == TrustLevel.L0_OBSERVE or not TRUST_POLICIES[trust_lvl].motion_allowed:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="PoseStamped",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        "L0_OBSERVE_SHADOW_DENY: pose passed geometry check "
                        f"(h={min_margin:.4f}m) in shadow mode, but physical republish is blocked at L0_OBSERVE (0% speed)"
                    ),
                    reason_code="L0_OBSERVE_SHADOW_DENY",
                    min_margin_m=min_margin,
                    violator="trust_ladder_L0_OBSERVE",
                    checked_points=checked,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=0.0,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=True,
                )

            eff_vel_limit = emb.max_tcp_velocity_mps * speed_scale
            clamped = False
            scaled_vel = velocity_mps
            if velocity_mps is not None and float(velocity_mps) > eff_vel_limit:
                scaled_vel = eff_vel_limit
                clamped = True

            self._last_approved_xyz_m = target_xyz
            sanitized = {
                "header": {"frame_id": frame_id or self.ros_config.expected_frame_id or "base_link"},
                "pose": {
                    "position": {"x": target_xyz[0], "y": target_xyz[1], "z": target_xyz[2]},
                    "orientation": {"x": quat[0], "y": quat[1], "z": quat[2], "w": quat[3]},
                },
                "effective_max_velocity_mps": round(eff_vel_limit, 6),
                "velocity_mps": round(float(scaled_vel), 6) if scaled_vel is not None else None,
            }
            return self._emit_verdict(
                decision="ALLOW",
                republish_allowed=True,
                command_type="PoseStamped",
                topic_in=tin,
                topic_out=tout,
                reason=(
                    f"ALLOW: PoseStamped verified via {kernel} (h={min_margin:.4f}m, "
                    f"{trust_lvl.name} speed_scale={int(round(speed_scale * 100))}%)"
                ),
                reason_code="OK",
                min_margin_m=min_margin,
                violator=None,
                checked_points=checked,
                kernel=kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=clamped,
                sanitized_command=sanitized,
                latch_valid=latch_valid,
                receipt_fingerprint=receipt_fp,
            )

    # ------------------------------------------------------------------ 2. Twist
    def evaluate_twist(
        self,
        twist_msg: Any,
        *,
        topic_in: str | None = None,
        now_epoch: float | None = None,
    ) -> ROS2Verdict:
        """Evaluate a ROS 2 `geometry_msgs/Twist` or `TwistStamped` (native object or dict).

        Hard-DENYs non-finite commands or velocities exceeding ROBOT.md absolute ceilings.
        Applies Trust Ladder proportional clamping (`L1`=30%, `L2`=60%, `L3`=100%) on the
        republished command and blocks all physical republishing at `L0_OBSERVE` (0%).
        """
        with self._lock:
            tin = topic_in or self.ros_config.in_twist_topic
            tout = self.ros_config.out_twist_topic
            early, emb, trust_lvl, speed_scale, latch_valid, receipt_fp = self._preflight_common(
                command_type="Twist", topic_in=tin, now_epoch=now_epoch
            )
            if early is not None:
                return early
            assert emb is not None
            kernel = "rust:graft_core" if rust_kernel_active() else "python:bounded_embodiment"

            frame_id = _extract_frame_id(twist_msg)
            frame_ok, frame_msg = self._check_frame(frame_id)
            if not frame_ok:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="Twist",
                    topic_in=tin,
                    topic_out=None,
                    reason=frame_msg,
                    reason_code="FRAME_MISMATCH",
                    min_margin_m=None,
                    violator="frame_id",
                    checked_points=0,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            inner = _extract_attr_or_key(twist_msg, "twist")
            src = inner if inner is not None else twist_msg
            lin = _extract_vec3(_extract_attr_or_key(src, "linear"))
            ang = _extract_vec3(_extract_attr_or_key(src, "angular"))
            if lin is None or ang is None:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="Twist",
                    topic_in=tin,
                    topic_out=None,
                    reason="NON_FINITE_COMMAND: Twist linear or angular velocity is missing or non-finite",
                    reason_code="NON_FINITE_COMMAND",
                    min_margin_m=None,
                    violator="non_finite_twist",
                    checked_points=0,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            v_norm = math.sqrt(lin[0] ** 2 + lin[1] ** 2 + lin[2] ** 2)
            w_norm = math.sqrt(ang[0] ** 2 + ang[1] ** 2 + ang[2] ** 2)
            max_lin = float(emb.max_tcp_velocity_mps)
            max_ang = float(self.ros_config.max_angular_velocity_radps)

            if not (math.isfinite(v_norm) and math.isfinite(w_norm)):
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="Twist",
                    topic_in=tin,
                    topic_out=None,
                    reason="NON_FINITE_COMMAND: Twist velocity norm overflow",
                    reason_code="NON_FINITE_COMMAND",
                    min_margin_m=None,
                    violator="non_finite_twist",
                    checked_points=1,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if v_norm > max_lin + 1e-9:
                shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="Twist",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        f"TWIST_LINEAR_VELOCITY_EXCEEDED: ||v||={v_norm:.3f}m/s exceeds "
                        f"ROBOT.md limit {max_lin:.3f}m/s"
                    ),
                    reason_code="TWIST_LINEAR_VELOCITY_EXCEEDED",
                    min_margin_m=None,
                    violator="linear_velocity",
                    checked_points=1,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=shadow,
                    extra_audit={"linear_speed_mps": round(v_norm, 6), "max_linear_mps": max_lin},
                )

            if w_norm > max_ang + 1e-9:
                shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="Twist",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        f"TWIST_ANGULAR_VELOCITY_EXCEEDED: ||w||={w_norm:.3f}rad/s exceeds "
                        f"limit {max_ang:.3f}rad/s"
                    ),
                    reason_code="TWIST_ANGULAR_VELOCITY_EXCEEDED",
                    min_margin_m=None,
                    violator="angular_velocity",
                    checked_points=1,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=shadow,
                    extra_audit={"angular_speed_radps": round(w_norm, 6), "max_angular_radps": max_ang},
                )

            if trust_lvl == TrustLevel.L0_OBSERVE or not TRUST_POLICIES[trust_lvl].motion_allowed:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="Twist",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        "L0_OBSERVE_SHADOW_DENY: Twist within velocity ceiling in shadow mode, "
                        "but physical republish is blocked at L0_OBSERVE (0% speed)"
                    ),
                    reason_code="L0_OBSERVE_SHADOW_DENY",
                    min_margin_m=None,
                    violator="trust_ladder_L0_OBSERVE",
                    checked_points=1,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=0.0,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=True,
                )

            eff_max_lin = max_lin * speed_scale
            eff_max_ang = max_ang * speed_scale
            clamped = False

            out_lin = lin
            if v_norm > eff_max_lin + 1e-12 and v_norm > 0.0:
                ratio = eff_max_lin / v_norm
                out_lin = (lin[0] * ratio, lin[1] * ratio, lin[2] * ratio)
                clamped = True

            out_ang = ang
            if w_norm > eff_max_ang + 1e-12 and w_norm > 0.0:
                ratio = eff_max_ang / w_norm
                out_ang = (ang[0] * ratio, ang[1] * ratio, ang[2] * ratio)
                clamped = True

            sanitized = {
                "linear": {"x": out_lin[0], "y": out_lin[1], "z": out_lin[2]},
                "angular": {"x": out_ang[0], "y": out_ang[1], "z": out_ang[2]},
                "effective_max_linear_mps": round(eff_max_lin, 6),
                "effective_max_angular_radps": round(eff_max_ang, 6),
                "clamped": clamped,
            }
            clamp_note = " (clamped to Trust Ladder cap)" if clamped else ""
            return self._emit_verdict(
                decision="ALLOW",
                republish_allowed=True,
                command_type="Twist",
                topic_in=tin,
                topic_out=tout,
                reason=(
                    f"ALLOW: Twist verified (||v||={v_norm:.3f}m/s, ||w||={w_norm:.3f}rad/s, "
                    f"{trust_lvl.name} speed_scale={int(round(speed_scale * 100))}%){clamp_note}"
                ),
                reason_code="OK",
                min_margin_m=None,
                violator=None,
                checked_points=1,
                kernel=kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=clamped,
                sanitized_command=sanitized,
                latch_valid=latch_valid,
                receipt_fingerprint=receipt_fp,
                extra_audit={
                    "linear_speed_in_mps": round(v_norm, 6),
                    "angular_speed_in_radps": round(w_norm, 6),
                    "effective_max_linear_mps": round(eff_max_lin, 6),
                    "effective_max_angular_radps": round(eff_max_ang, 6),
                },
            )

    # ------------------------------------------------------------------ 3. JointTrajectory
    def evaluate_joint_trajectory(
        self,
        traj_msg: Any,
        *,
        fk_fn: Callable[[Sequence[float]], Sequence[float]] | None = None,
        cartesian_waypoints: Sequence[Sequence[float]] | None = None,
        samples_per_segment: int | None = None,
        topic_in: str | None = None,
        now_epoch: float | None = None,
    ) -> ROS2Verdict:
        """Evaluate a ROS 2 `trajectory_msgs/JointTrajectory` (native object or dict).

        Checks finiteness, monotonic timing, explicit & finite-difference joint velocities,
        Cartesian swept-path bounds & keep-outs via Rust `graft-core` (using `cartesian_waypoints`,
        per-point `tcp_xyz_m`, or `fk_fn`), hard receipt latch, and Trust Ladder time-scaling.
        """
        with self._lock:
            tin = topic_in or self.ros_config.in_trajectory_topic
            tout = self.ros_config.out_trajectory_topic
            early, emb, trust_lvl, speed_scale, latch_valid, receipt_fp = self._preflight_common(
                command_type="JointTrajectory", topic_in=tin, now_epoch=now_epoch
            )
            if early is not None:
                return early
            assert emb is not None
            default_kernel = "rust:graft_core" if rust_kernel_active() else "python:bounded_embodiment"

            frame_id = _extract_frame_id(traj_msg)
            frame_ok, frame_msg = self._check_frame(frame_id)
            if not frame_ok:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="JointTrajectory",
                    topic_in=tin,
                    topic_out=None,
                    reason=frame_msg,
                    reason_code="FRAME_MISMATCH",
                    min_margin_m=None,
                    violator="frame_id",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            joint_names_raw = _extract_attr_or_key(traj_msg, "joint_names", [])
            joint_names = [str(j) for j in (joint_names_raw or [])]
            points_raw = _extract_attr_or_key(traj_msg, "points", [])
            points = list(points_raw) if points_raw is not None else []
            if not points:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="JointTrajectory",
                    topic_in=tin,
                    topic_out=None,
                    reason="EMPTY_TRAJECTORY: JointTrajectory contains zero points",
                    reason_code="EMPTY_TRAJECTORY",
                    min_margin_m=None,
                    violator="empty_points",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            parsed_points: list[dict[str, Any]] = []
            prev_t: float | None = None
            prev_pos: list[float] | None = None
            max_jvel = float(self.ros_config.max_joint_velocity_radps)
            peak_jvel = 0.0
            explicit_fk = fk_fn or self.fk_fn
            default_fk = None if explicit_fk is not None else resolve_default_fk(emb.name)
            default_fk_min_dof = _default_fk_min_dof(emb.name) if default_fk is not None else 0
            derived_xyz: list[tuple[float, float, float]] = []
            fk_source: str | None = None

            for idx, pt in enumerate(points):
                pos_raw = _extract_attr_or_key(pt, "positions", [])
                vel_raw = _extract_attr_or_key(pt, "velocities", [])
                acc_raw = _extract_attr_or_key(pt, "accelerations", [])
                eff_raw = _extract_attr_or_key(pt, "effort", [])

                pos_seq = list(pos_raw) if pos_raw is not None else []
                vel_seq = list(vel_raw) if vel_raw is not None else []
                acc_seq = list(acc_raw) if acc_raw is not None else []
                eff_seq = list(eff_raw) if eff_raw is not None else []

                if not pos_seq:
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="JointTrajectory",
                        topic_in=tin,
                        topic_out=None,
                        reason=f"MALFORMED_TRAJECTORY: point[{idx}] has empty positions",
                        reason_code="MALFORMED_TRAJECTORY",
                        min_margin_m=None,
                        violator=f"point_{idx}",
                        checked_points=idx,
                        kernel=default_kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                    )
                if joint_names and len(pos_seq) != len(joint_names):
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="JointTrajectory",
                        topic_in=tin,
                        topic_out=None,
                        reason=(
                            f"MALFORMED_TRAJECTORY: point[{idx}] positions length {len(pos_seq)} "
                            f"!= joint_names length {len(joint_names)}"
                        ),
                        reason_code="MALFORMED_TRAJECTORY",
                        min_margin_m=None,
                        violator=f"point_{idx}",
                        checked_points=idx,
                        kernel=default_kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                    )

                if not (
                    all(_is_finite_number(v) for v in pos_seq)
                    and all(_is_finite_number(v) for v in vel_seq)
                    and all(_is_finite_number(v) for v in acc_seq)
                    and all(_is_finite_number(v) for v in eff_seq)
                ):
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="JointTrajectory",
                        topic_in=tin,
                        topic_out=None,
                        reason=f"NON_FINITE_COMMAND: JointTrajectory point[{idx}] contains NaN/Inf/invalid value",
                        reason_code="NON_FINITE_COMMAND",
                        min_margin_m=None,
                        violator=f"point_{idx}",
                        checked_points=idx,
                        kernel=default_kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                    )

                t_s = _extract_time_from_start_s(pt)
                if t_s is None or t_s < 0.0:
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="JointTrajectory",
                        topic_in=tin,
                        topic_out=None,
                        reason=f"INVALID_TRAJECTORY_TIMING: point[{idx}] has invalid time_from_start ({t_s})",
                        reason_code="INVALID_TRAJECTORY_TIMING",
                        min_margin_m=None,
                        violator=f"point_{idx}_time",
                        checked_points=idx,
                        kernel=default_kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                    )

                pos_f = [float(v) for v in pos_seq]
                vel_f = [float(v) for v in vel_seq]
                acc_f = [float(v) for v in acc_seq]
                eff_f = [float(v) for v in eff_seq]

                # Explicit joint velocity limit check
                for j_idx, jv in enumerate(vel_f):
                    av = abs(jv)
                    if av > peak_jvel:
                        peak_jvel = av
                    if av > max_jvel + 1e-9:
                        jname = joint_names[j_idx] if j_idx < len(joint_names) else f"joint_{j_idx}"
                        shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=(
                                f"JOINT_VELOCITY_EXCEEDED: point[{idx}] {jname} vel={av:.3f}rad/s "
                                f"exceeds limit {max_jvel:.3f}rad/s"
                            ),
                            reason_code="JOINT_VELOCITY_EXCEEDED",
                            min_margin_m=None,
                            violator=jname,
                            checked_points=idx + 1,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                            shadow_would_allow=shadow,
                        )

                # Finite-difference joint velocity check between consecutive points
                if prev_t is not None and prev_pos is not None:
                    if len(pos_f) != len(prev_pos):
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"MALFORMED_TRAJECTORY: inconsistent DOF across points at index {idx}",
                            reason_code="MALFORMED_TRAJECTORY",
                            min_margin_m=None,
                            violator=f"point_{idx}",
                            checked_points=idx,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                        )
                    dt = t_s - prev_t
                    if dt < 0.0:
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"INVALID_TRAJECTORY_TIMING: non-monotonic time_from_start at point[{idx}]",
                            reason_code="INVALID_TRAJECTORY_TIMING",
                            min_margin_m=None,
                            violator=f"point_{idx}_time",
                            checked_points=idx,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                        )
                    max_dq = max(abs(a - b) for a, b in zip(pos_f, prev_pos))
                    if dt == 0.0 and max_dq > 1e-6:
                        shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"JOINT_VELOCITY_EXCEEDED: zero dt step with delta_q={max_dq:.4f}rad at point[{idx}]",
                            reason_code="JOINT_VELOCITY_EXCEEDED",
                            min_margin_m=None,
                            violator=f"point_{idx}_zero_dt",
                            checked_points=idx + 1,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                            shadow_would_allow=shadow,
                        )
                    if dt > 0.0:
                        fd_vel = max_dq / dt
                        if fd_vel > peak_jvel:
                            peak_jvel = fd_vel
                        if fd_vel > max_jvel + 1e-9:
                            shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                            return self._emit_verdict(
                                decision="DENY",
                                republish_allowed=False,
                                command_type="JointTrajectory",
                                topic_in=tin,
                                topic_out=None,
                                reason=(
                                    f"JOINT_VELOCITY_EXCEEDED: finite-diff velocity {fd_vel:.3f}rad/s "
                                    f"at point[{idx}] exceeds limit {max_jvel:.3f}rad/s"
                                ),
                                reason_code="JOINT_VELOCITY_EXCEEDED",
                                min_margin_m=None,
                                violator=f"segment_{idx-1}_{idx}",
                                checked_points=idx + 1,
                                kernel=default_kernel,
                                trust_level=trust_lvl,
                                speed_scale=speed_scale,
                                clamped=False,
                                sanitized_command=None,
                                latch_valid=latch_valid,
                                receipt_fingerprint=receipt_fp,
                                shadow_would_allow=shadow,
                            )

                prev_t = t_s
                prev_pos = pos_f
                parsed_points.append(
                    {
                        "positions": pos_f,
                        "velocities": vel_f,
                        "accelerations": acc_f,
                        "effort": eff_f,
                        "time_from_start_s": t_s,
                    }
                )

                # Extract per-point Cartesian TCP pose if supplied or via FK
                pt_xyz_raw = _extract_attr_or_key(pt, "tcp_xyz_m")
                if pt_xyz_raw is None:
                    pt_xyz_raw = _extract_attr_or_key(pt, "cartesian_xyz_m")
                if pt_xyz_raw is not None:
                    pt_xyz = _extract_vec3(pt_xyz_raw)
                    if pt_xyz is None:
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"NON_FINITE_COMMAND: point[{idx}] tcp_xyz_m is non-finite",
                            reason_code="NON_FINITE_COMMAND",
                            min_margin_m=None,
                            violator=f"point_{idx}_tcp",
                            checked_points=idx,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                        )
                    derived_xyz.append(pt_xyz)
                    fk_source = fk_source or "tcp_xyz_m"
                elif cartesian_waypoints is None and (
                    explicit_fk is not None
                    or (default_fk is not None and len(pos_f) >= default_fk_min_dof)
                ):
                    chosen_fk = explicit_fk if explicit_fk is not None else default_fk
                    assert chosen_fk is not None
                    fk_source = "explicit_fk" if explicit_fk is not None else f"builtin:{emb.name}"
                    try:
                        fk_xyz = _extract_vec3(chosen_fk(pos_f))
                    except Exception as exc:
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"FK_EVALUATION_FAILED: {exc}",
                            reason_code="FK_EVALUATION_FAILED",
                            min_margin_m=None,
                            violator="fk_fn",
                            checked_points=idx,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                        )
                    if fk_xyz is None:
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"NON_FINITE_COMMAND: fk_fn returned non-finite XYZ at point[{idx}]",
                            reason_code="NON_FINITE_COMMAND",
                            min_margin_m=None,
                            violator="fk_fn",
                            checked_points=idx,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                        )
                    derived_xyz.append(fk_xyz)

            # Resolve Cartesian waypoints for swept-path verification
            swept_xyz: list[tuple[float, float, float]] = []
            if cartesian_waypoints is not None:
                for w_idx, w in enumerate(cartesian_waypoints):
                    vec = _extract_vec3(w)
                    if vec is None:
                        return self._emit_verdict(
                            decision="DENY",
                            republish_allowed=False,
                            command_type="JointTrajectory",
                            topic_in=tin,
                            topic_out=None,
                            reason=f"NON_FINITE_COMMAND: cartesian_waypoints[{w_idx}] is non-finite",
                            reason_code="NON_FINITE_COMMAND",
                            min_margin_m=None,
                            violator=f"waypoint_{w_idx}",
                            checked_points=w_idx,
                            kernel=default_kernel,
                            trust_level=trust_lvl,
                            speed_scale=speed_scale,
                            clamped=False,
                            sanitized_command=None,
                            latch_valid=latch_valid,
                            receipt_fingerprint=receipt_fp,
                        )
                    swept_xyz.append(vec)
            elif derived_xyz:
                swept_xyz = derived_xyz

            min_margin: float | None = None
            checked_points = len(parsed_points)
            kernel = default_kernel

            if self.ros_config.require_fk_for_joint_trajectory and (
                not swept_xyz
                or (cartesian_waypoints is None and len(derived_xyz) != len(parsed_points))
            ):
                shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="JointTrajectory",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        f"FK_REQUIRED: require_fk_for_joint_trajectory=True for embodiment '{emb.name}', "
                        "but no FK model (fk_fn or built-in analytical FK), cartesian_waypoints, "
                        "or complete per-point tcp_xyz_m was available"
                    ),
                    reason_code="FK_REQUIRED",
                    min_margin_m=None,
                    violator="missing_fk",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=shadow,
                )

            if swept_xyz:
                samples = int(samples_per_segment or self.ros_config.swept_samples_per_segment)
                ok, margin, violator, checked, kernel = check_swept_path_fast(
                    swept_xyz,
                    emb.workspace.bmin,
                    emb.workspace.bmax,
                    self._exclusions_tuples(emb),
                    samples_per_segment=samples,
                )
                min_margin = margin
                checked_points = checked
                if not ok:
                    reason_code = "SWEPT_PATH_VIOLATION"
                    if violator and violator.startswith("INVALID_"):
                        reason_code = "INVALID_ENVELOPE_BOX"
                    elif violator == "NON_FINITE_COORDINATE":
                        reason_code = "NON_FINITE_COMMAND"
                    shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="JointTrajectory",
                        topic_in=tin,
                        topic_out=None,
                        reason=(
                            f"{reason_code}: JointTrajectory swept path violated '{violator}' "
                            f"(h={margin:.4f}m across {checked} samples)"
                        ),
                        reason_code=reason_code,
                        min_margin_m=margin,
                        violator=violator,
                        checked_points=checked,
                        kernel=kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                        shadow_would_allow=shadow,
                    )

            if trust_lvl == TrustLevel.L0_OBSERVE or not TRUST_POLICIES[trust_lvl].motion_allowed:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="JointTrajectory",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        "L0_OBSERVE_SHADOW_DENY: JointTrajectory passed safety checks in shadow mode, "
                        "but physical republish is blocked at L0_OBSERVE (0% speed)"
                    ),
                    reason_code="L0_OBSERVE_SHADOW_DENY",
                    min_margin_m=min_margin,
                    violator="trust_ladder_L0_OBSERVE",
                    checked_points=checked_points,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=0.0,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=True,
                )

            # Time-scale trajectory deterministically according to Trust Ladder speed_scale
            clamped = speed_scale < 1.0
            scaled_points: list[dict[str, Any]] = []
            for p in parsed_points:
                scaled_t = p["time_from_start_s"] / speed_scale
                scaled_points.append(
                    {
                        "positions": list(p["positions"]),
                        "velocities": [v * speed_scale for v in p["velocities"]],
                        "accelerations": [a * (speed_scale**2) for a in p["accelerations"]],
                        "effort": list(p["effort"]),
                        "time_from_start_s": round(scaled_t, 6),
                        "time_from_start": _seconds_to_duration_dict(scaled_t),
                    }
                )

            sanitized = {
                "header": {"frame_id": frame_id or self.ros_config.expected_frame_id or "base_link"},
                "joint_names": joint_names,
                "points": scaled_points,
                "speed_scale_applied": speed_scale,
                "cartesian_checked": bool(swept_xyz),
                "fk_source": fk_source,
            }
            return self._emit_verdict(
                decision="ALLOW",
                republish_allowed=True,
                command_type="JointTrajectory",
                topic_in=tin,
                topic_out=tout,
                reason=(
                    f"ALLOW: JointTrajectory verified ({len(parsed_points)} pts, peak_jvel={peak_jvel:.3f}rad/s, "
                    f"cartesian_checked={bool(swept_xyz)}, {trust_lvl.name} speed_scale={int(round(speed_scale * 100))}%)"
                ),
                reason_code="OK",
                min_margin_m=min_margin,
                violator=None,
                checked_points=checked_points,
                kernel=kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=clamped,
                sanitized_command=sanitized,
                latch_valid=latch_valid,
                receipt_fingerprint=receipt_fp,
                extra_audit={
                    "point_count": len(parsed_points),
                    "peak_joint_vel_radps": round(peak_jvel, 6),
                    "cartesian_checked": bool(swept_xyz),
                    "fk_source": fk_source,
                },
            )

    # ------------------------------------------------------------------ 4. MoveIt 2 Cartesian Waypoints
    def evaluate_moveit_waypoints(
        self,
        waypoints: Sequence[Any],
        *,
        frame_id: str | None = None,
        velocity_mps: float | None = None,
        force_n: float = 0.0,
        tool_name: str = "arm.move_bounded",
        samples_per_segment: int | None = None,
        topic_in: str | None = None,
        now_epoch: float | None = None,
    ) -> ROS2Verdict:
        """Evaluate a MoveIt 2 `computeCartesianPath` / VLA waypoint sequence.

        Accepts a sequence of `PoseStamped`, `Pose`, dicts, or `(x, y, z)` tuples and
        performs full swept-path collision & workspace checks via Rust `graft-core`.
        """
        with self._lock:
            tin = topic_in or self.ros_config.in_trajectory_topic
            tout = self.ros_config.out_trajectory_topic
            early, emb, trust_lvl, speed_scale, latch_valid, receipt_fp = self._preflight_common(
                command_type="MoveItWaypoints", topic_in=tin, now_epoch=now_epoch
            )
            if early is not None:
                return early
            assert emb is not None
            default_kernel = "rust:graft_core" if rust_kernel_active() else "python:bounded_embodiment"

            resolved_frame = frame_id or ""
            if not resolved_frame and waypoints:
                resolved_frame = _extract_frame_id(waypoints[0])
            frame_ok, frame_msg = self._check_frame(resolved_frame)
            if not frame_ok:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason=frame_msg,
                    reason_code="FRAME_MISMATCH",
                    min_margin_m=None,
                    violator="frame_id",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if tool_name not in emb.allowed_tools:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason=f"TOOL_NOT_ALLOWED: '{tool_name}' not in ROBOT.md allowed_tools",
                    reason_code="TOOL_NOT_ALLOWED",
                    min_margin_m=None,
                    violator=tool_name,
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if not waypoints:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason="EMPTY_WAYPOINTS: MoveIt waypoint sequence is empty",
                    reason_code="EMPTY_WAYPOINTS",
                    min_margin_m=None,
                    violator="empty_waypoints",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if not _is_finite_number(force_n) or float(force_n) < 0.0 or float(force_n) > emb.max_contact_force_n:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason=f"FORCE_LIMIT_EXCEEDED: force_n={force_n} outside [0, {emb.max_contact_force_n}]",
                    reason_code="FORCE_LIMIT_EXCEEDED",
                    min_margin_m=None,
                    violator="contact_force",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            if velocity_mps is not None and (
                not _is_finite_number(velocity_mps)
                or float(velocity_mps) < 0.0
                or float(velocity_mps) > emb.max_tcp_velocity_mps + 1e-9
            ):
                code = "NON_FINITE_COMMAND" if not _is_finite_number(velocity_mps) else "VELOCITY_LIMIT_EXCEEDED"
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason=f"{code}: velocity_mps={velocity_mps} exceeds ROBOT.md limit {emb.max_tcp_velocity_mps}",
                    reason_code=code,
                    min_margin_m=None,
                    violator="tcp_velocity",
                    checked_points=0,
                    kernel=default_kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                )

            xyz_list: list[tuple[float, float, float]] = []
            for idx, wp in enumerate(waypoints):
                pose_obj = _extract_attr_or_key(wp, "pose")
                if pose_obj is not None:
                    pos_raw = _extract_attr_or_key(pose_obj, "position")
                else:
                    pos_raw = _extract_attr_or_key(wp, "position", wp)
                vec = _extract_vec3(pos_raw)
                if vec is None:
                    return self._emit_verdict(
                        decision="DENY",
                        republish_allowed=False,
                        command_type="MoveItWaypoints",
                        topic_in=tin,
                        topic_out=None,
                        reason=f"NON_FINITE_COMMAND: MoveIt waypoint[{idx}] is malformed or non-finite",
                        reason_code="NON_FINITE_COMMAND",
                        min_margin_m=None,
                        violator=f"waypoint_{idx}",
                        checked_points=idx,
                        kernel=default_kernel,
                        trust_level=trust_lvl,
                        speed_scale=speed_scale,
                        clamped=False,
                        sanitized_command=None,
                        latch_valid=latch_valid,
                        receipt_fingerprint=receipt_fp,
                    )
                xyz_list.append(vec)

            samples = int(samples_per_segment or self.ros_config.swept_samples_per_segment)
            ok, min_margin, violator, checked, kernel = check_swept_path_fast(
                xyz_list,
                emb.workspace.bmin,
                emb.workspace.bmax,
                self._exclusions_tuples(emb),
                samples_per_segment=samples,
            )

            if not ok:
                is_ws = violator in ("workspace_keep_in", "WORKSPACE_BOUNDARY")
                reason_code = "WORKSPACE_VIOLATION" if is_ws else "SWEPT_PATH_VIOLATION"
                if violator and violator.startswith("INVALID_"):
                    reason_code = "INVALID_ENVELOPE_BOX"
                elif violator == "NON_FINITE_COORDINATE":
                    reason_code = "NON_FINITE_COMMAND"
                shadow = False if trust_lvl == TrustLevel.L0_OBSERVE else None
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        f"{reason_code}: MoveIt swept path ({len(xyz_list)} waypoints) rejected by "
                        f"'{violator}' (h={min_margin:.4f}m)"
                    ),
                    reason_code=reason_code,
                    min_margin_m=min_margin,
                    violator=violator,
                    checked_points=checked,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=speed_scale,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=shadow,
                )

            if trust_lvl == TrustLevel.L0_OBSERVE or not TRUST_POLICIES[trust_lvl].motion_allowed:
                return self._emit_verdict(
                    decision="DENY",
                    republish_allowed=False,
                    command_type="MoveItWaypoints",
                    topic_in=tin,
                    topic_out=None,
                    reason=(
                        "L0_OBSERVE_SHADOW_DENY: MoveIt waypoints passed swept-path check "
                        f"(h={min_margin:.4f}m) in shadow mode, but physical republish is blocked at L0_OBSERVE (0% speed)"
                    ),
                    reason_code="L0_OBSERVE_SHADOW_DENY",
                    min_margin_m=min_margin,
                    violator="trust_ladder_L0_OBSERVE",
                    checked_points=checked,
                    kernel=kernel,
                    trust_level=trust_lvl,
                    speed_scale=0.0,
                    clamped=False,
                    sanitized_command=None,
                    latch_valid=latch_valid,
                    receipt_fingerprint=receipt_fp,
                    shadow_would_allow=True,
                )

            eff_vel_limit = emb.max_tcp_velocity_mps * speed_scale
            clamped = False
            scaled_vel = velocity_mps
            if velocity_mps is not None and float(velocity_mps) > eff_vel_limit:
                scaled_vel = eff_vel_limit
                clamped = True

            self._last_approved_xyz_m = xyz_list[-1]
            sanitized = {
                "frame_id": resolved_frame or self.ros_config.expected_frame_id or "base_link",
                "waypoints_xyz_m": [[p[0], p[1], p[2]] for p in xyz_list],
                "effective_max_velocity_mps": round(eff_vel_limit, 6),
                "velocity_mps": round(float(scaled_vel), 6) if scaled_vel is not None else None,
            }
            return self._emit_verdict(
                decision="ALLOW",
                republish_allowed=True,
                command_type="MoveItWaypoints",
                topic_in=tin,
                topic_out=tout,
                reason=(
                    f"ALLOW: MoveIt swept path verified via {kernel} ({len(xyz_list)} waypoints, "
                    f"{checked} samples, h={min_margin:.4f}m, {trust_lvl.name} speed_scale={int(round(speed_scale * 100))}%)"
                ),
                reason_code="OK",
                min_margin_m=min_margin,
                violator=None,
                checked_points=checked,
                kernel=kernel,
                trust_level=trust_lvl,
                speed_scale=speed_scale,
                clamped=clamped,
                sanitized_command=sanitized,
                latch_valid=latch_valid,
                receipt_fingerprint=receipt_fp,
                extra_audit={"waypoint_count": len(xyz_list)},
            )

    def status(self) -> dict[str, Any]:
        """Return a deterministic status snapshot of the ROS 2 boundary gate."""
        with self._lock:
            self.flush_audit()
            latch_ok, latch_msg, receipt = self.validate_latch()
            trust_lvl = self.current_trust_level()
            audit_res = verify_audit_chain(self.audit_path)
            return {
                "version": __version__,
                "robot_id": self.active_robot_id,
                "embodiment": self.embodiment.name if self.embodiment else None,
                "rclpy_available": rclpy_available(),
                "rust_kernel_active": rust_kernel_active(),
                "estop_latched": self.estop_latched,
                "latch_valid": latch_ok,
                "latch_message": latch_msg,
                "receipt_fingerprint": receipt.fingerprint if receipt else None,
                "trust_level": trust_lvl.name,
                "speed_scale": TRUST_POLICIES[trust_lvl].speed_scale,
                "audit_valid": audit_res.valid,
                "audit_records": audit_res.record_count,
                "topics": {
                    "in": {
                        "pose_cmd": self.ros_config.in_pose_topic,
                        "trajectory_cmd": self.ros_config.in_trajectory_topic,
                        "twist_cmd": self.ros_config.in_twist_topic,
                    },
                    "out": {
                        "pose_cmd": self.ros_config.out_pose_topic,
                        "trajectory_cmd": self.ros_config.out_trajectory_topic,
                        "twist_cmd": self.ros_config.out_twist_topic,
                    },
                    "verdict": self.ros_config.verdict_topic,
                },
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            }


# --------------------------------------------------------------------------- Native ROS 2 rclpy Node Wrapper
class ROS2GateNode:
    """Native ROS 2 `rclpy` topic interceptor wrapping `ROS2BoundaryGate`.

    Subscribes to:
      - `/graft/in/pose_cmd` (`geometry_msgs/msg/PoseStamped`)
      - `/graft/in/trajectory_cmd` (`trajectory_msgs/msg/JointTrajectory`)
      - `/graft/in/twist_cmd` (`geometry_msgs/msg/Twist`)

    Republishes ONLY verified ALLOW messages (with Trust Ladder velocity clamping /
    time-scaling applied) to `/graft/out/pose_cmd`, `/graft/out/trajectory_cmd`,
    and `/graft/out/twist_cmd`, while emitting every ALLOW/DENY verdict JSON to
    `/graft/verdict` (`std_msgs/msg/String`).

    Pass an existing `node` (e.g., an `rclpy` node or test double) for custom
    executors or offline unit testing without a ROS 2 daemon.
    """

    def __init__(
        self,
        gate: ROS2BoundaryGate,
        *,
        node: Any = None,
        node_name: str = "graft_ros2_gate",
        qos_depth: int = 10,
        msg_types: Mapping[str, Any] | None = None,
    ) -> None:
        self.gate = gate
        self.node_name = node_name
        self._owns_node = False
        self._pose_lock = threading.RLock()
        self._last_pose_by_frame: dict[str, tuple[float, float, float]] = {}
        self._last_pose_xyz_m: tuple[float, float, float] | None = None

        if node is not None:
            self.node = node
        else:
            if not _RCLPY_AVAILABLE or rclpy is None:
                raise RuntimeError(
                    "ROS 2 `rclpy` is not installed in this Python environment. "
                    "Source your ROS 2 setup.bash (Humble/Iron/Jazzy) on the robot IPC/Jetson, "
                    "or use `ROS2BoundaryGate` directly for zero-ROS-dependency evaluation."
                )
            self.node = rclpy.create_node(node_name)
            self._owns_node = True

        types = dict(msg_types or {})
        self._pose_type = types.get("PoseStamped", _RosPoseStamped)
        self._traj_type = types.get("JointTrajectory", _RosJointTrajectory)
        self._twist_type = types.get("Twist", _RosTwist)
        self._string_type = types.get("String", _RosString)

        cfg = gate.ros_config
        self.pub_pose = self.node.create_publisher(self._pose_type, cfg.out_pose_topic, qos_depth)
        self.pub_trajectory = self.node.create_publisher(
            self._traj_type, cfg.out_trajectory_topic, qos_depth
        )
        self.pub_twist = self.node.create_publisher(self._twist_type, cfg.out_twist_topic, qos_depth)
        self.pub_verdict = self.node.create_publisher(self._string_type, cfg.verdict_topic, qos_depth)

        self.sub_pose = self.node.create_subscription(
            self._pose_type, cfg.in_pose_topic, self.on_pose_cmd, qos_depth
        )
        self.sub_trajectory = self.node.create_subscription(
            self._traj_type, cfg.in_trajectory_topic, self.on_trajectory_cmd, qos_depth
        )
        self.sub_twist = self.node.create_subscription(
            self._twist_type, cfg.in_twist_topic, self.on_twist_cmd, qos_depth
        )

    def _publish_verdict(self, verdict: ROS2Verdict) -> None:
        payload = json.dumps(verdict.to_dict(), sort_keys=True)
        if self._string_type is not None:
            msg = self._string_type()
            msg.data = payload
            self.pub_verdict.publish(msg)
        else:
            self.pub_verdict.publish({"data": payload})

    def _build_republished_twist(self, original_msg: Any, verdict: ROS2Verdict) -> Any:
        san = verdict.sanitized_command or {}
        lin = san.get("linear", {})
        ang = san.get("angular", {})
        if isinstance(original_msg, Mapping):
            out = copy.deepcopy(dict(original_msg))
            target = out["twist"] if isinstance(out.get("twist"), dict) else out
            target["linear"] = {"x": lin["x"], "y": lin["y"], "z": lin["z"]}
            target["angular"] = {"x": ang["x"], "y": ang["y"], "z": ang["z"]}
            return out
        out = copy.deepcopy(original_msg)
        target = getattr(out, "twist", out)
        target.linear.x = float(lin["x"])
        target.linear.y = float(lin["y"])
        target.linear.z = float(lin["z"])
        target.angular.x = float(ang["x"])
        target.angular.y = float(ang["y"])
        target.angular.z = float(ang["z"])
        return out

    def _build_republished_trajectory(self, original_msg: Any, verdict: ROS2Verdict) -> Any:
        san = verdict.sanitized_command or {}
        scaled_pts = san.get("points", [])
        if isinstance(original_msg, Mapping):
            out = copy.deepcopy(dict(original_msg))
            out["points"] = scaled_pts
            return out
        out = copy.deepcopy(original_msg)
        if hasattr(out, "points") and len(out.points) == len(scaled_pts):
            for pt_obj, pt_san in zip(out.points, scaled_pts):
                if hasattr(pt_obj, "velocities") and pt_san["velocities"]:
                    pt_obj.velocities = list(pt_san["velocities"])
                if hasattr(pt_obj, "accelerations") and pt_san["accelerations"]:
                    pt_obj.accelerations = list(pt_san["accelerations"])
                if hasattr(pt_obj, "time_from_start"):
                    dur = pt_san["time_from_start"]
                    if hasattr(pt_obj.time_from_start, "sec"):
                        pt_obj.time_from_start.sec = int(dur["sec"])
                    if hasattr(pt_obj.time_from_start, "nanosec"):
                        pt_obj.time_from_start.nanosec = int(dur["nanosec"])
        return out

    def on_pose_cmd(self, msg: Any) -> ROS2Verdict:
        frame_id = _extract_frame_id(msg)
        frame_key = frame_id or self.gate.ros_config.expected_frame_id or "base_link"
        with self._pose_lock:
            prev_pose = self._last_pose_by_frame.get(frame_key)
            if prev_pose is None and not frame_id:
                prev_pose = self._last_pose_xyz_m
            if prev_pose is None and not self._last_pose_by_frame:
                prev_pose = self.gate._last_approved_xyz_m

        verdict = self.gate.evaluate_pose_stamped(msg, current_xyz_m=prev_pose)
        self._publish_verdict(verdict)
        if verdict.republish_allowed:
            approved_xyz: tuple[float, float, float] | None = None
            san = verdict.sanitized_command or {}
            san_pose = san.get("pose") if isinstance(san, Mapping) else None
            if isinstance(san_pose, Mapping):
                approved_xyz = _extract_vec3(san_pose.get("position"))
            if approved_xyz is None:
                approved_xyz = self.gate._last_approved_xyz_m
            if approved_xyz is not None:
                with self._pose_lock:
                    self._last_pose_by_frame[frame_key] = approved_xyz
                    self._last_pose_xyz_m = approved_xyz
            self.pub_pose.publish(msg)
        return verdict

    def on_trajectory_cmd(self, msg: Any) -> ROS2Verdict:
        verdict = self.gate.evaluate_joint_trajectory(msg)
        self._publish_verdict(verdict)
        if verdict.republish_allowed:
            self.pub_trajectory.publish(self._build_republished_trajectory(msg, verdict))
        return verdict

    def on_twist_cmd(self, msg: Any) -> ROS2Verdict:
        verdict = self.gate.evaluate_twist(msg)
        self._publish_verdict(verdict)
        if verdict.republish_allowed:
            self.pub_twist.publish(self._build_republished_twist(msg, verdict))
        return verdict

    def destroy(self) -> None:
        if self._owns_node and hasattr(self.node, "destroy_node"):
            self.node.destroy_node()


def load_ros2_gate_config_from_params(
    params_path: str | Path,
    *,
    workspace_dir: str | Path | None = None,
    embodiment: str | None = None,
    expected_frame_id: str | None = None,
) -> ROS2GateConfig:
    """Load `ROS2GateConfig` from a generated `graft_ros2_params.yaml` file."""
    raw = yaml.safe_load(Path(params_path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, Mapping):
        raise ValueError(f"{params_path} must contain a YAML mapping")
    node_block = raw.get("graft_ros2_gate", raw)
    params = node_block.get("ros__parameters", node_block) if isinstance(node_block, Mapping) else {}
    if not isinstance(params, Mapping):
        raise ValueError(f"{params_path} missing ros__parameters mapping")

    ws = Path(workspace_dir or params.get("workspace_dir", ".")).resolve()
    return ROS2GateConfig(
        workspace_dir=ws,
        embodiment=embodiment or params.get("embodiment"),
        robot_id=params.get("robot_id"),
        expected_frame_id=expected_frame_id or params.get("frame_id"),
        require_hard_latch=bool(params.get("require_hard_latch", True)),
        require_signed_manifest=(
            bool(params["require_signed_manifest"])
            if "require_signed_manifest" in params and params["require_signed_manifest"] is not None
            else None
        ),
        max_angular_velocity_radps=float(
            params.get("max_angular_velocity_radps", DEFAULT_MAX_ANGULAR_VELOCITY_RADPS)
        ),
        max_joint_velocity_radps=float(
            params.get("max_joint_velocity_radps", DEFAULT_MAX_JOINT_VELOCITY_RADPS)
        ),
        swept_samples_per_segment=int(
            params.get("swept_samples_per_segment", DEFAULT_SWEPT_SAMPLES_PER_SEGMENT)
        ),
        require_fk_for_joint_trajectory=bool(params.get("require_fk_for_joint_trajectory", False)),
        latch_cache_ttl_s=float(params.get("latch_cache_ttl_s", DEFAULT_LATCH_CACHE_TTL_S)),
        audit_async=bool(params.get("audit_async", False)),
        in_pose_topic=str(params.get("in_pose_topic", DEFAULT_IN_POSE_TOPIC)),
        in_trajectory_topic=str(params.get("in_trajectory_topic", DEFAULT_IN_TRAJECTORY_TOPIC)),
        in_twist_topic=str(params.get("in_twist_topic", DEFAULT_IN_TWIST_TOPIC)),
        out_pose_topic=str(params.get("out_pose_topic", DEFAULT_OUT_POSE_TOPIC)),
        out_trajectory_topic=str(params.get("out_trajectory_topic", DEFAULT_OUT_TRAJECTORY_TOPIC)),
        out_twist_topic=str(params.get("out_twist_topic", DEFAULT_OUT_TWIST_TOPIC)),
        verdict_topic=str(params.get("verdict_topic", DEFAULT_VERDICT_TOPIC)),
    )


def run_ros2_gate_node(
    workspace_dir: str | Path,
    *,
    embodiment: str | None = None,
    node_name: str = "graft_ros2_gate",
    expected_frame_id: str | None = None,
    require_hard_latch: bool = True,
    params_file: str | Path | None = None,
) -> None:
    """Boot and spin `ROS2GateNode` on a live ROS 2 host until interrupted."""
    if not _RCLPY_AVAILABLE or rclpy is None:
        raise RuntimeError(
            "ROS 2 `rclpy` is not installed. Source `/opt/ros/<distro>/setup.bash` before running."
        )
    if params_file is not None and Path(params_file).exists():
        ros_cfg = load_ros2_gate_config_from_params(
            params_file,
            workspace_dir=workspace_dir,
            embodiment=embodiment,
            expected_frame_id=expected_frame_id,
        )
        gate = ROS2BoundaryGate(workspace_dir, ros_config=ros_cfg)
    else:
        gate = ROS2BoundaryGate(
            workspace_dir,
            embodiment=embodiment,
            expected_frame_id=expected_frame_id,
            require_hard_latch=require_hard_latch,
        )
    rclpy.init()
    gate_node = ROS2GateNode(gate, node_name=node_name)
    try:
        rclpy.spin(gate_node.node)
    except KeyboardInterrupt:
        pass
    finally:
        gate_node.destroy()
        if rclpy.ok():
            rclpy.shutdown()


# --------------------------------------------------------------------------- ROS 2 Launch Bundle Generator
def generate_ros2_launch_bundle(
    workspace_dir: str | Path,
    output_dir: str | Path,
    *,
    embodiment: str | None = None,
    stack: str = "moveit2",
    frame_id: str = "base_link",
    in_pose_topic: str = DEFAULT_IN_POSE_TOPIC,
    in_trajectory_topic: str = DEFAULT_IN_TRAJECTORY_TOPIC,
    in_twist_topic: str = DEFAULT_IN_TWIST_TOPIC,
    out_pose_topic: str = DEFAULT_OUT_POSE_TOPIC,
    out_trajectory_topic: str = DEFAULT_OUT_TRAJECTORY_TOPIC,
    out_twist_topic: str = DEFAULT_OUT_TWIST_TOPIC,
    verdict_topic: str = DEFAULT_VERDICT_TOPIC,
) -> dict[str, Any]:
    """Generate a drop-in ROS 2 launch bundle (`graft_ros2_gate.launch.py`,
    `graft_ros2_params.yaml`, and `README_ROS2.md`) for MoveIt 2 / UR / FR5 / xArm stacks.
    """
    ws = Path(workspace_dir).resolve()
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)

    # Read workspace ROBOT.md / gate.yaml when present so params mirror real limits
    gate_cfg = GateConfig.load(ws / "gate.yaml") if (ws / "gate.yaml").exists() else GateConfig()
    emb_spec: EmbodimentSpec | None = None
    manifest_path = ws / gate_cfg.manifest_path
    if manifest_path.exists():
        try:
            emb_spec = load_manifest(manifest_path).get_embodiment(embodiment or gate_cfg.embodiment)
        except Exception:
            emb_spec = None

    emb_name = emb_spec.name if emb_spec is not None else (embodiment or gate_cfg.embodiment or "ur5e")
    max_tcp_vel = float(emb_spec.max_tcp_velocity_mps) if emb_spec is not None else 0.50
    max_force_n = float(emb_spec.max_contact_force_n) if emb_spec is not None else 60.0
    ws_min = list(emb_spec.workspace.bmin) if emb_spec is not None else [-0.75, -0.65, 0.05]
    ws_max = list(emb_spec.workspace.bmax) if emb_spec is not None else [0.75, 0.65, 0.95]
    exclusions = (
        [
            {"name": ex.name, "min_m": list(ex.bmin), "max_m": list(ex.bmax)}
            for ex in emb_spec.exclusions
        ]
        if emb_spec is not None
        else []
    )

    params_doc: dict[str, Any] = {
        "graft_ros2_gate": {
            "ros__parameters": {
                "workspace_dir": str(ws),
                "embodiment": emb_name,
                "stack": stack,
                "frame_id": frame_id,
                "require_hard_latch": True,
                "require_signed_manifest": bool(gate_cfg.require_signed_manifest),
                "in_pose_topic": in_pose_topic,
                "in_trajectory_topic": in_trajectory_topic,
                "in_twist_topic": in_twist_topic,
                "out_pose_topic": out_pose_topic,
                "out_trajectory_topic": out_trajectory_topic,
                "out_twist_topic": out_twist_topic,
                "verdict_topic": verdict_topic,
                "max_tcp_velocity_mps": max_tcp_vel,
                "max_contact_force_n": max_force_n,
                "max_angular_velocity_radps": DEFAULT_MAX_ANGULAR_VELOCITY_RADPS,
                "max_joint_velocity_radps": DEFAULT_MAX_JOINT_VELOCITY_RADPS,
                "swept_samples_per_segment": DEFAULT_SWEPT_SAMPLES_PER_SEGMENT,
                "workspace_min_m": ws_min,
                "workspace_max_m": ws_max,
                "exclusions": exclusions,
                "trust_ladder_speed_scales": {
                    "L0_OBSERVE": 0.0,
                    "L1_ATOMIC_ASSIST": 0.30,
                    "L2_SUPERVISED_CHAIN": 0.60,
                    "L3_AUTONOMOUS_FROZEN": 1.00,
                },
                "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
            },
            "stack_remapping_presets": {
                "moveit2": {
                    "out_trajectory_topic": "/joint_trajectory_controller/joint_trajectory",
                    "out_twist_topic": "/servo_node/delta_twist_cmds",
                },
                "ur_rtde": {
                    "out_trajectory_topic": "/scaled_joint_trajectory_controller/joint_trajectory",
                    "out_twist_topic": "/servo_node/delta_twist_cmds",
                },
                "fairino_fr5": {
                    "out_trajectory_topic": "/fairino_controller/joint_trajectory",
                    "out_pose_topic": "/fairino_controller/pose_cmd",
                },
                "xarm6": {
                    "out_trajectory_topic": "/xarm6_traj_controller/joint_trajectory",
                    "out_twist_topic": "/servo_server/delta_twist_cmds",
                },
            },
        }
    }

    params_path = out / "graft_ros2_params.yaml"
    params_path.write_text(
        f"# Graft Robotics ROS 2 Pre-Flight Boundary Interceptor Parameters\n"
        f"# SAFETY BOUNDARY: {SAFETY_BOUNDARY_STATEMENT}\n"
        + yaml.safe_dump(params_doc, sort_keys=False),
        encoding="utf-8",
    )

    launch_py = f'''"""ROS 2 Launch File for Graft Robotics Pre-Flight Boundary Interceptor.

SAFETY BOUNDARY:
  {SAFETY_BOUNDARY_STATEMENT}

Usage:
  ros2 launch {out.name}/graft_ros2_gate.launch.py workspace_dir:={ws}
"""

from __future__ import annotations

import sys
from pathlib import Path

from launch import LaunchDescription
from launch.actions import DeclareLaunchArgument, ExecuteProcess
from launch.substitutions import LaunchConfiguration


def generate_launch_description() -> LaunchDescription:
    bundle_dir = Path(__file__).resolve().parent
    default_params = str(bundle_dir / "graft_ros2_params.yaml")

    workspace_arg = DeclareLaunchArgument(
        "workspace_dir",
        default_value={str(ws)!r},
        description="Path to signed ROBOT.md + .robot-gate/ workspace directory.",
    )
    embodiment_arg = DeclareLaunchArgument(
        "embodiment",
        default_value={emb_name!r},
        description="Embodiment name declared inside ROBOT.md.",
    )
    frame_arg = DeclareLaunchArgument(
        "frame_id",
        default_value={frame_id!r},
        description="Expected base reference frame for PoseStamped / MoveIt commands.",
    )
    params_arg = DeclareLaunchArgument(
        "params_file",
        default_value=default_params,
        description="Path to graft_ros2_params.yaml.",
    )

    gate_process = ExecuteProcess(
        cmd=[
            sys.executable,
            "-m",
            "robot_gate.ros2_adapter",
            "--workspace",
            LaunchConfiguration("workspace_dir"),
            "--embodiment",
            LaunchConfiguration("embodiment"),
            "--frame-id",
            LaunchConfiguration("frame_id"),
            "--params-file",
            LaunchConfiguration("params_file"),
        ],
        name="graft_ros2_gate",
        output="screen",
    )

    return LaunchDescription(
        [
            workspace_arg,
            embodiment_arg,
            frame_arg,
            params_arg,
            gate_process,
        ]
    )
'''
    launch_path = out / "graft_ros2_gate.launch.py"
    launch_path.write_text(launch_py, encoding="utf-8")

    readme_md = f"""# Graft Robotics — ROS 2 Pre-Flight Boundary Interceptor (`{emb_name}`)

> **MANDATORY HARDWARE SAFETY BOUNDARY (ISO 13850 / ISO 13849-1)**
>
> {SAFETY_BOUNDARY_STATEMENT}

## Architecture

Drop `graft_ros2_gate` directly between your AI/VLA planner (MoveIt 2, OpenVLA, Isaac ROS, or custom node) and your `ros2_control` / hardware driver without replacing ROS 2:

```text
AI / VLA Planner
  ├─ {in_pose_topic}
  ├─ {in_trajectory_topic}
  └─ {in_twist_topic}
          │
          ▼
  ┌──────────────────────────────────────────────────────────┐
  │  Graft ROS2GateNode (Deterministic Pre-Flight Boundary)  │
  │   1. Ed25519 Signed ROBOT.md + Envelope 0.2              │
  │   2. Hard Receipt Latch (gate_receipt.json + live hash)  │
  │   3. Rust `graft-core` Swept-Path + Keep-Out Geometry    │
  │   4. Trust Ladder Speed Scaling (L0=0% .. L3=100%)       │
  │   5. RFC 8785 / SHA-256 Hash-Chained Audit Ledger        │
  └──────────────────────────────────────────────────────────┘
          │                                │
          ▼ (ALLOW only, >= L1)            ▼ (Every ALLOW & DENY)
  {out_pose_topic}                 {verdict_topic}
  {out_trajectory_topic}
  {out_twist_topic}
          │
          ▼
  ros2_control / MoveIt 2 / UR RTDE / Fairino FR5 / uFactory xArm
```

## Quickstart

1. Run the 4-stage deterministic pre-flight gate to generate a signed `gate_receipt.json`:
   ```bash
   robot-gate check --dir "{ws}" --sim-only
   ```
2. Launch the ROS 2 interceptor node (starts in `L0_OBSERVE` shadow mode until promoted):
   ```bash
   ros2 launch "{launch_path}" workspace_dir:="{ws}"
   ```
3. Inspect live ALLOW/DENY verdicts:
   ```bash
   ros2 topic echo {verdict_topic}
   ```
4. Verify the offline tamper-evident audit ledger at any time:
   ```bash
   robot-gate verify-audit --dir "{ws}"
   ```

## Trust Ladder Speed Scaling

| Level | Speed Cap | Physical Republish | Behavior |
| :--- | :--- | :--- | :--- |
| `L0_OBSERVE` | `0%` | **Blocked (DENY)** | Shadow evaluation only; logs `shadow_would_allow` to `/graft/verdict` & audit ledger |
| `L1_ATOMIC_ASSIST` | `30%` | Allowed (clamped) | Clamps Twist & time-scales JointTrajectory to 30% max speed |
| `L2_SUPERVISED_CHAIN` | `60%` | Allowed (clamped) | Clamps Twist & time-scales JointTrajectory to 60% max speed |
| `L3_AUTONOMOUS_FROZEN` | `100%` | Allowed | Full bounded speed inside signed `ROBOT.md` envelope |

## Controller Remapping Examples (`MoveIt 2` / `UR` / `FR5` / `xArm`)

- **MoveIt 2**: Point planner output to `{in_trajectory_topic}` and remap `{out_trajectory_topic}` -> `/joint_trajectory_controller/joint_trajectory`.
- **Universal Robots (`ur_robot_driver` / RTDE)**: Remap `{out_trajectory_topic}` -> `/scaled_joint_trajectory_controller/joint_trajectory` and `{out_twist_topic}` -> `/servo_node/delta_twist_cmds`.
- **Fairino FR5**: Remap `{out_trajectory_topic}` -> `/fairino_controller/joint_trajectory` and `{out_pose_topic}` -> `/fairino_controller/pose_cmd`.
- **uFactory xArm6**: Remap `{out_trajectory_topic}` -> `/xarm6_traj_controller/joint_trajectory` and `{out_twist_topic}` -> `/servo_server/delta_twist_cmds`.

## Active Workspace Bounds (`{emb_name}`)

- Workspace min (m): `{ws_min}`
- Workspace max (m): `{ws_max}`
- Max TCP linear velocity: `{max_tcp_vel} m/s`
- Max angular velocity: `{DEFAULT_MAX_ANGULAR_VELOCITY_RADPS} rad/s`
- Max joint velocity: `{DEFAULT_MAX_JOINT_VELOCITY_RADPS} rad/s`
- Keep-out exclusion boxes: `{len(exclusions)}`
"""
    readme_path = out / "README_ROS2.md"
    readme_path.write_text(readme_md, encoding="utf-8")

    return {
        "output_dir": str(out),
        "workspace_dir": str(ws),
        "embodiment": emb_name,
        "stack": stack,
        "files": {
            "launch_file": str(launch_path),
            "params_file": str(params_path),
            "readme_file": str(readme_path),
        },
        "safety_boundary": SAFETY_BOUNDARY_STATEMENT,
    }


def report_behaviour_sources(
    workspace_root: Path | str,
    sources: Sequence[Mapping[str, Any]],
    *,
    behaviour_path: str = "behaviour.yaml",
    node_name: str = "graft_ros2_gate",
) -> dict[str, Any]:
    """Emit `behaviour.yaml` with SHA-256 hashes of active ROS 2 prompt/model/policy sources for Change Check.

    Each source mapping must specify `name` and `kind` in `{"prompt", "model", "policy"}`, plus either:
      - `path`: relative or absolute file path (hashed via SHA-256; relative paths stored as-is for `changes.py`), or
      - `id`: model/policy identifier with optional `sha256` (or `text`/`bytes` to hash into `sha256`).
    """
    import hashlib as _hl

    root = Path(workspace_root).resolve()
    valid_kinds = {"prompt", "model", "policy"}
    normalized: list[dict[str, Any]] = []
    for i, src in enumerate(sources):
        if not isinstance(src, Mapping):
            raise ValueError(f"sources[{i}] must be a mapping")
        name = str(src.get("name") or "").strip()
        kind = str(src.get("kind") or "").strip().lower()
        if not name or kind not in valid_kinds:
            raise ValueError(f"sources[{i}] requires non-empty 'name' and 'kind' in {sorted(valid_kinds)}")
        entry: dict[str, Any] = {"name": name, "kind": kind}
        if isinstance(src.get("path"), str) and src["path"].strip():
            raw_path = src["path"].strip()
            resolved = (root / raw_path).resolve()
            if resolved.is_file():
                digest = _hl.sha256(resolved.read_bytes()).hexdigest()
                try:
                    rel_p = resolved.relative_to(root).as_posix()
                except ValueError:
                    rel_p = raw_path
                entry["path"] = rel_p
                entry["sha256"] = digest
            else:
                entry["path"] = raw_path
        elif isinstance(src.get("id"), str) and src["id"].strip():
            entry["id"] = src["id"].strip()
            if isinstance(src.get("sha256"), str) and src["sha256"].strip():
                entry["sha256"] = src["sha256"].strip().lower()
            elif isinstance(src.get("text"), str):
                entry["sha256"] = _hl.sha256(src["text"].encode("utf-8")).hexdigest()
        else:
            raise ValueError(f"sources[{i}] ({name}) requires 'path' or 'id'")
        normalized.append(entry)

    doc = {
        "reported_by": str(node_name).strip() or "graft_ros2_gate",
        "updated_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "sources": normalized,
    }
    out_path = (root / behaviour_path).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_yaml = yaml.safe_dump(doc, sort_keys=False)
    out_path.write_text(raw_yaml, encoding="utf-8")
    return {
        "behaviour_path": str(out_path),
        "behaviour_sha256": _hl.sha256(raw_yaml.encode("utf-8")).hexdigest(),
        "reported_by": doc["reported_by"],
        "sources_count": len(normalized),
        "sources": normalized,
    }


def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m robot_gate.ros2_adapter",
        description="Graft Robotics ROS 2 Pre-Flight Boundary Interceptor",
    )
    parser.add_argument("--workspace", default=".", help="Workspace containing ROBOT.md & .robot-gate/")
    parser.add_argument("--embodiment", default=None, help="Embodiment name in ROBOT.md")
    parser.add_argument("--frame-id", default=None, help="Expected reference frame_id")
    parser.add_argument("--params-file", default=None, help="Optional graft_ros2_params.yaml path")
    parser.add_argument("--node-name", default="graft_ros2_gate", help="ROS 2 node name")
    parser.add_argument(
        "--generate-bundle",
        default=None,
        help="Write graft_ros2_gate.launch.py, graft_ros2_params.yaml, and README_ROS2.md to this directory and exit",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.generate_bundle:
        res = generate_ros2_launch_bundle(
            args.workspace,
            args.generate_bundle,
            embodiment=args.embodiment,
            frame_id=args.frame_id or "base_link",
        )
        print(json.dumps(res, indent=2))
        return 0

    run_ros2_gate_node(
        args.workspace,
        embodiment=args.embodiment,
        node_name=args.node_name,
        expected_frame_id=args.frame_id,
        params_file=args.params_file,
    )
    return 0


__all__ = [
    "DEFAULT_IN_POSE_TOPIC",
    "DEFAULT_IN_TRAJECTORY_TOPIC",
    "DEFAULT_IN_TWIST_TOPIC",
    "DEFAULT_LATCH_CACHE_TTL_S",
    "DEFAULT_MAX_ANGULAR_VELOCITY_RADPS",
    "DEFAULT_MAX_JOINT_VELOCITY_RADPS",
    "DEFAULT_OUT_POSE_TOPIC",
    "DEFAULT_OUT_TRAJECTORY_TOPIC",
    "DEFAULT_OUT_TWIST_TOPIC",
    "DEFAULT_SWEPT_SAMPLES_PER_SEGMENT",
    "DEFAULT_VERDICT_TOPIC",
    "ROS2BoundaryGate",
    "ROS2GateConfig",
    "ROS2GateNode",
    "ROS2Verdict",
    "SAFETY_BOUNDARY_STATEMENT",
    "analytical_fk_fairino_fr5",
    "analytical_fk_so_arm101",
    "analytical_fk_ur5e",
    "generate_ros2_launch_bundle",
    "load_ros2_gate_config_from_params",
    "rclpy_available",
    "report_behaviour_sources",
    "resolve_default_fk",
    "run_ros2_gate_node",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
