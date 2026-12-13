"""One arm model for Bob (SO-ARM101 / SO-101): forward and inverse kinematics from the official URDF.

robot-gate 0.10.0. Before this, the gate had three different FK copies (the move check, the bench
telemetry and the ROS 2 adapter) and none matched the real arm. Every caller now uses this module.

Geometry: the official SO-101 URDF (TheRobotStudio/SO-ARM100, ``so101_new_calib.urdf``, Apache 2.0),
vendored as data in ``data/so101/``. Only the joints are read (origin, axis, limits). The tool point
is the URDF's ``gripper_frame_link``.

Frames:

* Cartesian points are in the URDF ``base_link`` frame, metres: x forward, y left, z up, origin at
  the bottom face of the base. This is the frame of every ``xyz_m`` the gate takes.
* URDF joint angles: zero is the middle of each joint's range (LeRobot ``use_degrees``). At all
  zeros the upper arm points up, the forearm is level and the gripper points forward. Positive
  lift, elbow and wrist pitch the tool down.
* Gate joint degrees: ``(steps - zero_steps) * 360 / 4096`` with Bob's zero steps
  (``sts3215.BOB_STS3215_JOINTS``). They map to URDF angles with an explicit sign and offset per
  joint (:data:`BOB_URDF_JOINT_MAP`): ``urdf_deg = sign * (gate_deg + offset_deg)``.

The pan direction is not measured on Bob. :data:`BOB_PAN_SIGN` is -1: a positive gate pan turns
the arm to its left (+y), as robot-gate 0.9.1 did. Its bench docstring called that empirically
calibrated on Bob and was right about the lift and elbow zeros, and the chess bridge and every
past live run used it. The other reading (LeRobot feeds the same tick direction into this URDF
unchanged, where positive pan turns right) would mirror every xyz move against 0.9.1, so the
gate keeps 0.9.1's direction until a measurement settles it. Calibration stage 2 measures it
with one small pan move watched by a camera; if the arm turns right, set ``BOB_PAN_SIGN = +1``.

This module is pure Python (no numpy) and does no I/O except reading the vendored URDF once.
0 PL/SIL: a kinematic model is a software check and never replaces a hardwired ISO 13850 E-stop.
"""

from __future__ import annotations

import math
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

URDF_PATH = Path(__file__).resolve().parent / "data" / "so101" / "so101_new_calib.urdf"
URDF_SOURCE = "TheRobotStudio/SO-ARM100 Simulation/SO101/so101_new_calib.urdf (Apache-2.0)"
TIP_LINK = "gripper_frame_link"

#: The five arm joints (the gripper does not move the tool point).
ARM_JOINTS: tuple[str, ...] = ("shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex", "wrist_roll")

#: Gate pan to URDF pan direction. -1: a positive gate pan turns the arm left (+y), as in 0.9.1,
#: so xyz moves are not mirrored against 0.9.1. Unmeasured on Bob (see the module docstring);
#: calibration stage 2 measures it with one small move. The one place the pan direction is set.
BOB_PAN_SIGN: float = -1.0


@dataclass(frozen=True)
class JointMap:
    """``urdf_deg = sign * (gate_deg + offset_deg)``."""

    sign: float
    offset_deg: float
    source: str


# Offsets: robot-gate's zero steps vs the middle of the range in Bob's LeRobot calibration
# (servo EEPROM read 2026-10-08): pan 1970 vs 1941.5 (+28.5 steps), lift 2230 vs 2216.5 (+13.5).
# Elbow, wrist and roll recorded a wrapped range (0..4095), so their middle says nothing: 0 here.
# With all offsets 0 the gate's angles land 13 to 16 mm from these (research A, compare_fk).
BOB_URDF_JOINT_MAP: dict[str, JointMap] = {
    "shoulder_pan": JointMap(BOB_PAN_SIGN, 28.5 * 360.0 / 4095.0, "LeRobot range middle 1941.5 (EEPROM 2026-10-08)"),
    "shoulder_lift": JointMap(1.0, 13.5 * 360.0 / 4095.0, "LeRobot range middle 2216.5 (EEPROM 2026-10-08)"),
    "elbow_flex": JointMap(1.0, 0.0, "range recording wrapped; zero assumed"),
    "wrist_flex": JointMap(1.0, 0.0, "range recording wrapped; zero assumed"),
    "wrist_roll": JointMap(1.0, 0.0, "range recording wrapped; zero assumed"),
}

#: Where two models of the same point may differ before a check says so (typed vs FK points).
NAMED_POSE_TOLERANCE_M = 0.010


def gate_to_urdf_deg(joints_gate_deg: Mapping[str, Any], joint_map: Mapping[str, JointMap] | None = None) -> dict[str, float]:
    jm = BOB_URDF_JOINT_MAP if joint_map is None else joint_map
    out: dict[str, float] = {}
    for name in ARM_JOINTS:
        m = jm[name]
        out[name] = m.sign * (float(joints_gate_deg.get(name, 0.0)) + m.offset_deg)
    return out


def urdf_to_gate_deg(joints_urdf_deg: Mapping[str, Any], joint_map: Mapping[str, JointMap] | None = None) -> dict[str, float]:
    jm = BOB_URDF_JOINT_MAP if joint_map is None else joint_map
    out: dict[str, float] = {}
    for name in ARM_JOINTS:
        m = jm[name]
        out[name] = float(joints_urdf_deg.get(name, 0.0)) / m.sign - m.offset_deg
    return out


# --- small 4x4 helpers (row-major lists) --------------------------------------------------------

Mat = list[list[float]]


def _rpy(r: float, p: float, y: float) -> Mat:
    cr, sr, cp, sp, cy, sy = math.cos(r), math.sin(r), math.cos(p), math.sin(p), math.cos(y), math.sin(y)
    return [
        [cy * cp, cy * sp * sr - sy * cr, cy * sp * cr + sy * sr],
        [sy * cp, sy * sp * sr + cy * cr, sy * sp * cr - cy * sr],
        [-sp, cp * sr, cp * cr],
    ]


def _axis_rot(ax: tuple[float, float, float], q: float) -> Mat:
    n = math.sqrt(ax[0] ** 2 + ax[1] ** 2 + ax[2] ** 2)
    x, y, z = ax[0] / n, ax[1] / n, ax[2] / n
    c, s, t = math.cos(q), math.sin(q), 1.0 - math.cos(q)
    return [
        [t * x * x + c, t * x * y - s * z, t * x * z + s * y],
        [t * x * y + s * z, t * y * y + c, t * y * z - s * x],
        [t * x * z - s * y, t * y * z + s * x, t * z * z + c],
    ]


def _tf(rot: Mat, p: tuple[float, float, float] | list[float]) -> Mat:
    return [
        [rot[0][0], rot[0][1], rot[0][2], float(p[0])],
        [rot[1][0], rot[1][1], rot[1][2], float(p[1])],
        [rot[2][0], rot[2][1], rot[2][2], float(p[2])],
        [0.0, 0.0, 0.0, 1.0],
    ]


def _mul(a: Mat, b: Mat) -> Mat:
    return [[sum(a[i][k] * b[k][j] for k in range(4)) for j in range(4)] for i in range(4)]


_EYE: Mat = [[1.0 if i == j else 0.0 for j in range(4)] for i in range(4)]


@dataclass(frozen=True)
class UrdfJoint:
    name: str
    kind: str
    parent: str
    child: str
    origin: Mat  # fixed transform parent -> joint frame
    axis: tuple[float, float, float] | None
    lower_rad: float | None
    upper_rad: float | None


class UrdfChain:
    """The serial chain from ``base_link`` to one tip link, read from a URDF file."""

    def __init__(self, path: Path = URDF_PATH, tip: str = TIP_LINK) -> None:
        root = ET.parse(path).getroot()
        by_child: dict[str, UrdfJoint] = {}
        for j in root.findall("joint"):
            o = j.find("origin")
            xyz = [float(v) for v in ((o.get("xyz") if o is not None else None) or "0 0 0").split()]
            rpy = [float(v) for v in ((o.get("rpy") if o is not None else None) or "0 0 0").split()]
            a = j.find("axis")
            lim = j.find("limit")
            axis = tuple(float(v) for v in a.get("xyz", "0 0 1").split()) if a is not None else None
            parent_el, child_el = j.find("parent"), j.find("child")
            if parent_el is None or child_el is None:
                continue
            joint = UrdfJoint(
                name=str(j.get("name")),
                kind=str(j.get("type")),
                parent=str(parent_el.get("link")),
                child=str(child_el.get("link")),
                origin=_tf(_rpy(*rpy), xyz),
                axis=axis,  # type: ignore[arg-type]
                lower_rad=float(lim.get("lower")) if lim is not None and lim.get("lower") is not None else None,
                upper_rad=float(lim.get("upper")) if lim is not None and lim.get("upper") is not None else None,
            )
            by_child[joint.child] = joint
        chain: list[UrdfJoint] = []
        link = tip
        while link in by_child:
            chain.append(by_child[link])
            link = by_child[link].parent
        chain.reverse()
        if not chain or chain[0].parent != "base_link":
            raise ValueError(f"URDF {path} has no chain from base_link to {tip}")
        self.path = path
        self.tip = tip
        self.joints: tuple[UrdfJoint, ...] = tuple(chain)
        self.revolute: tuple[str, ...] = tuple(j.name for j in chain if j.kind in ("revolute", "continuous"))

    def limits_deg(self) -> dict[str, tuple[float, float]]:
        return {
            j.name: (math.degrees(j.lower_rad), math.degrees(j.upper_rad))
            for j in self.joints
            if j.kind == "revolute" and j.lower_rad is not None and j.upper_rad is not None
        }

    def fk(self, q_rad: Mapping[str, float]) -> tuple[Mat, dict[str, tuple[float, float, float]]]:
        """Tip transform in ``base_link`` and the origin of every joint on the way (metres)."""
        m = _EYE
        pts: dict[str, tuple[float, float, float]] = {}
        for j in self.joints:
            m = _mul(m, j.origin)
            if j.axis is not None and j.kind in ("revolute", "continuous"):
                m = _mul(m, _tf(_axis_rot(j.axis, float(q_rad.get(j.name, 0.0))), (0.0, 0.0, 0.0)))
            pts[j.name] = (m[0][3], m[1][3], m[2][3])
        return m, pts


@lru_cache(maxsize=1)
def chain() -> UrdfChain:
    return UrdfChain()


def fk_urdf(q_urdf_deg: Mapping[str, Any]) -> Mat:
    """Tip transform for URDF joint angles in degrees."""
    m, _ = chain().fk({k: math.radians(float(v)) for k, v in q_urdf_deg.items() if k in ARM_JOINTS})
    return m


def fk_urdf_rad(q_urdf_rad: Mapping[str, Any]) -> tuple[float, float, float]:
    m, _ = chain().fk({k: float(v) for k, v in q_urdf_rad.items()})
    return (m[0][3], m[1][3], m[2][3])


def pitch_down_deg(m: Mat) -> float:
    """How far the tool's approach axis points below horizontal (90 = straight down)."""
    ax, ay, az = m[0][2], m[1][2], m[2][2]  # gripper_frame_link z axis = approach direction
    return math.degrees(math.atan2(-az, math.hypot(ax, ay)))


def fk_gate(joints_gate_deg: Mapping[str, Any]) -> tuple[float, float, float]:
    """Tool point (``gripper_frame_link``) for gate joint degrees, metres, unrounded."""
    m = fk_urdf(gate_to_urdf_deg(joints_gate_deg))
    return (m[0][3], m[1][3], m[2][3])


def fk_gate_xyz_m(joints_gate_deg: Mapping[str, Any]) -> tuple[float, float, float]:
    """What the gate checks: the tool point for gate joint degrees, rounded to 0.1 mm."""
    x, y, z = fk_gate(joints_gate_deg)
    return (round(x, 4), round(y, 4), round(z, 4))


def bench_pose(joints_gate_deg: Mapping[str, Any]) -> dict[str, float]:
    """The ``physical_bench_pose`` telemetry from the same model (0 PL/SIL, read only)."""
    m = fk_urdf(gate_to_urdf_deg(joints_gate_deg))
    x, y, z = m[0][3], m[1][3], m[2][3]
    pitch = pitch_down_deg(m)
    return {
        "forward_mm": round(x * 1000.0, 2),
        "left_mm": round(y * 1000.0, 2),
        "height_rel_mm": round(z * 1000.0, 2),
        "radial_mm": round(math.hypot(x, y) * 1000.0, 2),
        # 90 = tool level, 180 = straight down (the 0.9.1 meaning of this field).
        "vertical_pitch_deg": round(90.0 + pitch, 2),
        "model": "so101_urdf",
    }


# --- planar reduction (pan = 0, roll = 0), exact for this URDF ---------------------------------


@dataclass(frozen=True)
class Planar:
    pan_xy: tuple[float, float]  # pan axis in base_link (x, y)
    pan_dir: float  # +1 if + URDF pan turns the tool toward +y, -1 toward -y
    lift: tuple[float, float]  # lift pivot (x, z) at pan 0
    a1: float
    e1: float  # deg, elevation of pivot->elbow at zero
    a2: float
    e2: float
    a3: float
    e3: float
    lateral_m: float  # tool y at all zeros (a small sideways offset of the chain)


@lru_cache(maxsize=1)
def planar() -> Planar:
    c = chain()
    m0, p = c.fk({})
    tip = (m0[0][3], m0[1][3], m0[2][3])

    def seg(a: tuple[float, float, float], b: tuple[float, float, float]) -> tuple[float, float]:
        dx, dz = b[0] - a[0], b[2] - a[2]
        return math.hypot(dx, dz), math.degrees(math.atan2(dz, dx))

    a1, e1 = seg(p["shoulder_lift"], p["elbow_flex"])
    a2, e2 = seg(p["elbow_flex"], p["wrist_flex"])
    a3, e3 = seg(p["wrist_flex"], tip)
    m1, _ = c.fk({"shoulder_pan": math.radians(5.0)})
    pan_dir = 1.0 if m1[1][3] > tip[1] else -1.0
    return Planar(
        pan_xy=(p["shoulder_pan"][0], p["shoulder_pan"][1]),
        pan_dir=pan_dir,
        lift=(p["shoulder_lift"][0], p["shoulder_lift"][2]),
        a1=a1,
        e1=e1,
        a2=a2,
        e2=e2,
        a3=a3,
        e3=e3,
        lateral_m=tip[1],
    )


def _planar_solve(pl: Planar, x: float, z: float, pitch: float) -> list[tuple[float, float, float]]:
    """URDF (lift, elbow, wrist) degrees that put the tool at planar (x, z) with ``pitch`` down."""
    e3 = math.radians(pl.e3 - pitch)
    wx, wz = x - pl.a3 * math.cos(e3), z - pl.a3 * math.sin(e3)
    dx, dz = wx - pl.lift[0], wz - pl.lift[1]
    d2 = dx * dx + dz * dz
    c = (d2 - pl.a1 * pl.a1 - pl.a2 * pl.a2) / (2.0 * pl.a1 * pl.a2)
    if c < -1.0 or c > 1.0:
        return []
    out = []
    for s in (1.0, -1.0):
        b = s * math.acos(c)
        e1 = math.atan2(dz, dx) - math.atan2(pl.a2 * math.sin(b), pl.a1 + pl.a2 * math.cos(b))
        e2 = e1 + b
        q1 = pl.e1 - math.degrees(e1)
        q2 = pl.e2 - q1 - math.degrees(e2)
        q3 = pitch - q1 - q2
        out.append((q1, q2, q3))
    return out


def _within(joints: Mapping[str, float], limits: Mapping[str, tuple[float, float]]) -> bool:
    return all(limits[n][0] <= joints[n] <= limits[n][1] for n in limits if n in joints)


def _refine(q: dict[str, float], target: tuple[float, float, float], iters: int = 8) -> dict[str, float]:
    """Gauss-Newton on (pan, lift, elbow) in URDF degrees, wrist and roll held (numeric IK polish)."""
    names = ("shoulder_pan", "shoulder_lift", "elbow_flex")
    cur = dict(q)
    h = 1e-4
    for _ in range(iters):
        p0 = fk_urdf(cur)
        err = [target[i] - p0[i][3] for i in range(3)]
        if math.sqrt(sum(e * e for e in err)) < 1e-7:
            break
        cols = []
        for n in names:
            dq = dict(cur)
            dq[n] = cur[n] + h
            p1 = fk_urdf(dq)
            cols.append([(p1[i][3] - p0[i][3]) / h for i in range(3)])
        # Solve the 3x3 system J d = err (columns are d(xyz)/d(joint deg)).
        jm = [[cols[c][r] for c in range(3)] for r in range(3)]
        det = (
            jm[0][0] * (jm[1][1] * jm[2][2] - jm[1][2] * jm[2][1])
            - jm[0][1] * (jm[1][0] * jm[2][2] - jm[1][2] * jm[2][0])
            + jm[0][2] * (jm[1][0] * jm[2][1] - jm[1][1] * jm[2][0])
        )
        if abs(det) < 1e-18:
            break
        d = []
        for c in range(3):
            mc = [row[:] for row in jm]
            for r in range(3):
                mc[r][c] = err[r]
            dc = (
                mc[0][0] * (mc[1][1] * mc[2][2] - mc[1][2] * mc[2][1])
                - mc[0][1] * (mc[1][0] * mc[2][2] - mc[1][2] * mc[2][0])
                + mc[0][2] * (mc[1][0] * mc[2][1] - mc[1][1] * mc[2][0])
            )
            d.append(dc / det)
        step = max(abs(v) for v in d)
        scale = 1.0 if step <= 10.0 else 10.0 / step
        for n, v in zip(names, d):
            cur[n] = cur[n] + scale * v
    return cur


def _inv3(m: list[list[float]]) -> list[list[float]] | None:
    a, b, c = m[0]
    d, e, f = m[1]
    g, h, i = m[2]
    det = a * (e * i - f * h) - b * (d * i - f * g) + c * (d * h - e * g)
    if abs(det) < 1e-18:
        return None
    return [
        [(e * i - f * h) / det, (c * h - b * i) / det, (b * f - c * e) / det],
        [(f * g - d * i) / det, (a * i - c * g) / det, (c * d - a * f) / det],
        [(d * h - e * g) / det, (b * g - a * h) / det, (a * e - b * d) / det],
    ]


_BOUNDED_JOINTS = ("shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex")


def _refine_bounded(
    gate: dict[str, float],
    target: tuple[float, float, float],
    limits: Mapping[str, tuple[float, float]],
    iters: int = 40,
) -> dict[str, float]:
    """Damped least squares on (pan, lift, elbow, wrist) in gate degrees, clamped to ``limits``
    after every step (a numeric IK that stays inside the limits)."""
    cur = {n: (max(limits[n][0], min(limits[n][1], v)) if n in limits else v) for n, v in gate.items()}
    h, lam = 1e-3, 1e-4
    for _ in range(iters):
        p0 = fk_gate(cur)
        err = [target[k] - p0[k] for k in range(3)]
        if math.sqrt(sum(e * e for e in err)) < 2e-5:
            break
        free = list(_BOUNDED_JOINTS)
        cols: list[list[float]] = []
        for n in free:
            dq = dict(cur)
            dq[n] = cur[n] + h
            p1 = fk_gate(dq)
            cols.append([(p1[k] - p0[k]) / h for k in range(3)])
        jjt = [[sum(c[r] * c[q] for c in cols) + (lam if r == q else 0.0) for q in range(3)] for r in range(3)]
        inv = _inv3(jjt)
        if inv is None:
            break
        y = [sum(inv[r][q] * err[q] for q in range(3)) for r in range(3)]
        d = [sum(c[r] * y[r] for r in range(3)) for c in cols]
        step = max(abs(v) for v in d) if d else 0.0
        scale = 1.0 if step <= 5.0 else 5.0 / step
        nxt = dict(cur)
        for n, v in zip(free, d):
            val = cur[n] + scale * v
            if n in limits:
                val = max(limits[n][0], min(limits[n][1], val))
            nxt[n] = val
        if math.dist(fk_gate(nxt), target) >= math.dist(p0, target) - 1e-9:
            lam *= 10.0
            if lam > 1e3:
                break
            continue
        lam = max(1e-6, lam / 3.0)
        cur = nxt
    return cur


@dataclass(frozen=True)
class IkResult:
    joints_deg: dict[str, float]  # gate degrees, rounded to 0.01
    fk_xyz_m: tuple[float, float, float]  # where those joints put the tool (rounded 0.1 mm)
    miss_m: float
    pitch_down_deg: float | None
    within_limits: bool


#: Approach pitches tried, steepest first (degrees below horizontal).
IK_PITCH_SEARCH_DEG: tuple[int, ...] = tuple(range(90, -46, -1))


def ik_gate(
    xyz_m: tuple[float, float, float] | list[float],
    limits_gate_deg: Mapping[str, tuple[float, float]],
    *,
    roll_gate_deg: float = 0.0,
    pitches: tuple[int, ...] = IK_PITCH_SEARCH_DEG,
) -> IkResult:
    """Gate joint degrees that put the tool at ``xyz_m``, inside ``limits_gate_deg`` (gate frame).

    Steepest approach pitch first. Each candidate comes from the exact planar solution, is polished
    by a numeric step on the full URDF, then converted to gate degrees and checked against the
    limits in that same frame. When no candidate fits the limits, the clamped candidate that lands
    closest is returned with its miss (the caller refuses a miss over its tolerance)."""
    tx, ty, tz = float(xyz_m[0]), float(xyz_m[1]), float(xyz_m[2])
    pl = planar()
    dx, dy = tx - pl.pan_xy[0], ty - pl.pan_xy[1]
    r_xy = math.hypot(dx, dy)
    # Account for the chain's small sideways offset: the tool plane sits lateral_m off the pan axis.
    lat = pl.lateral_m - pl.pan_xy[1]
    if r_xy > abs(lat) + 1e-9:
        reach = math.sqrt(max(0.0, r_xy * r_xy - lat * lat))
        heading = math.atan2(dy, dx) - math.atan2(lat, reach)
    else:
        reach, heading = 0.0, 0.0
    pan_urdf = pl.pan_dir * math.degrees(heading)
    x_planar = pl.pan_xy[0] + reach
    roll_urdf = gate_to_urdf_deg({"wrist_roll": roll_gate_deg})["wrist_roll"]
    target = (tx, ty, tz)

    best_approx: tuple[float, dict[str, float]] | None = None
    approx: list[tuple[float, dict[str, float]]] = []
    for pitch in pitches:
        for q1, q2, q3 in _planar_solve(pl, x_planar, tz, float(pitch)):
            q_urdf = {
                "shoulder_pan": pan_urdf,
                "shoulder_lift": q1,
                "elbow_flex": q2,
                "wrist_flex": q3,
                "wrist_roll": roll_urdf,
            }
            seed_gate = urdf_to_gate_deg(q_urdf)
            if _within(seed_gate, limits_gate_deg):
                q_ref = _refine(q_urdf, target)
                gate = {n: round(v, 2) for n, v in urdf_to_gate_deg(q_ref).items()}
                if _within(gate, limits_gate_deg):
                    fk = fk_gate(gate)
                    miss = math.dist(fk, target)
                    m = fk_urdf(gate_to_urdf_deg(gate))
                    return IkResult(
                        joints_deg=gate,
                        fk_xyz_m=(round(fk[0], 4), round(fk[1], 4), round(fk[2], 4)),
                        miss_m=miss,
                        pitch_down_deg=round(pitch_down_deg(m), 2),
                        within_limits=True,
                    )
            clamped = {
                n: round(max(limits_gate_deg[n][0], min(limits_gate_deg[n][1], v)), 2) if n in limits_gate_deg else round(v, 2)
                for n, v in seed_gate.items()
            }
            err = math.dist(fk_gate(clamped), target)
            approx.append((err, clamped))
            if best_approx is None or err < best_approx[0] - 1e-9:
                best_approx = (err, clamped)
    if best_approx is None:
        # Out of reach at every pitch: point the arm at the target, clamped.
        clamped = {
            n: round(max(limits_gate_deg[n][0], min(limits_gate_deg[n][1], v)), 2) if n in limits_gate_deg else round(v, 2)
            for n, v in urdf_to_gate_deg(
                {"shoulder_pan": pan_urdf, "shoulder_lift": 0.0, "elbow_flex": 0.0, "wrist_flex": 0.0, "wrist_roll": roll_urdf}
            ).items()
        }
        best_approx = (math.dist(fk_gate(clamped), target), clamped)
    # No candidate fit the limits as solved: a bounded numeric step from the closest few
    # (a point at the edge of a limit is still found; one out of reach still misses).
    approx.sort(key=lambda t: t[0])
    seen: list[dict[str, float]] = []
    for _err, cand in approx[:4]:
        if any(all(abs(cand[n] - o[n]) < 0.5 for n in cand) for o in seen):
            continue
        seen.append(cand)
        ref = {n: round(v, 2) for n, v in _refine_bounded(cand, target, limits_gate_deg).items()}
        e = math.dist(fk_gate(ref), target)
        if e < best_approx[0]:
            best_approx = (e, ref)
    err, joints = best_approx
    exact = err <= 1e-3 and _within(joints, limits_gate_deg)
    fk = fk_gate(joints)
    m = fk_urdf(gate_to_urdf_deg(joints))
    return IkResult(
        joints_deg=joints,
        fk_xyz_m=(round(fk[0], 4), round(fk[1], 4), round(fk[2], 4)),
        miss_m=err,
        pitch_down_deg=round(pitch_down_deg(m), 2),
        within_limits=exact,
    )


def model_facts() -> dict[str, Any]:
    """What the gate reports about its arm model (status, docs, the S0 report)."""
    pl = planar()
    return {
        "model": "so101_urdf",
        "source": URDF_SOURCE,
        "tip_link": TIP_LINK,
        "frame": "URDF base_link: x forward, y left, z up, origin at the base's bottom face",
        "pan_sign": BOB_PAN_SIGN,
        "pan_sign_measured": False,
        "joint_map": {
            n: {"sign": m.sign, "offset_deg": round(m.offset_deg, 4), "source": m.source}
            for n, m in BOB_URDF_JOINT_MAP.items()
        },
        "planar_m": {
            "pan_axis_x": round(pl.pan_xy[0], 4),
            "lift_pivot_x": round(pl.lift[0], 4),
            "lift_pivot_z": round(pl.lift[1], 4),
            "upper_arm": round(pl.a1, 4),
            "forearm": round(pl.a2, 4),
            "wrist_to_tool": round(pl.a3, 4),
        },
    }


__all__ = [
    "ARM_JOINTS",
    "BOB_PAN_SIGN",
    "BOB_URDF_JOINT_MAP",
    "IK_PITCH_SEARCH_DEG",
    "NAMED_POSE_TOLERANCE_M",
    "TIP_LINK",
    "URDF_PATH",
    "URDF_SOURCE",
    "IkResult",
    "JointMap",
    "UrdfChain",
    "bench_pose",
    "chain",
    "fk_gate",
    "fk_gate_xyz_m",
    "fk_urdf",
    "fk_urdf_rad",
    "gate_to_urdf_deg",
    "ik_gate",
    "model_facts",
    "pitch_down_deg",
    "planar",
    "urdf_to_gate_deg",
]
