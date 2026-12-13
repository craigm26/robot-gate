"""robot-gate 0.10.0 stage 0: one arm model (the official SO-101 URDF) for every caller.

Pure computation: no gate port, no serial device, no camera. MuJoCo (when installed) compiles the
same URDF as an independent FK; a separate product-of-exponentials implementation here checks it
too, so the check runs without MuJoCo.
"""

from __future__ import annotations

import math
import random
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from robot_gate import arm_model as A
from robot_gate import server as S
from robot_gate.ros2_adapter import analytical_fk_so_arm101, resolve_default_fk
from robot_gate.sts3215 import BOB_JOINT_LIMITS_DEG

RNG = random.Random(20261212)


def _rand_urdf_rad() -> dict[str, float]:
    lim = A.chain().limits_deg()
    return {n: math.radians(RNG.uniform(*lim[n])) for n in A.ARM_JOINTS}


# --- the vendored data -------------------------------------------------------------------------


def test_urdf_is_vendored_with_its_licence_notice() -> None:
    text = A.URDF_PATH.read_text(encoding="utf-8")
    assert "TheRobotStudio/SO-ARM100" in text and "Apache License 2.0" in text
    lic = A.URDF_PATH.parent / "LICENSE"
    assert "Apache License" in lic.read_text(encoding="utf-8")
    assert A.chain().revolute[:5] == A.ARM_JOINTS
    # The planar numbers research A measured from this file.
    pl = A.planar()
    assert pl.a1 == pytest.approx(0.1160, abs=2e-4)
    assert pl.a2 == pytest.approx(0.1350, abs=2e-4)
    assert pl.a3 == pytest.approx(0.1594, abs=2e-4)
    assert pl.lift == pytest.approx((0.0692, 0.1166), abs=2e-4)
    assert pl.pan_dir == -1.0, "in the URDF, + shoulder_pan turns the tool toward -y (its right)"


# --- 3. sim check: FK against independent implementations -------------------------------------


def _mujoco_model():
    mujoco = pytest.importorskip("mujoco")
    root = ET.parse(A.URDF_PATH).getroot()
    for link in root.findall("link"):
        for tag in ("visual", "collision"):
            for e in link.findall(tag):
                link.remove(e)
    mj = ET.SubElement(root, "mujoco")
    ET.SubElement(mj, "compiler", {"fusestatic": "false", "discardvisual": "true", "balanceinertia": "true",
                                   "boundmass": "0.001", "boundinertia": "1e-6"})
    model = mujoco.MjModel.from_xml_string(ET.tostring(root, encoding="unicode"))
    return mujoco, model


def test_fk_matches_mujoco_within_1_mm_on_random_samples() -> None:
    mujoco, model = _mujoco_model()
    data = mujoco.MjData(model)
    body = mujoco.mj_name2id(model, mujoco.mjtObj.mjOBJ_BODY, A.TIP_LINK)
    assert body >= 0
    worst = 0.0
    for _ in range(300):
        q = _rand_urdf_rad()
        for n, v in q.items():
            data.qpos[model.joint(n).qposadr[0]] = v
        mujoco.mj_kinematics(model, data)
        worst = max(worst, math.dist(tuple(data.xpos[body]), A.fk_urdf_rad(q)))
    assert worst < 0.001, f"URDF FK vs MuJoCo: worst {worst * 1000:.3f} mm"


def _poe_from_urdf(path: Path):
    """A separate product-of-exponentials model: screw axes at zero, then exp maps (numpy)."""
    np = pytest.importorskip("numpy")

    def rpy(r, p, y):
        rx = np.array([[1, 0, 0], [0, math.cos(r), -math.sin(r)], [0, math.sin(r), math.cos(r)]])
        ry = np.array([[math.cos(p), 0, math.sin(p)], [0, 1, 0], [-math.sin(p), 0, math.cos(p)]])
        rz = np.array([[math.cos(y), -math.sin(y), 0], [math.sin(y), math.cos(y), 0], [0, 0, 1]])
        return rz @ ry @ rx

    root = ET.parse(path).getroot()
    by_child = {j.find("child").get("link"): j for j in root.findall("joint")}
    chain, link = [], A.TIP_LINK
    while link in by_child:
        chain.append(by_child[link])
        link = by_child[link].find("parent").get("link")
    chain.reverse()
    t = np.eye(4)
    screws = []
    for j in chain:
        o = j.find("origin")
        m = np.eye(4)
        m[:3, :3] = rpy(*[float(v) for v in o.get("rpy").split()])
        m[:3, 3] = [float(v) for v in o.get("xyz").split()]
        t = t @ m
        if j.get("type") == "revolute" and j.get("name") in A.ARM_JOINTS:
            w = t[:3, :3] @ np.array([float(v) for v in j.find("axis").get("xyz").split()])
            p = t[:3, 3]
            screws.append((j.get("name"), w, -np.cross(w, p)))
    home = t

    def exp6(w, v, th):
        wx = np.array([[0, -w[2], w[1]], [w[2], 0, -w[0]], [-w[1], w[0], 0]])
        r = np.eye(3) + math.sin(th) * wx + (1 - math.cos(th)) * wx @ wx
        g = np.eye(3) * th + (1 - math.cos(th)) * wx + (th - math.sin(th)) * wx @ wx
        out = np.eye(4)
        out[:3, :3] = r
        out[:3, 3] = g @ v
        return out

    def fk(q):
        out = np.eye(4)
        for name, w, v in screws:
            out = out @ exp6(w, v, q[name])
        return (out @ home)[:3, 3]

    return fk


def test_fk_matches_a_separate_poe_implementation_within_1_mm() -> None:
    poe = _poe_from_urdf(A.URDF_PATH)
    worst = 0.0
    for _ in range(300):
        q = _rand_urdf_rad()
        worst = max(worst, math.dist(tuple(float(v) for v in poe(q)), A.fk_urdf_rad(q)))
    assert worst < 0.001, f"URDF FK vs POE: worst {worst * 1000:.3f} mm"


def test_injected_joint_offsets_are_recovered_by_least_squares() -> None:
    """Groundwork for stage 5: points from an arm with unknown zero offsets give the offsets back."""
    truth = {"shoulder_pan": 1.3, "shoulder_lift": 2.1, "elbow_flex": -1.7, "wrist_flex": 2.6}
    fit_names = tuple(truth)

    def jm(offs):
        return {n: A.JointMap(m.sign, m.offset_deg + offs.get(n, 0.0), "test") for n, m in A.BOB_URDF_JOINT_MAP.items()}

    def point(j, offs):
        m = A.fk_urdf(A.gate_to_urdf_deg(j, jm(offs)))
        return (m[0][3], m[1][3], m[2][3])

    samples = [{n: RNG.uniform(-40, 40) for n in A.ARM_JOINTS} for _ in range(25)]
    observed = [point(j, truth) for j in samples]
    est = {n: 0.0 for n in fit_names}
    h = 1e-3
    for _ in range(8):  # Gauss-Newton with normal equations (4 unknowns)
        rows, res = [], []
        for j, obs in zip(samples, observed):
            p0 = point(j, est)
            cols = []
            for n in fit_names:
                e2 = dict(est)
                e2[n] += h
                p1 = point(j, e2)
                cols.append([(p1[i] - p0[i]) / h for i in range(3)])
            for i in range(3):
                rows.append([c[i] for c in cols])
                res.append(obs[i] - p0[i])
        k = len(fit_names)
        ata = [[sum(r[a] * r[b] for r in rows) for b in range(k)] for a in range(k)]
        atb = [sum(r[a] * e for r, e in zip(rows, res)) for a in range(k)]
        # Solve by Gaussian elimination.
        m = [row[:] + [atb[i]] for i, row in enumerate(ata)]
        for c in range(k):
            piv = max(range(c, k), key=lambda r: abs(m[r][c]))
            m[c], m[piv] = m[piv], m[c]
            for r in range(k):
                if r != c:
                    f = m[r][c] / m[c][c]
                    m[r] = [a - f * b for a, b in zip(m[r], m[c])]
        for i, n in enumerate(fit_names):
            est[n] += m[i][k] / m[i][i]
    for n in fit_names:
        assert est[n] == pytest.approx(truth[n], abs=0.02), (n, est)


# --- 1. one model for every caller -------------------------------------------------------------


def test_every_fk_caller_uses_the_one_model() -> None:
    for _ in range(50):
        j = {n: RNG.uniform(*S.bob_ik_limits_deg()[n]) for n in A.ARM_JOINTS}
        want = A.fk_gate_xyz_m(j)
        assert S.RobotGateRuntime._bob_fk_xyz_m(j) == want
        bench = S.RobotGateRuntime._bob_physical_bench_pose(j)
        assert (bench["forward_mm"], bench["left_mm"], bench["height_rel_mm"]) == pytest.approx(
            tuple(v * 1000.0 for v in A.fk_gate(j)), abs=0.01)
        # ROS 2 takes URDF radians: the same point for the same physical angles.
        q = A.gate_to_urdf_deg(j)
        ros = analytical_fk_so_arm101([math.radians(q[n]) for n in A.ARM_JOINTS])
        assert math.dist(ros, A.fk_gate(j)) < 1e-9
    assert resolve_default_fk("so-arm101") is analytical_fk_so_arm101
    assert not hasattr(S, "BOB_KIN_L1_M"), "the 0.9.1 link lengths are gone"


def test_joint_map_is_explicit_and_round_trips() -> None:
    assert A.BOB_PAN_SIGN == -1.0  # 0.9.1 direction (+ pan = left); unmeasured on Bob
    assert A.BOB_URDF_JOINT_MAP["shoulder_pan"].sign == A.BOB_PAN_SIGN
    assert A.BOB_URDF_JOINT_MAP["shoulder_lift"].offset_deg == pytest.approx(1.187, abs=1e-3)
    j = {"shoulder_pan": 12.0, "shoulder_lift": -20.0, "elbow_flex": 33.0, "wrist_flex": 5.0, "wrist_roll": -7.0}
    back = A.urdf_to_gate_deg(A.gate_to_urdf_deg(j))
    assert back == pytest.approx(j)
    facts = A.model_facts()
    assert facts["pan_sign_measured"] is False and facts["model"] == "so101_urdf"


def test_named_poses_are_checked_at_their_fk_point_and_typed_points_are_reported() -> None:
    rep = S.bob_named_pose_report()
    for name in S.BOB_NAMED_POSES:
        assert rep[name]["fk_xyz_m"] == list(A.fk_gate_xyz_m(S.BOB_NAMED_POSES[name]["joints_deg"]))
        assert S.bob_named_pose_xyz_m(name) == tuple(rep[name]["fk_xyz_m"])
    # The 0.9.1 typed points of inspect_mat and retract are 10 to 26 cm from where the joints put
    # the tool; home and ready were retuned in 0.10.0 and typed at their FK point.
    assert rep["inspect_mat"]["typed_disagrees"] and rep["retract"]["typed_disagrees"]
    assert not rep["home"]["typed_disagrees"] and not rep["ready"]["typed_disagrees"]
    assert rep["home"]["fk_xyz_m"] == pytest.approx([0.308, 0.012, 0.180], abs=0.002)


def test_ik_round_trips_inside_the_limits_and_keeps_the_wrist_cap() -> None:
    lim = S.bob_ik_limits_deg()
    assert lim["wrist_flex"][1] == 23.5
    for jn, (lo, hi) in lim.items():
        assert S.BOB_IK_SAFE_LIMITS_DEG[jn][0] <= lo and hi <= S.BOB_IK_SAFE_LIMITS_DEG[jn][1]
        assert BOB_JOINT_LIMITS_DEG[jn][0] <= lo and hi <= BOB_JOINT_LIMITS_DEG[jn][1]
    hits = 0
    for _ in range(60):
        j = {n: RNG.uniform(*lim[n]) for n in A.ARM_JOINTS}
        j["wrist_roll"] = 0.0
        target = A.fk_gate(j)
        sol = S.RobotGateRuntime._bob_ik_joints_deg(target)
        for jn, (lo, hi) in lim.items():
            assert lo - 1e-9 <= sol[jn] <= hi + 1e-9, (jn, sol)
        miss = math.dist(A.fk_gate(sol), target)
        hits += miss <= S.BOB_IK_REACH_TOLERANCE_M
    assert hits >= 55, f"only {hits}/60 FK points found again by the IK"


def test_ik_refuses_what_it_cannot_reach_by_the_5mm_rule() -> None:
    res = A.ik_gate((0.60, 0.0, 0.05), S.bob_ik_limits_deg())
    assert res.within_limits is False and res.miss_m > S.BOB_IK_REACH_TOLERANCE_M
    assert S.BOB_IK_REACH_TOLERANCE_M == 0.005


def test_pan_direction_follows_the_constant(monkeypatch: pytest.MonkeyPatch) -> None:
    lim = S.bob_ik_limits_deg()
    target = A.fk_gate({"shoulder_pan": 25.0, "shoulder_lift": 0.0, "elbow_flex": 30.0, "wrist_flex": 10.0})
    assert target[1] > 0.05  # positive pan puts the tool on the left (+y), as in 0.9.1
    left = A.ik_gate(target, lim)
    assert left.within_limits and left.joints_deg["shoulder_pan"] > 0  # + pan = left by default
    flipped = {n: (A.JointMap(1.0, m.offset_deg, m.source) if n == "shoulder_pan" else m)
               for n, m in A.BOB_URDF_JOINT_MAP.items()}
    monkeypatch.setattr(A, "BOB_URDF_JOINT_MAP", flipped)
    left2 = A.ik_gate(target, lim)
    assert left2.within_limits and left2.joints_deg["shoulder_pan"] < 0
