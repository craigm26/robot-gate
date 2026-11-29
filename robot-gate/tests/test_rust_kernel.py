from __future__ import annotations

import math
import os
import time
from pathlib import Path

import pytest

from bounded_embodiment.envelope.geometry import box_signed_distance as be_box_signed_distance
from robot_gate.bounded_bridge import (
    box_signed_distance_inside,
    check_swept_path_fast,
    graft_core_version,
    rust_kernel_active,
)
from robot_gate.world_model import LiveVoxelMeshBuilder

HAS_GRAFT_CORE = rust_kernel_active()
REQUIRE_RUST_KERNEL = os.environ.get("GRAFT_REQUIRE_RUST_KERNEL") == "1"
_SKIP_IF_NO_RUST_KERNEL = pytest.mark.skipif(
    not HAS_GRAFT_CORE and not REQUIRE_RUST_KERNEL,
    reason="compiled graft_core Rust extension not installed (set GRAFT_REQUIRE_RUST_KERNEL=1 to enforce)",
)


@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_rust_kernel_loaded_and_box_signed_distance_parity() -> None:
    assert rust_kernel_active(), "graft_core Rust PyO3 wheel should be active in robot-gate/.venv"
    from importlib.metadata import version as _dist_version
    assert graft_core_version() == _dist_version("graft-core")

    bmin = (-0.5, -0.4, 0.05)
    bmax = (0.8, 0.6, 1.25)
    probe_points = [
        (0.0, 0.0, 0.5),       # deep inside
        (0.8, 0.0, 0.5),       # exact surface
        (1.1, 0.0, 0.5),       # outside +X
        (-0.9, -0.7, -0.1),    # outside 3D corner
        (0.2, 0.65, 1.40),     # outside +Y/+Z edge
    ]
    for p in probe_points:
        rust_sd = box_signed_distance_inside(bmin, bmax, p)
        py_sd = float(be_box_signed_distance(bmin, bmax, p))
        assert math.isclose(rust_sd, py_sd, rel_tol=1e-12, abs_tol=1e-12), (p, rust_sd, py_sd)


@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_rust_swept_path_catches_midflight_keepout() -> None:
    keepouts = [("haas_spindle_head", (0.78, 0.50, 1.18), (1.28, 0.96, 1.72))]
    allowed, margin, violator, checked, engine = check_swept_path_fast(
        waypoints=[(0.50, 0.70, 1.35), (1.45, 0.70, 1.35)],
        workspace_min=(-1.1, -0.8, 0.1),
        workspace_max=(1.6, 1.4, 1.8),
        exclusions=keepouts,
        samples_per_segment=10,
    )
    assert not allowed
    assert margin < 0.0
    assert violator == "KEEPOUT:haas_spindle_head"
    assert checked == 10
    assert engine.startswith("rust:graft_core:")


@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_rust_voxel_mesh_parity_and_speedup_over_python(tmp_path: Path) -> None:
    # Generate a deterministic 10,000-point LAN LiDAR obstacle cloud (25 x 20 x 20 grid)
    pts: list[tuple[float, float, float]] = []
    for ix in range(25):
        for iy in range(20):
            for iz in range(20):
                pts.append((0.20 + ix * 0.02, 0.10 + iy * 0.02, 0.50 + iz * 0.02))
    assert len(pts) == 10_000

    builder = LiveVoxelMeshBuilder(voxel_size_m=0.04)
    builder.ingest_world_points("lan_lidar_bench", pts)

    t0 = time.perf_counter()
    rust_mesh = builder.build_obj_mesh("bench_rust", tmp_path, force_python=False)
    rust_ms = (time.perf_counter() - t0) * 1000.0
    assert rust_mesh is not None
    assert builder.last_engine.startswith("rust:graft_core:")

    t1 = time.perf_counter()
    py_mesh = builder.build_obj_mesh("bench_py", tmp_path, force_python=True)
    py_ms = (time.perf_counter() - t1) * 1000.0
    assert py_mesh is not None
    assert builder.last_engine == "python:pure"

    # Bit-identical mesh topology and bounds!
    assert rust_mesh.voxel_count == py_mesh.voxel_count
    assert rust_mesh.vertex_count == py_mesh.vertex_count
    assert rust_mesh.face_count == py_mesh.face_count
    assert rust_mesh.bmin == py_mesh.bmin
    assert rust_mesh.bmax == py_mesh.bmax

    # Rust must be meaningfully faster than Python on 10k points
    assert rust_ms < py_ms, f"Expected Rust ({rust_ms:.2f}ms) < Python ({py_ms:.2f}ms)"


@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_nan_and_inf_fail_closed_in_rust_kernel() -> None:
    bmin = (-0.5, -0.5, 0.0)
    bmax = (0.5, 0.5, 1.0)
    assert box_signed_distance_inside(bmin, bmax, (float("nan"), 0.0, 0.5)) < 0.0
    assert box_signed_distance_inside(bmin, bmax, (float("inf"), 0.0, 0.5)) < 0.0
    assert box_signed_distance_inside((1.0, 1.0, 1.0), (0.0, 0.0, 0.0), (0.5, 0.5, 0.5)) < 0.0

    allowed, _, violator, _, engine = check_swept_path_fast(
        [(float("nan"), 0.0, 0.5)], bmin, bmax, [], 5
    )
    assert not allowed
    assert violator == "NON_FINITE_COORDINATE"
    assert engine.startswith("rust:graft_core:")

    # P0-2 regressions: NaN keepout, Inf keepout, inverted keepout, inverted workspace MUST fail closed!
    allowed_nan_ko, margin_nan_ko, viol_nan_ko, _, _ = check_swept_path_fast(
        [(0.0, 0.0, 0.5)], (-1.0, -1.0, 0.0), (1.0, 1.0, 1.0), [("bad_ko", (float("nan"), 0.0, 0.0), (1.0, 1.0, 1.0))], 5
    )
    assert not allowed_nan_ko and margin_nan_ko < 0.0 and viol_nan_ko == "INVALID_KEEPOUT:bad_ko"

    allowed_inv_ko, margin_inv_ko, viol_inv_ko, _, _ = check_swept_path_fast(
        [(0.5, 0.5, 0.5)], (-1.0, -1.0, 0.0), (1.0, 1.0, 1.0), [("inv_ko", (1.0, 1.0, 1.0), (0.0, 0.0, 0.0))], 5
    )
    assert not allowed_inv_ko and margin_inv_ko < 0.0 and viol_inv_ko == "INVALID_KEEPOUT:inv_ko"

    allowed_inv_ws, margin_inv_ws, viol_inv_ws, _, _ = check_swept_path_fast(
        [(0.0, 0.0, 0.5)], (1.0, 1.0, 1.0), (-1.0, -1.0, 0.0), [], 5
    )
    assert not allowed_inv_ws and margin_inv_ws < 0.0 and viol_inv_ws == "INVALID_WORKSPACE_BOX"

    # P0-2 regression: build_voxel_mesh_obj rejects voxel_size_m=NaN/Inf/<=0 and guards i32 overflow
    import graft_core

    assert graft_core.build_voxel_mesh_obj([[0.1, 0.2, 0.3]], float("nan"), "nan_test") is None
    assert graft_core.build_voxel_mesh_obj([[0.1, 0.2, 0.3]], float("inf"), "inf_test") is None
    assert graft_core.build_voxel_mesh_obj([[1e20, 0.0, 0.0]], 0.05, "overflow_test") is None


def test_nan_and_inverted_box_fail_closed_in_python_fallback(monkeypatch) -> None:
    import robot_gate.bounded_bridge as bb

    monkeypatch.setattr(bb, "_graft_core", None)
    assert not bb.rust_kernel_active()

    ws_lo = (-1.0, -1.0, 0.0)
    ws_hi = (1.0, 1.0, 1.0)

    # Pure-Python box_signed_distance_inside fails closed on NaN, Inf, and inverted box
    assert bb.box_signed_distance_inside(ws_lo, ws_hi, (float("nan"), 0.0, 0.5)) == float("-inf")
    assert bb.box_signed_distance_inside(ws_lo, ws_hi, (float("inf"), 0.0, 0.5)) == float("-inf")
    assert bb.box_signed_distance_inside((1.0, 1.0, 1.0), (0.0, 0.0, 0.0), (0.5, 0.5, 0.5)) == float("-inf")

    # Pure-Python check_swept_path_fast fails closed on NaN waypoint, NaN keepout, inverted keepout, inverted workspace
    ok_wp, m_wp, v_wp, _, eng = bb.check_swept_path_fast([(float("nan"), 0.0, 0.5)], ws_lo, ws_hi, [], 5)
    assert not ok_wp and m_wp == float("-inf") and v_wp == "NON_FINITE_COORDINATE" and eng == "python:bounded_embodiment"

    ok_ko, m_ko, v_ko, _, _ = bb.check_swept_path_fast(
        [(0.0, 0.0, 0.5)], ws_lo, ws_hi, [("bad_ko", (float("nan"), 0.0, 0.0), (1.0, 1.0, 1.0))], 5
    )
    assert not ok_ko and m_ko == float("-inf") and v_ko == "INVALID_KEEPOUT:bad_ko"

    ok_inv_ko, m_inv_ko, v_inv_ko, _, _ = bb.check_swept_path_fast(
        [(0.5, 0.5, 0.5)], ws_lo, ws_hi, [("inv_ko", (1.0, 1.0, 1.0), (0.0, 0.0, 0.0))], 5
    )
    assert not ok_inv_ko and m_inv_ko == float("-inf") and v_inv_ko == "INVALID_KEEPOUT:inv_ko"

    ok_inv_ws, m_inv_ws, v_inv_ws, _, _ = bb.check_swept_path_fast(
        [(0.0, 0.0, 0.5)], (1.0, 1.0, 1.0), (-1.0, -1.0, 0.0), [], 5
    )
    assert not ok_inv_ws and m_inv_ws == float("-inf") and v_inv_ws == "INVALID_WORKSPACE_BOX"


@pytest.mark.rust_kernel
@_SKIP_IF_NO_RUST_KERNEL
def test_continuous_slab_catches_2mm_thin_wall_rust_and_python_parity(monkeypatch) -> None:
    """1.0 m segment with samples_per_segment=2 MUST catch a 2 mm thin keepout wall in BOTH Rust and Python."""
    import robot_gate.bounded_bridge as bb

    assert bb.rust_kernel_active(), "Rust graft_core extension must be active for parity test"

    waypoints = [(0.0, 0.0, 0.5), (1.0, 0.0, 0.5)]
    ws_lo = (-0.5, -1.0, 0.0)
    ws_hi = (1.5, 1.0, 1.0)
    thin_wall = [("thin_curtain_2mm", (0.499, -0.5, 0.0), (0.501, 0.5, 1.0))]

    # 1. Native Rust .so check
    r_ok, r_margin, r_viol, r_chk, r_eng = bb.check_swept_path_fast(
        waypoints, ws_lo, ws_hi, thin_wall, samples_per_segment=2
    )
    assert not r_ok
    assert r_viol == "KEEPOUT:thin_curtain_2mm"
    assert math.isclose(r_margin, -0.001, rel_tol=1e-12, abs_tol=1e-12), r_margin
    assert r_chk == 2
    assert r_eng.startswith("rust:graft_core:")

    # 2. Exact corner clearance (disjoint segment) + workspace boundary in Rust
    corner_ko = [("fixture_cube", (0.0, 0.0, 0.0), (1.0, 1.0, 1.0))]
    rc_ok, rc_margin, rc_viol, rc_chk, _ = bb.check_swept_path_fast(
        [(-1.0, 0.5, 0.5), (0.5, 2.0, 0.5)], (-2.0, -2.0, -1.0), (3.0, 3.0, 2.0), corner_ko, samples_per_segment=2
    )
    expected_corner = math.hypot(0.25, 0.25)
    assert rc_ok and rc_viol is None and rc_chk == 2
    assert math.isclose(rc_margin, expected_corner, rel_tol=1e-12, abs_tol=1e-12)

    rws_ok, rws_margin, rws_viol, rws_chk, _ = bb.check_swept_path_fast(
        [(0.0, 0.0, 0.5), (1.2, 0.0, 0.5)], (-1.0, -1.0, 0.0), (1.0, 1.0, 1.0), [], samples_per_segment=2
    )
    assert not rws_ok and rws_viol == "WORKSPACE_BOUNDARY" and rws_chk == 2
    assert math.isclose(rws_margin, -0.2, rel_tol=1e-12, abs_tol=1e-12)

    # 3. Pure-Python fallback MUST have 100% behavioral, margin, checked-count, and reason-string parity!
    monkeypatch.setattr(bb, "_graft_core", None)
    assert not bb.rust_kernel_active()

    p_ok, p_margin, p_viol, p_chk, p_eng = bb.check_swept_path_fast(
        waypoints, ws_lo, ws_hi, thin_wall, samples_per_segment=2
    )
    assert p_eng == "python:bounded_embodiment"
    assert (p_ok, p_viol, p_chk) == (r_ok, r_viol, r_chk)
    assert math.isclose(p_margin, r_margin, rel_tol=1e-12, abs_tol=1e-12)

    pc_ok, pc_margin, pc_viol, pc_chk, _ = bb.check_swept_path_fast(
        [(-1.0, 0.5, 0.5), (0.5, 2.0, 0.5)], (-2.0, -2.0, -1.0), (3.0, 3.0, 2.0), corner_ko, samples_per_segment=2
    )
    assert (pc_ok, pc_viol, pc_chk) == (rc_ok, rc_viol, rc_chk)
    assert math.isclose(pc_margin, rc_margin, rel_tol=1e-12, abs_tol=1e-12)

    pws_ok, pws_margin, pws_viol, pws_chk, _ = bb.check_swept_path_fast(
        [(0.0, 0.0, 0.5), (1.2, 0.0, 0.5)], (-1.0, -1.0, 0.0), (1.0, 1.0, 1.0), [], samples_per_segment=2
    )
    assert (pws_ok, pws_viol, pws_chk) == (rws_ok, rws_viol, rws_chk)
    assert math.isclose(pws_margin, rws_margin, rel_tol=1e-12, abs_tol=1e-12)
