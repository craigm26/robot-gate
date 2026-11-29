"""Portable RoboCurve Six Easy Tasks (SET) Kit — Any Desk, Any Arm, Radical Honesty.

Makes RoboCurve's Six Easy Tasks (SET) dead-simple to repeat across any robot setup
and any desk (starting with Craig's home Bob `SO-ARM101`) with ZERO hardcoded lab
coordinates:

  1. `DatumCalibration` — Rigid 3D SE(3) table-to-robot frame computed from 3 easy-to-teach
     datums (`origin`, `x_axis_work`, `drop_zone`) matching our printable A4/Letter datum
     mat, with strict fail-closed IEEE-754 `NaN`/`Inf`/collinear-datum validation.
  2. `SET_TASKS` — All 6 SET tasks (`bottle`, `envelope`, `padlock`, `backpack`, `container`,
     `ziplock`) defined in table-relative meters with honest `single_arm_feasibility`
     (`"fixture_assisted"` vs `"bimanual_required"`), conservative speed/force caps,
     Hand HAL requirements, closed-loop retry strategies, and sensor postconditions.
  3. `ARM_SETUPS` — 5 ready-to-run arm presets (`so_arm101_home`, `yam_bimanual`,
     `ur5e_table`, `fairino_fr5_table`, `xarm6_table`), each transforming the exact same
     6 portable table trajectories into that arm's Envelope 0.2 frame and checking every
     swept segment via Rust `graft-core` (`check_swept_path_fast`) + Hand HAL
     (`evaluate_grasp_intent`).
  4. `export_set_bundle` / `load_set_bundle` — Shareable JSON setup bundles with RFC 8785
     canonical SHA-256 tamper protection so any desk setup reproduces in seconds.

Safety boundary: Software pre-flight bounds and Hand HAL checks are deterministic,
default-deny guardrails — NEVER a safety-rated ISO 13850 emergency stop.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import SAFETY_BOUNDARY_STATEMENT
from .bounded_bridge import (
    build_envelope_doc,
    check_swept_path_fast,
    graft_core_version,
    rust_kernel_active,
    sha256_canonical,
    validate_envelope_doc,
)
from .mechanics import (
    EndEffectorConfig,
    GraspIntent,
    GraspVerdict,
    evaluate_grasp_intent,
    parse_end_effector_config,
)

SET_BUNDLE_SCHEMA = "graft-set-portable-bundle/1.0"
MIN_DATUM_SEPARATION_M = 1e-3  # 1 mm minimum distance between taught datums
MIN_COLLINEAR_SIN = 1e-3  # ~0.057 deg minimum non-collinearity sine

Vec3 = tuple[float, float, float]


# ==============================================================================
# 1. STRICT FAIL-CLOSED VECTOR & LINEAR ALGEBRA HELPERS
# ==============================================================================
def _require_finite_vec3(val: Any, field_name: str) -> Vec3:
    """Validate a 3D coordinate vector strictly (rejects NaN, Inf, bool, wrong length)."""
    if not isinstance(val, (list, tuple)) or len(val) != 3:
        raise ValueError(f"{field_name} must be a 3-element [x, y, z] vector, got {val!r}")
    out: list[float] = []
    for idx, comp in enumerate(val):
        if isinstance(comp, bool) or not isinstance(comp, (int, float)):
            raise ValueError(
                f"{field_name}[{idx}] must be a finite IEEE-754 number (no bool/str/None), got {comp!r}"
            )
        f = float(comp)
        if not math.isfinite(f):
            raise ValueError(f"{field_name}[{idx}] must be finite (no NaN/Inf), got {comp!r}")
        out.append(f)
    return (out[0], out[1], out[2])


def _v_sub(a: Vec3, b: Vec3) -> Vec3:
    return (a[0] - b[0], a[1] - b[1], a[2] - b[2])


def _v_dot(a: Vec3, b: Vec3) -> float:
    return a[0] * b[0] + a[1] * b[1] + a[2] * b[2]


def _v_cross(a: Vec3, b: Vec3) -> Vec3:
    return (
        a[1] * b[2] - a[2] * b[1],
        a[2] * b[0] - a[0] * b[2],
        a[0] * b[1] - a[1] * b[0],
    )


def _v_norm(a: Vec3) -> float:
    return math.sqrt(a[0] * a[0] + a[1] * a[1] + a[2] * a[2])


def _v_scale(a: Vec3, s: float) -> Vec3:
    return (a[0] * s, a[1] * s, a[2] * s)


# ==============================================================================
# 2. PORTABLE 3-DATUM SE(3) TABLE FRAME CALIBRATION
# ==============================================================================
@dataclass(frozen=True)
class DatumCalibration:
    """Rigid 3D SE(3) table frame constructed from 3 taught mat datums in robot base frame.

    Mat convention (printable A4/Letter 3-datum mat):
      - `origin`      : Table frame origin (0, 0, 0) on the desk surface.
      - `x_axis_work` : +X work datum (typically 20 cm from `origin` along the mat baseline).
      - `drop_zone`   : +Y side drop-zone datum (non-collinear with `origin -> x_axis_work`),
                        establishing the table plane and right-handed +Z normal (`e_x x v_y`).

    Fail-closed guarantees:
      - Rejects any `NaN`, `+Inf`, `-Inf`, `bool`, or non-3D input on construction or transform.
      - Rejects coincident or collinear datums (`sin(angle) < 1e-3`).
      - Produces an exact right-handed orthonormal rotation `R in SO(3)` (`det(R) = +1`).
    """

    origin: Vec3
    x_axis_work: Vec3
    drop_zone: Vec3
    mat_standard: str = "A4_LETTER_3DATUM_20CM_V1"
    frame_name: str = "set_table"

    _ex: Vec3 = field(init=False, repr=False, compare=False)
    _ey: Vec3 = field(init=False, repr=False, compare=False)
    _ez: Vec3 = field(init=False, repr=False, compare=False)
    x_axis_span_m: float = field(init=False, compare=False)
    drop_zone_table_xy_m: tuple[float, float] = field(init=False, compare=False)

    def __post_init__(self) -> None:
        o = _require_finite_vec3(self.origin, "origin")
        x_pt = _require_finite_vec3(self.x_axis_work, "x_axis_work")
        d_pt = _require_finite_vec3(self.drop_zone, "drop_zone")
        object.__setattr__(self, "origin", o)
        object.__setattr__(self, "x_axis_work", x_pt)
        object.__setattr__(self, "drop_zone", d_pt)

        vx = _v_sub(x_pt, o)
        nx = _v_norm(vx)
        if not math.isfinite(nx) or nx < MIN_DATUM_SEPARATION_M:
            raise ValueError(
                f"INVALID_DATUM_SEPARATION: x_axis_work is too close to origin "
                f"({nx:.6f}m < {MIN_DATUM_SEPARATION_M}m)"
            )
        ex = _v_scale(vx, 1.0 / nx)

        vy_raw = _v_sub(d_pt, o)
        ny_raw = _v_norm(vy_raw)
        if not math.isfinite(ny_raw) or ny_raw < MIN_DATUM_SEPARATION_M:
            raise ValueError(
                f"INVALID_DATUM_SEPARATION: drop_zone is too close to origin "
                f"({ny_raw:.6f}m < {MIN_DATUM_SEPARATION_M}m)"
            )

        vz_raw = _v_cross(ex, vy_raw)
        nz_raw = _v_norm(vz_raw)
        sin_angle = nz_raw / ny_raw
        if not math.isfinite(sin_angle) or sin_angle < MIN_COLLINEAR_SIN:
            raise ValueError(
                f"COLLINEAR_DATUMS: origin, x_axis_work, and drop_zone are collinear "
                f"(sin(theta)={sin_angle:.6e} < {MIN_COLLINEAR_SIN}); fail-closed"
            )

        ez = _v_scale(vz_raw, 1.0 / nz_raw)
        # Right-handed basis: ey = ez x ex (unit length, orthogonal to ex and ez, dot(ey, vy_raw) > 0)
        ey_raw = _v_cross(ez, ex)
        ey = _v_scale(ey_raw, 1.0 / _v_norm(ey_raw))

        # Final sanity check: every basis entry must be finite
        for axis_name, axis_vec in (("ex", ex), ("ey", ey), ("ez", ez)):
            if not all(math.isfinite(c) for c in axis_vec):
                raise ValueError(f"NON_FINITE_BASIS: computed {axis_name}={axis_vec}")

        object.__setattr__(self, "_ex", ex)
        object.__setattr__(self, "_ey", ey)
        object.__setattr__(self, "_ez", ez)
        object.__setattr__(self, "x_axis_span_m", round(nx, 6))
        object.__setattr__(
            self,
            "drop_zone_table_xy_m",
            (round(_v_dot(vy_raw, ex), 6), round(_v_dot(vy_raw, ey), 6)),
        )

    @property
    def rotation_matrix(self) -> tuple[Vec3, Vec3, Vec3]:
        """3x3 row-major SO(3) rotation matrix R mapping table frame -> robot base frame."""
        return (
            (self._ex[0], self._ey[0], self._ez[0]),
            (self._ex[1], self._ey[1], self._ez[1]),
            (self._ex[2], self._ey[2], self._ez[2]),
        )

    @property
    def table_normal(self) -> Vec3:
        """Unit normal (+Z) of the calibrated desk surface in robot base coordinates."""
        return self._ez

    def table_to_robot(self, pt_table: Sequence[float]) -> Vec3:
        """Transform a 3D point `(x, y, z)` in table-relative meters into robot base meters."""
        tx, ty, tz = _require_finite_vec3(pt_table, "pt_table")
        rx = self.origin[0] + tx * self._ex[0] + ty * self._ey[0] + tz * self._ez[0]
        ry = self.origin[1] + tx * self._ex[1] + ty * self._ey[1] + tz * self._ez[1]
        rz = self.origin[2] + tx * self._ex[2] + ty * self._ey[2] + tz * self._ez[2]
        if not (math.isfinite(rx) and math.isfinite(ry) and math.isfinite(rz)):
            raise ValueError(f"NON_FINITE_TRANSFORM_OUTPUT: ({rx}, {ry}, {rz})")
        return (rx, ry, rz)

    def robot_to_table(self, pt_robot: Sequence[float]) -> Vec3:
        """Transform a 3D point `(x, y, z)` in robot base meters into table-relative meters."""
        pr = _require_finite_vec3(pt_robot, "pt_robot")
        d = _v_sub(pr, self.origin)
        tx = _v_dot(d, self._ex)
        ty = _v_dot(d, self._ey)
        tz = _v_dot(d, self._ez)
        if not (math.isfinite(tx) and math.isfinite(ty) and math.isfinite(tz)):
            raise ValueError(f"NON_FINITE_INVERSE_OUTPUT: ({tx}, {ty}, {tz})")
        return (tx, ty, tz)

    def transform_waypoints(self, waypoints_table: Sequence[Sequence[float]]) -> list[Vec3]:
        """Transform a non-empty sequence of table-relative 3D waypoints into robot base frame."""
        if not waypoints_table:
            raise ValueError("EMPTY_WAYPOINTS: cannot transform an empty waypoint list")
        return [self.table_to_robot(pt) for pt in waypoints_table]

    def to_dict(self) -> dict[str, Any]:
        return {
            "frame_name": self.frame_name,
            "mat_standard": self.mat_standard,
            "origin": [round(v, 6) for v in self.origin],
            "x_axis_work": [round(v, 6) for v in self.x_axis_work],
            "drop_zone": [round(v, 6) for v in self.drop_zone],
            "x_axis_span_m": self.x_axis_span_m,
            "drop_zone_table_xy_m": [self.drop_zone_table_xy_m[0], self.drop_zone_table_xy_m[1]],
            "table_normal": [round(v, 6) for v in self._ez],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "DatumCalibration":
        if not isinstance(data, Mapping):
            raise ValueError("datum_calibration must be a mapping")
        for key in ("origin", "x_axis_work", "drop_zone"):
            if key not in data:
                raise ValueError(f"datum_calibration missing required field '{key}'")
        return cls(
            origin=tuple(data["origin"]),  # type: ignore[arg-type]
            x_axis_work=tuple(data["x_axis_work"]),  # type: ignore[arg-type]
            drop_zone=tuple(data["drop_zone"]),  # type: ignore[arg-type]
            mat_standard=str(data.get("mat_standard", "A4_LETTER_3DATUM_20CM_V1")),
            frame_name=str(data.get("frame_name", "set_table")),
        )

    def canonical_sha256(self) -> str:
        return sha256_canonical(self.to_dict())


# ==============================================================================
# 3. ALL 6 PORTABLE ROBOCURVE SET TASK SPECS (TABLE-RELATIVE METERS)
# ==============================================================================
@dataclass(frozen=True)
class SetTaskSpec:
    """Table-relative RoboCurve Six Easy Tasks (SET) specification with honesty metadata."""

    task_id: str
    title: str
    description: str
    single_arm_feasibility: str  # "fixture_assisted" | "bimanual_required"
    fixture_note: str
    sim_to_real_honesty: str
    required_hand_families: tuple[str, ...]
    coordinated_primitive: str
    material: str
    mass_kg: float
    grasp_width_mm: float
    commanded_force_n: float
    max_speed_mps: float
    max_contact_force_n: float
    retry_strategy: str
    max_retries: int
    sensor_postconditions: tuple[str, ...]
    waypoints_table_m: tuple[tuple[str, Vec3], ...]

    def table_points(self) -> list[Vec3]:
        return [pt for _, pt in self.waypoints_table_m]

    def build_grasp_intent(self, ee: EndEffectorConfig) -> GraspIntent:
        """Build a deterministic Hand HAL `GraspIntent` tailored to `ee.family`."""
        if ee.family == "bimanual_coordinated":
            return GraspIntent(
                part_id=f"set_{self.task_id}",
                material=self.material,
                mass_kg=self.mass_kg,
                grasp_width_mm=self.grasp_width_mm,
                commanded_force_n=self.commanded_force_n,
                coordinated_primitive=self.coordinated_primitive,
                left_arm_ready=True,
                right_arm_ready=True,
                inter_arm_clearance_m=max(0.08, ee.min_inter_arm_clearance_m + 0.02),
                sync_skew_ms=min(5.0, ee.max_sync_skew_ms * 0.5),
            )
        return GraspIntent(
            part_id=f"set_{self.task_id}",
            material=self.material,
            mass_kg=self.mass_kg,
            grasp_width_mm=self.grasp_width_mm,
            commanded_force_n=self.commanded_force_n,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "title": self.title,
            "description": self.description,
            "single_arm_feasibility": self.single_arm_feasibility,
            "fixture_note": self.fixture_note,
            "sim_to_real_honesty": self.sim_to_real_honesty,
            "required_hand_families": list(self.required_hand_families),
            "coordinated_primitive": self.coordinated_primitive,
            "material": self.material,
            "mass_kg": self.mass_kg,
            "grasp_width_mm": self.grasp_width_mm,
            "commanded_force_n": self.commanded_force_n,
            "max_speed_mps": self.max_speed_mps,
            "max_contact_force_n": self.max_contact_force_n,
            "retry_strategy": self.retry_strategy,
            "max_retries": self.max_retries,
            "sensor_postconditions": list(self.sensor_postconditions),
            "waypoints_table_m": [
                {"phase": phase, "xyz_table_m": [pt[0], pt[1], pt[2]]}
                for phase, pt in self.waypoints_table_m
            ],
        }


# Every waypoint below is strictly in table-relative meters inside the A4/Letter
# 3-datum mat footprint: x in [0.00, 0.20], y in [-0.02, 0.12], z in [0.015, 0.165].
SET_TASKS: dict[str, SetTaskSpec] = {
    "bottle": SetTaskSpec(
        task_id="bottle",
        title="Screw Bottle Cap & Lay Sideways",
        description="Pick bottle cap from staging mark, center over bottle neck via spiral search, torque cap 1.5 turns, and lay bottle onto its side.",
        single_arm_feasibility="fixture_assisted",
        fixture_note="Single-arm SO-ARM101/cobot requires bottle base seated in a $5 mini desk clamp or non-slip cradle to resist cap-tightening torque.",
        sim_to_real_honesty="High rigid-contact transfer when wrist load/torque sensing detects thread seat and stop torque.",
        required_hand_families=("parallel_2f", "bimanual_coordinated"),
        coordinated_primitive="hold_and_twist",
        material="hdpe_shop_tote",
        mass_kg=0.08,
        grasp_width_mm=34.0,
        commanded_force_n=6.0,
        max_speed_mps=0.10,
        max_contact_force_n=10.0,
        retry_strategy="compliant_spiral_search_with_z_drop_detection_and_reverse_quarter_turn_thread_find",
        max_retries=6,
        sensor_postconditions=(
            "cap_seated_z_drop_mm >= 1.5",
            "wrist_roll_turns_rad >= 8.0",
            "torque_stop_threshold_reached == True",
            "bottle_tilt_deg >= 80.0",
        ),
        waypoints_table_m=(
            ("home_safe", (0.04, 0.04, 0.140)),
            ("cap_approach", (0.16, 0.02, 0.080)),
            ("cap_pick", (0.16, 0.02, 0.025)),
            ("cap_lift", (0.16, 0.02, 0.160)),
            ("neck_align", (0.06, 0.04, 0.160)),
            ("thread_seat_and_twist", (0.06, 0.04, 0.135)),
            ("lay_bottle_side", (0.12, 0.10, 0.060)),
            ("retract_clear", (0.12, 0.10, 0.145)),
        ),
    ),
    "envelope": SetTaskSpec(
        task_id="envelope",
        title="Insert Folded Letter Into Envelope",
        description="Grasp folded letter cleanly, align leading edge to open envelope mouth with Z tactile sweep, and slide letter fully inside with zero overhang.",
        single_arm_feasibility="fixture_assisted",
        fixture_note="Single-arm SO-ARM101/cobot requires envelope held open on the mat with a desk clip or cardboard mouth wedge.",
        sim_to_real_honesty="Thin paper lip catches easily on real hardware; thin-film compliance and low pinch force cap (<=8 N) are mandatory.",
        required_hand_families=("parallel_2f", "bimanual_coordinated"),
        coordinated_primitive="bimanual_handoff",
        material="corrugated_cardboard_ect32",
        mass_kg=0.03,
        grasp_width_mm=4.0,
        commanded_force_n=4.5,
        max_speed_mps=0.08,
        max_contact_force_n=6.0,
        retry_strategy="tactile_z_lip_sweep_with_backoff_and_pitch_realign_on_buckling_force",
        max_retries=5,
        sensor_postconditions=(
            "insertion_axial_force_n <= 4.5",
            "letter_insertion_stroke_m >= 0.10",
            "vision_overhang_px == 0",
        ),
        waypoints_table_m=(
            ("home_safe", (0.05, 0.04, 0.120)),
            ("letter_approach", (0.17, 0.04, 0.065)),
            ("letter_pick", (0.17, 0.04, 0.018)),
            ("envelope_mouth_align", (0.11, 0.04, 0.024)),
            ("letter_slide_insert", (0.02, 0.04, 0.020)),
            ("release_and_retract", (0.02, 0.04, 0.110)),
        ),
    ),
    "padlock": SetTaskSpec(
        task_id="padlock",
        title="Unlock Padlock With Key",
        description="Pick key by bow, execute micro spiral-search into 1.2 mm padlock keyway, insert fully, turn cylinder 90 deg, and confirm shackle pop.",
        single_arm_feasibility="fixture_assisted",
        fixture_note="Single-arm SO-ARM101/cobot requires padlock brass body immobilized vertically in a $5 mini bench vise/clamp at the +X work datum.",
        sim_to_real_honesty="High rigid-contact fidelity; requires firm key grasp (7.5 N) and low-speed compliance (<=0.06 m/s) to avoid binding brass pins.",
        required_hand_families=("parallel_2f", "bimanual_coordinated"),
        coordinated_primitive="hold_and_twist",
        material="steel_1018",
        mass_kg=0.04,
        grasp_width_mm=24.0,
        commanded_force_n=7.5,
        max_speed_mps=0.06,
        max_contact_force_n=12.0,
        retry_strategy="1_2mm_raster_spiral_search_with_torque_guard_and_axial_dither",
        max_retries=8,
        sensor_postconditions=(
            "key_axial_insertion_mm >= 18.0",
            "cylinder_rotation_deg >= 80.0",
            "shackle_pop_displacement_mm >= 12.0",
        ),
        waypoints_table_m=(
            ("home_safe", (0.06, 0.03, 0.130)),
            ("key_approach", (0.03, 0.09, 0.065)),
            ("key_pick", (0.03, 0.09, 0.020)),
            ("keyway_pre_align", (0.14, 0.02, 0.055)),
            ("keyway_spiral_insert", (0.16, 0.04, 0.045)),
            ("cylinder_twist_90deg", (0.16, 0.04, 0.045)),
            ("retract_verify_shackle", (0.12, 0.04, 0.130)),
        ),
    ),
    "backpack": SetTaskSpec(
        task_id="backpack",
        title="Unzip Backpack & Insert Notebook",
        description="Tension fabric zipper track, pull main zipper slider open, insert notebook completely inside compartment, and close top flap.",
        single_arm_feasibility="bimanual_required",
        fixture_note="HONEST SINGLE-ARM LIMIT: Unanchored cloth backpack bunches and drags under a single arm. Requires bimanual coordinated tension (`tension_and_zip`) on dual-arm setups (e.g. YAM) — NOT honestly completable with an unfixtured single SO-ARM101.",
        sim_to_real_honesty="Deformable cloth zipper tracking is materially harder on real physical bags than in articulated simulation.",
        required_hand_families=("bimanual_coordinated",),
        coordinated_primitive="tension_and_zip",
        material="corrugated_cardboard_ect32",
        mass_kg=0.24,
        grasp_width_mm=18.0,
        commanded_force_n=6.5,
        max_speed_mps=0.10,
        max_contact_force_n=10.0,
        retry_strategy="bimanual_opposing_fabric_tension_plus_zipper_track_reacquire",
        max_retries=6,
        sensor_postconditions=(
            "bimanual_opposing_tension_n >= 2.0",
            "zipper_pull_travel_m >= 0.15",
            "notebook_fully_enclosed == True",
        ),
        waypoints_table_m=(
            ("home_safe", (0.04, 0.04, 0.145)),
            ("zip_pull_approach", (0.04, 0.01, 0.085)),
            ("zip_pull_grasp", (0.04, 0.01, 0.048)),
            ("zip_pull_open_sweep", (0.17, 0.02, 0.052)),
            ("notebook_pick", (0.02, 0.10, 0.032)),
            ("notebook_insert", (0.12, 0.05, 0.095)),
            ("retract_clear", (0.12, 0.05, 0.155)),
        ),
    ),
    "container": SetTaskSpec(
        task_id="container",
        title="Unlatch 4-Flap Container & Remove Lid",
        description="Sequentially unlatch all 4 snap flaps around food container perimeter, verify 4/4 open postcondition, lift lid clear, and set lid in drop zone.",
        single_arm_feasibility="fixture_assisted",
        fixture_note="Single-arm SO-ARM101/cobot requires container base taped or clamped to the mat work zone so upward latch pry does not lift the tub.",
        sim_to_real_honesty="Strong real-world transfer when paired with per-latch force-drop confirmation and retry of any sticky flap.",
        required_hand_families=("parallel_2f", "bimanual_coordinated"),
        coordinated_primitive="hold_and_twist",
        material="hdpe_shop_tote",
        mass_kg=0.11,
        grasp_width_mm=48.0,
        commanded_force_n=8.0,
        max_speed_mps=0.12,
        max_contact_force_n=14.0,
        retry_strategy="per_flap_snap_force_drop_verify_with_sticky_latch_re_pry",
        max_retries=4,
        sensor_postconditions=(
            "latches_verified_open == 4",
            "lid_lift_clearance_m >= 0.06",
            "lid_placed_in_drop_zone == True",
        ),
        waypoints_table_m=(
            ("home_safe", (0.08, 0.04, 0.145)),
            ("unlatch_south_flap", (0.08, 0.00, 0.048)),
            ("unlatch_north_flap", (0.08, 0.08, 0.048)),
            ("unlatch_west_flap", (0.03, 0.04, 0.048)),
            ("unlatch_east_flap", (0.13, 0.04, 0.048)),
            ("lid_grasp_and_lift", (0.08, 0.04, 0.125)),
            ("lid_place_drop_zone", (0.17, 0.10, 0.035)),
            ("retract_clear", (0.17, 0.10, 0.135)),
        ),
    ),
    "ziplock": SetTaskSpec(
        task_id="ziplock",
        title="Open Zip-Lock Bag & Extract Pen",
        description="Anchor thin-film zip-lock bag corner, pinch-slide closure open without tearing film, and extract pen completely onto desk.",
        single_arm_feasibility="bimanual_required",
        fixture_note="HONEST SINGLE-ARM LIMIT: Unanchored clear LDPE zip-lock bag slides or tears without dual-arm opposing tension & pinch (`tension_and_zip`). Requires bimanual hardware (e.g. YAM) — NOT honestly completable with a single SO-ARM101.",
        sim_to_real_honesty="Transparent LDPE film specular glare + thin-film tearing remain very challenging on real physical hardware.",
        required_hand_families=("bimanual_coordinated",),
        coordinated_primitive="tension_and_zip",
        material="porous_foam_packaging",
        mass_kg=0.025,
        grasp_width_mm=11.0,
        commanded_force_n=5.0,
        max_speed_mps=0.08,
        max_contact_force_n=6.0,
        retry_strategy="tear_force_capped_bimanual_pinch_slide_with_track_reacquire",
        max_retries=6,
        sensor_postconditions=(
            "peak_film_tension_n <= 6.0",
            "zip_track_open_span_m >= 0.11",
            "pen_fully_outside_bag == True",
            "bag_intact_no_tear == True",
        ),
        waypoints_table_m=(
            ("home_safe", (0.06, 0.04, 0.125)),
            ("zip_start_pinch", (0.05, 0.00, 0.024)),
            ("zip_slide_open", (0.05, 0.11, 0.024)),
            ("pen_reach_inside", (0.03, 0.05, 0.022)),
            ("pen_extract_to_drop", (0.18, 0.08, 0.026)),
            ("retract_clear", (0.18, 0.08, 0.115)),
        ),
    ),
}

SET_TASK_ORDER: tuple[str, ...] = (
    "bottle",
    "envelope",
    "padlock",
    "backpack",
    "container",
    "ziplock",
)


# ==============================================================================
# 4. FIVE PORTABLE ARM SETUP PRESETS (SAME 6 TABLE TRAJECTORIES -> ANY ARM)
# ==============================================================================
@dataclass(frozen=True)
class ArmSetupPreset:
    """Declarative arm + Envelope 0.2 + Hand HAL + default 3-datum mat preset."""

    preset_id: str
    display_name: str
    embodiment_name: str
    hal_driver: str
    dof: int
    bimanual: bool
    workspace_min_m: Vec3
    workspace_max_m: Vec3
    exclusions: tuple[tuple[str, Vec3, Vec3], ...]
    max_tcp_velocity_mps: float
    max_contact_force_n: float
    default_calibration: DatumCalibration
    end_effector: EndEffectorConfig
    robot_md_schema_version: str = "1.1"
    notes: str = ""

    def build_envelope(self) -> dict[str, Any]:
        return build_envelope_doc(
            machine_id=self.embodiment_name,
            workspace_min=self.workspace_min_m,
            workspace_max=self.workspace_max_m,
            exclusions=self.exclusions,
            max_tcp_velocity_mps=self.max_tcp_velocity_mps,
            max_contact_force_n=self.max_contact_force_n,
            frame="base_link",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "preset_id": self.preset_id,
            "display_name": self.display_name,
            "embodiment_name": self.embodiment_name,
            "hal_driver": self.hal_driver,
            "dof": self.dof,
            "bimanual": self.bimanual,
            "workspace_box_m": {
                "x": [self.workspace_min_m[0], self.workspace_max_m[0]],
                "y": [self.workspace_min_m[1], self.workspace_max_m[1]],
                "z": [self.workspace_min_m[2], self.workspace_max_m[2]],
            },
            "exclusion_boxes_m": [
                {"name": name, "min": list(lo), "max": list(hi)}
                for name, lo, hi in self.exclusions
            ],
            "max_tcp_velocity_mps": self.max_tcp_velocity_mps,
            "max_contact_force_n": self.max_contact_force_n,
            "robot_md_schema_version": self.robot_md_schema_version,
            "notes": self.notes,
        }


def _end_effector_to_portable_dict(ee: EndEffectorConfig) -> dict[str, Any]:
    """Serialize all relevant EndEffectorConfig fields cleanly for `parse_end_effector_config`."""
    doc: dict[str, Any] = {
        "name": ee.name,
        "family": ee.family,
        "driver": ee.driver,
        "max_payload_kg": ee.max_payload_kg,
        "max_accel_mps2": ee.max_accel_mps2,
        "slip_safety_factor": ee.slip_safety_factor,
        "fail_safe_on_software_hold": ee.fail_safe_on_software_hold,
        "tcp_offset_m": list(ee.tcp_offset_m),
    }
    if ee.fragile_mode_cap_n is not None:
        doc["fragile_mode_cap_n"] = ee.fragile_mode_cap_n
    if ee.family == "parallel_2f":
        doc["stroke_mm"] = list(ee.stroke_mm)
        doc["force_range_n"] = list(ee.force_range_n)
        if ee.pneumatic_pressure_range_bar is not None:
            doc["pneumatic_pressure_range_bar"] = list(ee.pneumatic_pressure_range_bar)
    elif ee.family == "bimanual_coordinated":
        doc["max_combined_payload_kg"] = ee.max_combined_payload_kg
        doc["max_single_arm_payload_kg"] = ee.max_single_arm_payload_kg
        doc["allowed_load_split_ratio"] = list(ee.allowed_load_split_ratio)
        doc["min_inter_arm_clearance_m"] = ee.min_inter_arm_clearance_m
        doc["max_opposing_squeeze_n"] = ee.max_opposing_squeeze_n
        doc["max_sync_skew_ms"] = ee.max_sync_skew_ms
        doc["allowed_coordinated_primitives"] = list(ee.allowed_coordinated_primitives)
    return doc


ARM_SETUPS: dict[str, ArmSetupPreset] = {
    "so_arm101_home": ArmSetupPreset(
        preset_id="so_arm101_home",
        display_name="Bob — SO-ARM101 Home Desk (Single-Arm Feetech STS3215)",
        embodiment_name="so_arm101",
        hal_driver="castor_hal.drivers.feetech_sts3215",
        dof=6,
        bimanual=False,
        workspace_min_m=(-0.20, -0.34, 0.00),
        workspace_max_m=(0.34, 0.34, 0.25),
        exclusions=(
            ("table_surface_keepout", (-0.50, -0.50, -0.20), (0.50, 0.50, 0.00)),
        ),
        max_tcp_velocity_mps=0.35,
        max_contact_force_n=25.0,
        # Printable A4/Letter mat taped directly in front of Bob (+X away from base, +X_mat spans Y=+0.10 -> -0.10)
        default_calibration=DatumCalibration(
            origin=(0.12, 0.10, 0.010),
            x_axis_work=(0.12, -0.10, 0.010),
            drop_zone=(0.24, 0.10, 0.010),
            mat_standard="A4_LETTER_3DATUM_20CM_V1",
            frame_name="bob_home_desk_mat",
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="bob_feetech_jaw_2f",
            driver="castor_hal.end_effectors.feetech_sts3215_jaw",
            stroke_mm=(0.0, 62.0),
            force_range_n=(1.5, 18.0),
            max_payload_kg=0.35,
            max_accel_mps2=1.5,
            slip_safety_factor=1.8,
            fragile_mode_cap_n=8.0,
            fail_safe_on_software_hold="maintain_grasp",
            tcp_offset_m=(0.03, 0.0, 0.0),
        ),
        notes="4/6 SET tasks supported with $5 mini desk clamp/prop; backpack & ziplock honestly marked bimanual_required.",
    ),
    "yam_bimanual": ArmSetupPreset(
        preset_id="yam_bimanual",
        display_name="I2RT YAM Bimanual Research Table (RoboCurve SET Reference Class)",
        embodiment_name="yam_bimanual",
        hal_driver="castor_hal.drivers.i2rt_yam_dual",
        dof=14,
        bimanual=True,
        workspace_min_m=(-0.55, -0.45, 0.00),
        workspace_max_m=(0.55, 0.45, 0.60),
        exclusions=(
            ("table_surface_keepout", (-0.65, -0.55, -0.20), (0.65, 0.55, 0.00)),
            ("camera_rig_overhead", (-0.15, -0.15, 0.52), (0.15, 0.15, 0.65)),
        ),
        max_tcp_velocity_mps=0.45,
        max_contact_force_n=40.0,
        default_calibration=DatumCalibration(
            origin=(-0.10, -0.05, 0.010),
            x_axis_work=(0.10, -0.05, 0.010),
            drop_zone=(-0.10, 0.07, 0.010),
            mat_standard="A4_LETTER_3DATUM_20CM_V1",
            frame_name="yam_bimanual_table_mat",
        ),
        end_effector=EndEffectorConfig(
            family="bimanual_coordinated",
            name="yam_dual_coordinated_2f",
            driver="castor_hal.end_effectors.yam_bimanual",
            max_payload_kg=4.0,
            max_accel_mps2=1.5,
            slip_safety_factor=1.8,
            fragile_mode_cap_n=12.0,
            max_combined_payload_kg=4.0,
            max_single_arm_payload_kg=2.0,
            allowed_load_split_ratio=(0.35, 0.65),
            min_inter_arm_clearance_m=0.06,
            max_opposing_squeeze_n=35.0,
            max_sync_skew_ms=20.0,
            fail_safe_on_software_hold="maintain_grasp",
        ),
        notes="Full 6/6 SET task kinematic support including bimanual fabric tension (backpack) and thin-film pinch-slide (ziplock).",
    ),
    "ur5e_table": ArmSetupPreset(
        preset_id="ur5e_table",
        display_name="Universal Robots UR5e Cobot Bench (Robotiq 2F-85)",
        embodiment_name="ur5e",
        hal_driver="castor_hal.drivers.ur_rtde",
        dof=6,
        bimanual=False,
        workspace_min_m=(-0.75, -0.65, 0.05),
        workspace_max_m=(0.75, 0.65, 0.95),
        exclusions=(
            ("operator_front_keepout", (-0.80, -0.80, 0.00), (-0.55, 0.80, 1.20)),
        ),
        max_tcp_velocity_mps=0.50,
        max_contact_force_n=65.0,
        default_calibration=DatumCalibration(
            origin=(0.20, -0.10, 0.080),
            x_axis_work=(0.40, -0.10, 0.080),
            drop_zone=(0.20, 0.02, 0.080),
            mat_standard="A4_LETTER_3DATUM_20CM_V1",
            frame_name="ur5e_bench_mat",
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="robotiq_2f_85",
            driver="castor_hal.end_effectors.robotiq_2f85",
            stroke_mm=(0.0, 85.0),
            force_range_n=(2.0, 235.0),
            max_payload_kg=5.0,
            max_accel_mps2=2.0,
            slip_safety_factor=1.8,
            fragile_mode_cap_n=15.0,
            fail_safe_on_software_hold="maintain_grasp",
        ),
        notes="Single-arm cobot with wrist F/T; 4/6 SET tasks fixture-assisted, backpack & ziplock require second arm.",
    ),
    "fairino_fr5_table": ArmSetupPreset(
        preset_id="fairino_fr5_table",
        display_name="Fairino FR5 Shop Cobot Table (Parallel 2F)",
        embodiment_name="fairino_fr5",
        hal_driver="castor_hal.drivers.fairino_fr5",
        dof=6,
        bimanual=False,
        workspace_min_m=(-0.65, -0.55, 0.05),
        workspace_max_m=(0.85, 0.55, 0.92),
        exclusions=(
            ("cnc_spindle_head", (0.32, -0.25, 0.55), (0.85, 0.25, 1.15)),
        ),
        max_tcp_velocity_mps=0.50,
        max_contact_force_n=60.0,
        default_calibration=DatumCalibration(
            origin=(0.18, -0.10, 0.080),
            x_axis_work=(0.38, -0.10, 0.080),
            drop_zone=(0.18, 0.02, 0.080),
            mat_standard="A4_LETTER_3DATUM_20CM_V1",
            frame_name="fairino_fr5_table_mat",
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="fairino_fr5_jaw_2f",
            driver="castor_hal.end_effectors.fairino_2f",
            stroke_mm=(0.0, 90.0),
            force_range_n=(2.0, 200.0),
            max_payload_kg=5.0,
            max_accel_mps2=2.0,
            slip_safety_factor=1.8,
            fragile_mode_cap_n=15.0,
            fail_safe_on_software_hold="maintain_grasp",
        ),
        notes="Single-arm shop cobot keeping clear of overhead CNC spindle keep-out (z >= 0.55m).",
    ),
    "xarm6_table": ArmSetupPreset(
        preset_id="xarm6_table",
        display_name="UFACTORY xArm6 Table Bench (Bio Gripper 2F)",
        embodiment_name="xarm6",
        hal_driver="castor_hal.drivers.ufactory_xarm",
        dof=6,
        bimanual=False,
        workspace_min_m=(-0.60, -0.55, 0.05),
        workspace_max_m=(0.65, 0.55, 0.85),
        exclusions=(
            ("table_surface_keepout", (-0.70, -0.65, -0.20), (0.75, 0.65, 0.05)),
        ),
        max_tcp_velocity_mps=0.50,
        max_contact_force_n=50.0,
        default_calibration=DatumCalibration(
            origin=(0.18, -0.10, 0.080),
            x_axis_work=(0.38, -0.10, 0.080),
            drop_zone=(0.18, 0.02, 0.080),
            mat_standard="A4_LETTER_3DATUM_20CM_V1",
            frame_name="xarm6_table_mat",
        ),
        end_effector=EndEffectorConfig(
            family="parallel_2f",
            name="xarm6_bio_jaw_2f",
            driver="castor_hal.end_effectors.ufactory_bio_2f",
            stroke_mm=(0.0, 85.0),
            force_range_n=(2.0, 150.0),
            max_payload_kg=5.0,
            max_accel_mps2=2.0,
            slip_safety_factor=1.8,
            fragile_mode_cap_n=15.0,
            fail_safe_on_software_hold="maintain_grasp",
        ),
        notes="Single-arm xArm6 bench; 4/6 SET tasks fixture-assisted, backpack & ziplock honestly require bimanual.",
    ),
}


# ==============================================================================
# 5. DETERMINISTIC PRE-FLIGHT VALIDATION (RUST GRAFT-CORE + HAND HAL)
# ==============================================================================
@dataclass(frozen=True)
class SetTaskValidation:
    """Complete deterministic Envelope 0.2 + Rust swept-path + Hand HAL + honesty verdict."""

    task_id: str
    arm_preset: str
    bimanual_arm: bool
    single_arm_feasibility: str
    supported_for_live_execution: bool
    honesty_verdict: str
    honesty_note: str
    envelope_doc_valid: bool
    envelope_doc_detail: str
    swept_path_allowed: bool
    swept_path_min_margin_m: float
    swept_path_violator: str | None
    swept_path_samples_checked: int
    swept_path_engine: str
    hand_hal_verdict: GraspVerdict
    speed_cap_ok: bool
    force_cap_ok: bool
    transformed_waypoints_m: tuple[tuple[str, Vec3], ...]
    validation_sha256: str

    @property
    def preflight_safety_passed(self) -> bool:
        """True iff Envelope 0.2 + Rust swept-path + Hand HAL + speed/force caps all PASS."""
        return (
            self.envelope_doc_valid
            and self.swept_path_allowed
            and self.hand_hal_verdict.allowed
            and self.speed_cap_ok
            and self.force_cap_ok
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "arm_preset": self.arm_preset,
            "bimanual_arm": self.bimanual_arm,
            "single_arm_feasibility": self.single_arm_feasibility,
            "supported_for_live_execution": self.supported_for_live_execution,
            "honesty_verdict": self.honesty_verdict,
            "honesty_note": self.honesty_note,
            "preflight_safety_passed": self.preflight_safety_passed,
            "envelope_doc_valid": self.envelope_doc_valid,
            "envelope_doc_detail": self.envelope_doc_detail,
            "swept_path": {
                "allowed": self.swept_path_allowed,
                "min_margin_m": round(self.swept_path_min_margin_m, 6),
                "violator": self.swept_path_violator,
                "samples_checked": self.swept_path_samples_checked,
                "engine": self.swept_path_engine,
            },
            "hand_hal": self.hand_hal_verdict.to_dict(),
            "speed_cap_ok": self.speed_cap_ok,
            "force_cap_ok": self.force_cap_ok,
            "transformed_waypoints_m": [
                {"phase": phase, "xyz_robot_m": [round(pt[0], 5), round(pt[1], 5), round(pt[2], 5)]}
                for phase, pt in self.transformed_waypoints_m
            ],
            "validation_sha256": self.validation_sha256,
        }


def resolve_arm_setup(arm: str | ArmSetupPreset) -> ArmSetupPreset:
    if isinstance(arm, ArmSetupPreset):
        return arm
    if arm not in ARM_SETUPS:
        raise KeyError(f"Unknown arm setup '{arm}'; choose from {sorted(ARM_SETUPS)}")
    return ARM_SETUPS[arm]


def resolve_set_task(task: str | SetTaskSpec) -> SetTaskSpec:
    if isinstance(task, SetTaskSpec):
        return task
    if task not in SET_TASKS:
        raise KeyError(f"Unknown SET task '{task}'; choose from {list(SET_TASK_ORDER)}")
    return SET_TASKS[task]


def validate_set_task_for_arm(
    task: str | SetTaskSpec,
    arm: str | ArmSetupPreset,
    calibration: DatumCalibration | None = None,
    *,
    samples_per_segment: int = 10,
) -> SetTaskValidation:
    """Transform a portable SET task into an arm's frame and run Rust `graft-core` + Hand HAL checks."""
    spec = resolve_set_task(task)
    setup = resolve_arm_setup(arm)
    cal = setup.default_calibration if calibration is None else calibration

    # 1. Transform all table-relative waypoints via 3-datum SE(3) calibration
    transformed_pts = cal.transform_waypoints(spec.table_points())
    labeled_robot_wps = tuple(
        (phase, pt) for (phase, _), pt in zip(spec.waypoints_table_m, transformed_pts)
    )

    # 2. Envelope 0.2 schema validation
    env_doc = setup.build_envelope()
    env_ok, env_detail = validate_envelope_doc(env_doc)

    # 3. Swept-path workspace + exclusion verification via Rust `graft-core`
    swept_ok, min_margin, violator, checked, engine = check_swept_path_fast(
        transformed_pts,
        setup.workspace_min_m,
        setup.workspace_max_m,
        setup.exclusions,
        samples_per_segment=samples_per_segment,
    )

    # 4. Hand HAL deterministic grasp mechanics check
    intent = spec.build_grasp_intent(setup.end_effector)
    grasp_verdict = evaluate_grasp_intent(setup.end_effector, intent)

    # 5. Speed & contact force caps vs arm limits
    speed_ok = spec.max_speed_mps <= setup.max_tcp_velocity_mps
    force_ok = spec.max_contact_force_n <= setup.max_contact_force_n

    # 6. Radical honesty: single-arm vs bimanual kinematic feasibility
    if setup.bimanual:
        supported = True
        honesty_verdict = "NATIVE_BIMANUAL"
        honesty_note = (
            f"Dual-arm setup '{setup.preset_id}' supports '{spec.task_id}' natively "
            f"(primitive={spec.coordinated_primitive})."
        )
    elif spec.single_arm_feasibility == "fixture_assisted":
        supported = True
        honesty_verdict = "SINGLE_ARM_FIXTURE_ASSISTED"
        honesty_note = spec.fixture_note
    else:
        supported = False
        honesty_verdict = "BIMANUAL_REQUIRED_UNSUPPORTED_SINGLE_ARM"
        honesty_note = spec.fixture_note

    digest_payload = {
        "task_id": spec.task_id,
        "arm_preset": setup.preset_id,
        "calibration": cal.to_dict(),
        "envelope_doc_valid": env_ok,
        "swept_path_allowed": swept_ok,
        "swept_path_min_margin_m": round(min_margin, 6),
        "swept_path_violator": violator,
        "hand_hal_verdict_sha256": grasp_verdict.verdict_sha256,
        "honesty_verdict": honesty_verdict,
    }
    raw_sha = sha256_canonical(digest_payload)
    val_sha = raw_sha if raw_sha.startswith("sha256:") else f"sha256:{raw_sha}"

    return SetTaskValidation(
        task_id=spec.task_id,
        arm_preset=setup.preset_id,
        bimanual_arm=setup.bimanual,
        single_arm_feasibility=spec.single_arm_feasibility,
        supported_for_live_execution=supported,
        honesty_verdict=honesty_verdict,
        honesty_note=honesty_note,
        envelope_doc_valid=env_ok,
        envelope_doc_detail=env_detail,
        swept_path_allowed=swept_ok,
        swept_path_min_margin_m=min_margin,
        swept_path_violator=violator,
        swept_path_samples_checked=checked,
        swept_path_engine=engine,
        hand_hal_verdict=grasp_verdict,
        speed_cap_ok=speed_ok,
        force_cap_ok=force_ok,
        transformed_waypoints_m=labeled_robot_wps,
        validation_sha256=val_sha,
    )


def validate_all_tasks_for_arm(
    arm: str | ArmSetupPreset,
    calibration: DatumCalibration | None = None,
    *,
    samples_per_segment: int = 10,
) -> dict[str, SetTaskValidation]:
    """Validate all 6 portable SET tasks for a given arm setup and 3-datum desk calibration."""
    return {
        tid: validate_set_task_for_arm(
            tid, arm, calibration=calibration, samples_per_segment=samples_per_segment
        )
        for tid in SET_TASK_ORDER
    }


# ==============================================================================
# 6. PORTABLE SETUP BUNDLE EXPORT / IMPORT (RFC 8785 CANONICAL SHA-256)
# ==============================================================================
@dataclass(frozen=True)
class PortableSetBundle:
    """Loaded, integrity-verified portable SET desk + arm setup bundle."""

    schema: str
    created_at: str
    arm_setup: ArmSetupPreset
    calibration: DatumCalibration
    robot_md_ref: dict[str, Any]
    bundle_sha256: str
    safety_boundary_statement: str
    raw: dict[str, Any]


def export_set_bundle(
    arm: str | ArmSetupPreset,
    calibration: DatumCalibration | None = None,
    *,
    out_path: Path | str | None = None,
    robot_md_path: Path | str | None = None,
    robot_md_ref: Mapping[str, Any] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    """Export a shareable JSON portable SET setup bundle signed with RFC 8785 canonical SHA-256."""
    setup = resolve_arm_setup(arm)
    cal = setup.default_calibration if calibration is None else calibration

    rmd_ref: dict[str, Any] = {
        "schema_version": "1.1",
        "embodiment": setup.embodiment_name,
        "path": str(robot_md_path) if robot_md_path is not None else "ROBOT.md",
    }
    if robot_md_path is not None:
        p = Path(robot_md_path)
        if p.exists():
            rmd_ref["sha256"] = f"sha256:{hashlib.sha256(p.read_bytes()).hexdigest()}"
    if robot_md_ref:
        rmd_ref.update(dict(robot_md_ref))

    payload: dict[str, Any] = {
        "schema": SET_BUNDLE_SCHEMA,
        "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "engine": (
            f"rust:graft_core:{graft_core_version()}"
            if rust_kernel_active()
            else "python:bounded_embodiment"
        ),
        "arm_preset": setup.preset_id,
        "arm_profile": setup.to_dict(),
        "datum_calibration": cal.to_dict(),
        "end_effector": _end_effector_to_portable_dict(setup.end_effector),
        "robot_md_ref": rmd_ref,
        "tasks_summary": {
            tid: {
                "single_arm_feasibility": SET_TASKS[tid].single_arm_feasibility,
                "required_hand_families": list(SET_TASKS[tid].required_hand_families),
                "max_speed_mps": SET_TASKS[tid].max_speed_mps,
                "max_contact_force_n": SET_TASKS[tid].max_contact_force_n,
            }
            for tid in SET_TASK_ORDER
        },
        "notes": notes or setup.notes,
        "safety_boundary_statement": SAFETY_BOUNDARY_STATEMENT,
    }
    digest = sha256_canonical(payload)
    bundle_sha = digest if digest.startswith("sha256:") else f"sha256:{digest}"
    bundle = {**payload, "bundle_sha256": bundle_sha}

    if out_path is not None:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(bundle, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    return bundle


def load_set_bundle(
    source: Path | str | Mapping[str, Any],
    *,
    verify_hash: bool = True,
) -> PortableSetBundle:
    """Load and fail-closed verify a shareable portable SET setup bundle (RFC 8785 SHA-256)."""
    if isinstance(source, (Path, str)):
        raw_obj = json.loads(Path(source).read_text(encoding="utf-8"))
    elif isinstance(source, Mapping):
        raw_obj = dict(source)
    else:
        raise ValueError(f"Unsupported bundle source type: {type(source).__name__}")

    if not isinstance(raw_obj, dict):
        raise ValueError("Portable SET bundle JSON must decode to an object")

    schema = raw_obj.get("schema")
    if schema != SET_BUNDLE_SCHEMA:
        raise ValueError(f"Unsupported bundle schema {schema!r}; expected {SET_BUNDLE_SCHEMA!r}")

    declared_sha = raw_obj.get("bundle_sha256")
    if verify_hash:
        if not isinstance(declared_sha, str) or not declared_sha:
            raise ValueError("BUNDLE_INTEGRITY_ERROR: missing 'bundle_sha256' (fail-closed)")
        payload = {k: v for k, v in raw_obj.items() if k != "bundle_sha256"}
        computed_raw = sha256_canonical(payload)
        computed_sha = computed_raw if computed_raw.startswith("sha256:") else f"sha256:{computed_raw}"
        normalized_decl = declared_sha if declared_sha.startswith("sha256:") else f"sha256:{declared_sha}"
        if computed_sha != normalized_decl:
            raise ValueError(
                f"BUNDLE_INTEGRITY_ERROR: canonical SHA-256 mismatch "
                f"(declared={normalized_decl}, computed={computed_sha}); fail-closed"
            )
    else:
        declared_sha = str(declared_sha or "")

    # Reconstruct & strictly validate DatumCalibration (fail-closed on NaN/Inf/collinear)
    cal = DatumCalibration.from_dict(raw_obj.get("datum_calibration", {}))

    # Reconstruct & strictly validate Hand HAL EndEffectorConfig
    ee_raw = raw_obj.get("end_effector")
    if not isinstance(ee_raw, Mapping):
        raise ValueError("Bundle missing valid 'end_effector' block")
    ee = parse_end_effector_config(ee_raw, name=str(ee_raw.get("name", "primary")))

    # Reconstruct ArmSetupPreset from embedded arm_profile
    ap = raw_obj.get("arm_profile")
    if not isinstance(ap, Mapping):
        raise ValueError("Bundle missing valid 'arm_profile' block")
    ws = ap.get("workspace_box_m")
    if not isinstance(ws, Mapping) or not all(k in ws for k in ("x", "y", "z")):
        raise ValueError("Bundle arm_profile missing workspace_box_m with x/y/z ranges")
    ws_min = _require_finite_vec3((ws["x"][0], ws["y"][0], ws["z"][0]), "workspace_box_m.min")
    ws_max = _require_finite_vec3((ws["x"][1], ws["y"][1], ws["z"][1]), "workspace_box_m.max")
    for idx, axis in enumerate(("x", "y", "z")):
        if ws_min[idx] >= ws_max[idx]:
            raise ValueError(f"Bundle workspace_box_m inverted on {axis}: {ws_min[idx]} >= {ws_max[idx]}")

    exclusions: list[tuple[str, Vec3, Vec3]] = []
    for ex in ap.get("exclusion_boxes_m", []) or []:
        if not isinstance(ex, Mapping) or not all(k in ex for k in ("name", "min", "max")):
            raise ValueError(f"Invalid exclusion box entry in bundle: {ex!r}")
        ex_min = _require_finite_vec3(ex["min"], f"exclusion.{ex['name']}.min")
        ex_max = _require_finite_vec3(ex["max"], f"exclusion.{ex['name']}.max")
        exclusions.append((str(ex["name"]), ex_min, ex_max))

    max_vel = float(ap.get("max_tcp_velocity_mps", 0.35))
    max_force = float(ap.get("max_contact_force_n", 25.0))
    if not (math.isfinite(max_vel) and max_vel > 0.0 and math.isfinite(max_force) and max_force > 0.0):
        raise ValueError("Bundle arm_profile max_tcp_velocity_mps and max_contact_force_n must be positive finite numbers")

    rmd_ref = raw_obj.get("robot_md_ref")
    if not isinstance(rmd_ref, Mapping):
        raise ValueError("Bundle missing 'robot_md_ref' mapping")

    arm_setup = ArmSetupPreset(
        preset_id=str(ap.get("preset_id") or raw_obj.get("arm_preset") or "custom"),
        display_name=str(ap.get("display_name") or ap.get("embodiment_name") or "Custom Arm"),
        embodiment_name=str(ap.get("embodiment_name") or "custom_arm"),
        hal_driver=str(ap.get("hal_driver") or "castor_hal.drivers.generic"),
        dof=int(ap.get("dof", 6)),
        bimanual=bool(ap.get("bimanual", False)),
        workspace_min_m=ws_min,
        workspace_max_m=ws_max,
        exclusions=tuple(exclusions),
        max_tcp_velocity_mps=max_vel,
        max_contact_force_n=max_force,
        default_calibration=cal,
        end_effector=ee,
        robot_md_schema_version=str(rmd_ref.get("schema_version", "1.1")),
        notes=str(ap.get("notes", raw_obj.get("notes", ""))),
    )

    return PortableSetBundle(
        schema=schema,
        created_at=str(raw_obj.get("created_at", "")),
        arm_setup=arm_setup,
        calibration=cal,
        robot_md_ref=dict(rmd_ref),
        bundle_sha256=declared_sha,
        safety_boundary_statement=str(raw_obj.get("safety_boundary_statement", SAFETY_BOUNDARY_STATEMENT)),
        raw=raw_obj,
    )


__all__ = [
    "ARM_SETUPS",
    "ArmSetupPreset",
    "DatumCalibration",
    "MIN_COLLINEAR_SIN",
    "MIN_DATUM_SEPARATION_M",
    "PortableSetBundle",
    "SET_BUNDLE_SCHEMA",
    "SET_TASKS",
    "SET_TASK_ORDER",
    "SetTaskSpec",
    "SetTaskValidation",
    "export_set_bundle",
    "load_set_bundle",
    "resolve_arm_setup",
    "resolve_set_task",
    "validate_all_tasks_for_arm",
    "validate_set_task_for_arm",
]
