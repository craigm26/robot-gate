"""Universal End-Effector & Hand HAL — Deterministic Mechanics & Interlock Engine.

Enforces deterministic, default-deny grasp physics and hardware interlocks across all 6
real-world industrial & humanoid end-effector families BEFORE any actuator moves:

  1. `parallel_2f`          — 2-finger parallel jaws (Robotiq 2F-85/140, Feetech SO-ARM, SMC pneumatic)
  2. `concentric_3f`        — 3-jaw concentric chucks (Schunk PZN-plus, Kitagawa/Haas CNC chucks)
  3. `dexterous_5f`         — 5-finger dexterous hands (Asimov 1, Shadow, Tesollo, Inspire, Ability)
  4. `vacuum_suction`       — Vacuum / Bernoulli suction cups (Piab, Schmalz, Festo)
  5. `magnetic_atc`         — Electromagnetic grippers & Automatic Tool Changers (Schunk EGM, ATI QC)
  6. `bimanual_coordinated` — Dual-arm coordinated manipulation (Asimov 1, dual UR5e/FR5/YAM)

Safety framing: This module is a deterministic, default-deny software pre-flight physics
and interlock boundary with RFC 8785 JCS SHA-256 verdict digests. It is NOT a safety-rated
emergency stop (ISO 13850) and never replaces certified hardwired power cutoffs, light
curtains, or ISO 13849-1 safety relays.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Sequence

from .bounded_bridge import box_signed_distance_inside, graft_core_version, rust_kernel_active, sha256_canonical

try:
    import graft_core as _graft_core  # type: ignore[import-not-found]
except Exception:  # noqa: BLE001
    _graft_core = None

_RUST_CHECK_ANNEX_M = getattr(_graft_core, "check_annex_m_contact", None) if _graft_core is not None else None

GRAVITY_MPS2 = 9.81

SUPPORTED_END_EFFECTOR_FAMILIES: frozenset[str] = frozenset(
    {
        "parallel_2f",
        "concentric_3f",
        "dexterous_5f",
        "vacuum_suction",
        "magnetic_atc",
        "bimanual_coordinated",
    }
)

ALLOWED_DEXTEROUS_PRIMITIVES: frozenset[str] = frozenset(
    {
        "pinch",
        "tripod",
        "power",
        "hook",
        "lateral_key",
        "precision_cylindrical",
    }
)

MIN_FINGERS_FOR_PRIMITIVE: dict[str, int] = {
    "pinch": 2,
    "lateral_key": 2,
    "hook": 2,
    "tripod": 3,
    "power": 3,
    "precision_cylindrical": 3,
}

ALLOWED_BIMANUAL_PRIMITIVES: frozenset[str] = frozenset(
    {
        "bimanual_crate_lift",
        "hold_and_twist",
        "tension_and_zip",
        "bimanual_carry",
        "bimanual_handoff",
    }
)

SURFACE_POROSITY_DERATING: dict[str, float] = {
    "non_porous_metal_glass": 1.0,
    "semi_porous_cardboard": 0.65,
    "porous_foam": 0.35,
}

DEFAULT_VACUUM_LEAK_LIMITS_KPA_S: dict[str, float] = {
    "non_porous_metal_glass": 1.5,
    "semi_porous_cardboard": 6.0,
    "porous_foam": 12.0,
}

VALID_HOLD_MODES: frozenset[str] = frozenset({"maintain_grasp", "zero_torque"})


# ==============================================================================
# 1. STRICT IEEE-754 FINITE VALIDATION HELPERS (FAIL-CLOSED)
# ==============================================================================
def _is_finite_number(val: Any) -> bool:
    """Return True iff `val` is an int/float (excluding bool) and finite per IEEE-754."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    return math.isfinite(float(val))


def _require_finite(val: Any, field_name: str, *, min_val: float | None = None, allow_none: bool = False) -> float | None:
    """Parse-time strict validator raising ValueError on NaN/Inf/bool/wrong type."""
    if val is None:
        if allow_none:
            return None
        raise ValueError(f"Field '{field_name}' must be a finite number, got None")
    if not _is_finite_number(val):
        raise ValueError(f"Field '{field_name}' must be a finite number (no NaN/Inf/bool), got {val!r}")
    f = float(val)
    if min_val is not None and f < min_val:
        raise ValueError(f"Field '{field_name}' must be >= {min_val}, got {f}")
    return f


def _require_pair(val: Any, field_name: str, *, min_lo: float | None = None) -> tuple[float, float]:
    """Validate an ordered [lo, hi] numeric range."""
    if not isinstance(val, (list, tuple)) or len(val) != 2:
        raise ValueError(f"Field '{field_name}' must be a 2-element [lo, hi] range")
    lo = _require_finite(val[0], f"{field_name}[0]", min_val=min_lo)
    hi = _require_finite(val[1], f"{field_name}[1]", min_val=min_lo)
    assert lo is not None and hi is not None
    if lo > hi:
        raise ValueError(f"Field '{field_name}' range inverted: {lo} > {hi}")
    return (lo, hi)


def _require_vec3(val: Any, field_name: str) -> tuple[float, float, float]:
    if not isinstance(val, (list, tuple)) or len(val) != 3:
        raise ValueError(f"Field '{field_name}' must be a 3-element [x, y, z] vector")
    x = _require_finite(val[0], f"{field_name}[0]")
    y = _require_finite(val[1], f"{field_name}[1]")
    z = _require_finite(val[2], f"{field_name}[2]")
    assert x is not None and y is not None and z is not None
    return (x, y, z)


def _collect_non_finite_issues(checks: Sequence[tuple[str, Any, bool]]) -> list[str]:
    """Collect NON_FINITE_INPUT reasons for `(name, value, allow_none)` triples."""
    issues: list[str] = []
    for name, val, allow_none in checks:
        if val is None and allow_none:
            continue
        if not _is_finite_number(val):
            issues.append(f"NON_FINITE_INPUT: '{name}'={val!r} must be a finite IEEE-754 number")
    return issues


def _collect_mapping_non_finite(mapping: Mapping[str, Any], prefix: str) -> list[str]:
    issues: list[str] = []
    for k, v in mapping.items():
        if not _is_finite_number(v):
            issues.append(f"NON_FINITE_INPUT: '{prefix}.{k}'={v!r} must be a finite IEEE-754 number")
    return issues


# ==============================================================================
# 2. KNOWN MATERIAL PROPERTIES & LEGACY ROBOT STRUCTURAL CAPACITIES
# ==============================================================================
@dataclass(frozen=True)
class MaterialSpec:
    name: str
    density_kg_m3: float
    yield_strength_mpa: float
    youngs_modulus_gpa: float
    friction_dry: float
    friction_wet: float
    max_grip_crush_n: float
    max_clamp_force_n: float
    fragile: bool = False
    ferromagnetic: bool = False
    surface_porosity: str = "non_porous_metal_glass"
    thin_wall_ovalization_n: float | None = None


MATERIAL_LIBRARY: dict[str, MaterialSpec] = {
    "aluminum_6061_t6": MaterialSpec(
        name="aluminum_6061_t6",
        density_kg_m3=2700.0,
        yield_strength_mpa=276.0,
        youngs_modulus_gpa=68.9,
        friction_dry=0.42,
        friction_wet=0.14,
        max_grip_crush_n=4500.0,
        max_clamp_force_n=12000.0,
        ferromagnetic=False,
        surface_porosity="non_porous_metal_glass",
    ),
    "aluminum_thin_bracket": MaterialSpec(
        name="aluminum_thin_bracket",
        density_kg_m3=2700.0,
        yield_strength_mpa=276.0,
        youngs_modulus_gpa=68.9,
        friction_dry=0.40,
        friction_wet=0.13,
        max_grip_crush_n=140.0,  # thin web deforms under aggressive cobot jaws
        max_clamp_force_n=1800.0,
        ferromagnetic=False,
        surface_porosity="non_porous_metal_glass",
        thin_wall_ovalization_n=140.0,
    ),
    "steel_1018": MaterialSpec(
        name="steel_1018",
        density_kg_m3=7870.0,
        yield_strength_mpa=370.0,
        youngs_modulus_gpa=205.0,
        friction_dry=0.48,
        friction_wet=0.16,
        max_grip_crush_n=9000.0,
        max_clamp_force_n=25000.0,
        ferromagnetic=True,
        surface_porosity="non_porous_metal_glass",
    ),
    "corrugated_cardboard_ect32": MaterialSpec(
        name="corrugated_cardboard_ect32",
        density_kg_m3=180.0,
        yield_strength_mpa=1.4,
        youngs_modulus_gpa=0.25,
        friction_dry=0.52,
        friction_wet=0.28,
        max_grip_crush_n=45.0,  # crushes easily!
        max_clamp_force_n=55.0,
        fragile=True,
        ferromagnetic=False,
        surface_porosity="semi_porous_cardboard",
    ),
    "hdpe_shop_tote": MaterialSpec(
        name="hdpe_shop_tote",
        density_kg_m3=950.0,
        yield_strength_mpa=26.0,
        youngs_modulus_gpa=1.1,
        friction_dry=0.32,
        friction_wet=0.15,
        max_grip_crush_n=220.0,
        max_clamp_force_n=600.0,
        ferromagnetic=False,
        surface_porosity="non_porous_metal_glass",
    ),
    "delrin_acetal": MaterialSpec(
        name="delrin_acetal",
        density_kg_m3=1410.0,
        yield_strength_mpa=69.0,
        youngs_modulus_gpa=3.1,
        friction_dry=0.24,
        friction_wet=0.11,
        max_grip_crush_n=320.0,
        max_clamp_force_n=2200.0,
        ferromagnetic=False,
        surface_porosity="non_porous_metal_glass",
    ),
    "borosilicate_glass": MaterialSpec(
        name="borosilicate_glass",
        density_kg_m3=2230.0,
        yield_strength_mpa=50.0,
        youngs_modulus_gpa=64.0,
        friction_dry=0.45,
        friction_wet=0.12,
        max_grip_crush_n=28.0,
        max_clamp_force_n=40.0,
        fragile=True,
        ferromagnetic=False,
        surface_porosity="non_porous_metal_glass",
    ),
    "porous_foam_packaging": MaterialSpec(
        name="porous_foam_packaging",
        density_kg_m3=45.0,
        yield_strength_mpa=0.3,
        youngs_modulus_gpa=0.02,
        friction_dry=0.65,
        friction_wet=0.35,
        max_grip_crush_n=25.0,
        max_clamp_force_n=35.0,
        fragile=True,
        ferromagnetic=False,
        surface_porosity="porous_foam",
    ),
}


@dataclass(frozen=True)
class RobotCapacitySpec:
    actor_id: str
    max_payload_single_kg: float
    max_payload_bimanual_kg: float
    max_reach_m: float
    max_grip_force_n: float
    min_grip_force_n: float
    max_jaw_width_mm: float
    max_wrist_torque_nm: float
    max_accel_mps2: float = 2.0


ROBOT_CAPACITIES: dict[str, RobotCapacitySpec] = {
    "asimov-1": RobotCapacitySpec(
        actor_id="asimov-1",
        max_payload_single_kg=2.0,
        max_payload_bimanual_kg=5.0,
        max_reach_m=0.424,
        max_grip_force_n=55.0,
        min_grip_force_n=4.0,
        max_jaw_width_mm=280.0,  # bimanual palm span
        max_wrist_torque_nm=6.5,
        max_accel_mps2=1.5,
    ),
    "ur5e": RobotCapacitySpec(
        actor_id="ur5e",
        max_payload_single_kg=5.0,
        max_payload_bimanual_kg=5.0,
        max_reach_m=0.85,
        max_grip_force_n=235.0,  # Robotiq 2F-85
        min_grip_force_n=10.0,
        max_jaw_width_mm=85.0,
        max_wrist_torque_nm=28.0,
        max_accel_mps2=2.5,
    ),
    "fairino-fr5": RobotCapacitySpec(
        actor_id="fairino-fr5",
        max_payload_single_kg=5.0,
        max_payload_bimanual_kg=5.0,
        max_reach_m=0.922,
        max_grip_force_n=200.0,
        min_grip_force_n=10.0,
        max_jaw_width_mm=90.0,
        max_wrist_torque_nm=26.0,
        max_accel_mps2=2.2,
    ),
    "so-arm101": RobotCapacitySpec(
        actor_id="so-arm101",
        max_payload_single_kg=0.35,
        max_payload_bimanual_kg=0.35,
        max_reach_m=0.34,
        max_grip_force_n=18.0,
        min_grip_force_n=2.0,
        max_jaw_width_mm=58.0,
        max_wrist_torque_nm=1.8,
        max_accel_mps2=1.2,
    ),
}


@dataclass(frozen=True)
class PartSpec:
    part_id: str
    material: str
    mass_kg: float
    dims_m: tuple[float, float, float]  # (lx, ly, lz)
    grasp_width_mm: float
    com_offset_m: float = 0.04  # lever arm from wrist to center of mass
    coolant_wet: bool = False
    requires_bimanual: bool = False


# Backwards-compatible alias
KnownPartSpec = PartSpec


@dataclass(frozen=True)
class MechanicsVerdict:
    allowed: bool
    reasons: tuple[str, ...]
    required_grip_force_n: float
    recommended_grip_force_n: float
    payload_utilization_pct: float
    torque_utilization_pct: float
    safety_factor_slip: float


def evaluate_mechanics(
    robot: RobotCapacitySpec,
    part: PartSpec,
    *,
    commanded_grip_force_n: float,
    bimanual: bool = False,
    coolant_wet: bool | None = None,
    slip_safety_factor: float = 1.8,
) -> MechanicsVerdict:
    """Deterministic physical capacity, crush-limit, torque, jaw-width & Coulomb slip check."""
    non_finite = _collect_non_finite_issues(
        [
            ("commanded_grip_force_n", commanded_grip_force_n, False),
            ("slip_safety_factor", slip_safety_factor, False),
            ("part.mass_kg", part.mass_kg, False),
            ("part.grasp_width_mm", part.grasp_width_mm, False),
            ("part.com_offset_m", part.com_offset_m, False),
            ("robot.max_payload_single_kg", robot.max_payload_single_kg, False),
            ("robot.max_payload_bimanual_kg", robot.max_payload_bimanual_kg, False),
            ("robot.max_grip_force_n", robot.max_grip_force_n, False),
            ("robot.min_grip_force_n", robot.min_grip_force_n, False),
            ("robot.max_jaw_width_mm", robot.max_jaw_width_mm, False),
            ("robot.max_wrist_torque_nm", robot.max_wrist_torque_nm, False),
            ("robot.max_accel_mps2", robot.max_accel_mps2, False),
        ]
    )
    if non_finite:
        return MechanicsVerdict(
            allowed=False,
            reasons=tuple(non_finite),
            required_grip_force_n=0.0,
            recommended_grip_force_n=0.0,
            payload_utilization_pct=0.0,
            torque_utilization_pct=0.0,
            safety_factor_slip=0.0,
        )

    mat = MATERIAL_LIBRARY.get(part.material)
    if mat is None:
        return MechanicsVerdict(
            allowed=False,
            reasons=(f"UNKNOWN_MATERIAL: '{part.material}' not in verified MaterialLibrary (fail-closed)",),
            required_grip_force_n=0.0,
            recommended_grip_force_n=0.0,
            payload_utilization_pct=0.0,
            torque_utilization_pct=0.0,
            safety_factor_slip=0.0,
        )

    reasons: list[str] = []
    if part.mass_kg <= 0.0:
        reasons.append(f"INVALID_MASS: mass_kg must be > 0, got {part.mass_kg}")
    if commanded_grip_force_n < 0.0:
        reasons.append(f"INVALID_FORCE: commanded_grip_force_n must be >= 0, got {commanded_grip_force_n}")
    if slip_safety_factor <= 0.0:
        reasons.append(f"INVALID_SAFETY_FACTOR: slip_safety_factor must be > 0, got {slip_safety_factor}")

    wet = part.coolant_wet if coolant_wet is None else coolant_wet
    mu = mat.friction_wet if wet else mat.friction_dry

    # 1. Payload capacity
    cap_kg = robot.max_payload_bimanual_kg if bimanual else robot.max_payload_single_kg
    payload_pct = round(100.0 * part.mass_kg / max(1e-6, cap_kg), 1)
    if part.requires_bimanual and not bimanual:
        reasons.append(f"BIMANUAL_REQUIRED: '{part.part_id}' requires two-hand carry")
    if part.mass_kg > cap_kg:
        reasons.append(
            f"PAYLOAD_CAPACITY_EXCEEDED: {part.mass_kg:.2f}kg > {robot.actor_id} limit {cap_kg:.2f}kg"
        )

    # 2. Wrist static + dynamic torque check
    dyn_force_n = max(0.0, part.mass_kg) * (GRAVITY_MPS2 + max(0.0, robot.max_accel_mps2))
    req_torque_nm = dyn_force_n * max(0.02, part.com_offset_m)
    cap_torque_nm = robot.max_wrist_torque_nm * (2.0 if bimanual else 1.0)
    torque_pct = round(100.0 * req_torque_nm / max(1e-6, cap_torque_nm), 1)
    if req_torque_nm > cap_torque_nm:
        reasons.append(
            f"WRIST_TORQUE_EXCEEDED: {req_torque_nm:.2f}Nm > {robot.actor_id} limit {cap_torque_nm:.2f}Nm"
        )

    # 3. Jaw opening clearance
    if part.grasp_width_mm > robot.max_jaw_width_mm:
        reasons.append(
            f"JAW_WIDTH_EXCEEDED: part width {part.grasp_width_mm:.1f}mm > {robot.actor_id} max {robot.max_jaw_width_mm:.1f}mm"
        )

    # 4. Gripper actuator ceiling
    if commanded_grip_force_n > robot.max_grip_force_n:
        reasons.append(
            f"GRIPPER_FORCE_CAP: {commanded_grip_force_n:.1f}N > {robot.actor_id} max {robot.max_grip_force_n:.1f}N"
        )

    # 5. Part structural crush / deformation limit
    if commanded_grip_force_n > mat.max_grip_crush_n:
        reasons.append(
            f"CRUSH_LIMIT_EXCEEDED: {commanded_grip_force_n:.1f}N > {mat.name} limit {mat.max_grip_crush_n:.1f}N"
        )

    # 6. Coulomb friction slip margin (2 opposing contact faces -> F_hold = 2 * mu * F_grip)
    min_hold_n = dyn_force_n / max(1e-4, 2.0 * mu)
    req_grip_n = round(min_hold_n * slip_safety_factor, 2)
    actual_sf = round((2.0 * mu * commanded_grip_force_n) / max(1e-6, dyn_force_n), 2) if dyn_force_n > 0 else 0.0
    rec_grip_n = round(min(mat.max_grip_crush_n * 0.85, max(req_grip_n, robot.min_grip_force_n)), 1)

    if commanded_grip_force_n < req_grip_n:
        surf = f"coolant-wet mu={mu:.2f}" if wet else f"dry mu={mu:.2f}"
        reasons.append(
            f"SLIP_RISK: grip {commanded_grip_force_n:.1f}N < required {req_grip_n:.1f}N ({surf}, SF={actual_sf:.2f} < {slip_safety_factor:.1f})"
        )

    return MechanicsVerdict(
        allowed=len(reasons) == 0,
        reasons=tuple(reasons),
        required_grip_force_n=req_grip_n,
        recommended_grip_force_n=rec_grip_n,
        payload_utilization_pct=payload_pct,
        torque_utilization_pct=torque_pct,
        safety_factor_slip=actual_sf,
    )


# ==============================================================================
# 3. UNIVERSAL 6-FAMILY END-EFFECTOR & HAND HAL CONFIGURATION
# ==============================================================================
@dataclass(frozen=True)
class FingerLimit:
    max_force_n: float
    max_torque_nm: float
    max_temp_c: float = 55.0
    max_tendon_tension_n: float | None = None


@dataclass(frozen=True)
class EndEffectorConfig:
    """Declarative hardware profile & deterministic physics limits for any of the 6 HAL families."""

    family: str
    name: str = "primary"
    driver: str = "castor_hal.end_effectors.generic"
    max_payload_kg: float = 5.0
    max_accel_mps2: float = 2.0
    slip_safety_factor: float = 1.8
    fragile_mode_cap_n: float | None = None
    fail_safe_on_software_hold: str = "maintain_grasp"
    tcp_offset_m: tuple[float, float, float] = (0.0, 0.0, 0.0)

    # parallel_2f
    stroke_mm: tuple[float, float] = (0.0, 85.0)
    force_range_n: tuple[float, float] = (10.0, 235.0)
    pneumatic_pressure_range_bar: tuple[float, float] | None = None

    # concentric_3f
    bore_diameter_mm: tuple[float, float] = (10.0, 120.0)
    jaw_force_range_n: tuple[float, float] = (20.0, 1500.0)
    max_chuck_rpm: float = 0.0
    min_chuck_pressure_bar: float | None = None
    require_drawbar_locked: bool = False
    require_part_seated: bool = False
    jaw_mass_kg: float = 0.25
    torque_safety_factor: float = 1.8

    # dexterous_5f
    allowed_primitives: tuple[str, ...] = (
        "pinch",
        "tripod",
        "power",
        "hook",
        "lateral_key",
        "precision_cylindrical",
    )
    max_total_crush_force_n: float = 40.0
    per_finger_limits: dict[str, FingerLimit] = field(default_factory=dict)
    max_tendon_tension_n: float = 30.0
    max_tactile_normal_n: float = 15.0
    max_finger_temp_c: float = 55.0
    tactile_feedback_required: bool = True

    # vacuum_suction
    cup_count: int = 4
    effective_area_cm2: float = 19.6
    min_vacuum_kpa: float = -60.0
    max_leak_rate_kpa_s: dict[str, float] = field(
        default_factory=lambda: dict(DEFAULT_VACUUM_LEAK_LIMITS_KPA_S)
    )
    porosity_derating: dict[str, float] = field(
        default_factory=lambda: dict(SURFACE_POROSITY_DERATING)
    )
    slip_guard_drop_pct: float = 15.0
    pad_friction_coeff: float = 0.50

    # magnetic_atc
    ferromagnetic_only: bool = True
    max_holding_force_n: float = 480.0
    min_airgap_derating_mm: float = 0.5
    max_airgap_mm: float = 2.0
    require_lock_pin_verified: bool = True
    require_spindle_zero_rpm: bool = True
    require_flux_verified: bool = False
    max_spindle_rpm_for_entry: float = 0.0
    dock_zone_box_m: tuple[tuple[float, float, float], tuple[float, float, float]] | None = None
    expected_tool_id: str | None = None
    tool_bay: dict[str, "EndEffectorConfig"] = field(default_factory=dict)

    # bimanual_coordinated
    max_combined_payload_kg: float = 5.0
    max_single_arm_payload_kg: float = 3.0
    allowed_load_split_ratio: tuple[float, float] = (0.35, 0.65)
    min_inter_arm_clearance_m: float = 0.06
    max_opposing_squeeze_n: float = 42.0
    max_sync_skew_ms: float = 20.0
    allowed_coordinated_primitives: tuple[str, ...] = (
        "bimanual_crate_lift",
        "hold_and_twist",
        "tension_and_zip",
        "bimanual_carry",
        "bimanual_handoff",
    )

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe summary dictionary for Cell Console / audit telemetry."""
        return {
            "name": self.name,
            "family": self.family,
            "driver": self.driver,
            "max_payload_kg": self.max_payload_kg,
            "slip_safety_factor": self.slip_safety_factor,
            "fail_safe_on_software_hold": self.fail_safe_on_software_hold,
            "tool_bay": sorted(self.tool_bay.keys()),
        }


def _parse_box_dict(raw: Any, field_name: str) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    if not isinstance(raw, Mapping) or "min" not in raw or "max" not in raw:
        raise ValueError(f"Field '{field_name}' must be a mapping with 'min' and 'max' 3D vectors")
    bmin = _require_vec3(raw["min"], f"{field_name}.min")
    bmax = _require_vec3(raw["max"], f"{field_name}.max")
    for idx, axis in enumerate(("x", "y", "z")):
        if bmin[idx] > bmax[idx]:
            raise ValueError(f"Field '{field_name}' inverted on axis {axis}: {bmin[idx]} > {bmax[idx]}")
    return (bmin, bmax)


def parse_end_effector_config(
    raw: Mapping[str, Any],
    *,
    name: str = "primary",
    templates: Mapping[str, Mapping[str, Any]] | None = None,
) -> EndEffectorConfig:
    """Strictly parse and validate an `end_effector` YAML mapping into `EndEffectorConfig` (fail-closed)."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"end_effector '{name}' must be a YAML mapping, got {type(raw).__name__}")

    merged: dict[str, Any] = {}
    extends = raw.get("extends")
    if extends is not None:
        if not isinstance(extends, str) or not templates or extends not in templates:
            raise ValueError(f"end_effector '{name}' extends unknown template '{extends}'")
        merged.update(templates[extends])
    merged.update({k: v for k, v in raw.items() if k != "extends"})

    ee_name = str(merged.get("name") or name)
    family = merged.get("family")
    if not isinstance(family, str) or family not in SUPPORTED_END_EFFECTOR_FAMILIES:
        raise ValueError(
            f"end_effector '{ee_name}' has unsupported or missing family {family!r}; "
            f"supported: {sorted(SUPPORTED_END_EFFECTOR_FAMILIES)}"
        )

    hold_mode = str(merged.get("fail_safe_on_software_hold", "maintain_grasp"))
    if hold_mode not in VALID_HOLD_MODES:
        raise ValueError(
            f"end_effector '{ee_name}' invalid fail_safe_on_software_hold {hold_mode!r}; "
            f"expected one of {sorted(VALID_HOLD_MODES)}"
        )

    max_payload_kg = _require_finite(merged.get("max_payload_kg", 5.0), f"{ee_name}.max_payload_kg", min_val=0.01)
    max_accel_mps2 = _require_finite(merged.get("max_accel_mps2", 2.0), f"{ee_name}.max_accel_mps2", min_val=0.0)
    slip_sf = _require_finite(merged.get("slip_safety_factor", 1.8), f"{ee_name}.slip_safety_factor", min_val=1.0)
    fragile_cap = _require_finite(
        merged.get("fragile_mode_cap_n"), f"{ee_name}.fragile_mode_cap_n", min_val=0.1, allow_none=True
    )
    tcp_offset = (
        _require_vec3(merged["tcp_offset_m"], f"{ee_name}.tcp_offset_m")
        if "tcp_offset_m" in merged and merged["tcp_offset_m"] is not None
        else (0.0, 0.0, 0.0)
    )
    driver = str(merged.get("driver", f"castor_hal.end_effectors.{family}"))

    # parallel_2f fields
    stroke_mm = (
        _require_pair(merged["stroke_mm"], f"{ee_name}.stroke_mm", min_lo=0.0)
        if "stroke_mm" in merged
        else (0.0, 85.0)
    )
    force_range_n = (
        _require_pair(merged["force_range_n"], f"{ee_name}.force_range_n", min_lo=0.0)
        if "force_range_n" in merged
        else (10.0, 235.0)
    )
    pneumatic_bar = (
        _require_pair(merged["pneumatic_pressure_range_bar"], f"{ee_name}.pneumatic_pressure_range_bar", min_lo=0.0)
        if merged.get("pneumatic_pressure_range_bar") is not None
        else None
    )

    # concentric_3f fields
    bore_diameter_mm = (
        _require_pair(merged["bore_diameter_mm"], f"{ee_name}.bore_diameter_mm", min_lo=0.1)
        if "bore_diameter_mm" in merged
        else (10.0, 120.0)
    )
    jaw_force_range_n = (
        _require_pair(merged["jaw_force_range_n"], f"{ee_name}.jaw_force_range_n", min_lo=0.0)
        if "jaw_force_range_n" in merged
        else (20.0, 1500.0)
    )
    max_chuck_rpm = _require_finite(merged.get("max_chuck_rpm", 0.0), f"{ee_name}.max_chuck_rpm", min_val=0.0)
    min_chuck_bar = _require_finite(
        merged.get("min_chuck_pressure_bar"), f"{ee_name}.min_chuck_pressure_bar", min_val=0.0, allow_none=True
    )
    jaw_mass_kg = _require_finite(merged.get("jaw_mass_kg", 0.25), f"{ee_name}.jaw_mass_kg", min_val=0.0)
    torque_sf = _require_finite(merged.get("torque_safety_factor", 1.8), f"{ee_name}.torque_safety_factor", min_val=1.0)

    # dexterous_5f fields
    raw_prims = merged.get("allowed_primitives")
    if raw_prims is not None:
        if not isinstance(raw_prims, list) or not raw_prims:
            raise ValueError(f"{ee_name}.allowed_primitives must be a non-empty list")
        allowed_primitives = tuple(str(p) for p in raw_prims)
        unknown_prims = [p for p in allowed_primitives if p not in ALLOWED_DEXTEROUS_PRIMITIVES]
        if unknown_prims:
            raise ValueError(f"{ee_name}.allowed_primitives contains unsupported primitives: {unknown_prims}")
    else:
        allowed_primitives = EndEffectorConfig.allowed_primitives

    max_total_crush = _require_finite(
        merged.get("max_total_crush_force_n", 40.0), f"{ee_name}.max_total_crush_force_n", min_val=0.1
    )
    max_tendon = _require_finite(
        merged.get("max_tendon_tension_n", 30.0), f"{ee_name}.max_tendon_tension_n", min_val=0.1
    )
    max_tactile = _require_finite(
        merged.get("max_tactile_normal_n", 15.0), f"{ee_name}.max_tactile_normal_n", min_val=0.1
    )
    max_finger_temp = _require_finite(
        merged.get("max_finger_temp_c", 55.0), f"{ee_name}.max_finger_temp_c", min_val=0.0
    )
    per_finger_limits: dict[str, FingerLimit] = {}
    raw_fingers = merged.get("per_finger_limits")
    if raw_fingers is not None:
        if not isinstance(raw_fingers, Mapping):
            raise ValueError(f"{ee_name}.per_finger_limits must be a mapping")
        for fname, fcfg in raw_fingers.items():
            if not isinstance(fcfg, Mapping):
                raise ValueError(f"{ee_name}.per_finger_limits.{fname} must be a mapping")
            ff = _require_finite(fcfg.get("max_force_n"), f"{ee_name}.per_finger_limits.{fname}.max_force_n", min_val=0.1)
            ft = _require_finite(
                fcfg.get("max_torque_nm"), f"{ee_name}.per_finger_limits.{fname}.max_torque_nm", min_val=0.01
            )
            ftemp = _require_finite(
                fcfg.get("max_temp_c", max_finger_temp),
                f"{ee_name}.per_finger_limits.{fname}.max_temp_c",
                min_val=0.0,
            )
            ftendon = _require_finite(
                fcfg.get("max_tendon_tension_n"),
                f"{ee_name}.per_finger_limits.{fname}.max_tendon_tension_n",
                min_val=0.1,
                allow_none=True,
            )
            assert ff is not None and ft is not None and ftemp is not None
            per_finger_limits[str(fname)] = FingerLimit(
                max_force_n=ff,
                max_torque_nm=ft,
                max_temp_c=ftemp,
                max_tendon_tension_n=ftendon,
            )

    # vacuum_suction fields
    raw_cups = merged.get("cup_count", 4)
    if isinstance(raw_cups, bool) or not isinstance(raw_cups, int) or raw_cups < 1:
        raise ValueError(f"{ee_name}.cup_count must be an integer >= 1, got {raw_cups!r}")
    effective_area_cm2 = _require_finite(
        merged.get("effective_area_cm2", 19.6), f"{ee_name}.effective_area_cm2", min_val=0.01
    )
    min_vacuum_kpa = _require_finite(merged.get("min_vacuum_kpa", -60.0), f"{ee_name}.min_vacuum_kpa")
    assert min_vacuum_kpa is not None
    if min_vacuum_kpa == 0.0:
        raise ValueError(f"{ee_name}.min_vacuum_kpa must be non-zero (e.g. -62.0 kPa)")
    slip_guard_drop_pct = _require_finite(
        merged.get("slip_guard_drop_pct", 15.0), f"{ee_name}.slip_guard_drop_pct", min_val=0.1
    )
    pad_friction_coeff = _require_finite(
        merged.get("pad_friction_coeff", 0.50), f"{ee_name}.pad_friction_coeff", min_val=0.05
    )

    max_leak_rate = dict(DEFAULT_VACUUM_LEAK_LIMITS_KPA_S)
    if merged.get("max_leak_rate_kpa_s") is not None:
        raw_leaks = merged["max_leak_rate_kpa_s"]
        if not isinstance(raw_leaks, Mapping):
            raise ValueError(f"{ee_name}.max_leak_rate_kpa_s must be a mapping")
        for pk, pv in raw_leaks.items():
            lv = _require_finite(pv, f"{ee_name}.max_leak_rate_kpa_s.{pk}", min_val=0.0)
            assert lv is not None
            max_leak_rate[str(pk)] = lv

    porosity_derating = dict(SURFACE_POROSITY_DERATING)
    if merged.get("porosity_derating") is not None:
        raw_pd = merged["porosity_derating"]
        if not isinstance(raw_pd, Mapping):
            raise ValueError(f"{ee_name}.porosity_derating must be a mapping")
        for pk, pv in raw_pd.items():
            dv = _require_finite(pv, f"{ee_name}.porosity_derating.{pk}", min_val=0.01)
            assert dv is not None
            if dv > 1.0:
                raise ValueError(f"{ee_name}.porosity_derating.{pk} must be <= 1.0, got {dv}")
            porosity_derating[str(pk)] = dv

    # magnetic_atc fields (supports nested `atc:` block from ROBOT.md v1.1 schema!)
    atc_cfg = merged.get("atc") if isinstance(merged.get("atc"), Mapping) else {}
    if "atc" in merged and not isinstance(merged["atc"], Mapping):
        raise ValueError(f"{ee_name}.atc must be a mapping")
    if atc_cfg.get("driver") and "driver" not in merged:
        driver = str(atc_cfg["driver"])

    dock_raw = merged.get("dock_zone_box_m", atc_cfg.get("dock_zone_box_m"))
    dock_zone = _parse_box_dict(dock_raw, f"{ee_name}.dock_zone_box_m") if dock_raw is not None else None
    max_holding = _require_finite(
        merged.get("max_holding_force_n", 480.0), f"{ee_name}.max_holding_force_n", min_val=0.1
    )
    min_airgap = _require_finite(
        merged.get("min_airgap_derating_mm", 0.5), f"{ee_name}.min_airgap_derating_mm", min_val=0.05
    )
    max_airgap = _require_finite(merged.get("max_airgap_mm", 2.0), f"{ee_name}.max_airgap_mm", min_val=0.0)
    max_spindle_rpm = _require_finite(
        merged.get("max_spindle_rpm_for_entry", atc_cfg.get("max_spindle_rpm_for_entry", 0.0)),
        f"{ee_name}.max_spindle_rpm_for_entry",
        min_val=0.0,
    )
    req_lock_pin = bool(
        merged.get(
            "require_lock_pin_verified",
            True if "require_lock_pin_sensor" in atc_cfg else True,
        )
    )
    req_spindle_zero = bool(
        merged.get(
            "require_spindle_zero_rpm",
            True if "require_spindle_zero_rpm_sensor" in atc_cfg else True,
        )
    )
    req_flux = bool(merged.get("require_flux_verified", bool(merged.get("require_flux_sensor"))))

    tool_bay: dict[str, EndEffectorConfig] = {}
    raw_bay = merged.get("tool_bay", atc_cfg.get("tool_bay"))
    if raw_bay is not None:
        if not isinstance(raw_bay, Mapping):
            raise ValueError(f"{ee_name}.tool_bay must be a mapping")
        for tid, tcfg in raw_bay.items():
            tool_bay[str(tid)] = parse_end_effector_config(tcfg, name=str(tid))

    # bimanual_coordinated fields
    max_comb_kg = _require_finite(
        merged.get("max_combined_payload_kg", max_payload_kg),
        f"{ee_name}.max_combined_payload_kg",
        min_val=0.01,
    )
    max_single_kg = _require_finite(
        merged.get("max_single_arm_payload_kg", max_comb_kg * 0.65 if max_comb_kg is not None else 3.0),
        f"{ee_name}.max_single_arm_payload_kg",
        min_val=0.01,
    )
    split_ratio = (
        _require_pair(merged["allowed_load_split_ratio"], f"{ee_name}.allowed_load_split_ratio", min_lo=0.0)
        if "allowed_load_split_ratio" in merged
        else (0.35, 0.65)
    )
    if split_ratio[1] > 1.0:
        raise ValueError(f"{ee_name}.allowed_load_split_ratio upper bound must be <= 1.0, got {split_ratio[1]}")
    min_clearance = _require_finite(
        merged.get("min_inter_arm_clearance_m", 0.06), f"{ee_name}.min_inter_arm_clearance_m", min_val=0.0
    )
    max_squeeze = _require_finite(
        merged.get("max_opposing_squeeze_n", 42.0), f"{ee_name}.max_opposing_squeeze_n", min_val=0.1
    )
    max_skew = _require_finite(
        merged.get("max_sync_skew_ms", 20.0), f"{ee_name}.max_sync_skew_ms", min_val=0.0
    )
    raw_bi_prims = merged.get("allowed_coordinated_primitives")
    if raw_bi_prims is not None:
        if not isinstance(raw_bi_prims, list) or not raw_bi_prims:
            raise ValueError(f"{ee_name}.allowed_coordinated_primitives must be a non-empty list")
        bi_prims = tuple(str(p) for p in raw_bi_prims)
    else:
        bi_prims = EndEffectorConfig.allowed_coordinated_primitives

    assert (
        max_payload_kg is not None
        and max_accel_mps2 is not None
        and slip_sf is not None
        and max_chuck_rpm is not None
        and jaw_mass_kg is not None
        and torque_sf is not None
        and max_total_crush is not None
        and max_tendon is not None
        and max_tactile is not None
        and max_finger_temp is not None
        and effective_area_cm2 is not None
        and slip_guard_drop_pct is not None
        and pad_friction_coeff is not None
        and max_holding is not None
        and min_airgap is not None
        and max_airgap is not None
        and max_spindle_rpm is not None
        and max_comb_kg is not None
        and max_single_kg is not None
        and min_clearance is not None
        and max_squeeze is not None
        and max_skew is not None
    )

    return EndEffectorConfig(
        family=family,
        name=ee_name,
        driver=driver,
        max_payload_kg=max_payload_kg,
        max_accel_mps2=max_accel_mps2,
        slip_safety_factor=slip_sf,
        fragile_mode_cap_n=fragile_cap,
        fail_safe_on_software_hold=hold_mode,
        tcp_offset_m=tcp_offset,
        stroke_mm=stroke_mm,
        force_range_n=force_range_n,
        pneumatic_pressure_range_bar=pneumatic_bar,
        bore_diameter_mm=bore_diameter_mm,
        jaw_force_range_n=jaw_force_range_n,
        max_chuck_rpm=max_chuck_rpm,
        min_chuck_pressure_bar=min_chuck_bar,
        require_drawbar_locked=bool(merged.get("require_drawbar_locked", False)),
        require_part_seated=bool(merged.get("require_part_seated", False)),
        jaw_mass_kg=jaw_mass_kg,
        torque_safety_factor=torque_sf,
        allowed_primitives=allowed_primitives,
        max_total_crush_force_n=max_total_crush,
        per_finger_limits=per_finger_limits,
        max_tendon_tension_n=max_tendon,
        max_tactile_normal_n=max_tactile,
        max_finger_temp_c=max_finger_temp,
        tactile_feedback_required=bool(merged.get("tactile_feedback_required", True)),
        cup_count=raw_cups,
        effective_area_cm2=effective_area_cm2,
        min_vacuum_kpa=min_vacuum_kpa,
        max_leak_rate_kpa_s=max_leak_rate,
        porosity_derating=porosity_derating,
        slip_guard_drop_pct=slip_guard_drop_pct,
        pad_friction_coeff=pad_friction_coeff,
        ferromagnetic_only=bool(merged.get("ferromagnetic_only", True)),
        max_holding_force_n=max_holding,
        min_airgap_derating_mm=min_airgap,
        max_airgap_mm=max_airgap,
        require_lock_pin_verified=req_lock_pin,
        require_spindle_zero_rpm=req_spindle_zero,
        require_flux_verified=req_flux,
        max_spindle_rpm_for_entry=max_spindle_rpm,
        dock_zone_box_m=dock_zone,
        expected_tool_id=str(merged["expected_tool_id"]) if merged.get("expected_tool_id") is not None else None,
        tool_bay=tool_bay,
        max_combined_payload_kg=max_comb_kg,
        max_single_arm_payload_kg=max_single_kg,
        allowed_load_split_ratio=split_ratio,
        min_inter_arm_clearance_m=min_clearance,
        max_opposing_squeeze_n=max_squeeze,
        max_sync_skew_ms=max_skew,
        allowed_coordinated_primitives=bi_prims,
    )


def parse_end_effectors_block(
    *,
    raw_single: Any = None,
    raw_multi: Any = None,
) -> tuple[EndEffectorConfig | None, tuple[EndEffectorConfig, ...]]:
    """Parse optional `end_effector` (single) and/or `end_effectors` (list or named mapping)."""
    parsed_list: list[EndEffectorConfig] = []
    primary: EndEffectorConfig | None = None

    if raw_single is not None:
        primary = parse_end_effector_config(raw_single, name="primary")
        parsed_list.append(primary)

    if raw_multi is not None:
        if isinstance(raw_multi, list):
            for idx, item in enumerate(raw_multi):
                if not isinstance(item, Mapping):
                    raise ValueError(f"end_effectors[{idx}] must be a mapping")
                ee = parse_end_effector_config(item, name=str(item.get("name") or f"ee_{idx}"))
                parsed_list.append(ee)
        elif isinstance(raw_multi, Mapping):
            # Preserve insertion order and allow `extends: "<sibling_name>"`
            raw_templates: dict[str, Mapping[str, Any]] = {}
            for key, item in raw_multi.items():
                if not isinstance(item, Mapping):
                    raise ValueError(f"end_effectors.{key} must be a mapping")
                ee = parse_end_effector_config(item, name=str(key), templates=raw_templates)
                parsed_list.append(ee)
                # Store resolved template dict for subsequent `extends:` siblings
                resolved = dict(raw_templates.get(str(item.get("extends", "")), {}))
                resolved.update({k: v for k, v in item.items() if k != "extends"})
                raw_templates[str(key)] = resolved
        else:
            raise ValueError(f"end_effectors must be a list or mapping, got {type(raw_multi).__name__}")

    if primary is None and parsed_list:
        primary = parsed_list[0]
    return primary, tuple(parsed_list)


# ==============================================================================
# 4. DECLARATIVE GRASP INTENT & DETERMINISTIC VERDICT
# ==============================================================================
@dataclass(frozen=True)
class GraspIntent:
    """High-level LLM / planner grasp intent + live interlock telemetry evaluated pre-motion."""

    part_id: str
    material: str
    mass_kg: float
    grasp_width_mm: float = 50.0
    commanded_force_n: float = 0.0
    coolant_wet: bool = False
    accel_mps2: float | None = None
    com_offset_m: float = 0.04
    fragile_override: bool | None = None
    surface_porosity: str | None = None

    # parallel_2f
    pneumatic_pressure_bar: float | None = None

    # concentric_3f
    part_diameter_mm: float | None = None
    cutting_torque_nm: float = 0.0
    chuck_rpm: float = 0.0
    chuck_pressure_bar: float | None = None
    drawbar_locked: bool | None = None
    part_seated_ok: bool | None = None
    thin_wall_collapse_limit_n: float | None = None

    # dexterous_5f
    primitive: str = "power"
    finger_forces_n: dict[str, float] = field(default_factory=dict)
    finger_torques_nm: dict[str, float] = field(default_factory=dict)
    finger_tendon_tensions_n: dict[str, float] = field(default_factory=dict)
    finger_temps_c: dict[str, float] = field(default_factory=dict)
    tactile_contact_fingers: int | None = None
    tactile_feedback_ok: bool = True

    # vacuum_suction
    measured_vacuum_kpa: float | None = None
    active_cup_count: int | None = None
    leak_rate_kpa_s: float = 0.0
    vacuum_drop_pct: float = 0.0
    vacuum_loss_detected: bool = False
    lateral_accel_mps2: float = 0.0

    # magnetic_atc
    atc_lock_pin_verified: bool | None = None
    spindle_rpm: float | None = None
    spindle_enabled: bool = False
    mag_flux_verified: bool | None = None
    airgap_mm: float = 0.0
    atc_swap_requested: bool = False
    tcp_pos_m: tuple[float, float, float] | None = None
    mounted_tool_id: str | None = None

    # bimanual_coordinated
    coordinated_primitive: str = "bimanual_crate_lift"
    left_arm_ready: bool = True
    right_arm_ready: bool = True
    left_force_n: float | None = None
    right_force_n: float | None = None
    left_payload_kg: float | None = None
    right_payload_kg: float | None = None
    inter_arm_clearance_m: float | None = None
    sync_skew_ms: float = 0.0


@dataclass(frozen=True)
class GraspVerdict:
    allowed: bool
    decision: str
    end_effector_family: str
    reasons: tuple[str, ...]
    computed_bounds: dict[str, Any]
    recommended_force_n: float
    safety_factor: float
    recovery_hint: str
    verdict_sha256: str
    engine: str = "robot_gate.mechanics"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _engine_tag() -> str:
    if rust_kernel_active():
        return f"robot_gate.mechanics + rust:graft_core:{graft_core_version()}"
    return "robot_gate.mechanics"


def _build_verdict(
    *,
    family: str,
    part_id: str,
    reasons: Sequence[str],
    computed_bounds: dict[str, Any],
    recommended_force_n: float,
    safety_factor: float,
    recovery_hint: str,
) -> GraspVerdict:
    allowed = len(reasons) == 0
    decision = "ALLOW" if allowed else "DENY"
    rec = round(float(recommended_force_n), 2) if _is_finite_number(recommended_force_n) else 0.0
    sf = round(float(safety_factor), 2) if _is_finite_number(safety_factor) else 0.0
    engine = _engine_tag()
    payload = {
        "decision": decision,
        "engine": engine,
        "end_effector_family": family,
        "part_id": part_id,
        "reasons": list(reasons),
        "computed_bounds": computed_bounds,
        "recommended_force_n": rec,
        "safety_factor": sf,
        "recovery_hint": recovery_hint,
    }
    raw_digest = sha256_canonical(payload)
    digest = raw_digest if raw_digest.startswith("sha256:") else f"sha256:{raw_digest}"
    return GraspVerdict(
        allowed=allowed,
        decision=decision,
        end_effector_family=family,
        reasons=tuple(reasons),
        computed_bounds=computed_bounds,
        recommended_force_n=rec,
        safety_factor=sf,
        recovery_hint=recovery_hint,
        verdict_sha256=digest,
        engine=engine,
    )


def _validate_all_numeric_inputs(ee: EndEffectorConfig, intent: GraspIntent) -> list[str]:
    """Fail-closed IEEE-754 NaN/Inf/bool scan across EVERY numeric field of config and intent."""
    checks: list[tuple[str, Any, bool]] = [
        # EndEffectorConfig scalars
        ("ee.max_payload_kg", ee.max_payload_kg, False),
        ("ee.max_accel_mps2", ee.max_accel_mps2, False),
        ("ee.slip_safety_factor", ee.slip_safety_factor, False),
        ("ee.fragile_mode_cap_n", ee.fragile_mode_cap_n, True),
        ("ee.stroke_mm[0]", ee.stroke_mm[0], False),
        ("ee.stroke_mm[1]", ee.stroke_mm[1], False),
        ("ee.force_range_n[0]", ee.force_range_n[0], False),
        ("ee.force_range_n[1]", ee.force_range_n[1], False),
        ("ee.bore_diameter_mm[0]", ee.bore_diameter_mm[0], False),
        ("ee.bore_diameter_mm[1]", ee.bore_diameter_mm[1], False),
        ("ee.jaw_force_range_n[0]", ee.jaw_force_range_n[0], False),
        ("ee.jaw_force_range_n[1]", ee.jaw_force_range_n[1], False),
        ("ee.max_chuck_rpm", ee.max_chuck_rpm, False),
        ("ee.min_chuck_pressure_bar", ee.min_chuck_pressure_bar, True),
        ("ee.jaw_mass_kg", ee.jaw_mass_kg, False),
        ("ee.torque_safety_factor", ee.torque_safety_factor, False),
        ("ee.max_total_crush_force_n", ee.max_total_crush_force_n, False),
        ("ee.max_tendon_tension_n", ee.max_tendon_tension_n, False),
        ("ee.max_tactile_normal_n", ee.max_tactile_normal_n, False),
        ("ee.max_finger_temp_c", ee.max_finger_temp_c, False),
        ("ee.cup_count", ee.cup_count, False),
        ("ee.effective_area_cm2", ee.effective_area_cm2, False),
        ("ee.min_vacuum_kpa", ee.min_vacuum_kpa, False),
        ("ee.slip_guard_drop_pct", ee.slip_guard_drop_pct, False),
        ("ee.pad_friction_coeff", ee.pad_friction_coeff, False),
        ("ee.max_holding_force_n", ee.max_holding_force_n, False),
        ("ee.min_airgap_derating_mm", ee.min_airgap_derating_mm, False),
        ("ee.max_airgap_mm", ee.max_airgap_mm, False),
        ("ee.max_spindle_rpm_for_entry", ee.max_spindle_rpm_for_entry, False),
        ("ee.max_combined_payload_kg", ee.max_combined_payload_kg, False),
        ("ee.max_single_arm_payload_kg", ee.max_single_arm_payload_kg, False),
        ("ee.allowed_load_split_ratio[0]", ee.allowed_load_split_ratio[0], False),
        ("ee.allowed_load_split_ratio[1]", ee.allowed_load_split_ratio[1], False),
        ("ee.min_inter_arm_clearance_m", ee.min_inter_arm_clearance_m, False),
        ("ee.max_opposing_squeeze_n", ee.max_opposing_squeeze_n, False),
        ("ee.max_sync_skew_ms", ee.max_sync_skew_ms, False),
        # GraspIntent scalars
        ("intent.mass_kg", intent.mass_kg, False),
        ("intent.grasp_width_mm", intent.grasp_width_mm, False),
        ("intent.commanded_force_n", intent.commanded_force_n, False),
        ("intent.accel_mps2", intent.accel_mps2, True),
        ("intent.com_offset_m", intent.com_offset_m, False),
        ("intent.pneumatic_pressure_bar", intent.pneumatic_pressure_bar, True),
        ("intent.part_diameter_mm", intent.part_diameter_mm, True),
        ("intent.cutting_torque_nm", intent.cutting_torque_nm, False),
        ("intent.chuck_rpm", intent.chuck_rpm, False),
        ("intent.chuck_pressure_bar", intent.chuck_pressure_bar, True),
        ("intent.thin_wall_collapse_limit_n", intent.thin_wall_collapse_limit_n, True),
        ("intent.tactile_contact_fingers", intent.tactile_contact_fingers, True),
        ("intent.measured_vacuum_kpa", intent.measured_vacuum_kpa, True),
        ("intent.active_cup_count", intent.active_cup_count, True),
        ("intent.leak_rate_kpa_s", intent.leak_rate_kpa_s, False),
        ("intent.vacuum_drop_pct", intent.vacuum_drop_pct, False),
        ("intent.lateral_accel_mps2", intent.lateral_accel_mps2, False),
        ("intent.spindle_rpm", intent.spindle_rpm, True),
        ("intent.airgap_mm", intent.airgap_mm, False),
        ("intent.left_force_n", intent.left_force_n, True),
        ("intent.right_force_n", intent.right_force_n, True),
        ("intent.left_payload_kg", intent.left_payload_kg, True),
        ("intent.right_payload_kg", intent.right_payload_kg, True),
        ("intent.inter_arm_clearance_m", intent.inter_arm_clearance_m, True),
        ("intent.sync_skew_ms", intent.sync_skew_ms, False),
    ]
    if ee.pneumatic_pressure_range_bar is not None:
        checks.append(("ee.pneumatic_pressure_range_bar[0]", ee.pneumatic_pressure_range_bar[0], False))
        checks.append(("ee.pneumatic_pressure_range_bar[1]", ee.pneumatic_pressure_range_bar[1], False))
    if intent.tcp_pos_m is not None:
        for i, v in enumerate(intent.tcp_pos_m):
            checks.append((f"intent.tcp_pos_m[{i}]", v, False))

    issues = _collect_non_finite_issues(checks)
    issues.extend(_collect_mapping_non_finite(intent.finger_forces_n, "intent.finger_forces_n"))
    issues.extend(_collect_mapping_non_finite(intent.finger_torques_nm, "intent.finger_torques_nm"))
    issues.extend(_collect_mapping_non_finite(intent.finger_tendon_tensions_n, "intent.finger_tendon_tensions_n"))
    issues.extend(_collect_mapping_non_finite(intent.finger_temps_c, "intent.finger_temps_c"))
    for fname, fl in ee.per_finger_limits.items():
        issues.extend(
            _collect_non_finite_issues(
                [
                    (f"ee.per_finger_limits.{fname}.max_force_n", fl.max_force_n, False),
                    (f"ee.per_finger_limits.{fname}.max_torque_nm", fl.max_torque_nm, False),
                    (f"ee.per_finger_limits.{fname}.max_temp_c", fl.max_temp_c, False),
                    (f"ee.per_finger_limits.{fname}.max_tendon_tension_n", fl.max_tendon_tension_n, True),
                ]
            )
        )
    return issues


# ==============================================================================
# 5. PER-FAMILY DETERMINISTIC EVALUATORS
# ==============================================================================
def _eval_parallel_2f(ee: EndEffectorConfig, intent: GraspIntent, mat: MaterialSpec) -> GraspVerdict:
    reasons: list[str] = []
    accel = ee.max_accel_mps2 if intent.accel_mps2 is None else intent.accel_mps2
    if accel < 0.0:
        reasons.append(f"INVALID_ACCEL: accel_mps2 must be >= 0, got {accel}")

    if intent.mass_kg > ee.max_payload_kg:
        reasons.append(
            f"PAYLOAD_CAPACITY_EXCEEDED: {intent.mass_kg:.2f}kg > {ee.name} limit {ee.max_payload_kg:.2f}kg"
        )

    lo_s, hi_s = ee.stroke_mm
    if intent.grasp_width_mm < lo_s or intent.grasp_width_mm > hi_s:
        reasons.append(
            f"JAW_STROKE_EXCEEDED: grasp_width {intent.grasp_width_mm:.1f}mm outside [{lo_s:.1f}, {hi_s:.1f}]mm"
        )

    lo_f, hi_f = ee.force_range_n
    if intent.commanded_force_n < 0.0:
        reasons.append(f"INVALID_FORCE: commanded_force_n={intent.commanded_force_n:.1f}N must be >= 0")
    elif intent.commanded_force_n > hi_f:
        reasons.append(
            f"GRIPPER_FORCE_CAP: {intent.commanded_force_n:.1f}N > {ee.name} max {hi_f:.1f}N"
        )
    elif intent.commanded_force_n < lo_f:
        reasons.append(
            f"GRIPPER_FORCE_BELOW_MIN: {intent.commanded_force_n:.1f}N < {ee.name} min {lo_f:.1f}N"
        )

    if ee.pneumatic_pressure_range_bar is not None:
        p_lo, p_hi = ee.pneumatic_pressure_range_bar
        if intent.pneumatic_pressure_bar is None:
            reasons.append("MISSING_PNEUMATIC_PRESSURE: pneumatic_pressure_bar required by ROBOT.md (fail-closed)")
        elif not (p_lo <= intent.pneumatic_pressure_bar <= p_hi):
            reasons.append(
                f"PNEUMATIC_PRESSURE_OUT_OF_RANGE: {intent.pneumatic_pressure_bar:.2f} bar outside [{p_lo:.2f}, {p_hi:.2f}] bar"
            )

    is_fragile = mat.fragile if intent.fragile_override is None else intent.fragile_override
    crush_cap = mat.max_grip_crush_n
    if is_fragile and ee.fragile_mode_cap_n is not None:
        crush_cap = min(crush_cap, ee.fragile_mode_cap_n)
    if intent.commanded_force_n > crush_cap:
        code = "FRAGILE_CRUSH_CAP_EXCEEDED" if is_fragile else "CRUSH_LIMIT_EXCEEDED"
        reasons.append(f"{code}: {intent.commanded_force_n:.1f}N > {mat.name} safe crush cap {crush_cap:.1f}N")

    mu = mat.friction_wet if intent.coolant_wet else mat.friction_dry
    dyn_force_n = intent.mass_kg * (GRAVITY_MPS2 + max(0.0, accel))
    req_grip_n = round((dyn_force_n / max(1e-6, 2.0 * mu)) * ee.slip_safety_factor, 2)
    actual_sf = round((2.0 * mu * max(0.0, intent.commanded_force_n)) / max(1e-6, dyn_force_n), 2)
    max_safe_n = round(min(hi_f, crush_cap), 2)
    rec_force_n = round(min(max_safe_n * 0.85, max(math.ceil(req_grip_n * 10.0) / 10.0, lo_f)), 2)
    if rec_force_n < req_grip_n <= max_safe_n:
        rec_force_n = req_grip_n

    if intent.commanded_force_n < req_grip_n:
        surf = f"coolant-wet mu={mu:.2f}" if intent.coolant_wet else f"dry mu={mu:.2f}"
        reasons.append(
            f"SLIP_RISK: grip {intent.commanded_force_n:.1f}N < required {req_grip_n:.1f}N ({surf}, SF={actual_sf:.2f} < {ee.slip_safety_factor:.1f})"
        )

    hint = (
        "ok"
        if not reasons
        else f"Adjust parallel_2f commanded_force_n into [{req_grip_n:.1f}, {max_safe_n:.1f}] N (recommended: {rec_force_n:.1f} N)."
    )
    return _build_verdict(
        family=ee.family,
        part_id=intent.part_id,
        reasons=reasons,
        computed_bounds={
            "min_slip_force_n": req_grip_n,
            "max_safe_force_n": max_safe_n,
            "friction_mu": mu,
            "coolant_wet": intent.coolant_wet,
            "payload_utilization_pct": round(100.0 * intent.mass_kg / max(1e-6, ee.max_payload_kg), 1),
        },
        recommended_force_n=rec_force_n,
        safety_factor=actual_sf,
        recovery_hint=hint,
    )


def _eval_concentric_3f(ee: EndEffectorConfig, intent: GraspIntent, mat: MaterialSpec) -> GraspVerdict:
    reasons: list[str] = []
    accel = ee.max_accel_mps2 if intent.accel_mps2 is None else intent.accel_mps2
    if accel < 0.0:
        reasons.append(f"INVALID_ACCEL: accel_mps2 must be >= 0, got {accel}")

    if intent.mass_kg > ee.max_payload_kg:
        reasons.append(
            f"PAYLOAD_CAPACITY_EXCEEDED: {intent.mass_kg:.2f}kg > {ee.name} limit {ee.max_payload_kg:.2f}kg"
        )

    diam_mm = intent.grasp_width_mm if intent.part_diameter_mm is None else intent.part_diameter_mm
    lo_d, hi_d = ee.bore_diameter_mm
    if diam_mm <= 0.0 or not (lo_d <= diam_mm <= hi_d):
        reasons.append(
            f"CHUCK_DIAMETER_OUT_OF_RANGE: billet diameter {diam_mm:.1f}mm outside [{lo_d:.1f}, {hi_d:.1f}]mm"
        )

    if intent.drawbar_locked is False or (ee.require_drawbar_locked and intent.drawbar_locked is not True):
        reasons.append("CHUCK_DRAWBAR_UNLOCKED: 3-jaw chuck drawbar lock interlock not verified (fail-closed)")

    if intent.part_seated_ok is False or (ee.require_part_seated and intent.part_seated_ok is not True):
        reasons.append("CHUCK_PART_NOT_SEATED: air-seat backpressure confirms billet not seated against datum")

    if ee.min_chuck_pressure_bar is not None:
        if intent.chuck_pressure_bar is None or intent.chuck_pressure_bar < ee.min_chuck_pressure_bar:
            reasons.append(
                f"CHUCK_PRESSURE_LOW: {intent.chuck_pressure_bar} bar < min {ee.min_chuck_pressure_bar:.1f} bar"
            )

    lo_f, hi_f = ee.jaw_force_range_n
    if intent.commanded_force_n < 0.0:
        reasons.append(f"INVALID_FORCE: per-jaw radial force {intent.commanded_force_n:.1f}N must be >= 0")
    elif intent.commanded_force_n > hi_f:
        reasons.append(f"CHUCK_FORCE_CAP: per-jaw force {intent.commanded_force_n:.1f}N > max {hi_f:.1f}N")
    elif intent.commanded_force_n < lo_f:
        reasons.append(f"CHUCK_FORCE_BELOW_MIN: per-jaw force {intent.commanded_force_n:.1f}N < min {lo_f:.1f}N")

    if intent.chuck_rpm < 0.0:
        reasons.append(f"INVALID_CHUCK_RPM: chuck_rpm must be >= 0, got {intent.chuck_rpm}")
    elif ee.max_chuck_rpm > 0.0 and intent.chuck_rpm > ee.max_chuck_rpm:
        reasons.append(f"CHUCK_RPM_EXCEEDED: {intent.chuck_rpm:.0f} RPM > max {ee.max_chuck_rpm:.0f} RPM")

    if intent.cutting_torque_nm < 0.0:
        reasons.append(f"INVALID_TORQUE: cutting_torque_nm must be >= 0, got {intent.cutting_torque_nm}")

    # Thin-wall ovalization / crush cap on total 3-jaw radial load
    crush_cap = mat.max_grip_crush_n
    if mat.thin_wall_ovalization_n is not None:
        crush_cap = min(crush_cap, mat.thin_wall_ovalization_n)
    if intent.thin_wall_collapse_limit_n is not None:
        crush_cap = min(crush_cap, intent.thin_wall_collapse_limit_n)
    total_radial_n = 3.0 * max(0.0, intent.commanded_force_n)
    if total_radial_n > crush_cap:
        reasons.append(
            f"CHUCK_OVALIZATION_CRUSH_EXCEEDED: total radial clamp {total_radial_n:.1f}N (3x{intent.commanded_force_n:.1f}N) > {mat.name} limit {crush_cap:.1f}N"
        )

    # Centrifugal jaw derating + 3-point axial slip + cylindrical billet torque guard
    r_m = max(1e-4, (diam_mm * 0.5) / 1000.0)
    omega = (2.0 * math.pi * max(0.0, intent.chuck_rpm)) / 60.0
    f_centrifugal = ee.jaw_mass_kg * r_m * (omega ** 2)
    effective_jaw_force_n = max(0.0, intent.commanded_force_n - f_centrifugal)
    if intent.chuck_rpm > 0.0 and effective_jaw_force_n <= 0.0:
        reasons.append(
            f"CENTRIFUGAL_FORCE_LOSS: centrifugal jaw load {f_centrifugal:.1f}N exceeds radial clamp {intent.commanded_force_n:.1f}N at {intent.chuck_rpm:.0f} RPM"
        )

    mu = mat.friction_wet if intent.coolant_wet else mat.friction_dry
    dyn_force_n = intent.mass_kg * (GRAVITY_MPS2 + max(0.0, accel))
    axial_hold_n = 3.0 * mu * effective_jaw_force_n
    sf_axial = axial_hold_n / max(1e-6, dyn_force_n)
    req_jaw_axial_n = (dyn_force_n / max(1e-6, 3.0 * mu)) * ee.slip_safety_factor + f_centrifugal
    if sf_axial < ee.slip_safety_factor:
        reasons.append(
            f"CHUCK_AXIAL_SLIP_RISK: axial SF={sf_axial:.2f} < {ee.slip_safety_factor:.1f} (eff_jaw={effective_jaw_force_n:.1f}N, mu={mu:.2f})"
        )

    resisting_torque_nm = 3.0 * mu * effective_jaw_force_n * r_m
    if intent.cutting_torque_nm > 0.0:
        sf_torque = resisting_torque_nm / intent.cutting_torque_nm
        req_jaw_torque_n = (intent.cutting_torque_nm / max(1e-6, 3.0 * mu * r_m)) * ee.torque_safety_factor + f_centrifugal
        if sf_torque < ee.torque_safety_factor:
            reasons.append(
                f"CHUCK_TORQUE_SLIP_RISK: billet torque {intent.cutting_torque_nm:.2f}Nm exceeds safe holding {resisting_torque_nm:.2f}Nm (SF={sf_torque:.2f} < {ee.torque_safety_factor:.1f})"
            )
    else:
        sf_torque = sf_axial
        req_jaw_torque_n = 0.0

    min_req_jaw_n = round(max(req_jaw_axial_n, req_jaw_torque_n, lo_f), 2)
    max_safe_jaw_n = round(min(hi_f, crush_cap / 3.0), 2)
    rec_jaw_n = round(min(max_safe_jaw_n, max(math.ceil(min_req_jaw_n * 10.0) / 10.0, lo_f)), 2)
    if rec_jaw_n < min_req_jaw_n <= max_safe_jaw_n:
        rec_jaw_n = min_req_jaw_n
    effective_sf = min(sf_axial, sf_torque)

    hint = (
        "ok"
        if not reasons
        else f"Use concentric_3f per-jaw radial force in [{min_req_jaw_n:.1f}, {max_safe_jaw_n:.1f}] N (recommended: {rec_jaw_n:.1f} N) with drawbar locked."
    )
    return _build_verdict(
        family=ee.family,
        part_id=intent.part_id,
        reasons=reasons,
        computed_bounds={
            "min_jaw_force_n": min_req_jaw_n,
            "max_safe_jaw_force_n": max_safe_jaw_n,
            "centrifugal_loss_per_jaw_n": round(f_centrifugal, 2),
            "effective_jaw_force_n": round(effective_jaw_force_n, 2),
            "resisting_torque_nm": round(resisting_torque_nm, 2),
            "sf_axial": round(sf_axial, 2),
            "sf_torque": round(sf_torque, 2),
        },
        recommended_force_n=rec_jaw_n,
        safety_factor=effective_sf,
        recovery_hint=hint,
    )


def _eval_dexterous_5f(ee: EndEffectorConfig, intent: GraspIntent, mat: MaterialSpec) -> GraspVerdict:
    reasons: list[str] = []
    accel = ee.max_accel_mps2 if intent.accel_mps2 is None else intent.accel_mps2
    if accel < 0.0:
        reasons.append(f"INVALID_ACCEL: accel_mps2 must be >= 0, got {accel}")

    if intent.mass_kg > ee.max_payload_kg:
        reasons.append(
            f"PAYLOAD_CAPACITY_EXCEEDED: {intent.mass_kg:.2f}kg > {ee.name} limit {ee.max_payload_kg:.2f}kg"
        )

    if intent.primitive not in ALLOWED_DEXTEROUS_PRIMITIVES or intent.primitive not in ee.allowed_primitives:
        reasons.append(
            f"DISALLOWED_GRASP_PRIMITIVE: '{intent.primitive}' not in allowed_primitives {list(ee.allowed_primitives)}"
        )

    if ee.tactile_feedback_required and not intent.tactile_feedback_ok:
        reasons.append("TACTILE_FEEDBACK_MISSING: tactile sensor loop unhealthy/absent (fail-closed)")

    min_fingers = MIN_FINGERS_FOR_PRIMITIVE.get(intent.primitive, 2)
    active_fingers = intent.tactile_contact_fingers
    if active_fingers is None and intent.finger_forces_n:
        active_fingers = sum(1 for v in intent.finger_forces_n.values() if v > 0.0)
    if active_fingers is not None and active_fingers < min_fingers:
        reasons.append(
            f"INSUFFICIENT_CONTACT_FINGERS: {active_fingers} < min {min_fingers} required for '{intent.primitive}'"
        )

    # Per-finger force, tendon tension, joint torque, and thermal checks
    for fname, f_n in intent.finger_forces_n.items():
        if f_n < 0.0:
            reasons.append(f"NEGATIVE_FINGER_FORCE: {fname}={f_n:.2f}N")
            continue
        fl = ee.per_finger_limits.get(fname)
        cap_f = min(fl.max_force_n, ee.max_tactile_normal_n) if fl is not None else ee.max_tactile_normal_n
        if f_n > cap_f:
            reasons.append(f"FINGER_TACTILE_FORCE_EXCEEDED: {fname} {f_n:.2f}N > limit {cap_f:.2f}N")

    for fname, tend_n in intent.finger_tendon_tensions_n.items():
        if tend_n < 0.0:
            reasons.append(f"NEGATIVE_TENDON_TENSION: {fname}={tend_n:.2f}N")
            continue
        fl = ee.per_finger_limits.get(fname)
        cap_t = fl.max_tendon_tension_n if (fl is not None and fl.max_tendon_tension_n is not None) else ee.max_tendon_tension_n
        if tend_n > cap_t:
            reasons.append(f"FINGER_TENDON_OVERLOAD: {fname} tendon {tend_n:.2f}N > limit {cap_t:.2f}N")

    for fname, tau_nm in intent.finger_torques_nm.items():
        if tau_nm < 0.0:
            reasons.append(f"NEGATIVE_FINGER_TORQUE: {fname}={tau_nm:.2f}Nm")
            continue
        fl = ee.per_finger_limits.get(fname)
        if fl is not None and tau_nm > fl.max_torque_nm:
            reasons.append(f"FINGER_TORQUE_EXCEEDED: {fname} {tau_nm:.2f}Nm > limit {fl.max_torque_nm:.2f}Nm")

    for fname, temp_c in intent.finger_temps_c.items():
        fl = ee.per_finger_limits.get(fname)
        cap_c = fl.max_temp_c if fl is not None else ee.max_finger_temp_c
        if temp_c > cap_c:
            reasons.append(f"FINGER_THERMAL_LIMIT_EXCEEDED: {fname} {temp_c:.1f}C > limit {cap_c:.1f}C")

    # Total force vs hand crush ceiling & fragile material crush ceiling
    if intent.finger_forces_n:
        total_force_n = sum(max(0.0, v) for v in intent.finger_forces_n.values())
    else:
        if intent.commanded_force_n < 0.0:
            reasons.append(f"INVALID_FORCE: commanded_force_n={intent.commanded_force_n:.1f}N must be >= 0")
        total_force_n = max(0.0, intent.commanded_force_n)

    if total_force_n > ee.max_total_crush_force_n:
        reasons.append(
            f"HAND_CRUSH_CEILING_EXCEEDED: total finger force {total_force_n:.1f}N > {ee.name} max {ee.max_total_crush_force_n:.1f}N"
        )

    is_fragile = mat.fragile if intent.fragile_override is None else intent.fragile_override
    crush_cap = mat.max_grip_crush_n
    if is_fragile and ee.fragile_mode_cap_n is not None:
        crush_cap = min(crush_cap, ee.fragile_mode_cap_n)
    if total_force_n > crush_cap:
        code = "FRAGILE_CRUSH_CAP_EXCEEDED" if is_fragile else "CRUSH_LIMIT_EXCEEDED"
        reasons.append(f"{code}: total force {total_force_n:.1f}N > {mat.name} crush ceiling {crush_cap:.1f}N")

    # Slip margin: for hook support is direct; for friction grasps total_force_n sums both opposing sides -> F_hold = mu * total_force_n
    mu = mat.friction_wet if intent.coolant_wet else mat.friction_dry
    dyn_force_n = intent.mass_kg * (GRAVITY_MPS2 + max(0.0, accel))
    if intent.primitive == "hook":
        f_hold_n = total_force_n
        req_total_n = round(dyn_force_n * ee.slip_safety_factor, 2)
    else:
        f_hold_n = mu * total_force_n
        req_total_n = round((dyn_force_n / max(1e-6, mu)) * ee.slip_safety_factor, 2)
    actual_sf = round(f_hold_n / max(1e-6, dyn_force_n), 2)
    max_safe_n = round(min(ee.max_total_crush_force_n, crush_cap), 2)
    rec_force_n = round(min(max_safe_n * 0.85, max(math.ceil(req_total_n * 10.0) / 10.0, 2.0)), 2)
    if rec_force_n < req_total_n <= max_safe_n:
        rec_force_n = req_total_n

    if total_force_n < req_total_n:
        reasons.append(
            f"SLIP_RISK: total finger force {total_force_n:.1f}N < required {req_total_n:.1f}N (primitive={intent.primitive}, mu={mu:.2f}, SF={actual_sf:.2f} < {ee.slip_safety_factor:.1f})"
        )

    hint = (
        "ok"
        if not reasons
        else f"Keep dexterous_5f primitive in {list(ee.allowed_primitives)}, total force in [{req_total_n:.1f}, {max_safe_n:.1f}] N, and per-finger tendons/torques within ROBOT.md caps."
    )
    return _build_verdict(
        family=ee.family,
        part_id=intent.part_id,
        reasons=reasons,
        computed_bounds={
            "primitive": intent.primitive,
            "total_finger_force_n": round(total_force_n, 2),
            "min_slip_total_force_n": req_total_n,
            "max_safe_total_force_n": max_safe_n,
            "fragile_mode": is_fragile,
        },
        recommended_force_n=rec_force_n,
        safety_factor=actual_sf,
        recovery_hint=hint,
    )


def _eval_vacuum_suction(ee: EndEffectorConfig, intent: GraspIntent, mat: MaterialSpec) -> GraspVerdict:
    reasons: list[str] = []
    accel = ee.max_accel_mps2 if intent.accel_mps2 is None else intent.accel_mps2
    if accel < 0.0:
        reasons.append(f"INVALID_ACCEL: accel_mps2 must be >= 0, got {accel}")

    if intent.mass_kg > ee.max_payload_kg:
        reasons.append(
            f"PAYLOAD_CAPACITY_EXCEEDED: {intent.mass_kg:.2f}kg > {ee.name} limit {ee.max_payload_kg:.2f}kg"
        )

    # Active vacuum-loss fail-closed guard
    if intent.vacuum_loss_detected:
        reasons.append("VACUUM_LOSS_DETECTED: active vacuum-loss sensor tripped (fail-closed)")
    if intent.vacuum_drop_pct < 0.0:
        reasons.append(f"INVALID_VACUUM_DROP: vacuum_drop_pct={intent.vacuum_drop_pct} must be >= 0")
    elif intent.vacuum_drop_pct > ee.slip_guard_drop_pct:
        reasons.append(
            f"VACUUM_LOSS_SLIP_GUARD: differential drop {intent.vacuum_drop_pct:.1f}% > max {ee.slip_guard_drop_pct:.1f}%"
        )

    # Vacuum kPa differential check (gauge-negative convention: min_vacuum_kpa < 0 rejects positive blow-off pressure!)
    if ee.min_vacuum_kpa == 0.0:
        reasons.append("INVALID_CONFIG: min_vacuum_kpa cannot be 0.0")
        req_dp_kpa = 60.0
    elif ee.min_vacuum_kpa < 0.0:
        req_dp_kpa = -ee.min_vacuum_kpa
    else:
        req_dp_kpa = ee.min_vacuum_kpa

    if intent.measured_vacuum_kpa is None:
        reasons.append("MISSING_VACUUM_TELEMETRY: measured_vacuum_kpa required for vacuum_suction (fail-closed)")
        delta_p_kpa = 0.0
    else:
        if ee.min_vacuum_kpa < 0.0:
            delta_p_kpa = max(0.0, -intent.measured_vacuum_kpa)
        else:
            delta_p_kpa = max(0.0, intent.measured_vacuum_kpa)
        if delta_p_kpa < req_dp_kpa:
            reasons.append(
                f"INSUFFICIENT_VACUUM_KPA: differential {delta_p_kpa:.1f}kPa (measured {intent.measured_vacuum_kpa:.1f}kPa) < required {req_dp_kpa:.1f}kPa"
            )

    # Surface porosity derating & leak rate ceiling
    porosity = intent.surface_porosity or mat.surface_porosity
    derating = ee.porosity_derating.get(porosity)
    if derating is None or derating <= 0.0:
        reasons.append(f"UNKNOWN_SURFACE_POROSITY: '{porosity}' not configured in porosity_derating (fail-closed)")
        derating = 0.0

    if intent.leak_rate_kpa_s < 0.0:
        reasons.append(f"INVALID_LEAK_RATE: leak_rate_kpa_s={intent.leak_rate_kpa_s} must be >= 0")
    else:
        max_leak = ee.max_leak_rate_kpa_s.get(porosity)
        if max_leak is not None and intent.leak_rate_kpa_s > max_leak:
            reasons.append(
                f"VACUUM_LEAK_RATE_EXCEEDED: {intent.leak_rate_kpa_s:.2f} kPa/s > {porosity} limit {max_leak:.2f} kPa/s"
            )

    # Active cup seals & effective suction area safety factor
    cups = ee.cup_count if intent.active_cup_count is None else intent.active_cup_count
    if ee.cup_count < 1 or ee.effective_area_cm2 <= 0.0:
        reasons.append("INVALID_VACUUM_GEOMETRY: cup_count and effective_area_cm2 must be > 0")
        a_eff_m2 = 0.0
    elif cups < 1 or cups > ee.cup_count:
        reasons.append(f"INSUFFICIENT_CUP_SEALS: active_cup_count={cups} outside [1, {ee.cup_count}]")
        a_eff_m2 = 0.0
    else:
        a_eff_m2 = (ee.effective_area_cm2 * 1e-4) * (cups / ee.cup_count)

    f_vac_n = (delta_p_kpa * 1000.0) * a_eff_m2 * derating
    dyn_vert = intent.mass_kg * (GRAVITY_MPS2 + max(0.0, accel))
    dyn_lat = intent.mass_kg * abs(intent.lateral_accel_mps2) / max(1e-4, ee.pad_friction_coeff)
    f_load_n = dyn_vert + dyn_lat
    actual_sf = f_vac_n / max(1e-6, f_load_n)
    req_vac_force_n = round(f_load_n * ee.slip_safety_factor, 2)

    if actual_sf < ee.slip_safety_factor:
        reasons.append(
            f"VACUUM_SUCTION_SF_LOW: holding {f_vac_n:.1f}N vs load {f_load_n:.1f}N (porosity={porosity}, derating={derating:.2f}, SF={actual_sf:.2f} < {ee.slip_safety_factor:.1f})"
        )

    hint = (
        "ok"
        if not reasons
        else f"Ensure all {ee.cup_count} cups sealed, vacuum differential >= {req_dp_kpa:.1f} kPa, leak within {porosity} cap, and suction force >= {req_vac_force_n:.1f} N."
    )
    return _build_verdict(
        family=ee.family,
        part_id=intent.part_id,
        reasons=reasons,
        computed_bounds={
            "delta_p_kpa": round(delta_p_kpa, 2),
            "required_delta_p_kpa": round(req_dp_kpa, 2),
            "surface_porosity": porosity,
            "porosity_derating": derating,
            "effective_area_cm2": round(a_eff_m2 * 1e4, 2),
            "holding_force_n": round(f_vac_n, 2),
            "required_holding_force_n": req_vac_force_n,
        },
        recommended_force_n=req_vac_force_n,
        safety_factor=actual_sf,
        recovery_hint=hint,
    )


def _eval_magnetic_atc(ee: EndEffectorConfig, intent: GraspIntent, mat: MaterialSpec) -> GraspVerdict:
    reasons: list[str] = []
    accel = ee.max_accel_mps2 if intent.accel_mps2 is None else intent.accel_mps2
    if accel < 0.0:
        reasons.append(f"INVALID_ACCEL: accel_mps2 must be >= 0, got {accel}")

    # Hard Interlock 1: ATC Lock-Pin Verified (fail-closed if False or missing)
    if intent.atc_lock_pin_verified is False or (
        ee.require_lock_pin_verified and intent.atc_lock_pin_verified is not True
    ):
        reasons.append("ATC_LOCK_PIN_OPEN: ATC lock-pin sensor not verified LOCKED (fail-closed)")

    # Hard Interlock 2: CNC Spindle RPM == 0 (fail-closed if running, enabled, or missing)
    if ee.require_spindle_zero_rpm:
        if intent.spindle_rpm is None:
            reasons.append("MISSING_SPINDLE_RPM_TELEMETRY: spindle_rpm sensor required for magnetic_atc (fail-closed)")
        elif intent.spindle_rpm < 0.0 or intent.spindle_rpm > ee.max_spindle_rpm_for_entry:
            reasons.append(
                f"SPINDLE_ROTATING_INTERLOCK: spindle_rpm={intent.spindle_rpm:.1f} > max {ee.max_spindle_rpm_for_entry:.1f} RPM (hard interlock)"
            )
        if intent.spindle_enabled:
            reasons.append("SPINDLE_ENABLED_INTERLOCK: CNC spindle drive is enabled (hard interlock)")
    elif intent.spindle_rpm is not None and (
        intent.spindle_rpm < 0.0 or intent.spindle_rpm > ee.max_spindle_rpm_for_entry
    ):
        reasons.append(
            f"SPINDLE_ROTATING_INTERLOCK: spindle_rpm={intent.spindle_rpm:.1f} > max {ee.max_spindle_rpm_for_entry:.1f} RPM (hard interlock)"
        )

    # ATC tool ID & dock zone verification
    if ee.expected_tool_id is not None and intent.mounted_tool_id is not None:
        if intent.mounted_tool_id != ee.expected_tool_id:
            reasons.append(
                f"ATC_TOOL_ID_MISMATCH: mounted '{intent.mounted_tool_id}' != expected '{ee.expected_tool_id}'"
            )

    if intent.atc_swap_requested and ee.dock_zone_box_m is not None:
        if intent.tcp_pos_m is None:
            reasons.append("ATC_SWAP_MISSING_TCP_POS: tcp_pos_m required to verify dock_zone_box_m containment")
        else:
            sd = box_signed_distance_inside(ee.dock_zone_box_m[0], ee.dock_zone_box_m[1], intent.tcp_pos_m)
            if sd < 0.0:
                reasons.append(
                    f"ATC_SWAP_OUTSIDE_DOCK_ZONE: TCP {intent.tcp_pos_m} outside ATC dock zone (h={sd:.4f}m)"
                )

    # Ferromagnetic material gate
    if ee.ferromagnetic_only and not mat.ferromagnetic:
        reasons.append(
            f"NON_FERROMAGNETIC_MATERIAL: '{mat.name}' is not ferromagnetic; electromagnetic gripper cannot retain part"
        )

    # Magnetic flux sensor verification
    if intent.mag_flux_verified is False or (ee.require_flux_verified and intent.mag_flux_verified is not True):
        reasons.append("MAG_FLUX_UNVERIFIED: electro-permanent magnetic flux lock not confirmed (fail-closed)")

    if intent.mass_kg > ee.max_payload_kg:
        reasons.append(
            f"PAYLOAD_CAPACITY_EXCEEDED: {intent.mass_kg:.2f}kg > {ee.name} limit {ee.max_payload_kg:.2f}kg"
        )

    # Air-gap flux derating & holding force safety factor
    if intent.airgap_mm < 0.0:
        reasons.append(f"INVALID_AIRGAP: airgap_mm={intent.airgap_mm} must be >= 0")
    elif intent.airgap_mm > ee.max_airgap_mm:
        reasons.append(
            f"MAG_AIRGAP_EXCEEDED: airgap {intent.airgap_mm:.2f}mm > max {ee.max_airgap_mm:.2f}mm"
        )

    derate = 1.0 / ((1.0 + max(0.0, intent.airgap_mm) / max(0.05, ee.min_airgap_derating_mm)) ** 2)
    f_mag_eff = ee.max_holding_force_n * derate
    if intent.commanded_force_n < 0.0:
        reasons.append(f"INVALID_FORCE: commanded_force_n={intent.commanded_force_n:.1f}N must be >= 0")
        f_hold = 0.0
    elif intent.commanded_force_n > 0.0:
        if intent.commanded_force_n > f_mag_eff:
            reasons.append(
                f"MAG_HOLDING_CAP_EXCEEDED: requested {intent.commanded_force_n:.1f}N > airgap-derated cap {f_mag_eff:.1f}N"
            )
        f_hold = min(intent.commanded_force_n, f_mag_eff)
    else:
        f_hold = f_mag_eff

    dyn_force_n = intent.mass_kg * (GRAVITY_MPS2 + max(0.0, accel))
    req_hold_n = round(dyn_force_n * ee.slip_safety_factor, 2)
    actual_sf = (f_hold / max(1e-6, dyn_force_n)) if mat.ferromagnetic or not ee.ferromagnetic_only else 0.0

    if actual_sf < ee.slip_safety_factor:
        reasons.append(
            f"MAG_HOLDING_SF_LOW: effective hold {f_hold:.1f}N < required {req_hold_n:.1f}N (SF={actual_sf:.2f} < {ee.slip_safety_factor:.1f})"
        )

    hint = (
        "ok"
        if not reasons
        else "Verify ATC lock-pin=LOCKED, spindle_rpm==0.0, ferromagnetic part (or swap tool in dock_zone_box_m), and airgap within spec."
    )
    return _build_verdict(
        family=ee.family,
        part_id=intent.part_id,
        reasons=reasons,
        computed_bounds={
            "ferromagnetic": mat.ferromagnetic,
            "airgap_derating": round(derate, 3),
            "effective_holding_force_n": round(f_mag_eff, 2),
            "required_holding_force_n": req_hold_n,
            "atc_lock_pin_verified": intent.atc_lock_pin_verified,
            "spindle_rpm": intent.spindle_rpm,
        },
        recommended_force_n=min(f_mag_eff, req_hold_n),
        safety_factor=actual_sf,
        recovery_hint=hint,
    )


def _eval_bimanual_coordinated(ee: EndEffectorConfig, intent: GraspIntent, mat: MaterialSpec) -> GraspVerdict:
    reasons: list[str] = []
    accel = ee.max_accel_mps2 if intent.accel_mps2 is None else intent.accel_mps2
    if accel < 0.0:
        reasons.append(f"INVALID_ACCEL: accel_mps2 must be >= 0, got {accel}")

    # 1. Synchronous arm-pair readiness
    if not (intent.left_arm_ready and intent.right_arm_ready):
        reasons.append(
            f"BIMANUAL_ARM_PAIR_NOT_READY: left_ready={intent.left_arm_ready}, right_ready={intent.right_arm_ready} (fail-closed)"
        )

    if intent.sync_skew_ms < 0.0:
        reasons.append(f"INVALID_SYNC_SKEW: sync_skew_ms={intent.sync_skew_ms} must be >= 0")
    elif intent.sync_skew_ms > ee.max_sync_skew_ms:
        reasons.append(
            f"BIMANUAL_SYNC_SKEW_EXCEEDED: {intent.sync_skew_ms:.1f}ms > max {ee.max_sync_skew_ms:.1f}ms"
        )

    if intent.coordinated_primitive not in ee.allowed_coordinated_primitives:
        reasons.append(
            f"DISALLOWED_BIMANUAL_PRIMITIVE: '{intent.coordinated_primitive}' not in {list(ee.allowed_coordinated_primitives)}"
        )

    if intent.inter_arm_clearance_m is not None:
        if intent.inter_arm_clearance_m < 0.0 or intent.inter_arm_clearance_m < ee.min_inter_arm_clearance_m:
            reasons.append(
                f"INTER_ARM_CLEARANCE_VIOLATION: clearance {intent.inter_arm_clearance_m:.3f}m < min {ee.min_inter_arm_clearance_m:.3f}m"
            )

    # 2. Shared payload & load split check
    if intent.mass_kg > ee.max_combined_payload_kg:
        reasons.append(
            f"BIMANUAL_PAYLOAD_EXCEEDED: {intent.mass_kg:.2f}kg > combined limit {ee.max_combined_payload_kg:.2f}kg"
        )

    lo_r, hi_r = ee.allowed_load_split_ratio
    if intent.left_payload_kg is not None or intent.right_payload_kg is not None:
        lp = intent.left_payload_kg if intent.left_payload_kg is not None else max(0.0, intent.mass_kg - (intent.right_payload_kg or 0.0))
        rp = intent.right_payload_kg if intent.right_payload_kg is not None else max(0.0, intent.mass_kg - lp)
        if lp < 0.0 or rp < 0.0:
            reasons.append(f"INVALID_PAYLOAD_SPLIT: left={lp:.2f}kg, right={rp:.2f}kg must be >= 0")
        else:
            if lp > ee.max_single_arm_payload_kg:
                reasons.append(f"SINGLE_ARM_PAYLOAD_EXCEEDED: left arm {lp:.2f}kg > max {ee.max_single_arm_payload_kg:.2f}kg")
            if rp > ee.max_single_arm_payload_kg:
                reasons.append(f"SINGLE_ARM_PAYLOAD_EXCEEDED: right arm {rp:.2f}kg > max {ee.max_single_arm_payload_kg:.2f}kg")
            tot_p = lp + rp
            if abs(tot_p - intent.mass_kg) > max(0.05, 0.05 * intent.mass_kg):
                reasons.append(
                    f"BIMANUAL_MASS_MISMATCH: left+right ({tot_p:.2f}kg) != mass_kg ({intent.mass_kg:.2f}kg)"
                )
            ratio_l = lp / max(1e-6, tot_p)
            if not (lo_r <= ratio_l <= hi_r):
                reasons.append(
                    f"BIMANUAL_LOAD_IMBALANCE: left load ratio {ratio_l:.2f} outside allowed [{lo_r:.2f}, {hi_r:.2f}]"
                )
    else:
        lp = round(intent.mass_kg * 0.5, 3)
        rp = round(intent.mass_kg * 0.5, 3)
        if lp > ee.max_single_arm_payload_kg:
            reasons.append(
                f"SINGLE_ARM_PAYLOAD_EXCEEDED: symmetric split {lp:.2f}kg > per-arm max {ee.max_single_arm_payload_kg:.2f}kg"
            )

    # 3. Opposing wrench-cone internal squeeze & net crush ceiling
    if intent.left_force_n is not None and intent.right_force_n is not None:
        if intent.left_force_n < 0.0 or intent.right_force_n < 0.0:
            reasons.append(f"INVALID_FORCE: left={intent.left_force_n}N, right={intent.right_force_n}N must be >= 0")
            f_squeeze = 0.0
            f_peak = 0.0
        else:
            f_squeeze = min(intent.left_force_n, intent.right_force_n)
            f_peak = max(intent.left_force_n, intent.right_force_n)
            tot_f = intent.left_force_n + intent.right_force_n
            if tot_f > 0.0:
                f_ratio = intent.left_force_n / tot_f
                if not (lo_r <= f_ratio <= hi_r):
                    reasons.append(
                        f"BIMANUAL_FORCE_IMBALANCE: left force ratio {f_ratio:.2f} outside allowed [{lo_r:.2f}, {hi_r:.2f}]"
                    )
    else:
        if intent.commanded_force_n < 0.0:
            reasons.append(f"INVALID_FORCE: commanded_force_n={intent.commanded_force_n:.1f}N must be >= 0")
        f_squeeze = max(0.0, intent.commanded_force_n)
        f_peak = max(0.0, intent.commanded_force_n)

    if f_peak > ee.max_opposing_squeeze_n:
        reasons.append(
            f"BIMANUAL_SQUEEZE_EXCEEDED: requested {f_peak:.1f}N > ROBOT.md max_opposing_squeeze_n {ee.max_opposing_squeeze_n:.1f}N"
        )

    is_fragile = mat.fragile if intent.fragile_override is None else intent.fragile_override
    crush_cap = mat.max_grip_crush_n
    if is_fragile and ee.fragile_mode_cap_n is not None:
        crush_cap = min(crush_cap, ee.fragile_mode_cap_n)
    if f_peak > crush_cap:
        reasons.append(
            f"CRUSH_LIMIT_EXCEEDED: {f_peak:.1f}N > {mat.name} limit {crush_cap:.1f}N"
        )

    # Wrench-cone slip floor: 2 opposing hands -> F_hold = 2 * mu * f_squeeze
    mu = mat.friction_wet if intent.coolant_wet else mat.friction_dry
    dyn_force_n = intent.mass_kg * (GRAVITY_MPS2 + max(0.0, accel))
    min_slip_squeeze_n = round((dyn_force_n / max(1e-6, 2.0 * mu)) * ee.slip_safety_factor, 2)
    actual_sf = round((2.0 * mu * f_squeeze) / max(1e-6, dyn_force_n), 2)
    max_safe_squeeze_n = round(min(ee.max_opposing_squeeze_n, crush_cap), 2)
    rec_squeeze_n = round(min(max_safe_squeeze_n * 0.85, max(math.ceil(min_slip_squeeze_n * 10.0) / 10.0, 4.0)), 2)
    if rec_squeeze_n < min_slip_squeeze_n <= max_safe_squeeze_n:
        rec_squeeze_n = min_slip_squeeze_n

    if f_squeeze < min_slip_squeeze_n:
        reasons.append(
            f"BIMANUAL_SLIP_RISK: opposing squeeze {f_squeeze:.1f}N < required {min_slip_squeeze_n:.1f}N (mu={mu:.2f}, SF={actual_sf:.2f} < {ee.slip_safety_factor:.1f})"
        )

    hint = (
        "ok"
        if not reasons
        else f"Re-submit bimanual_coordinated grasp with opposing squeeze in [{min_slip_squeeze_n:.1f}, {max_safe_squeeze_n:.1f}] N (recommended: {rec_squeeze_n:.1f} N), balanced load split [{lo_r:.2f}, {hi_r:.2f}], and both arms ready."
    )
    return _build_verdict(
        family=ee.family,
        part_id=intent.part_id,
        reasons=reasons,
        computed_bounds={
            "min_slip_squeeze_n": min_slip_squeeze_n,
            "max_safe_squeeze_n": max_safe_squeeze_n,
            "recommended_squeeze_force_n": rec_squeeze_n,
            "per_hand_payload_kg": [round(lp, 3), round(rp, 3)],
            "combined_payload_utilization_pct": round(100.0 * intent.mass_kg / max(1e-6, ee.max_combined_payload_kg), 1),
        },
        recommended_force_n=rec_squeeze_n,
        safety_factor=actual_sf,
        recovery_hint=hint,
    )


# ==============================================================================
# 6. UNIFIED ENTRYPOINT: evaluate_grasp_intent(...)
# ==============================================================================
def evaluate_grasp_intent(
    ee: EndEffectorConfig,
    intent: GraspIntent,
    *,
    material_library: Mapping[str, MaterialSpec] | None = None,
) -> GraspVerdict:
    """Evaluate a declarative `GraspIntent` against an `EndEffectorConfig` across all 6 HAL families.

    Strict fail-closed guarantees:
      - Any IEEE-754 NaN, +Inf, -Inf, or bool masquerading as a number -> immediate DENY.
      - Unknown `ee.family` -> immediate DENY.
      - Unknown `intent.material` -> immediate DENY.
      - Non-positive `intent.mass_kg` -> immediate DENY.
    """
    family = ee.family if isinstance(ee.family, str) else repr(ee.family)

    # 1. Fail-closed unknown family check
    if family not in SUPPORTED_END_EFFECTOR_FAMILIES:
        return _build_verdict(
            family=family,
            part_id=intent.part_id,
            reasons=[
                f"UNKNOWN_END_EFFECTOR_FAMILY: '{family}' not in {sorted(SUPPORTED_END_EFFECTOR_FAMILIES)} (fail-closed)"
            ],
            computed_bounds={},
            recommended_force_n=0.0,
            safety_factor=0.0,
            recovery_hint=f"Configure end_effector.family as one of {sorted(SUPPORTED_END_EFFECTOR_FAMILIES)}.",
        )

    # 2. Fail-closed IEEE-754 NaN/Inf/bool validation on EVERY numeric field
    non_finite = _validate_all_numeric_inputs(ee, intent)
    if non_finite:
        return _build_verdict(
            family=family,
            part_id=intent.part_id,
            reasons=non_finite,
            computed_bounds={},
            recommended_force_n=0.0,
            safety_factor=0.0,
            recovery_hint="All numeric grasp intent and end-effector parameters must be finite IEEE-754 numbers.",
        )

    # 3. Fail-closed unknown material check
    lib = MATERIAL_LIBRARY if material_library is None else material_library
    mat = lib.get(intent.material)
    if mat is None:
        return _build_verdict(
            family=family,
            part_id=intent.part_id,
            reasons=[
                f"UNKNOWN_MATERIAL: '{intent.material}' not in verified MATERIAL_LIBRARY (fail-closed)"
            ],
            computed_bounds={},
            recommended_force_n=0.0,
            safety_factor=0.0,
            recovery_hint=f"Register '{intent.material}' in verified material library or use one of {sorted(lib)}.",
        )

    # 4. Fail-closed non-positive mass check
    if intent.mass_kg <= 0.0:
        return _build_verdict(
            family=family,
            part_id=intent.part_id,
            reasons=[f"INVALID_MASS: mass_kg={intent.mass_kg} must be > 0 (fail-closed)"],
            computed_bounds={},
            recommended_force_n=0.0,
            safety_factor=0.0,
            recovery_hint="Provide verified positive part mass_kg > 0.",
        )

    # 5. Dispatch to family-specific deterministic evaluator
    if family == "parallel_2f":
        return _eval_parallel_2f(ee, intent, mat)
    if family == "concentric_3f":
        return _eval_concentric_3f(ee, intent, mat)
    if family == "dexterous_5f":
        return _eval_dexterous_5f(ee, intent, mat)
    if family == "vacuum_suction":
        return _eval_vacuum_suction(ee, intent, mat)
    if family == "magnetic_atc":
        return _eval_magnetic_atc(ee, intent, mat)
    if family == "bimanual_coordinated":
        return _eval_bimanual_coordinated(ee, intent, mat)

    # Unreachable due to step 1, kept for defensive fail-closed posture
    return _build_verdict(
        family=family,
        part_id=intent.part_id,
        reasons=[f"UNKNOWN_END_EFFECTOR_FAMILY: '{family}' (fail-closed)"],
        computed_bounds={},
        recommended_force_n=0.0,
        safety_factor=0.0,
        recovery_hint="Use a supported end-effector family.",
    )


# ==============================================================================
# ISO 10218-2:2025 Annex M (absorbing ISO/TS 15066:2016 Table A.2)
# 29-Body-Region Quasi-Static & Transient Biomechanical Pre-Flight Reference Limits
# Strictly 0 PL/SIL software pre-flight check; physical PFL validation required.
# ==============================================================================


@dataclass(frozen=True)
class BiomechanicalRegionLimit:
    region_id: str
    body_area: str
    quasi_static_pressure_n_cm2: float
    quasi_static_force_n: float
    transient_pressure_n_cm2: float | None  # None when transient contact is not permitted
    transient_force_n: float | None


# Complete 29 body regions from ISO 10218-2:2025 Annex M / ISO/TS 15066 Table A.2.
# Skull, forehead, face, and front neck/larynx do not permit elevated transient contact limits.
ISO_10218_2_2025_ANNEX_M_LIMITS: dict[str, BiomechanicalRegionLimit] = {
    "skull_forehead": BiomechanicalRegionLimit("skull_forehead", "Skull and forehead", 130.0, 130.0, None, None),
    "face": BiomechanicalRegionLimit("face", "Face", 110.0, 65.0, None, None),
    "neck_muscles": BiomechanicalRegionLimit("neck_muscles", "Neck (sides and back)", 140.0, 150.0, 280.0, 300.0),
    "neck_larynx": BiomechanicalRegionLimit("neck_larynx", "Neck (front / larynx)", 140.0, 35.0, None, None),
    "back_shoulders": BiomechanicalRegionLimit("back_shoulders", "Back and shoulders", 210.0, 210.0, 420.0, 420.0),
    "chest": BiomechanicalRegionLimit("chest", "Chest", 120.0, 140.0, 240.0, 280.0),
    "abdomen": BiomechanicalRegionLimit("abdomen", "Abdomen", 140.0, 110.0, 280.0, 220.0),
    "pelvis": BiomechanicalRegionLimit("pelvis", "Pelvis", 210.0, 180.0, 420.0, 360.0),
    "upper_arm_elbow": BiomechanicalRegionLimit("upper_arm_elbow", "Upper arm and elbow joint", 190.0, 150.0, 380.0, 300.0),
    "lower_arm_wrist": BiomechanicalRegionLimit("lower_arm_wrist", "Lower arm and wrist joint", 180.0, 160.0, 360.0, 320.0),
    "hand_back_dominant": BiomechanicalRegionLimit("hand_back_dominant", "Back of dominant hand", 200.0, 140.0, 400.0, 280.0),
    "hand_back_non_dominant": BiomechanicalRegionLimit("hand_back_non_dominant", "Back of non-dominant hand", 190.0, 140.0, 380.0, 280.0),
    "hand_palm_dominant": BiomechanicalRegionLimit("hand_palm_dominant", "Palm of dominant hand", 260.0, 140.0, 520.0, 280.0),
    "hand_palm_non_dominant": BiomechanicalRegionLimit("hand_palm_non_dominant", "Palm of non-dominant hand", 260.0, 140.0, 520.0, 280.0),
    "index_finger_pad_dominant": BiomechanicalRegionLimit("index_finger_pad_dominant", "Index finger pad (dominant)", 300.0, 140.0, 600.0, 280.0),
    "index_finger_pad_non_dominant": BiomechanicalRegionLimit("index_finger_pad_non_dominant", "Index finger pad (non-dominant)", 270.0, 140.0, 540.0, 280.0),
    "index_finger_end_dominant": BiomechanicalRegionLimit("index_finger_end_dominant", "Index finger end joint (dominant)", 280.0, 140.0, 560.0, 280.0),
    "index_finger_end_non_dominant": BiomechanicalRegionLimit("index_finger_end_non_dominant", "Index finger end joint (non-dominant)", 220.0, 140.0, 440.0, 280.0),
    "thenar_eminence": BiomechanicalRegionLimit("thenar_eminence", "Thenar eminence (thumb base)", 200.0, 140.0, 400.0, 280.0),
    "hypothenar_eminence": BiomechanicalRegionLimit("hypothenar_eminence", "Hypothenar eminence (palm edge)", 200.0, 140.0, 400.0, 280.0),
    "thumb_pad": BiomechanicalRegionLimit("thumb_pad", "Thumb pad", 260.0, 140.0, 520.0, 280.0),
    "middle_finger_pad": BiomechanicalRegionLimit("middle_finger_pad", "Middle finger pad", 280.0, 140.0, 560.0, 280.0),
    "ring_finger_pad": BiomechanicalRegionLimit("ring_finger_pad", "Ring finger pad", 260.0, 140.0, 520.0, 280.0),
    "little_finger_pad": BiomechanicalRegionLimit("little_finger_pad", "Little finger pad", 220.0, 140.0, 440.0, 280.0),
    "thigh_knee": BiomechanicalRegionLimit("thigh_knee", "Thigh and knee", 250.0, 220.0, 500.0, 440.0),
    "lower_leg": BiomechanicalRegionLimit("lower_leg", "Lower leg (shin/calf)", 220.0, 130.0, 440.0, 260.0),
    "ankle_joint": BiomechanicalRegionLimit("ankle_joint", "Ankle joint", 200.0, 130.0, 400.0, 260.0),
    "foot_dorsum": BiomechanicalRegionLimit("foot_dorsum", "Top of foot", 180.0, 130.0, 360.0, 260.0),
    "lumbar_spine": BiomechanicalRegionLimit("lumbar_spine", "Lumbar spine / lower back", 210.0, 210.0, 420.0, 420.0),
}


@dataclass(frozen=True)
class CollaborativeContactVerdict:
    allowed: bool
    body_region: str
    contact_mode: str
    force_n: float
    max_force_n: float | None
    pressure_n_cm2: float | None
    max_pressure_n_cm2: float | None
    reasons: list[str]
    software_pl_sil_credit: int = 0
    standard: str = "ISO 10218-2:2025 Annex M (pre-flight software reference only)"
    note: str = (
        "Deterministic software pre-flight check claiming 0 PL/SIL credit. Physical power and force "
        "limiting (PFL) validation with calibrated biofidelic measuring equipment remains mandatory."
    )
    engine: str = "python:annex_m"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_collaborative_contact_limits(
    body_region: str,
    *,
    force_n: float,
    pressure_n_cm2: float | None = None,
    contact_mode: str = "quasi_static",
    force_python: bool = False,
) -> CollaborativeContactVerdict:
    """Evaluate force/pressure against ISO 10218-2:2025 Annex M 29-body-region reference limits (fail-closed)."""
    mode = str(contact_mode).strip().lower()
    if mode not in ("quasi_static", "transient"):
        return CollaborativeContactVerdict(
            allowed=False,
            body_region=body_region,
            contact_mode=mode,
            force_n=float(force_n) if _is_finite_number(force_n) else 0.0,
            max_force_n=None,
            pressure_n_cm2=pressure_n_cm2 if _is_finite_number(pressure_n_cm2) else None,
            max_pressure_n_cm2=None,
            reasons=[f"INVALID_CONTACT_MODE: '{contact_mode}' must be 'quasi_static' or 'transient' (fail-closed)"],
        )

    # Optional native Rust hot-path (`graft_core.check_annex_m_contact`) with clean pure-Python fallback.
    if not force_python and _RUST_CHECK_ANNEX_M is not None:
        rust_force = float(force_n) if isinstance(force_n, (int, float)) and not isinstance(force_n, bool) else float("nan")
        if pressure_n_cm2 is None:
            rust_pressure: float | None = None
        elif isinstance(pressure_n_cm2, (int, float)) and not isinstance(pressure_n_cm2, bool):
            rust_pressure = float(pressure_n_cm2)
        else:
            rust_pressure = float("nan")
        rv = _RUST_CHECK_ANNEX_M(str(body_region), rust_force, rust_pressure, mode == "transient")
        safe_force = float(force_n) if _is_finite_number(force_n) and float(force_n) >= 0.0 else 0.0
        safe_pressure = (
            float(pressure_n_cm2)
            if (pressure_n_cm2 is not None and _is_finite_number(pressure_n_cm2) and float(pressure_n_cm2) >= 0.0)
            else None
        )
        return CollaborativeContactVerdict(
            allowed=bool(rv["allowed"]),
            body_region=str(rv["body_region"]),
            contact_mode=mode,
            force_n=safe_force,
            max_force_n=float(rv["max_force_n"]) if rv.get("max_force_n") is not None else None,
            pressure_n_cm2=safe_pressure,
            max_pressure_n_cm2=float(rv["max_pressure_n_cm2"]) if rv.get("max_pressure_n_cm2") is not None else None,
            reasons=[str(r) for r in (rv.get("reasons") or [])],
            software_pl_sil_credit=0,
            engine=f"rust:graft_core:{graft_core_version() or 'unknown'}",
        )

    if not _is_finite_number(force_n) or float(force_n) < 0.0:
        return CollaborativeContactVerdict(
            allowed=False,
            body_region=body_region,
            contact_mode=mode,
            force_n=0.0,
            max_force_n=None,
            pressure_n_cm2=None,
            max_pressure_n_cm2=None,
            reasons=[f"INVALID_FORCE: force_n={force_n!r} must be a finite number >= 0 (fail-closed)"],
        )
    if pressure_n_cm2 is not None and (not _is_finite_number(pressure_n_cm2) or float(pressure_n_cm2) < 0.0):
        return CollaborativeContactVerdict(
            allowed=False,
            body_region=body_region,
            contact_mode=mode,
            force_n=float(force_n),
            max_force_n=None,
            pressure_n_cm2=None,
            max_pressure_n_cm2=None,
            reasons=[f"INVALID_PRESSURE: pressure_n_cm2={pressure_n_cm2!r} must be finite >= 0 (fail-closed)"],
        )

    spec = ISO_10218_2_2025_ANNEX_M_LIMITS.get(str(body_region).strip().lower())
    if spec is None:
        return CollaborativeContactVerdict(
            allowed=False,
            body_region=body_region,
            contact_mode=mode,
            force_n=float(force_n),
            max_force_n=None,
            pressure_n_cm2=float(pressure_n_cm2) if pressure_n_cm2 is not None else None,
            max_pressure_n_cm2=None,
            reasons=[f"UNKNOWN_BODY_REGION: '{body_region}' is not in the 29 ISO 10218-2:2025 Annex M regions (fail-closed)"],
        )

    max_f = spec.quasi_static_force_n if mode == "quasi_static" else spec.transient_force_n
    max_p = spec.quasi_static_pressure_n_cm2 if mode == "quasi_static" else spec.transient_pressure_n_cm2
    reasons: list[str] = []

    if mode == "transient" and (max_f is None or max_p is None):
        reasons.append(
            f"TRANSIENT_CONTACT_PROHIBITED: ISO 10218-2:2025 Annex M does not permit elevated transient contact for '{spec.region_id}' ({spec.body_area})"
        )
    else:
        if max_f is not None and float(force_n) > max_f:
            reasons.append(
                f"FORCE_LIMIT_EXCEEDED: {float(force_n):.2f} N > {max_f:.2f} N ({mode} limit for {spec.region_id})"
            )
        if pressure_n_cm2 is not None and max_p is not None and float(pressure_n_cm2) > max_p:
            reasons.append(
                f"PRESSURE_LIMIT_EXCEEDED: {float(pressure_n_cm2):.2f} N/cm2 > {max_p:.2f} N/cm2 ({mode} limit for {spec.region_id})"
            )

    return CollaborativeContactVerdict(
        allowed=len(reasons) == 0,
        body_region=spec.region_id,
        contact_mode=mode,
        force_n=float(force_n),
        max_force_n=max_f,
        pressure_n_cm2=float(pressure_n_cm2) if pressure_n_cm2 is not None else None,
        max_pressure_n_cm2=max_p,
        reasons=reasons,
    )


__all__ = [
    "ALLOWED_BIMANUAL_PRIMITIVES",
    "ALLOWED_DEXTEROUS_PRIMITIVES",
    "BiomechanicalRegionLimit",
    "CollaborativeContactVerdict",
    "DEFAULT_VACUUM_LEAK_LIMITS_KPA_S",
    "EndEffectorConfig",
    "FingerLimit",
    "GRAVITY_MPS2",
    "GraspIntent",
    "GraspVerdict",
    "ISO_10218_2_2025_ANNEX_M_LIMITS",
    "KnownPartSpec",
    "MATERIAL_LIBRARY",
    "MIN_FINGERS_FOR_PRIMITIVE",
    "MaterialSpec",
    "MechanicsVerdict",
    "PartSpec",
    "ROBOT_CAPACITIES",
    "RobotCapacitySpec",
    "SUPPORTED_END_EFFECTOR_FAMILIES",
    "SURFACE_POROSITY_DERATING",
    "check_collaborative_contact_limits",
    "evaluate_grasp_intent",
    "evaluate_mechanics",
    "parse_end_effector_config",
    "parse_end_effectors_block",
]
