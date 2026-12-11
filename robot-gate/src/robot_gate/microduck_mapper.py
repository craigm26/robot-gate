"""Autonomous Segmented Building Mapper & Dual Sim/Real Recording Kit for the Pollen Robotics Microduck.

Architecture & Safety Guarantees:
  - 2D metric occupancy grid (`UNKNOWN=0`, `FREE=1`, `OBSTACLE=2`, `KEEPOUT=3`) updated via
    deterministic Bresenham raycasting with semantic tags (`doorway`, `workbench`, `stairs_hazard`,
    `human`, `crate`), strict sensor-freshness TTL, and fail-closed `NaN`/`Inf` rejection.
  - Doorway-aware room & zone segmentation (`zone_01`, `zone_02`, ...) with per-zone coverage %
    and semantic label summaries.
  - Segmented frontier exploration prioritizing `information_gain / distance` inside the robot's
    active zone first, hard-gating EVERY candidate swept path through Rust `graft-core`
    `check_swept_path_fast` (rejecting any path crossing stairwell/drop-off/no-go keep-outs).
  - Bipedal safety interlocks (`check_biped_health`) enforcing fail-closed HOLD on battery
    sag (below the `microduck_facts` battery floor), excessive IMU roll/pitch tilt (`> 22.0 deg`),
    stale camera feed (`> 1.5 s`), or human proximity.
  - Unified RFC 8785 JCS SHA-256 hash-chained `DualDemoRecorder` + `EnvironmentFactorManifest`
    tagged explicitly as `mode: "simulation"` OR `mode: "physical_hardware"` with structured
    `known_factors` vs `unknown_factors`.
  - Software gates and receipts are NEVER a safety-rated ISO 13850 emergency stop.
"""

from __future__ import annotations

import datetime
import json
import math
from collections import Counter, deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import SAFETY_BOUNDARY_STATEMENT, microduck_facts
from .audit import GENESIS_HASH
from .bounded_bridge import (
    check_swept_path_fast,
    graft_core_version,
    rust_kernel_active,
    sha256_canonical,
)
from .manifest import Box3D

# Occupancy cell states
UNKNOWN: int = 0
FREE: int = 1
OBSTACLE: int = 2
KEEPOUT: int = 3

VALID_PROVENANCE_MODES: tuple[str, str] = ("simulation", "physical_hardware")
KNOWN_SEMANTIC_TAGS: tuple[str, ...] = (
    "doorway",
    "workbench",
    "stairs_hazard",
    "human",
    "crate",
)

# Default Microduck safety thresholds. Battery floor and servo family come from microduck_facts.
DEFAULT_MIN_BATTERY_V: float = microduck_facts.MIN_BATTERY_V  # fail-closed sag floor (see microduck_facts)
DEFAULT_MAX_TILT_DEG: float = 22.0  # Roll/pitch fall-risk fail-closed ceiling
DEFAULT_MAX_CAMERA_AGE_S: float = 1.5  # Camera freshness TTL
DEFAULT_MIN_HUMAN_DISTANCE_M: float = 0.65  # Conservative bipedal human-proximity HOLD radius
DEFAULT_MAX_SERVO_TEMP_C: float = 65.0  # thermal fail-closed ceiling for the microduck_facts servo family
DEFAULT_SERVO_FAMILY: str = microduck_facts.SERVO
DEFAULT_OPERATING_Z_M: float = 0.20  # Nominal torso/CoM Z height above floor


def _is_finite_number(value: Any) -> bool:
    """Return True iff `value` is a real finite int/float (never bool, NaN, or Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _utc_iso_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_bounds_3d(
    bounds: Any,
    *,
    default_z: tuple[float, float] = (0.0, 0.55),
) -> tuple[tuple[float, float, float], tuple[float, float, float]]:
    """Normalize 2D or 3D workspace bounds into `((min_x, min_y, min_z), (max_x, max_y, max_z))`.

    Accepted forms:
      - `Box3D`
      - `(min_seq, max_seq)` where each is 2D or 3D
      - `(min_x, min_y, max_x, max_y)` 4-tuple
      - `{"x": [lo, hi], "y": [lo, hi], "z": [lo, hi]}` (z optional)
      - `{"min": [...], "max": [...]}`
    """
    if isinstance(bounds, Box3D):
        lo = bounds.bmin
        hi = bounds.bmax
    elif isinstance(bounds, Mapping):
        if "min" in bounds and "max" in bounds:
            lo_raw = bounds["min"]
            hi_raw = bounds["max"]
            if len(lo_raw) == 2 and len(hi_raw) == 2:
                lo = (lo_raw[0], lo_raw[1], default_z[0])
                hi = (hi_raw[0], hi_raw[1], default_z[1])
            elif len(lo_raw) == 3 and len(hi_raw) == 3:
                lo = (lo_raw[0], lo_raw[1], lo_raw[2])
                hi = (hi_raw[0], hi_raw[1], hi_raw[2])
            else:
                raise ValueError(f"Bounds min/max must be 2D or 3D, got {bounds!r}")
        elif "x" in bounds and "y" in bounds:
            zx = bounds.get("z", default_z)
            lo = (bounds["x"][0], bounds["y"][0], zx[0])
            hi = (bounds["x"][1], bounds["y"][1], zx[1])
        else:
            raise ValueError(f"Unsupported bounds mapping: {bounds!r}")
    elif isinstance(bounds, Sequence) and not isinstance(bounds, (str, bytes)):
        if len(bounds) == 2 and isinstance(bounds[0], Sequence) and isinstance(bounds[1], Sequence):
            lo_raw, hi_raw = bounds[0], bounds[1]
            if len(lo_raw) == 2 and len(hi_raw) == 2:
                lo = (lo_raw[0], lo_raw[1], default_z[0])
                hi = (hi_raw[0], hi_raw[1], default_z[1])
            elif len(lo_raw) == 3 and len(hi_raw) == 3:
                lo = (lo_raw[0], lo_raw[1], lo_raw[2])
                hi = (hi_raw[0], hi_raw[1], hi_raw[2])
            else:
                raise ValueError(f"Bounds sequence pair must be 2D or 3D, got {bounds!r}")
        elif len(bounds) == 4 and all(not isinstance(v, Sequence) for v in bounds):
            lo = (bounds[0], bounds[1], default_z[0])
            hi = (bounds[2], bounds[3], default_z[1])
        else:
            raise ValueError(f"Unsupported bounds sequence: {bounds!r}")
    else:
        raise ValueError(f"Unsupported bounds type: {type(bounds).__name__}")

    if not all(_is_finite_number(v) for v in (*lo, *hi)):
        raise ValueError(f"NON_FINITE_BOUNDS: bounds contain NaN/Inf/invalid values: {bounds!r}")

    lo_f = (float(lo[0]), float(lo[1]), float(lo[2]))
    hi_f = (float(hi[0]), float(hi[1]), float(hi[2]))
    if lo_f[0] >= hi_f[0] or lo_f[1] >= hi_f[1] or lo_f[2] >= hi_f[2]:
        raise ValueError(f"INVALID_BOUNDS: min must be strictly less than max: {lo_f} vs {hi_f}")
    return lo_f, hi_f


def _normalize_keepouts_3d(
    keepout_zones: Sequence[Any],
    *,
    default_z: tuple[float, float] = (-0.50, 1.50),
) -> list[tuple[str, tuple[float, float, float], tuple[float, float, float]]]:
    """Normalize keep-out zone declarations into `[(name, lo_xyz, hi_xyz), ...]`."""
    normalized: list[tuple[str, tuple[float, float, float], tuple[float, float, float]]] = []
    for idx, zone in enumerate(keepout_zones):
        if isinstance(zone, Box3D):
            lo, hi = _normalize_bounds_3d(zone, default_z=default_z)
            normalized.append((zone.name, lo, hi))
        elif isinstance(zone, Mapping):
            name = str(zone.get("name") or zone.get("id") or f"keepout_{idx + 1}")
            lo, hi = _normalize_bounds_3d(zone, default_z=default_z)
            normalized.append((name, lo, hi))
        elif isinstance(zone, Sequence) and not isinstance(zone, (str, bytes)) and len(zone) == 3:
            name = str(zone[0])
            lo, hi = _normalize_bounds_3d((zone[1], zone[2]), default_z=default_z)
            normalized.append((name, lo, hi))
        else:
            raise ValueError(f"Unsupported keepout zone entry at index {idx}: {zone!r}")
    return normalized


# --------------------------------------------------------------------------- Bipedal Safety Interlocks
@dataclass(frozen=True)
class BipedHealthTelemetry:
    """Real-time MicroDuck bipedal health snapshot for fail-closed gating."""

    battery_v: float
    imu_roll_deg: float
    imu_pitch_deg: float
    camera_age_s: float
    human_distance_m: float | None = None
    servo_max_temp_c: float | None = None
    estop_ok: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "battery_v": self.battery_v,
            "imu_roll_deg": self.imu_roll_deg,
            "imu_pitch_deg": self.imu_pitch_deg,
            "camera_age_s": self.camera_age_s,
            "human_distance_m": self.human_distance_m,
            "servo_max_temp_c": self.servo_max_temp_c,
            "estop_ok": self.estop_ok,
        }


@dataclass(frozen=True)
class BipedHealthVerdict:
    """Deterministic fail-closed bipedal safety interlock verdict."""

    ok: bool
    decision: str  # "ALLOW" or "HOLD"
    fault_codes: tuple[str, ...]
    reasons: tuple[str, ...]
    telemetry: dict[str, Any]
    thresholds: dict[str, float]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "decision": self.decision,
            "fault_codes": list(self.fault_codes),
            "reasons": list(self.reasons),
            "telemetry": dict(self.telemetry),
            "thresholds": dict(self.thresholds),
        }


def check_biped_health(
    telemetry: BipedHealthTelemetry | None = None,
    *,
    battery_v: float | None = None,
    imu_roll_deg: float | None = None,
    imu_pitch_deg: float | None = None,
    camera_age_s: float | None = None,
    human_distance_m: float | None = None,
    servo_max_temp_c: float | None = None,
    estop_ok: bool = True,
    min_battery_v: float = DEFAULT_MIN_BATTERY_V,
    max_tilt_deg: float = DEFAULT_MAX_TILT_DEG,
    max_camera_age_s: float = DEFAULT_MAX_CAMERA_AGE_S,
    min_human_distance_m: float = DEFAULT_MIN_HUMAN_DISTANCE_M,
    max_servo_temp_c: float = DEFAULT_MAX_SERVO_TEMP_C,
) -> BipedHealthVerdict:
    """Fail-closed bipedal safety interlock evaluation for Pollen Robotics MicroDuck.

    Enforces HOLD on:
      - Any non-finite (`NaN`/`Inf`/bool) sensor reading
      - Hardware E-stop engaged (`estop_ok=False`)
      - battery sag (`battery_v < min_battery_v`, default `microduck_facts.MIN_BATTERY_V`)
      - Excessive IMU roll/pitch tilt (`|roll|` or `|pitch| > max_tilt_deg`, default `22.0 deg`)
      - Stale camera feed (`camera_age_s > max_camera_age_s` or `< 0`, default `1.5 s`)
      - Human proximity (`human_distance_m < min_human_distance_m`, default `0.65 m`)
      - Servo thermal overload (`servo_max_temp_c >= max_servo_temp_c`, default `65.0 C`)
    """
    if telemetry is not None:
        battery_v = telemetry.battery_v if battery_v is None else battery_v
        imu_roll_deg = telemetry.imu_roll_deg if imu_roll_deg is None else imu_roll_deg
        imu_pitch_deg = telemetry.imu_pitch_deg if imu_pitch_deg is None else imu_pitch_deg
        camera_age_s = telemetry.camera_age_s if camera_age_s is None else camera_age_s
        human_distance_m = telemetry.human_distance_m if human_distance_m is None else human_distance_m
        servo_max_temp_c = telemetry.servo_max_temp_c if servo_max_temp_c is None else servo_max_temp_c
        estop_ok = telemetry.estop_ok and estop_ok

    faults: list[str] = []
    reasons: list[str] = []

    thresholds = {
        "min_battery_v": float(min_battery_v),
        "max_tilt_deg": float(max_tilt_deg),
        "max_camera_age_s": float(max_camera_age_s),
        "min_human_distance_m": float(min_human_distance_m),
        "max_servo_temp_c": float(max_servo_temp_c),
    }

    raw_tel = {
        "battery_v": battery_v,
        "imu_roll_deg": imu_roll_deg,
        "imu_pitch_deg": imu_pitch_deg,
        "camera_age_s": camera_age_s,
        "human_distance_m": human_distance_m,
        "servo_max_temp_c": servo_max_temp_c,
        "estop_ok": bool(estop_ok),
    }

    if not isinstance(estop_ok, bool) or not estop_ok:
        faults.append("HARDWARE_ESTOP_ENGAGED")
        reasons.append("Hardware E-stop / cutoff state is not clear (estop_ok=False)")

    # Validate required finite numeric readings fail-closed
    for fname, val in (
        ("battery_v", battery_v),
        ("imu_roll_deg", imu_roll_deg),
        ("imu_pitch_deg", imu_pitch_deg),
        ("camera_age_s", camera_age_s),
    ):
        if not _is_finite_number(val):
            faults.append("NON_FINITE_TELEMETRY")
            reasons.append(f"Required telemetry '{fname}' is missing or non-finite ({val!r})")

    if human_distance_m is not None and not _is_finite_number(human_distance_m):
        faults.append("NON_FINITE_TELEMETRY")
        reasons.append(f"human_distance_m is non-finite ({human_distance_m!r})")

    if servo_max_temp_c is not None and not _is_finite_number(servo_max_temp_c):
        faults.append("NON_FINITE_TELEMETRY")
        reasons.append(f"servo_max_temp_c is non-finite ({servo_max_temp_c!r})")

    if _is_finite_number(battery_v) and float(battery_v) < min_battery_v:
        faults.append("LOW_BATTERY_SAG")
        reasons.append(
            f"2S LiPo voltage {float(battery_v):.2f}V below fail-closed floor {min_battery_v:.2f}V"
        )

    if _is_finite_number(imu_roll_deg) and abs(float(imu_roll_deg)) > max_tilt_deg:
        faults.append("EXCESSIVE_IMU_TILT")
        reasons.append(
            f"IMU roll {float(imu_roll_deg):+.1f} deg exceeds fall-risk limit +/-{max_tilt_deg:.1f} deg"
        )

    if _is_finite_number(imu_pitch_deg) and abs(float(imu_pitch_deg)) > max_tilt_deg:
        if "EXCESSIVE_IMU_TILT" not in faults:
            faults.append("EXCESSIVE_IMU_TILT")
        reasons.append(
            f"IMU pitch {float(imu_pitch_deg):+.1f} deg exceeds fall-risk limit +/-{max_tilt_deg:.1f} deg"
        )

    if _is_finite_number(camera_age_s):
        age = float(camera_age_s)
        if age < 0.0 or age > max_camera_age_s:
            faults.append("STALE_CAMERA_FEED")
            reasons.append(
                f"Camera observation age {age:.2f}s violates freshness TTL [0.0, {max_camera_age_s:.2f}]s"
            )

    if _is_finite_number(human_distance_m) and float(human_distance_m) < min_human_distance_m:
        faults.append("HUMAN_PROXIMITY_HOLD")
        reasons.append(
            f"Human detected at {float(human_distance_m):.2f}m (< {min_human_distance_m:.2f}m safety radius)"
        )

    if _is_finite_number(servo_max_temp_c) and float(servo_max_temp_c) >= max_servo_temp_c:
        faults.append("SERVO_OVERTEMP_HOLD")
        reasons.append(
            f"Servo temperature {float(servo_max_temp_c):.1f}C >= ceiling {max_servo_temp_c:.1f}C"
        )

    ok = len(faults) == 0
    return BipedHealthVerdict(
        ok=ok,
        decision="ALLOW" if ok else "HOLD",
        fault_codes=tuple(faults),
        reasons=tuple(reasons),
        telemetry=raw_tel,
        thresholds=thresholds,
    )


# --------------------------------------------------------------------------- Segmented Building Mapper
@dataclass(frozen=True)
class SemanticObservation:
    tag: str
    x_m: float
    y_m: float
    cell: tuple[int, int]
    timestamp_s: float
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "x_m": round(self.x_m, 4),
            "y_m": round(self.y_m, 4),
            "cell": [self.cell[0], self.cell[1]],
            "timestamp_s": round(self.timestamp_s, 4),
            "confidence": round(self.confidence, 4),
        }


@dataclass(frozen=True)
class ObservationIngestResult:
    accepted: bool
    decision: str  # "ALLOW" or "HOLD"
    reason: str
    timestamp_s: float | None
    rays_cast: int = 0
    free_cells_updated: int = 0
    obstacle_cells_updated: int = 0
    semantic_tags_attached: int = 0
    nearest_human_distance_m: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "decision": self.decision,
            "reason": self.reason,
            "timestamp_s": self.timestamp_s,
            "rays_cast": self.rays_cast,
            "free_cells_updated": self.free_cells_updated,
            "obstacle_cells_updated": self.obstacle_cells_updated,
            "semantic_tags_attached": self.semantic_tags_attached,
            "nearest_human_distance_m": self.nearest_human_distance_m,
        }


@dataclass(frozen=True)
class ZoneSegment:
    zone_id: str
    free_cells: int
    frontier_cells: int
    area_m2: float
    coverage_pct: float
    centroid_xy: tuple[float, float]
    bounds_xy: tuple[float, float, float, float]
    semantic_labels: dict[str, int]
    doorway_links: tuple[str, ...]
    complete: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "zone_id": self.zone_id,
            "free_cells": self.free_cells,
            "frontier_cells": self.frontier_cells,
            "area_m2": round(self.area_m2, 4),
            "coverage_pct": round(self.coverage_pct, 2),
            "centroid_xy": [round(self.centroid_xy[0], 4), round(self.centroid_xy[1], 4)],
            "bounds_xy": [round(v, 4) for v in self.bounds_xy],
            "semantic_labels": dict(self.semantic_labels),
            "doorway_links": list(self.doorway_links),
            "complete": self.complete,
        }


@dataclass(frozen=True)
class ZoneSegmentationResult:
    zones: tuple[ZoneSegment, ...]
    cell_to_zone: dict[tuple[int, int], str]
    doorway_cells: frozenset[tuple[int, int]]
    global_coverage_pct: float
    total_free_cells: int
    total_obstacle_cells: int
    total_keepout_cells: int
    total_frontier_cells: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "zone_count": len(self.zones),
            "global_coverage_pct": round(self.global_coverage_pct, 2),
            "total_free_cells": self.total_free_cells,
            "total_obstacle_cells": self.total_obstacle_cells,
            "total_keepout_cells": self.total_keepout_cells,
            "total_frontier_cells": self.total_frontier_cells,
            "doorway_cell_count": len(self.doorway_cells),
            "zones": [z.to_dict() for z in self.zones],
        }


@dataclass(frozen=True)
class FrontierCandidate:
    cluster_id: str
    zone_id: str
    in_active_zone: bool
    target_xy: tuple[float, float]
    information_gain: int
    distance_m: float
    score: float
    swept_path_xy: tuple[tuple[float, float], ...]
    gate_allowed: bool
    gate_min_margin_m: float
    gate_violator: str | None
    gate_samples_checked: int
    gate_kernel: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "zone_id": self.zone_id,
            "in_active_zone": self.in_active_zone,
            "target_xy": [round(self.target_xy[0], 4), round(self.target_xy[1], 4)],
            "information_gain": self.information_gain,
            "distance_m": round(self.distance_m, 4),
            "score": round(self.score, 4),
            "swept_path_xy": [[round(p[0], 4), round(p[1], 4)] for p in self.swept_path_xy],
            "gate_allowed": self.gate_allowed,
            "gate_min_margin_m": round(self.gate_min_margin_m, 4),
            "gate_violator": self.gate_violator,
            "gate_samples_checked": self.gate_samples_checked,
            "gate_kernel": self.gate_kernel,
        }


@dataclass(frozen=True)
class FrontierPlanResult:
    decision: str  # "ALLOW", "DENY", "HOLD", "COMPLETE"
    reason: str
    active_zone_id: str | None
    selected_frontier: FrontierCandidate | None
    rejected_candidates: tuple[FrontierCandidate, ...]
    all_candidates_considered: int
    health_verdict: BipedHealthVerdict | None
    kernel: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "active_zone_id": self.active_zone_id,
            "selected_frontier": self.selected_frontier.to_dict() if self.selected_frontier else None,
            "rejected_candidates": [c.to_dict() for c in self.rejected_candidates],
            "all_candidates_considered": self.all_candidates_considered,
            "health_verdict": self.health_verdict.to_dict() if self.health_verdict else None,
            "kernel": self.kernel,
        }


def _bresenham_line(c0: int, r0: int, c1: int, r1: int) -> list[tuple[int, int]]:
    """Deterministic integer Bresenham line from (c0, r0) to (c1, r1) inclusive."""
    points: list[tuple[int, int]] = []
    dc = abs(c1 - c0)
    dr = abs(r1 - r0)
    sc = 1 if c0 < c1 else -1
    sr = 1 if r0 < r1 else -1
    err = dc - dr
    c, r = c0, r0
    while True:
        points.append((c, r))
        if c == c1 and r == r1:
            break
        e2 = 2 * err
        if e2 > -dr:
            err -= dr
            c += sc
        if e2 < dc:
            err += dc
            r += sr
    return points


class SegmentedBuildingMapper:
    """2D metric occupancy mapper with doorway-aware room segmentation & Rust swept-path gating."""

    def __init__(
        self,
        *,
        width_m: float = 8.0,
        height_m: float = 6.0,
        resolution_m: float = 0.10,
        origin_xy: tuple[float, float] = (0.0, 0.0),
        max_range_m: float = 3.5,
        sensor_ttl_s: float = DEFAULT_MAX_CAMERA_AGE_S,
        operating_z_m: float = DEFAULT_OPERATING_Z_M,
        min_zone_cells: int = 4,
    ) -> None:
        if not all(_is_finite_number(v) for v in (width_m, height_m, resolution_m, max_range_m, sensor_ttl_s, operating_z_m)):
            raise ValueError("All mapper geometric and timing parameters must be finite numbers")
        if not (len(origin_xy) == 2 and all(_is_finite_number(v) for v in origin_xy)):
            raise ValueError("origin_xy must be a finite (x, y) tuple")
        if width_m <= 0 or height_m <= 0 or resolution_m <= 0 or max_range_m <= 0 or sensor_ttl_s <= 0:
            raise ValueError("width_m, height_m, resolution_m, max_range_m, and sensor_ttl_s must be positive")

        self.width_m = float(width_m)
        self.height_m = float(height_m)
        self.resolution_m = float(resolution_m)
        self.origin_xy = (float(origin_xy[0]), float(origin_xy[1]))
        self.max_range_m = float(max_range_m)
        self.sensor_ttl_s = float(sensor_ttl_s)
        self.operating_z_m = float(operating_z_m)
        self.min_zone_cells = max(1, int(min_zone_cells))

        self.cols = max(1, int(math.ceil(self.width_m / self.resolution_m)))
        self.rows = max(1, int(math.ceil(self.height_m / self.resolution_m)))
        self._grid = bytearray(self.cols * self.rows)  # initialized to UNKNOWN (0)

        self._semantic_observations: list[SemanticObservation] = []
        self._cell_tags: dict[tuple[int, int], set[str]] = {}
        self._keepout_zones: list[tuple[str, tuple[float, float, float], tuple[float, float, float]]] = []
        self._last_observation_ts_s: float | None = None
        self._last_pose_xytheta: tuple[float, float, float] | None = None
        self._nearest_human_distance_m: float | None = None
        self._observation_count: int = 0

    # ------------------------------------------------------------------ Coordinate helpers
    def world_to_cell(self, x_m: float, y_m: float) -> tuple[int, int]:
        col = int(math.floor((x_m - self.origin_xy[0]) / self.resolution_m))
        row = int(math.floor((y_m - self.origin_xy[1]) / self.resolution_m))
        return col, row

    def cell_to_world(self, col: int, row: int) -> tuple[float, float]:
        x_m = self.origin_xy[0] + (col + 0.5) * self.resolution_m
        y_m = self.origin_xy[1] + (row + 0.5) * self.resolution_m
        return x_m, y_m

    def in_bounds(self, col: int, row: int) -> bool:
        return 0 <= col < self.cols and 0 <= row < self.rows

    def get_cell(self, col: int, row: int) -> int:
        if not self.in_bounds(col, row):
            return OBSTACLE
        return self._grid[row * self.cols + col]

    def set_cell(self, col: int, row: int, state: int, *, force_keepout_override: bool = False) -> bool:
        """Set grid cell state; `KEEPOUT` cells are sticky unless `force_keepout_override=True`."""
        if not self.in_bounds(col, row):
            return False
        idx = row * self.cols + col
        if self._grid[idx] == KEEPOUT and state != KEEPOUT and not force_keepout_override:
            return False
        self._grid[idx] = int(state)
        return True

    def mark_keepout_zone(
        self,
        name: str,
        min_xy_or_xyz: Sequence[float],
        max_xy_or_xyz: Sequence[float],
    ) -> int:
        """Register a named keep-out box and paint overlapping grid cells as `KEEPOUT=3`."""
        lo, hi = _normalize_bounds_3d((min_xy_or_xyz, max_xy_or_xyz), default_z=(-0.50, 1.50))
        self._keepout_zones.append((str(name), lo, hi))
        c0, r0 = self.world_to_cell(lo[0], lo[1])
        c1, r1 = self.world_to_cell(hi[0] - 1e-9, hi[1] - 1e-9)
        marked = 0
        for r in range(max(0, r0), min(self.rows - 1, r1) + 1):
            for c in range(max(0, c0), min(self.cols - 1, c1) + 1):
                if self.set_cell(c, r, KEEPOUT, force_keepout_override=True):
                    marked += 1
        return marked

    @property
    def last_observation_ts_s(self) -> float | None:
        return self._last_observation_ts_s

    @property
    def semantic_observations(self) -> tuple[SemanticObservation, ...]:
        return tuple(self._semantic_observations)

    def grid_counts(self) -> dict[str, int]:
        unknown = free = obstacle = keepout = 0
        for val in self._grid:
            if val == UNKNOWN:
                unknown += 1
            elif val == FREE:
                free += 1
            elif val == OBSTACLE:
                obstacle += 1
            elif val == KEEPOUT:
                keepout += 1
        return {
            "unknown": unknown,
            "free": free,
            "obstacle": obstacle,
            "keepout": keepout,
            "total": len(self._grid),
        }

    # ------------------------------------------------------------------ Camera observation ingestion
    def ingest_camera_observation(
        self,
        pose_xytheta: Sequence[float],
        depth_rays_or_detections: Sequence[Any],
        timestamp_s: float,
        semantic_tags: Any = None,
        *,
        now_s: float | None = None,
    ) -> ObservationIngestResult:
        """Ingest one camera depth-ray / detection frame into the 2D occupancy grid.

        Fail-closed guarantees:
          - Rejects any `NaN`, `Inf`, boolean, or malformed value in pose, timestamp, rays, or tags.
          - Enforces strict sensor-freshness TTL when `now_s` is provided (`now_s - timestamp_s > sensor_ttl_s`)
            and rejects non-monotonic timestamps older than `last_observation_ts_s - sensor_ttl_s`.
          - Never overwrites `KEEPOUT` cells with `FREE`.
        """
        # 1. Fail-closed validation of pose and timestamps
        if (
            not isinstance(pose_xytheta, Sequence)
            or isinstance(pose_xytheta, (str, bytes))
            or len(pose_xytheta) != 3
            or not all(_is_finite_number(v) for v in pose_xytheta)
        ):
            return ObservationIngestResult(
                accepted=False,
                decision="HOLD",
                reason=f"NON_FINITE_POSE: invalid pose_xytheta={pose_xytheta!r}",
                timestamp_s=None,
            )

        if not _is_finite_number(timestamp_s) or float(timestamp_s) < 0.0:
            return ObservationIngestResult(
                accepted=False,
                decision="HOLD",
                reason=f"NON_FINITE_TIMESTAMP: invalid timestamp_s={timestamp_s!r}",
                timestamp_s=None,
            )

        ts = float(timestamp_s)
        if now_s is not None:
            if not _is_finite_number(now_s):
                return ObservationIngestResult(
                    accepted=False,
                    decision="HOLD",
                    reason=f"NON_FINITE_CLOCK: invalid now_s={now_s!r}",
                    timestamp_s=ts,
                )
            age_s = float(now_s) - ts
            if age_s < -0.05 or age_s > self.sensor_ttl_s:
                return ObservationIngestResult(
                    accepted=False,
                    decision="HOLD",
                    reason=(
                        f"STALE_CAMERA_OBSERVATION: age {age_s:.3f}s exceeds freshness TTL "
                        f"{self.sensor_ttl_s:.3f}s"
                    ),
                    timestamp_s=ts,
                )

        if self._last_observation_ts_s is not None and (self._last_observation_ts_s - ts) > self.sensor_ttl_s:
            return ObservationIngestResult(
                accepted=False,
                decision="HOLD",
                reason=(
                    f"STALE_CAMERA_OBSERVATION: timestamp {ts:.3f}s lags latest "
                    f"{self._last_observation_ts_s:.3f}s by > {self.sensor_ttl_s:.3f}s"
                ),
                timestamp_s=ts,
            )

        pose_x, pose_y, pose_theta = float(pose_xytheta[0]), float(pose_xytheta[1]), float(pose_xytheta[2])

        # 2. Pre-validate ALL rays, detections, and semantic tags BEFORE mutating grid (atomic fail-closed)
        parsed_rays: list[tuple[float, float, bool, str | None]] = []
        parsed_tags: list[tuple[str, float, float, float]] = []

        if depth_rays_or_detections is None:
            return ObservationIngestResult(
                accepted=False,
                decision="HOLD",
                reason="INVALID_OBSERVATION: depth_rays_or_detections is None",
                timestamp_s=ts,
            )

        for idx, item in enumerate(depth_rays_or_detections):
            if isinstance(item, Mapping):
                if "angle_rad" in item and "range_m" in item:
                    ang = item["angle_rad"]
                    rng = item["range_m"]
                    if not (_is_finite_number(ang) and _is_finite_number(rng)) or float(rng) <= 0.0:
                        return ObservationIngestResult(
                            accepted=False,
                            decision="HOLD",
                            reason=f"NON_FINITE_RAY: ray[{idx}]={item!r}",
                            timestamp_s=ts,
                        )
                    rng_f = float(rng)
                    hit = bool(item.get("hit", rng_f < self.max_range_m))
                    tag = str(item["tag"]) if item.get("tag") else None
                    parsed_rays.append((float(ang), rng_f, hit, tag))
                    if tag is not None:
                        conf = item.get("confidence", 1.0)
                        if not _is_finite_number(conf):
                            return ObservationIngestResult(
                                accepted=False,
                                decision="HOLD",
                                reason=f"NON_FINITE_TAG_CONFIDENCE: ray[{idx}]={item!r}",
                                timestamp_s=ts,
                            )
                        hx = pose_x + min(rng_f, self.max_range_m) * math.cos(pose_theta + float(ang))
                        hy = pose_y + min(rng_f, self.max_range_m) * math.sin(pose_theta + float(ang))
                        parsed_tags.append((tag, hx, hy, float(conf)))
                elif ("label" in item or "tag" in item) and ("x" in item and "y" in item):
                    tag = str(item.get("tag") or item.get("label"))
                    tx, ty = item["x"], item["y"]
                    conf = item.get("confidence", 1.0)
                    if not (_is_finite_number(tx) and _is_finite_number(ty) and _is_finite_number(conf)):
                        return ObservationIngestResult(
                            accepted=False,
                            decision="HOLD",
                            reason=f"NON_FINITE_DETECTION: item[{idx}]={item!r}",
                            timestamp_s=ts,
                        )
                    parsed_tags.append((tag, float(tx), float(ty), float(conf)))
                    # Also optionally cast ray toward obstacle detections (not doorways)
                    if item.get("is_obstacle", tag in ("workbench", "crate", "human")):
                        dx = float(tx) - pose_x
                        dy = float(ty) - pose_y
                        dist = math.hypot(dx, dy)
                        if dist > 1e-4:
                            rel_ang = math.atan2(dy, dx) - pose_theta
                            parsed_rays.append((rel_ang, dist, True, None))
                else:
                    return ObservationIngestResult(
                        accepted=False,
                        decision="HOLD",
                        reason=f"MALFORMED_OBSERVATION_ITEM: item[{idx}]={item!r}",
                        timestamp_s=ts,
                    )
            elif isinstance(item, Sequence) and not isinstance(item, (str, bytes)) and len(item) in (2, 3):
                ang, rng = item[0], item[1]
                if not (_is_finite_number(ang) and _is_finite_number(rng)) or float(rng) <= 0.0:
                    return ObservationIngestResult(
                        accepted=False,
                        decision="HOLD",
                        reason=f"NON_FINITE_RAY: ray[{idx}]={item!r}",
                        timestamp_s=ts,
                    )
                rng_f = float(rng)
                hit = bool(item[2]) if len(item) == 3 else (rng_f < self.max_range_m)
                parsed_rays.append((float(ang), rng_f, hit, None))
            else:
                return ObservationIngestResult(
                    accepted=False,
                    decision="HOLD",
                    reason=f"MALFORMED_RAY_ENTRY: ray[{idx}]={item!r}",
                    timestamp_s=ts,
                )

        # Parse explicit `semantic_tags` parameter
        if semantic_tags is not None:
            if isinstance(semantic_tags, Mapping):
                for tag_name, coords in semantic_tags.items():
                    if (
                        not isinstance(coords, Sequence)
                        or len(coords) != 2
                        or not all(_is_finite_number(v) for v in coords)
                    ):
                        return ObservationIngestResult(
                            accepted=False,
                            decision="HOLD",
                            reason=f"NON_FINITE_SEMANTIC_TAG: {tag_name!r}={coords!r}",
                            timestamp_s=ts,
                        )
                    parsed_tags.append((str(tag_name), float(coords[0]), float(coords[1]), 1.0))
            elif isinstance(semantic_tags, Sequence) and not isinstance(semantic_tags, (str, bytes)):
                for tidx, entry in enumerate(semantic_tags):
                    if isinstance(entry, str):
                        # Attach string tag 0.4m ahead of camera pose
                        fx = pose_x + 0.40 * math.cos(pose_theta)
                        fy = pose_y + 0.40 * math.sin(pose_theta)
                        parsed_tags.append((entry, fx, fy, 1.0))
                    elif isinstance(entry, Mapping):
                        tag = str(entry.get("tag") or entry.get("label") or "")
                        if not tag:
                            return ObservationIngestResult(
                                accepted=False,
                                decision="HOLD",
                                reason=f"MALFORMED_SEMANTIC_TAG: entry[{tidx}] missing tag/label",
                                timestamp_s=ts,
                            )
                        conf = entry.get("confidence", 1.0)
                        if "x" in entry and "y" in entry:
                            tx, ty = entry["x"], entry["y"]
                        elif "angle_rad" in entry and "range_m" in entry:
                            ang, rng = entry["angle_rad"], entry["range_m"]
                            if not (_is_finite_number(ang) and _is_finite_number(rng)) or float(rng) < 0.0:
                                return ObservationIngestResult(
                                    accepted=False,
                                    decision="HOLD",
                                    reason=f"NON_FINITE_SEMANTIC_TAG: entry[{tidx}]={entry!r}",
                                    timestamp_s=ts,
                                )
                            tx = pose_x + float(rng) * math.cos(pose_theta + float(ang))
                            ty = pose_y + float(rng) * math.sin(pose_theta + float(ang))
                        else:
                            return ObservationIngestResult(
                                accepted=False,
                                decision="HOLD",
                                reason=f"MALFORMED_SEMANTIC_TAG: entry[{tidx}] missing x/y or angle_rad/range_m",
                                timestamp_s=ts,
                            )
                        if not (_is_finite_number(tx) and _is_finite_number(ty) and _is_finite_number(conf)):
                            return ObservationIngestResult(
                                accepted=False,
                                decision="HOLD",
                                reason=f"NON_FINITE_SEMANTIC_TAG: entry[{tidx}]={entry!r}",
                                timestamp_s=ts,
                            )
                        parsed_tags.append((tag, float(tx), float(ty), float(conf)))
                    elif isinstance(entry, Sequence) and not isinstance(entry, (str, bytes)) and len(entry) >= 3:
                        tag, tx, ty = str(entry[0]), entry[1], entry[2]
                        conf = entry[3] if len(entry) >= 4 else 1.0
                        if not (_is_finite_number(tx) and _is_finite_number(ty) and _is_finite_number(conf)):
                            return ObservationIngestResult(
                                accepted=False,
                                decision="HOLD",
                                reason=f"NON_FINITE_SEMANTIC_TAG: entry[{tidx}]={entry!r}",
                                timestamp_s=ts,
                            )
                        parsed_tags.append((tag, float(tx), float(ty), float(conf)))
                    else:
                        return ObservationIngestResult(
                            accepted=False,
                            decision="HOLD",
                            reason=f"MALFORMED_SEMANTIC_TAG: entry[{tidx}]={entry!r}",
                            timestamp_s=ts,
                        )
            else:
                return ObservationIngestResult(
                    accepted=False,
                    decision="HOLD",
                    reason=f"MALFORMED_SEMANTIC_TAGS: {semantic_tags!r}",
                    timestamp_s=ts,
                )

        # 3. Commit validated raycasts to the 2D occupancy grid
        start_c, start_r = self.world_to_cell(pose_x, pose_y)
        free_updated = 0
        obs_updated = 0

        if self.in_bounds(start_c, start_r) and self.get_cell(start_c, start_r) != KEEPOUT:
            if self.get_cell(start_c, start_r) != FREE:
                self.set_cell(start_c, start_r, FREE)
                free_updated += 1

        for rel_ang, rng_m, hit, _ in parsed_rays:
            clamped_r = min(rng_m, self.max_range_m)
            end_x = pose_x + clamped_r * math.cos(pose_theta + rel_ang)
            end_y = pose_y + clamped_r * math.sin(pose_theta + rel_ang)
            end_c, end_r = self.world_to_cell(end_x, end_y)
            line = _bresenham_line(start_c, start_r, end_c, end_r)
            free_segment = line[:-1] if hit else line
            for c, r in free_segment:
                if not self.in_bounds(c, r):
                    break
                cur = self.get_cell(c, r)
                if cur == KEEPOUT:
                    break  # Never clear across keep-out drop-off
                if cur != FREE:
                    self.set_cell(c, r, FREE)
                    free_updated += 1
            if hit and self.in_bounds(end_c, end_r):
                cur = self.get_cell(end_c, end_r)
                if cur != KEEPOUT and cur != OBSTACLE:
                    self.set_cell(end_c, end_r, OBSTACLE)
                    obs_updated += 1

        # 4. Attach semantic observations & track human proximity
        nearest_human: float | None = None
        tags_attached = 0
        for tag, tx, ty, conf in parsed_tags:
            tc, tr = self.world_to_cell(tx, ty)
            obs = SemanticObservation(
                tag=tag,
                x_m=tx,
                y_m=ty,
                cell=(tc, tr),
                timestamp_s=ts,
                confidence=conf,
            )
            self._semantic_observations.append(obs)
            if self.in_bounds(tc, tr):
                self._cell_tags.setdefault((tc, tr), set()).add(tag)
            tags_attached += 1
            if tag == "human":
                dist = math.hypot(tx - pose_x, ty - pose_y)
                if nearest_human is None or dist < nearest_human:
                    nearest_human = dist

        self._last_observation_ts_s = ts
        self._last_pose_xytheta = (pose_x, pose_y, pose_theta)
        self._nearest_human_distance_m = nearest_human
        self._observation_count += 1

        return ObservationIngestResult(
            accepted=True,
            decision="ALLOW",
            reason="ok",
            timestamp_s=ts,
            rays_cast=len(parsed_rays),
            free_cells_updated=free_updated,
            obstacle_cells_updated=obs_updated,
            semantic_tags_attached=tags_attached,
            nearest_human_distance_m=nearest_human,
        )

    # ------------------------------------------------------------------ Frontier & Zone Segmentation
    def _is_frontier_cell(self, col: int, row: int) -> bool:
        if self.get_cell(col, row) != FREE:
            return False
        for dc, dr in ((1, 0), (-1, 0), (0, 1), (0, -1)):
            nc, nr = col + dc, row + dr
            if self.in_bounds(nc, nr) and self.get_cell(nc, nr) == UNKNOWN:
                return True
        return False

    def _collect_doorway_barrier_cells(self) -> set[tuple[int, int]]:
        """Identify doorway partition cells that cleanly split adjacent rooms at doorways.

        For each cell tagged `doorway`, expand along the wall-normal cross-section (up to 4 cells
        in each direction until hitting an `OBSTACLE` or `KEEPOUT`) so the entire doorway opening
        acts as a thin partition line between Room A and Room B.
        """
        seeds = {
            cell for cell, tags in self._cell_tags.items() if "doorway" in tags and self.in_bounds(*cell)
        }
        barrier: set[tuple[int, int]] = set(seeds)

        for sc, sr in seeds:
            # Measure unobstructed span horizontally vs vertically through the doorway seed;
            # the doorway throat runs along the SHORTER axis between flanking wall obstacles.
            horiz: list[tuple[int, int]] = [(sc, sr)]
            for step in (-1, 1):
                for k in range(1, 5):
                    nc = sc + step * k
                    if not self.in_bounds(nc, sr) or self.get_cell(nc, sr) in (OBSTACLE, KEEPOUT):
                        break
                    horiz.append((nc, sr))

            vert: list[tuple[int, int]] = [(sc, sr)]
            for step in (-1, 1):
                for k in range(1, 5):
                    nr = sr + step * k
                    if not self.in_bounds(sc, nr) or self.get_cell(sc, nr) in (OBSTACLE, KEEPOUT):
                        break
                    vert.append((sc, nr))

            throat = horiz if len(horiz) <= len(vert) else vert
            barrier.update(throat)

        return barrier

    def segment_zones(self) -> ZoneSegmentationResult:
        """Connected-component + doorway-aware room & zone segmentation (`zone_01`, `zone_02`, ...)."""
        doorway_barrier = self._collect_doorway_barrier_cells()
        visited: set[tuple[int, int]] = set()
        raw_components: list[list[tuple[int, int]]] = []

        for r in range(self.rows):
            for c in range(self.cols):
                if (c, r) in visited or (c, r) in doorway_barrier:
                    continue
                if self.get_cell(c, r) != FREE:
                    continue
                comp: list[tuple[int, int]] = []
                q: deque[tuple[int, int]] = deque([(c, r)])
                visited.add((c, r))
                while q:
                    cc, cr = q.popleft()
                    comp.append((cc, cr))
                    for dc, dr in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                        nc, nr = cc + dc, cr + dr
                        if (
                            self.in_bounds(nc, nr)
                            and (nc, nr) not in visited
                            and (nc, nr) not in doorway_barrier
                            and self.get_cell(nc, nr) == FREE
                        ):
                            visited.add((nc, nr))
                            q.append((nc, nr))
                raw_components.append(comp)

        # Keep substantial components; merge tiny noise pockets into nearest larger component
        major = [c for c in raw_components if len(c) >= self.min_zone_cells]
        minor = [c for c in raw_components if len(c) < self.min_zone_cells]
        if not major and minor:
            major = minor
            minor = []

        # Deterministic ordering by centroid (x, y)
        def _comp_key(cells: list[tuple[int, int]]) -> tuple[float, float, int]:
            xs = [self.cell_to_world(c, r)[0] for c, r in cells]
            ys = [self.cell_to_world(c, r)[1] for c, r in cells]
            return (round(sum(xs) / len(xs), 3), round(sum(ys) / len(ys), 3), -len(cells))

        major.sort(key=_comp_key)

        cell_to_zone: dict[tuple[int, int], str] = {}
        zone_cells: dict[str, list[tuple[int, int]]] = {}
        for idx, comp in enumerate(major, start=1):
            zid = f"zone_{idx:02d}"
            zone_cells[zid] = list(comp)
            for cell in comp:
                cell_to_zone[cell] = zid

        # Assign minor fragments to nearest major zone centroid
        if minor and zone_cells:
            zone_centroids = {
                zid: (
                    sum(self.cell_to_world(c, r)[0] for c, r in cells) / len(cells),
                    sum(self.cell_to_world(c, r)[1] for c, r in cells) / len(cells),
                )
                for zid, cells in zone_cells.items()
            }
            for frag in minor:
                fx = sum(self.cell_to_world(c, r)[0] for c, r in frag) / len(frag)
                fy = sum(self.cell_to_world(c, r)[1] for c, r in frag) / len(frag)
                nearest_zid = min(
                    zone_centroids,
                    key=lambda zid: math.hypot(zone_centroids[zid][0] - fx, zone_centroids[zid][1] - fy),
                )
                for cell in frag:
                    cell_to_zone[cell] = nearest_zid
                    zone_cells[nearest_zid].append(cell)

        # Determine doorway connectivity between zones
        doorway_links_map: dict[str, set[str]] = {zid: set() for zid in zone_cells}
        for dc_cell in doorway_barrier:
            adj_zones: set[str] = set()
            for dx in range(-2, 3):
                for dy in range(-2, 3):
                    nz = cell_to_zone.get((dc_cell[0] + dx, dc_cell[1] + dy))
                    if nz is not None:
                        adj_zones.add(nz)
            for z1 in adj_zones:
                for z2 in adj_zones:
                    if z1 != z2:
                        doorway_links_map[z1].add(z2)

        # Build ZoneSegment summaries
        zones: list[ZoneSegment] = []
        total_frontiers = 0
        cell_area_m2 = self.resolution_m * self.resolution_m

        for zid in sorted(zone_cells):
            cells = zone_cells[zid]
            cell_set = set(cells)
            xs = [self.cell_to_world(c, r)[0] for c, r in cells]
            ys = [self.cell_to_world(c, r)[1] for c, r in cells]
            cx = sum(xs) / len(xs)
            cy = sum(ys) / len(ys)
            min_x, max_x = min(xs), max(xs)
            min_y, max_y = min(ys), max(ys)

            frontiers = sum(1 for c, r in cells if self._is_frontier_cell(c, r))
            total_frontiers += frontiers

            # Per-zone coverage estimate: free cells / (free + bounding-box unknown cells)
            min_c = min(c for c, _ in cells)
            max_c = max(c for c, _ in cells)
            min_r = min(r for _, r in cells)
            max_r = max(r for _, r in cells)
            bbox_unknown = 0
            for rr in range(max(0, min_r - 1), min(self.rows - 1, max_r + 1) + 1):
                for cc in range(max(0, min_c - 1), min(self.cols - 1, max_c + 1) + 1):
                    if self.get_cell(cc, rr) == UNKNOWN:
                        # Count unknown cells adjacent to or enclosed within zone bbox
                        bbox_unknown += 1
            if frontiers == 0:
                cov_pct = 100.0
            else:
                denom = max(1, len(cells) + max(frontiers, bbox_unknown))
                cov_pct = min(99.5, (len(cells) / denom) * 100.0)

            # Semantic label counts inside or directly bordering this zone (within 2 cells)
            label_counts: Counter[str] = Counter()
            for obs in self._semantic_observations:
                oc, orow = obs.cell
                if (oc, orow) in cell_set:
                    label_counts[obs.tag] += 1
                    continue
                # Also credit obstacle/doorway tags immediately adjacent (1-2 cells) to the zone
                matched = False
                for ddx in range(-2, 3):
                    for ddy in range(-2, 3):
                        if (oc + ddx, orow + ddy) in cell_set:
                            label_counts[obs.tag] += 1
                            matched = True
                            break
                    if matched:
                        break

            zones.append(
                ZoneSegment(
                    zone_id=zid,
                    free_cells=len(cells),
                    frontier_cells=frontiers,
                    area_m2=len(cells) * cell_area_m2,
                    coverage_pct=cov_pct,
                    centroid_xy=(cx, cy),
                    bounds_xy=(min_x, min_y, max_x, max_y),
                    semantic_labels=dict(sorted(label_counts.items())),
                    doorway_links=tuple(sorted(doorway_links_map[zid])),
                    complete=(frontiers == 0),
                )
            )

        counts = self.grid_counts()
        explorable = max(1, counts["total"] - counts["keepout"])
        global_cov = ((counts["free"] + counts["obstacle"]) / explorable) * 100.0

        return ZoneSegmentationResult(
            zones=tuple(zones),
            cell_to_zone=cell_to_zone,
            doorway_cells=frozenset(doorway_barrier),
            global_coverage_pct=min(100.0, global_cov),
            total_free_cells=counts["free"],
            total_obstacle_cells=counts["obstacle"],
            total_keepout_cells=counts["keepout"],
            total_frontier_cells=total_frontiers,
        )

    # ------------------------------------------------------------------ Swept-path Rust gating & Frontier planning
    def gate_swept_path_2d(
        self,
        waypoints_xy: Sequence[Sequence[float]],
        workspace_bounds: Any,
        keepout_zones: Sequence[Any] = (),
        *,
        z_m: float | None = None,
        samples_per_segment: int = 12,
    ) -> tuple[bool, float, str | None, int, str]:
        """Hard-gate a 2D waypoint path through Rust `graft-core` `check_swept_path_fast`."""
        ws_min, ws_max = _normalize_bounds_3d(workspace_bounds)
        exclusions = _normalize_keepouts_3d(keepout_zones)
        # Merge registered keepout zones without duplicating identical names
        seen_names = {name for name, _, _ in exclusions}
        for name, lo, hi in self._keepout_zones:
            if name not in seen_names:
                exclusions.append((name, lo, hi))
                seen_names.add(name)

        z_val = self.operating_z_m if z_m is None else float(z_m)
        if not _is_finite_number(z_val):
            return False, -1.0, "NON_FINITE_Z", 0, "python:fail_closed"

        wp_3d: list[list[float]] = []
        for pt in waypoints_xy:
            if len(pt) < 2 or not (_is_finite_number(pt[0]) and _is_finite_number(pt[1])):
                return False, -1.0, "NON_FINITE_WAYPOINT", 0, "python:fail_closed"
            pz = float(pt[2]) if len(pt) >= 3 and _is_finite_number(pt[2]) else z_val
            wp_3d.append([float(pt[0]), float(pt[1]), pz])

        if not wp_3d:
            return False, -1.0, "EMPTY_WAYPOINTS", 0, "python:fail_closed"

        return check_swept_path_fast(
            wp_3d,
            ws_min,
            ws_max,
            exclusions,
            samples_per_segment=samples_per_segment,
        )

    def check_biped_health(
        self,
        telemetry: BipedHealthTelemetry | None = None,
        *,
        battery_v: float | None = None,
        imu_roll_deg: float | None = None,
        imu_pitch_deg: float | None = None,
        camera_age_s: float | None = None,
        human_distance_m: float | None = None,
        servo_max_temp_c: float | None = None,
        estop_ok: bool = True,
        min_battery_v: float = DEFAULT_MIN_BATTERY_V,
        max_tilt_deg: float = DEFAULT_MAX_TILT_DEG,
        max_camera_age_s: float | None = None,
        min_human_distance_m: float = DEFAULT_MIN_HUMAN_DISTANCE_M,
        max_servo_temp_c: float = DEFAULT_MAX_SERVO_TEMP_C,
    ) -> BipedHealthVerdict:
        """Evaluate MicroDuck bipedal safety interlocks using mapper defaults & observed human proximity."""
        eff_human = (
            human_distance_m
            if human_distance_m is not None
            else (
                telemetry.human_distance_m
                if (telemetry is not None and telemetry.human_distance_m is not None)
                else self._nearest_human_distance_m
            )
        )
        return check_biped_health(
            telemetry,
            battery_v=battery_v,
            imu_roll_deg=imu_roll_deg,
            imu_pitch_deg=imu_pitch_deg,
            camera_age_s=camera_age_s,
            human_distance_m=eff_human,
            servo_max_temp_c=servo_max_temp_c,
            estop_ok=estop_ok,
            min_battery_v=min_battery_v,
            max_tilt_deg=max_tilt_deg,
            max_camera_age_s=self.sensor_ttl_s if max_camera_age_s is None else max_camera_age_s,
            min_human_distance_m=min_human_distance_m,
            max_servo_temp_c=max_servo_temp_c,
        )

    def _cluster_frontiers(
        self,
        seg: ZoneSegmentationResult,
        ws_min: tuple[float, float, float],
        ws_max: tuple[float, float, float],
    ) -> list[tuple[str, list[tuple[int, int]]]]:
        """Cluster 8-connected frontier cells within each zone."""
        frontier_cells: set[tuple[int, int]] = set()
        for r in range(self.rows):
            for c in range(self.cols):
                if self._is_frontier_cell(c, r):
                    wx, wy = self.cell_to_world(c, r)
                    if ws_min[0] <= wx <= ws_max[0] and ws_min[1] <= wy <= ws_max[1]:
                        frontier_cells.add((c, r))

        visited: set[tuple[int, int]] = set()
        clusters: list[tuple[str, list[tuple[int, int]]]] = []
        for cell in sorted(frontier_cells):
            if cell in visited:
                continue
            zid = seg.cell_to_zone.get(cell, "zone_unassigned")
            cluster: list[tuple[int, int]] = []
            q: deque[tuple[int, int]] = deque([cell])
            visited.add(cell)
            while q:
                cc, cr = q.popleft()
                cluster.append((cc, cr))
                for dc in (-1, 0, 1):
                    for dr in (-1, 0, 1):
                        if dc == 0 and dr == 0:
                            continue
                        nc, nr = cc + dc, cr + dr
                        if (
                            (nc, nr) in frontier_cells
                            and (nc, nr) not in visited
                            and seg.cell_to_zone.get((nc, nr), "zone_unassigned") == zid
                        ):
                            visited.add((nc, nr))
                            q.append((nc, nr))
            clusters.append((zid, cluster))
        return clusters

    def plan_next_frontier(
        self,
        pose_xytheta: Sequence[float],
        workspace_bounds: Any,
        keepout_zones: Sequence[Any] = (),
        *,
        health: BipedHealthTelemetry | None = None,
        now_s: float | None = None,
        active_zone_id: str | None = None,
        samples_per_segment: int = 12,
    ) -> FrontierPlanResult:
        """Select the best segmented frontier and hard-gate its swept path through Rust `graft-core`.

        Ranking policy:
          1. Fail-closed validation of pose, workspace bounds, keep-out zones, sensor freshness,
             and optional `BipedHealthTelemetry`.
          2. Cluster `FRONTIER` cells (`FREE` adjacent to `UNKNOWN`) inside `workspace_bounds`.
          3. Prioritize clusters in the robot's `active_zone_id` first (segmented building search!),
             ranking by `information_gain / max(distance_m, 0.20)`.
          4. Hard-gate every candidate swept path through `check_swept_path_fast` (Rust `graft-core`).
             Any path crossing a stairwell/drop-off/no-go keep-out or workspace wall is strictly
             `DENY`ed and recorded in `rejected_candidates`.
        """
        kernel_label = f"rust:graft_core:{graft_core_version()}" if rust_kernel_active() else "python:bounded_embodiment"

        # 1. Fail-closed input validation
        if (
            not isinstance(pose_xytheta, Sequence)
            or isinstance(pose_xytheta, (str, bytes))
            or len(pose_xytheta) != 3
            or not all(_is_finite_number(v) for v in pose_xytheta)
        ):
            return FrontierPlanResult(
                decision="HOLD",
                reason=f"NON_FINITE_POSE: invalid pose_xytheta={pose_xytheta!r}",
                active_zone_id=None,
                selected_frontier=None,
                rejected_candidates=(),
                all_candidates_considered=0,
                health_verdict=None,
                kernel=kernel_label,
            )

        try:
            ws_min, ws_max = _normalize_bounds_3d(workspace_bounds)
            exclusions = _normalize_keepouts_3d(keepout_zones)
        except ValueError as exc:
            return FrontierPlanResult(
                decision="HOLD",
                reason=f"INVALID_BOUNDS_OR_KEEPOUTS: {exc}",
                active_zone_id=None,
                selected_frontier=None,
                rejected_candidates=(),
                all_candidates_considered=0,
                health_verdict=None,
                kernel=kernel_label,
            )

        # 2. Sensor freshness & bipedal health interlocks
        health_verdict: BipedHealthVerdict | None = None
        if health is not None:
            health_verdict = self.check_biped_health(health)
            if not health_verdict.ok:
                return FrontierPlanResult(
                    decision="HOLD",
                    reason=f"BIPED_HEALTH_HOLD: {'; '.join(health_verdict.reasons)}",
                    active_zone_id=None,
                    selected_frontier=None,
                    rejected_candidates=(),
                    all_candidates_considered=0,
                    health_verdict=health_verdict,
                    kernel=kernel_label,
                )

        if now_s is not None:
            if not _is_finite_number(now_s):
                return FrontierPlanResult(
                    decision="HOLD",
                    reason=f"NON_FINITE_CLOCK: now_s={now_s!r}",
                    active_zone_id=None,
                    selected_frontier=None,
                    rejected_candidates=(),
                    all_candidates_considered=0,
                    health_verdict=health_verdict,
                    kernel=kernel_label,
                )
            if self._last_observation_ts_s is None:
                return FrontierPlanResult(
                    decision="HOLD",
                    reason="STALE_CAMERA_FEED: no camera observation ingested yet",
                    active_zone_id=None,
                    selected_frontier=None,
                    rejected_candidates=(),
                    all_candidates_considered=0,
                    health_verdict=health_verdict,
                    kernel=kernel_label,
                )
            age_s = float(now_s) - self._last_observation_ts_s
            if age_s < -0.05 or age_s > self.sensor_ttl_s:
                return FrontierPlanResult(
                    decision="HOLD",
                    reason=f"STALE_CAMERA_FEED: last observation age {age_s:.2f}s > TTL {self.sensor_ttl_s:.2f}s",
                    active_zone_id=None,
                    selected_frontier=None,
                    rejected_candidates=(),
                    all_candidates_considered=0,
                    health_verdict=health_verdict,
                    kernel=kernel_label,
                )

        # 3. Segment zones & locate robot's active zone
        seg = self.segment_zones()
        pose_x, pose_y = float(pose_xytheta[0]), float(pose_xytheta[1])
        pose_cell = self.world_to_cell(pose_x, pose_y)

        resolved_active_zone = active_zone_id
        if resolved_active_zone is None:
            resolved_active_zone = seg.cell_to_zone.get(pose_cell)
        if resolved_active_zone is None and seg.zones:
            # Fallback to nearest zone centroid if robot is standing on a doorway cell
            resolved_active_zone = min(
                seg.zones,
                key=lambda z: math.hypot(z.centroid_xy[0] - pose_x, z.centroid_xy[1] - pose_y),
            ).zone_id

        # 4. Cluster frontiers and score them (active zone first, then info_gain / distance)
        raw_clusters = self._cluster_frontiers(seg, ws_min, ws_max)
        if not raw_clusters:
            return FrontierPlanResult(
                decision="COMPLETE",
                reason="No remaining frontier cells within workspace bounds",
                active_zone_id=resolved_active_zone,
                selected_frontier=None,
                rejected_candidates=(),
                all_candidates_considered=0,
                health_verdict=health_verdict,
                kernel=kernel_label,
            )

        ranked_raw: list[tuple[bool, float, str, tuple[float, float], int, float]] = []
        for c_idx, (zid, cells) in enumerate(raw_clusters, start=1):
            wx = sum(self.cell_to_world(c, r)[0] for c, r in cells) / len(cells)
            wy = sum(self.cell_to_world(c, r)[1] for c, r in cells) / len(cells)
            dist = math.hypot(wx - pose_x, wy - pose_y)
            info_gain = len(cells)
            score = info_gain / max(dist, 0.20)
            in_active = resolved_active_zone is not None and zid == resolved_active_zone
            ranked_raw.append((in_active, score, zid, (wx, wy), info_gain, dist))

        # Active zone first (True > False), then highest score, then deterministic tiebreak
        ranked_raw.sort(key=lambda item: (item[0], item[1], -item[5]), reverse=True)

        # 5. Hard-gate every candidate swept path through Rust `graft-core`
        rejected: list[FrontierCandidate] = []
        selected: FrontierCandidate | None = None

        for idx, (in_active, score, zid, target_xy, info_gain, dist) in enumerate(ranked_raw, start=1):
            swept_xy = ((pose_x, pose_y), target_xy)
            allowed, min_margin, violator, checked, used_kernel = self.gate_swept_path_2d(
                swept_xy,
                (ws_min, ws_max),
                exclusions,
                samples_per_segment=samples_per_segment,
            )
            cand = FrontierCandidate(
                cluster_id=f"frontier_{idx:02d}",
                zone_id=zid,
                in_active_zone=in_active,
                target_xy=target_xy,
                information_gain=info_gain,
                distance_m=dist,
                score=score,
                swept_path_xy=swept_xy,
                gate_allowed=allowed,
                gate_min_margin_m=min_margin,
                gate_violator=violator,
                gate_samples_checked=checked,
                gate_kernel=used_kernel,
            )
            if allowed and selected is None:
                selected = cand
            elif not allowed:
                rejected.append(cand)

        if selected is None:
            violators = sorted({c.gate_violator or "unknown" for c in rejected})
            return FrontierPlanResult(
                decision="DENY",
                reason=(
                    f"All {len(ranked_raw)} frontier candidate(s) denied by swept-path gate "
                    f"(violators={violators})"
                ),
                active_zone_id=resolved_active_zone,
                selected_frontier=None,
                rejected_candidates=tuple(rejected),
                all_candidates_considered=len(ranked_raw),
                health_verdict=health_verdict,
                kernel=kernel_label,
            )

        return FrontierPlanResult(
            decision="ALLOW",
            reason=(
                f"Selected {selected.cluster_id} in {selected.zone_id} "
                f"(active_zone={selected.in_active_zone}, gain={selected.information_gain}, "
                f"dist={selected.distance_m:.2f}m, h={selected.gate_min_margin_m:+.3f}m)"
            ),
            active_zone_id=resolved_active_zone,
            selected_frontier=selected,
            rejected_candidates=tuple(rejected),
            all_candidates_considered=len(ranked_raw),
            health_verdict=health_verdict,
            kernel=selected.gate_kernel,
        )

    def ingest_monocular_ground_mask(
        self,
        mask: Sequence[Sequence[int | bool]],
        pose_xytheta: Sequence[float],
        cam_intrinsics: Mapping[str, float] | CameraIntrinsics,
        cam_height_m: float,
        cam_pitch_rad: float,
        *,
        ground_confidence: float = 1.0,
        min_confidence: float = 0.55,
        stride: int = 1,
        timestamp_s: float | None = None,
        now_s: float | None = None,
    ) -> MonocularProjectionResult:
        """Project a monocular RGB ground-segmentation mask onto `z=0` and update this occupancy grid."""
        return project_monocular_ground_mask(
            mask,
            pose_xytheta,
            cam_intrinsics,
            cam_height_m,
            cam_pitch_rad,
            ground_confidence=ground_confidence,
            min_confidence=min_confidence,
            max_range_m=self.max_range_m,
            stride=stride,
            mapper=self,
            timestamp_s=timestamp_s,
            now_s=now_s,
        )

    def propose_conversational_goal(
        self,
        utterance_or_zone: str,
        current_pose: Sequence[float],
        workspace_bounds: Any,
        keepout_zones: Sequence[Any] = (),
        *,
        health: BipedHealthTelemetry | None = None,
        now_s: float | None = None,
        zone_aliases: Mapping[str, str] | None = None,
        samples_per_segment: int = 12,
    ) -> ConversationalGoalResult:
        """Translate a natural-language command or zone name into a Rust-gated waypoint or HOLD."""
        return propose_conversational_goal(
            utterance_or_zone,
            current_pose,
            mapper=self,
            workspace_bounds=workspace_bounds,
            keepout_zones=keepout_zones,
            health=health,
            now_s=now_s,
            zone_aliases=zone_aliases,
            samples_per_segment=samples_per_segment,
        )


# --------------------------------------------------------------------------- Monocular Ground-Plane Projection
@dataclass(frozen=True)
class CameraIntrinsics:
    """Calibrated pinhole camera intrinsics for single-camera ground-plane projection (zero LiDAR)."""

    fx: float
    fy: float
    cx: float
    cy: float
    width: int | None = None
    height: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "fx": self.fx,
            "fy": self.fy,
            "cx": self.cx,
            "cy": self.cy,
            "width": self.width,
            "height": self.height,
        }


@dataclass(frozen=True)
class MonocularProjectionResult:
    """Result of projecting a monocular ground-plane segmentation mask onto world `z=0`."""

    accepted: bool
    decision: str  # "ALLOW" or "HOLD"
    reason: str
    ground_confidence: float
    free_points_xy: tuple[tuple[float, float], ...] = ()
    obstacle_points_xy: tuple[tuple[float, float], ...] = ()
    free_cells_updated: int = 0
    obstacle_cells_updated: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "decision": self.decision,
            "reason": self.reason,
            "ground_confidence": round(self.ground_confidence, 4) if _is_finite_number(self.ground_confidence) else None,
            "free_point_count": len(self.free_points_xy),
            "obstacle_point_count": len(self.obstacle_points_xy),
            "free_cells_updated": self.free_cells_updated,
            "obstacle_cells_updated": self.obstacle_cells_updated,
        }


def project_monocular_ground_mask(
    mask: Sequence[Sequence[int | bool]],
    pose_xytheta: Sequence[float],
    cam_intrinsics: Mapping[str, float] | CameraIntrinsics,
    cam_height_m: float,
    cam_pitch_rad: float,
    *,
    ground_confidence: float = 1.0,
    min_confidence: float = 0.55,
    max_range_m: float = 3.5,
    min_range_m: float = 0.12,
    stride: int = 1,
    mapper: SegmentedBuildingMapper | None = None,
    timestamp_s: float | None = None,
    now_s: float | None = None,
) -> MonocularProjectionResult:
    """Calibrated pinhole ray-to-ground-plane (`z=0`) projector from a single monocular RGB camera.

    Zero LiDAR or depth sensor required:
      - Uses calibrated pinhole intrinsics (`fx`, `fy`, `cx`, `cy`), camera mount height `cam_height_m`,
        and downward pitch `cam_pitch_rad` (right-handed ROS convention around `+Y_left`: positive pitch
        tilts optical axis downward toward the floor; `0.0` is horizontal).
      - Segmented `GROUND` pixels (`mask[v][u] != 0`) intersecting `z=0` within `[min_range_m, max_range_m]`
        are projected as drivable `FREE` floor points.
      - Lower-boundary transitions from `GROUND` (`v`) to non-ground (`v - 1`) project as `OBSTACLE` points
        (where walls, crates, or workbenches meet the floor).
      - Fails closed (`HOLD`) on low `ground_confidence < min_confidence`, stale timestamps, malformed masks,
        or any `NaN`/`Inf`/invalid camera height, pitch, pose, or intrinsics.
    """
    # 1. Fail-closed confidence check
    if not _is_finite_number(ground_confidence) or not _is_finite_number(min_confidence):
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"NON_FINITE_CONFIDENCE: ground_confidence={ground_confidence!r}, min_confidence={min_confidence!r}",
            ground_confidence=0.0,
        )
    conf_f = float(ground_confidence)
    min_conf_f = float(min_confidence)
    if conf_f < 0.0 or conf_f > 1.0 or conf_f < min_conf_f:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"LOW_GROUND_CONFIDENCE: {conf_f:.3f} < min_confidence {min_conf_f:.3f}",
            ground_confidence=conf_f,
        )

    # 2. Fail-closed validation of pose, camera height, pitch, range, and intrinsics
    if (
        not isinstance(pose_xytheta, Sequence)
        or isinstance(pose_xytheta, (str, bytes))
        or len(pose_xytheta) != 3
        or not all(_is_finite_number(v) for v in pose_xytheta)
    ):
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"NON_FINITE_POSE: invalid pose_xytheta={pose_xytheta!r}",
            ground_confidence=conf_f,
        )

    if not _is_finite_number(cam_height_m) or float(cam_height_m) <= 0.0 or float(cam_height_m) > 3.0:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"INVALID_CAMERA_HEIGHT: cam_height_m={cam_height_m!r} must be finite in (0.0, 3.0]m",
            ground_confidence=conf_f,
        )

    if not _is_finite_number(cam_pitch_rad) or abs(float(cam_pitch_rad)) >= (math.pi / 2.0 - 0.02):
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"INVALID_CAMERA_PITCH: cam_pitch_rad={cam_pitch_rad!r} must be finite within (-pi/2, pi/2)",
            ground_confidence=conf_f,
        )

    if not (_is_finite_number(max_range_m) and _is_finite_number(min_range_m)) or float(max_range_m) <= float(min_range_m) or float(min_range_m) <= 0.0:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"INVALID_RANGE_BOUNDS: min={min_range_m!r}, max={max_range_m!r}",
            ground_confidence=conf_f,
        )

    if isinstance(cam_intrinsics, CameraIntrinsics):
        fx, fy, cx, cy = cam_intrinsics.fx, cam_intrinsics.fy, cam_intrinsics.cx, cam_intrinsics.cy
    elif isinstance(cam_intrinsics, Mapping):
        if not all(k in cam_intrinsics for k in ("fx", "fy", "cx", "cy")):
            return MonocularProjectionResult(
                accepted=False,
                decision="HOLD",
                reason="INVALID_CAMERA_INTRINSICS: missing required keys fx/fy/cx/cy",
                ground_confidence=conf_f,
            )
        fx = cam_intrinsics["fx"]
        fy = cam_intrinsics["fy"]
        cx = cam_intrinsics["cx"]
        cy = cam_intrinsics["cy"]
    else:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"INVALID_CAMERA_INTRINSICS: unsupported type {type(cam_intrinsics).__name__}",
            ground_confidence=conf_f,
        )

    if not all(_is_finite_number(v) for v in (fx, fy, cx, cy)) or float(fx) <= 0.0 or float(fy) <= 0.0:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason=f"NON_FINITE_CAMERA_INTRINSICS: fx={fx!r}, fy={fy!r}, cx={cx!r}, cy={cy!r}",
            ground_confidence=conf_f,
        )

    # Validate mask dimensions
    if not isinstance(mask, Sequence) or isinstance(mask, (str, bytes)) or len(mask) == 0:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason="INVALID_GROUND_MASK: mask must be a non-empty 2D sequence",
            ground_confidence=conf_f,
        )
    height = len(mask)
    first_row = mask[0]
    if not isinstance(first_row, Sequence) or isinstance(first_row, (str, bytes)) or len(first_row) == 0:
        return MonocularProjectionResult(
            accepted=False,
            decision="HOLD",
            reason="INVALID_GROUND_MASK: mask rows must be non-empty sequences",
            ground_confidence=conf_f,
        )
    width = len(first_row)
    for r_idx, row in enumerate(mask):
        if not isinstance(row, Sequence) or len(row) != width:
            return MonocularProjectionResult(
                accepted=False,
                decision="HOLD",
                reason=f"INVALID_GROUND_MASK: ragged row {r_idx} (expected width {width})",
                ground_confidence=conf_f,
            )

    # Freshness TTL check when timestamp + now_s are supplied
    if timestamp_s is not None and now_s is not None:
        if not (_is_finite_number(timestamp_s) and _is_finite_number(now_s)):
            return MonocularProjectionResult(
                accepted=False,
                decision="HOLD",
                reason="NON_FINITE_TIMESTAMP: timestamp_s or now_s is non-finite",
                ground_confidence=conf_f,
            )
        ttl = mapper.sensor_ttl_s if mapper is not None else DEFAULT_MAX_CAMERA_AGE_S
        age_s = float(now_s) - float(timestamp_s)
        if age_s < -0.05 or age_s > ttl:
            return MonocularProjectionResult(
                accepted=False,
                decision="HOLD",
                reason=f"STALE_CAMERA_OBSERVATION: monocular frame age {age_s:.2f}s > TTL {ttl:.2f}s",
                ground_confidence=conf_f,
            )

    # 3. Ray-to-ground-plane (z=0) pinhole projection
    fx_f, fy_f, cx_f, cy_f = float(fx), float(fy), float(cx), float(cy)
    h_cam = float(cam_height_m)
    pitch = float(cam_pitch_rad)
    cos_p = math.cos(pitch)
    sin_p = math.sin(pitch)

    px, py, theta = float(pose_xytheta[0]), float(pose_xytheta[1]), float(pose_xytheta[2])
    cos_t = math.cos(theta)
    sin_t = math.sin(theta)
    step = max(1, int(stride))
    min_r = float(min_range_m)
    max_r = float(max_range_m)

    def _project_pixel(u_val: float, v_val: float) -> tuple[float, float] | None:
        x_opt = (u_val - cx_f) / fx_f
        y_opt = (v_val - cy_f) / fy_f
        # Robot-aligned camera frame before pitch: X forward (+1), Y left (-x_opt), Z up (-y_opt)
        d0_x = 1.0
        d0_y = -x_opt
        d0_z = -y_opt
        # Rotate around +Y_left by cam_pitch_rad (positive pitch tilts nose downward)
        dx_r = d0_x * cos_p + d0_z * sin_p
        dy_r = d0_y
        dz_r = -d0_x * sin_p + d0_z * cos_p
        if dz_r >= -1e-6 or dx_r <= 1e-6:
            return None
        t = h_cam / (-dz_r)
        gx = t * dx_r
        gy = t * dy_r
        rng = math.hypot(gx, gy)
        if rng < min_r or rng > max_r:
            return None
        wx = px + gx * cos_t - gy * sin_t
        wy = py + gx * sin_t + gy * cos_t
        return (wx, wy)

    free_pts: list[tuple[float, float]] = []
    obstacle_pts: list[tuple[float, float]] = []

    for u in range(0, width, step):
        prev_was_ground = False
        for v in range(height - 1, -1, -step):
            val = mask[v][u]
            if isinstance(val, (int, float)) and not isinstance(val, bool) and not math.isfinite(float(val)):
                return MonocularProjectionResult(
                    accepted=False,
                    decision="HOLD",
                    reason=f"NON_FINITE_MASK_PIXEL: NaN/Inf at (u={u}, v={v})",
                    ground_confidence=conf_f,
                )
            is_ground = bool(val)
            if is_ground:
                pt = _project_pixel(float(u), float(v))
                if pt is not None:
                    free_pts.append(pt)
                prev_was_ground = True
            else:
                if prev_was_ground:
                    # Lower boundary where non-ground obstacle meets segmented floor
                    pt = _project_pixel(float(u), float(v) + 0.5)
                    if pt is not None:
                        obstacle_pts.append(pt)
                prev_was_ground = False

    free_updated = 0
    obs_updated = 0
    if mapper is not None:
        start_c, start_r = mapper.world_to_cell(px, py)
        if mapper.in_bounds(start_c, start_r) and mapper.get_cell(start_c, start_r) not in (FREE, KEEPOUT):
            mapper.set_cell(start_c, start_r, FREE)
            free_updated += 1
        for wx, wy in free_pts:
            c, r = mapper.world_to_cell(wx, wy)
            if mapper.in_bounds(c, r) and mapper.get_cell(c, r) not in (FREE, KEEPOUT):
                if mapper.set_cell(c, r, FREE):
                    free_updated += 1
        for wx, wy in obstacle_pts:
            c, r = mapper.world_to_cell(wx, wy)
            if mapper.in_bounds(c, r) and mapper.get_cell(c, r) not in (OBSTACLE, KEEPOUT):
                if mapper.set_cell(c, r, OBSTACLE):
                    obs_updated += 1
        if timestamp_s is not None and _is_finite_number(timestamp_s):
            mapper._last_observation_ts_s = float(timestamp_s)
            mapper._last_pose_xytheta = (px, py, theta)
            mapper._observation_count += 1

    return MonocularProjectionResult(
        accepted=True,
        decision="ALLOW",
        reason=f"Projected {len(free_pts)} ground points and {len(obstacle_pts)} obstacle boundary points",
        ground_confidence=conf_f,
        free_points_xy=tuple(free_pts),
        obstacle_points_xy=tuple(obstacle_pts),
        free_cells_updated=free_updated,
        obstacle_cells_updated=obs_updated,
    )


# --------------------------------------------------------------------------- Conversational LLM Goal Hook
@dataclass(frozen=True)
class ConversationalGoalResult:
    """Deterministic Rust-gated waypoint or HOLD produced from a natural-language voice/chat command."""

    decision: str  # "ALLOW", "DENY", "HOLD", "COMPLETE"
    intent: str  # "discover_frontier", "navigate_zone", "navigate_landmark", "operator_hold", "safety_hold", "unknown"
    utterance: str
    reason: str
    resolved_zone_id: str | None = None
    target_xy: tuple[float, float] | None = None
    swept_path_xy: tuple[tuple[float, float], ...] = ()
    gate_allowed: bool = False
    gate_min_margin_m: float | None = None
    gate_violator: str | None = None
    gate_kernel: str = ""
    health_verdict: BipedHealthVerdict | None = None
    safety_boundary_note: str = SAFETY_BOUNDARY_STATEMENT

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "intent": self.intent,
            "utterance": self.utterance,
            "reason": self.reason,
            "resolved_zone_id": self.resolved_zone_id,
            "target_xy": [round(self.target_xy[0], 4), round(self.target_xy[1], 4)] if self.target_xy else None,
            "swept_path_xy": [[round(p[0], 4), round(p[1], 4)] for p in self.swept_path_xy],
            "gate_allowed": self.gate_allowed,
            "gate_min_margin_m": round(self.gate_min_margin_m, 4) if self.gate_min_margin_m is not None else None,
            "gate_violator": self.gate_violator,
            "gate_kernel": self.gate_kernel,
            "health_verdict": self.health_verdict.to_dict() if self.health_verdict else None,
            "safety_boundary_note": self.safety_boundary_note,
        }


def propose_conversational_goal(
    utterance_or_zone: str,
    current_pose: Sequence[float],
    *,
    mapper: SegmentedBuildingMapper,
    workspace_bounds: Any,
    keepout_zones: Sequence[Any] = (),
    health: BipedHealthTelemetry | None = None,
    now_s: float | None = None,
    zone_aliases: Mapping[str, str] | None = None,
    samples_per_segment: int = 12,
) -> ConversationalGoalResult:
    """Translate conversational voice/chat goals (e.g. 'discover the world', 'go to the robotics lab')
    into deterministic frontier or room-centroid waypoints hard-gated by Rust `graft-core` & IMU/battery interlocks.
    """
    kernel_label = f"rust:graft_core:{graft_core_version()}" if rust_kernel_active() else "python:bounded_embodiment"

    if not isinstance(utterance_or_zone, str) or not utterance_or_zone.strip():
        return ConversationalGoalResult(
            decision="DENY",
            intent="unknown",
            utterance=str(utterance_or_zone),
            reason="EMPTY_UTTERANCE: conversational command must be a non-empty string",
            gate_kernel=kernel_label,
        )

    raw_text = utterance_or_zone.strip()
    norm = " ".join(raw_text.lower().replace("-", " ").replace("_", " ").split())

    # 1. Operator STOP / HOLD commands always take immediate priority
    if any(tok in norm.split() for tok in ("stop", "hold", "halt", "freeze", "pause", "cancel", "estop")):
        return ConversationalGoalResult(
            decision="HOLD",
            intent="operator_hold",
            utterance=raw_text,
            reason=(
                "Operator conversational HOLD requested — zero leg motion dispatched "
                "(software HOLD pairs with, never replaces, hardwired 2S LiPo / ISO 13850 cutoff)"
            ),
            gate_allowed=False,
            gate_kernel=kernel_label,
        )

    # 2. Fail-closed pose & bipedal health interlocks
    if (
        not isinstance(current_pose, Sequence)
        or isinstance(current_pose, (str, bytes))
        or len(current_pose) != 3
        or not all(_is_finite_number(v) for v in current_pose)
    ):
        return ConversationalGoalResult(
            decision="HOLD",
            intent="safety_hold",
            utterance=raw_text,
            reason=f"NON_FINITE_POSE: invalid current_pose={current_pose!r}",
            gate_kernel=kernel_label,
        )

    health_verdict: BipedHealthVerdict | None = None
    if health is not None:
        health_verdict = mapper.check_biped_health(health)
        if not health_verdict.ok:
            return ConversationalGoalResult(
                decision="HOLD",
                intent="safety_hold",
                utterance=raw_text,
                reason=f"BIPED_HEALTH_HOLD: {'; '.join(health_verdict.reasons)}",
                health_verdict=health_verdict,
                gate_kernel=kernel_label,
            )

    seg = mapper.segment_zones()
    zones_by_id = {z.zone_id: z for z in seg.zones}
    aliases: dict[str, str] = {}
    if zone_aliases:
        for k, v in zone_aliases.items():
            aliases[" ".join(str(k).lower().replace("-", " ").replace("_", " ").split())] = str(v)

    # Helper to resolve a zone ID mentioned in utterance
    def _match_zone_id(text_norm: str) -> str | None:
        for zid in zones_by_id:
            zid_norm = zid.lower().replace("_", " ")
            if zid.lower() in raw_text.lower() or zid_norm in text_norm:
                return zid
        for alias_norm, zid in sorted(aliases.items(), key=lambda kv: len(kv[0]), reverse=True):
            if alias_norm in text_norm and zid in zones_by_id:
                return zid
        return None

    matched_zone = _match_zone_id(norm)

    # 3. Exploration / discovery commands ("discover the world", "explore hallway", "map room")
    explore_keywords = ("discover", "explore", "frontier", "map ", "scan", "search")
    if norm in ("map", "explore", "discover") or any(kw in norm for kw in explore_keywords):
        plan = mapper.plan_next_frontier(
            current_pose,
            workspace_bounds,
            keepout_zones,
            health=health,
            now_s=now_s,
            active_zone_id=matched_zone,
            samples_per_segment=samples_per_segment,
        )
        sel = plan.selected_frontier
        first_rej = plan.rejected_candidates[0] if plan.rejected_candidates else None
        return ConversationalGoalResult(
            decision=plan.decision,
            intent="discover_frontier",
            utterance=raw_text,
            reason=plan.reason,
            resolved_zone_id=sel.zone_id if sel else plan.active_zone_id,
            target_xy=sel.target_xy if sel else None,
            swept_path_xy=sel.swept_path_xy if sel else (),
            gate_allowed=sel.gate_allowed if sel else False,
            gate_min_margin_m=(
                sel.gate_min_margin_m if sel else (first_rej.gate_min_margin_m if first_rej else None)
            ),
            gate_violator=first_rej.gate_violator if (sel is None and first_rej is not None) else None,
            gate_kernel=plan.kernel,
            health_verdict=plan.health_verdict,
        )

    # 4. Direct zone navigation ("go to the robotics lab", "zone_02")
    pose_xy = (float(current_pose[0]), float(current_pose[1]))
    if matched_zone is not None:
        z = zones_by_id[matched_zone]
        swept = (pose_xy, z.centroid_xy)
        allowed, margin, violator, _, used_kernel = mapper.gate_swept_path_2d(
            swept,
            workspace_bounds,
            keepout_zones,
            samples_per_segment=samples_per_segment,
        )
        return ConversationalGoalResult(
            decision="ALLOW" if allowed else "DENY",
            intent="navigate_zone",
            utterance=raw_text,
            reason=(
                f"Bounded waypoint to {matched_zone} centroid ({z.centroid_xy[0]:.2f}, {z.centroid_xy[1]:.2f})m "
                f"(h={margin:+.3f}m)"
                if allowed
                else f"DENIED by Rust swept-path gate: path to {matched_zone} violates '{violator}' (h={margin:+.3f}m)"
            ),
            resolved_zone_id=matched_zone,
            target_xy=z.centroid_xy,
            swept_path_xy=swept,
            gate_allowed=allowed,
            gate_min_margin_m=margin,
            gate_violator=violator,
            gate_kernel=used_kernel,
            health_verdict=health_verdict,
        )

    # 5. Semantic landmark match ("go to workbench", "go to stairs", "visit crate")
    tag_synonyms: dict[str, tuple[str, ...]] = {
        "stairs_hazard": ("stairs", "stairwell", "staircase", "dropoff", "drop off"),
        "workbench": ("workbench", "bench", "desk", "table"),
        "doorway": ("doorway", "door"),
        "crate": ("crate", "box", "bin"),
        "human": ("human", "person", "operator"),
    }
    matched_obs: SemanticObservation | None = None
    for obs in reversed(mapper.semantic_observations):
        tag_norm = obs.tag.lower().replace("_", " ")
        syns = tag_synonyms.get(obs.tag, (tag_norm,))
        if tag_norm in norm or any(s in norm for s in syns):
            matched_obs = obs
            break

    if matched_obs is not None:
        target_xy = (matched_obs.x_m, matched_obs.y_m)
        swept = (pose_xy, target_xy)
        allowed, margin, violator, _, used_kernel = mapper.gate_swept_path_2d(
            swept,
            workspace_bounds,
            keepout_zones,
            samples_per_segment=samples_per_segment,
        )
        return ConversationalGoalResult(
            decision="ALLOW" if allowed else "DENY",
            intent="navigate_landmark",
            utterance=raw_text,
            reason=(
                f"Bounded waypoint to semantic landmark '{matched_obs.tag}' ({target_xy[0]:.2f}, {target_xy[1]:.2f})m "
                f"(h={margin:+.3f}m)"
                if allowed
                else f"DENIED by Rust swept-path gate: landmark '{matched_obs.tag}' violates '{violator}' (h={margin:+.3f}m)"
            ),
            resolved_zone_id=seg.cell_to_zone.get(matched_obs.cell),
            target_xy=target_xy,
            swept_path_xy=swept,
            gate_allowed=allowed,
            gate_min_margin_m=margin,
            gate_violator=violator,
            gate_kernel=used_kernel,
            health_verdict=health_verdict,
        )

    return ConversationalGoalResult(
        decision="DENY",
        intent="unknown",
        utterance=raw_text,
        reason=f"UNKNOWN_CONVERSATIONAL_GOAL: could not safely map {raw_text!r} to a known zone, landmark, or frontier",
        gate_allowed=False,
        gate_kernel=kernel_label,
        health_verdict=health_verdict,
    )


# --------------------------------------------------------------------------- Dual Sim / Real Recording Kit
@dataclass(frozen=True)
class EnvironmentFactorManifest:
    """Honest structured disclosure of modeled (`known_factors`) vs unmodeled (`unknown_factors`) variables."""

    mode: str  # Strictly "simulation" or "physical_hardware"
    robot_id: str
    camera_model: str
    known_factors: dict[str, Any]
    unknown_factors: dict[str, Any]
    simulator: str | None = None
    safety_boundary_statement: str = SAFETY_BOUNDARY_STATEMENT
    schema: str = "graft-microduck-environment-manifest/1.0"

    def __post_init__(self) -> None:
        if self.mode not in VALID_PROVENANCE_MODES:
            raise ValueError(
                f"Invalid provenance mode {self.mode!r}; must be one of {VALID_PROVENANCE_MODES}"
            )
        if self.mode == "physical_hardware" and self.simulator is not None:
            raise ValueError("physical_hardware manifest must have simulator=None")
        if not self.known_factors or not self.unknown_factors:
            raise ValueError("Both known_factors and unknown_factors must be explicitly disclosed")

    @classmethod
    def for_simulation(
        cls,
        *,
        robot_id: str = "pollen-open-duck-mini",
        simulator: str = "MuJoCo 4.0.1",
        camera_model: str = "virtual_pinhole_rgb_depth_640x480",
        extra_known: Mapping[str, Any] | None = None,
        extra_unknown: Mapping[str, Any] | None = None,
    ) -> EnvironmentFactorManifest:
        known: dict[str, Any] = {
            "provenance_mode": "simulation",
            "grid_resolution_m": 0.10,
            "workspace_and_stairwell_keepout_boxes": "exact_known_3d_aabb",
            "rust_swept_path_kernel": f"graft_core:{graft_core_version() or 'fallback'}",
            "camera_intrinsics_and_extrinsics": "nominal_calibrated_pinhole",
            "imu_roll_pitch_limit_deg": DEFAULT_MAX_TILT_DEG,
            "battery_voltage_floor_v": DEFAULT_MIN_BATTERY_V,
            "sensor_freshness_ttl_s": DEFAULT_MAX_CAMERA_AGE_S,
        }
        unknown: dict[str, Any] = {
            "real_floor_friction_and_carpet_pile": "unmodeled_rigid_plane_proxy",
            "ambient_lighting_glare_and_rolling_shutter_blur": "not_simulated",
            "feetech_servo_gear_backlash_and_thermal_drift": "idealized_actuators",
            "monocular_depth_scale_drift_on_glass_or_dark_floors": "synthetic_depth_rays",
            "unmapped_dynamic_humans_pets_and_floor_cables": "excluded_unless_injected",
            "real_2s_lipo_voltage_sag_under_peak_gait_load": "modeled_threshold_only",
        }
        if extra_known:
            known.update(extra_known)
        if extra_unknown:
            unknown.update(extra_unknown)
        return cls(
            mode="simulation",
            robot_id=robot_id,
            camera_model=camera_model,
            simulator=simulator,
            known_factors=known,
            unknown_factors=unknown,
        )

    @classmethod
    def for_physical_hardware(
        cls,
        *,
        robot_id: str = "pollen-open-duck-mini",
        camera_model: str = "pi_csi_or_uvc_onboard_camera",
        extra_known: Mapping[str, Any] | None = None,
        extra_unknown: Mapping[str, Any] | None = None,
    ) -> EnvironmentFactorManifest:
        known: dict[str, Any] = {
            "provenance_mode": "physical_hardware",
            "grid_resolution_m": 0.10,
            "workspace_and_stairwell_keepout_boxes": "tape_measured_robot_md_v1_1",
            "rust_swept_path_kernel": f"graft_core:{graft_core_version() or 'fallback'}",
            "imu_roll_pitch_limit_deg": DEFAULT_MAX_TILT_DEG,
            "battery_voltage_floor_v": DEFAULT_MIN_BATTERY_V,
            "sensor_freshness_ttl_s": DEFAULT_MAX_CAMERA_AGE_S,
            "hardwired_cutoff_switch": "operator_confirmed_iso13850_physical_cutoff",
        }
        unknown: dict[str, Any] = {
            "unmeasured_floor_irregularities_and_rug_edges": "live_physical_environment",
            "ambient_window_glare_and_low_light_motion_blur": "live_camera_noise",
            "odometry_slip_on_hardwood_or_tile": "uncalibrated_foot_slip_drift",
            "dynamic_household_obstacles_pets_and_humans": "uncontrolled_world",
            "transient_2s_lipo_current_spikes_and_servo_backlash": "real_electro_mechanical_wear",
        }
        if extra_known:
            known.update(extra_known)
        if extra_unknown:
            unknown.update(extra_unknown)
        return cls(
            mode="physical_hardware",
            robot_id=robot_id,
            camera_model=camera_model,
            simulator=None,
            known_factors=known,
            unknown_factors=unknown,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "mode": self.mode,
            "robot_id": self.robot_id,
            "simulator": self.simulator,
            "camera_model": self.camera_model,
            "known_factors": dict(self.known_factors),
            "unknown_factors": dict(self.unknown_factors),
            "safety_boundary_statement": self.safety_boundary_statement,
        }

    def canonical_sha256(self) -> str:
        return sha256_canonical(self.to_dict())


@dataclass(frozen=True)
class DualChainVerifyResult:
    valid: bool
    mode: str | None
    record_count: int
    head_hash: str
    bundle_verified: bool | None = None
    error: str | None = None


class DualDemoRecorder:
    """Unified RFC 8785 SHA-256 hash-chained telemetry + HUD overlay recorder for Sim & Physical Hardware."""

    BUNDLE_SCHEMA = "graft-microduck-dual-demo-bundle/1.0"

    def __init__(
        self,
        session_dir: Path,
        manifest: EnvironmentFactorManifest,
        *,
        session_id: str | None = None,
    ) -> None:
        if not isinstance(manifest, EnvironmentFactorManifest):
            raise TypeError("manifest must be an EnvironmentFactorManifest")
        self.session_dir = Path(session_dir)
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = manifest
        self.session_id = session_id or (
            f"microduck_{manifest.mode}_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
        )
        self.chain_path = self.session_dir / "telemetry_chain.jsonl"
        self.manifest_path = self.session_dir / "environment_manifest.json"
        self.bundle_path = self.session_dir / "session_bundle.json"

        self._seq = 0
        self._tail_hash = GENESIS_HASH
        self._hud_frames: list[dict[str, Any]] = []

        # Write canonical environment manifest immediately
        manifest_doc = {
            **self.manifest.to_dict(),
            "session_id": self.session_id,
            "manifest_sha256": self.manifest.canonical_sha256(),
        }
        self.manifest_path.write_text(json.dumps(manifest_doc, indent=2) + "\n", encoding="utf-8")

    @property
    def mode(self) -> str:
        return self.manifest.mode

    @property
    def tail_hash(self) -> str:
        return self._tail_hash

    @property
    def record_count(self) -> int:
        return self._seq

    def record_step(
        self,
        *,
        event: str,
        decision: str,
        pose_xytheta: Sequence[float],
        trust_tier: str = "L0_OBSERVE",
        active_zone_id: str | None = None,
        coverage_pct: float = 0.0,
        battery_v: float | None = None,
        imu_roll_deg: float | None = None,
        imu_pitch_deg: float | None = None,
        gate_violator: str | None = None,
        details: Mapping[str, Any] | None = None,
        timestamp_iso: str | None = None,
    ) -> dict[str, Any]:
        """Append one RFC 8785 SHA-256 hash-chained telemetry + HUD overlay record."""
        if len(pose_xytheta) != 3 or not all(_is_finite_number(v) for v in pose_xytheta):
            raise ValueError(f"NON_FINITE_POSE in DualDemoRecorder.record_step: {pose_xytheta!r}")
        if not _is_finite_number(coverage_pct):
            raise ValueError(f"NON_FINITE coverage_pct: {coverage_pct!r}")

        self._seq += 1
        mode_badge = "DIGITAL SIM" if self.manifest.mode == "simulation" else "PHYSICAL HARDWARE"
        hud_overlay: dict[str, Any] = {
            "mode_badge": mode_badge,
            "mode": self.manifest.mode,
            "trust_tier": trust_tier,
            "decision": decision,
            "active_zone": active_zone_id or "none",
            "coverage_pct": round(float(coverage_pct), 2),
            "pose_xytheta": [round(float(v), 4) for v in pose_xytheta],
            "battery_v": round(float(battery_v), 2) if _is_finite_number(battery_v) else None,
            "imu_roll_deg": round(float(imu_roll_deg), 2) if _is_finite_number(imu_roll_deg) else None,
            "imu_pitch_deg": round(float(imu_pitch_deg), 2) if _is_finite_number(imu_pitch_deg) else None,
            "gate_violator": gate_violator,
            "rust_kernel_active": rust_kernel_active(),
        }

        body: dict[str, Any] = {
            "seq": self._seq,
            "ts": timestamp_iso or _utc_iso_now(),
            "session_id": self.session_id,
            "mode": self.manifest.mode,
            "event": str(event),
            "decision": str(decision),
            "hud_overlay": hud_overlay,
            "details": dict(details) if details is not None else {},
            "prev_hash": self._tail_hash,
        }
        rec_hash = sha256_canonical(body)
        record = {**body, "hash": rec_hash}
        with self.chain_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")

        self._tail_hash = rec_hash
        self._hud_frames.append({"seq": self._seq, "hash_prefix": rec_hash[:12], **hud_overlay})
        return record

    def export_session_bundle(
        self,
        *,
        robot_md_path: Path | None = None,
        extra_summary: Mapping[str, Any] | None = None,
    ) -> tuple[Path, dict[str, Any]]:
        """Export a self-contained, RFC 8785 SHA-256 signed dual-recording session bundle."""
        verify_res = verify_dual_demo_chain(self.session_dir, verify_bundle=False)
        payload: dict[str, Any] = {
            "schema": self.BUNDLE_SCHEMA,
            "session_id": self.session_id,
            "generated_at": _utc_iso_now(),
            "mode": self.manifest.mode,
            "is_physical_hardware": self.manifest.mode == "physical_hardware",
            "manifest": self.manifest.to_dict(),
            "manifest_sha256": self.manifest.canonical_sha256(),
            "safety_boundary_statement": SAFETY_BOUNDARY_STATEMENT,
            "chain_file": self.chain_path.name,
            "record_count": self._seq,
            "chain_head_hash": self._tail_hash,
            "chain_verified": verify_res.valid,
            "robot_md_path": str(robot_md_path) if robot_md_path else None,
            "hud_frames_count": len(self._hud_frames),
            "hud_frames_preview": self._hud_frames[:25],
            "summary": dict(extra_summary) if extra_summary else {},
        }
        bundle_sha = sha256_canonical(payload)
        signed_bundle = {
            **payload,
            "bundle_sha256": bundle_sha if bundle_sha.startswith("sha256:") else f"sha256:{bundle_sha}",
        }
        self.bundle_path.write_text(json.dumps(signed_bundle, indent=2) + "\n", encoding="utf-8")
        return self.bundle_path, signed_bundle


def verify_dual_demo_chain(
    path: Path,
    *,
    expected_mode: str | None = None,
    verify_bundle: bool = True,
) -> DualChainVerifyResult:
    """Offline cryptographic verifier for `DualDemoRecorder` hash chains & session bundles."""
    target = Path(path)
    if target.is_dir():
        session_dir = target
        chain_path = session_dir / "telemetry_chain.jsonl"
        manifest_path = session_dir / "environment_manifest.json"
        bundle_path = session_dir / "session_bundle.json"
    else:
        chain_path = target
        session_dir = target.parent
        manifest_path = session_dir / "environment_manifest.json"
        bundle_path = session_dir / "session_bundle.json"

    manifest_mode: str | None = expected_mode
    if manifest_path.exists():
        try:
            m_doc = json.loads(manifest_path.read_text(encoding="utf-8"))
            m_mode = m_doc.get("mode")
            if m_mode not in VALID_PROVENANCE_MODES:
                return DualChainVerifyResult(
                    valid=False,
                    mode=None,
                    record_count=0,
                    head_hash=GENESIS_HASH,
                    error=f"Invalid manifest mode {m_mode!r}",
                )
            if manifest_mode is not None and m_mode != manifest_mode:
                return DualChainVerifyResult(
                    valid=False,
                    mode=m_mode,
                    record_count=0,
                    head_hash=GENESIS_HASH,
                    error=f"Manifest mode {m_mode!r} does not match expected {manifest_mode!r}",
                )
            manifest_mode = m_mode
        except (OSError, json.JSONDecodeError) as exc:
            return DualChainVerifyResult(
                valid=False,
                mode=None,
                record_count=0,
                head_hash=GENESIS_HASH,
                error=f"Invalid environment_manifest.json: {exc}",
            )

    if not chain_path.exists():
        return DualChainVerifyResult(
            valid=False,
            mode=manifest_mode,
            record_count=0,
            head_hash=GENESIS_HASH,
            error=f"Telemetry chain file not found: {chain_path}",
        )

    prev = GENESIS_HASH
    count = 0
    observed_mode: str | None = manifest_mode

    for line_no, raw in enumerate(chain_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError as exc:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                error=f"line {line_no}: invalid JSON ({exc})",
            )

        rec_mode = rec.get("mode")
        if rec_mode not in VALID_PROVENANCE_MODES:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                error=f"line {line_no}: invalid mode {rec_mode!r}",
            )
        if observed_mode is None:
            observed_mode = rec_mode
        elif rec_mode != observed_mode:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                error=f"line {line_no}: mode spoof/mismatch ({rec_mode!r} != {observed_mode!r})",
            )

        hud_mode = rec.get("hud_overlay", {}).get("mode") if isinstance(rec.get("hud_overlay"), dict) else None
        if hud_mode is not None and hud_mode != observed_mode:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                error=f"line {line_no}: HUD overlay mode mismatch ({hud_mode!r} != {observed_mode!r})",
            )

        if rec.get("prev_hash") != prev:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                error=f"line {line_no}: broken prev_hash link",
            )

        body = {k: v for k, v in rec.items() if k != "hash"}
        expected_hash = sha256_canonical(body)
        if rec.get("hash") != expected_hash:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                error=f"line {line_no}: SHA-256 hash mismatch (tampering detected)",
            )
        prev = expected_hash
        count += 1

    bundle_verified: bool | None = None
    if verify_bundle and bundle_path.exists():
        try:
            bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                bundle_verified=False,
                error=f"Invalid session_bundle.json: {exc}",
            )
        recorded_sha = str(bundle.get("bundle_sha256", ""))
        body = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
        expected_sha = sha256_canonical(body)
        expected_prefixed = expected_sha if expected_sha.startswith("sha256:") else f"sha256:{expected_sha}"
        if recorded_sha not in (expected_sha, expected_prefixed):
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                bundle_verified=False,
                error="session_bundle.json bundle_sha256 mismatch (tampering detected)",
            )
        if bundle.get("chain_head_hash") != prev or bundle.get("record_count") != count:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                bundle_verified=False,
                error="session_bundle.json chain_head_hash or record_count does not match telemetry_chain.jsonl",
            )
        if observed_mode is not None and bundle.get("mode") != observed_mode:
            return DualChainVerifyResult(
                valid=False,
                mode=observed_mode,
                record_count=count,
                head_hash=prev,
                bundle_verified=False,
                error=f"session_bundle.json mode {bundle.get('mode')!r} != chain mode {observed_mode!r}",
            )
        bundle_verified = True

    return DualChainVerifyResult(
        valid=True,
        mode=observed_mode,
        record_count=count,
        head_hash=prev,
        bundle_verified=bundle_verified,
    )


__all__ = [
    "DEFAULT_MAX_CAMERA_AGE_S",
    "DEFAULT_MAX_SERVO_TEMP_C",
    "DEFAULT_MAX_TILT_DEG",
    "DEFAULT_MIN_BATTERY_V",
    "DEFAULT_MIN_HUMAN_DISTANCE_M",
    "DEFAULT_OPERATING_Z_M",
    "FREE",
    "KEEPOUT",
    "KNOWN_SEMANTIC_TAGS",
    "OBSTACLE",
    "UNKNOWN",
    "VALID_PROVENANCE_MODES",
    "BipedHealthTelemetry",
    "BipedHealthVerdict",
    "CameraIntrinsics",
    "ConversationalGoalResult",
    "DualChainVerifyResult",
    "DualDemoRecorder",
    "EnvironmentFactorManifest",
    "FrontierCandidate",
    "FrontierPlanResult",
    "MonocularProjectionResult",
    "ObservationIngestResult",
    "SegmentedBuildingMapper",
    "SemanticObservation",
    "ZoneSegment",
    "ZoneSegmentationResult",
    "check_biped_health",
    "project_monocular_ground_mask",
    "propose_conversational_goal",
    "verify_dual_demo_chain",
]
