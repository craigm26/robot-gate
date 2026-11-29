"""Universal Plug-and-Play Dual-Projection Sensor Fabric (`Envelope 0.3`).

Provides a single typed, fail-closed sensor ingestion fabric that projects every
attached shop-floor sensor simultaneously into TWO distinct planes:

  1. Deterministic Gate Plane (`evaluate_hard_gates`):
     - Microsecond/millisecond fail-closed bounds checks and dynamic keep-out AABBs
       enforced before actuator dispatch (`ERR_SENSOR_STALE`, `ERR_PROXIMITY_BREACH`,
       `ERR_FORCE_CAP`, `ERR_VACUUM_LOSS`, `ERR_CRUSH_LIMIT`, `ERR_THERMAL_LIMIT`,
       `ERR_BUS_BROWNOUT`, `ERR_SPINDLE_INTERLOCK`, `ERR_PART_MISMATCH`).
     - Monotonic clock (`time.monotonic()`) freshness TTLs immune to NTP jumps.
     - RFC 8785 JCS SHA-256 manifest hashing (`manifest_sha256()`) to detect any
       unapproved sensor swap or calibration drift (EU 2023/1230 Art. 3(16)).

  2. Bounded-Token AI / MCP Semantic Plane (`to_ai_context`):
     - Compact, strictly byte-bounded (`max_bytes`) JSON facts ready for MCP
       `graft://sensors/context` and `graft://world-model/live`.
     - NEVER dumps raw point clouds, RGB frames, or raw audio buffers into LLM context.
     - `vision_audio` sensors are strictly advisory-only (never command motion or
       override deterministic gates) and emit structured ratchet candidates for
       Tier-2/3 Semantic Critics.

Hardware Safety Boundary:
  Software sensor-fabric rules claim 0 ISO 13849-1 PL/SIL credit and MUST ALWAYS
  pair with cell-wide hardwired ISO 13850 E-stop loops and ISO 13849-1 safety-rated
  PLC zone interlocks.
"""

from __future__ import annotations

import json
import math
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .bounded_bridge import sha256_canonical

SENSOR_FABRIC_SCHEMA = "graft.sensor_fabric/0.3"
SENSOR_GATE_SCHEMA = "graft.sensor_fabric.gate/0.3"
SENSOR_AI_CONTEXT_SCHEMA = "graft.sensor_fabric.ai_context/0.3"

VALID_MODALITIES: tuple[str, ...] = (
    "spatial_3d",
    "force_tactile",
    "thermal_power",
    "process_identity",
    "vision_audio",
)

VALID_CRITICALITIES: tuple[str, ...] = ("hard_gate", "advisory")

ISO_13850_SAFETY_BOUNDARY: dict[str, Any] = {
    "pl_sil_credit": "0 PL/SIL credit",
    "replaces_iso_13850_estop": False,
    "replaces_iso_13849_safety_plc": False,
    "statement": (
        "Software sensor-fabric rules claim 0 ISO 13849-1 PL/SIL credit and MUST pair "
        "with cell-wide hardwired ISO 13850 E-stop loops and ISO 13849-1 safety-rated "
        "PLC zone interlocks."
    ),
}

_COMPACT_SAFETY_BOUNDARY = (
    "0 PL/SIL credit; pair with hardwired ISO 13850 E-stop and ISO 13849-1 safety PLC."
)


# ==============================================================================
# Internal Numeric & Canonicalization Helpers
# ==============================================================================
def _as_finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    return f if math.isfinite(f) else None


def _is_finite_float(value: Any) -> bool:
    return _as_finite_float(value) is not None


def _normalize_json_value(value: Any) -> Any:
    """Recursively normalize Python values into RFC 8785 JCS-safe JSON types."""
    if value is None or isinstance(value, (bool, str, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float not permitted in canonical spec: {value!r}")
        return value
    if isinstance(value, (list, tuple)):
        return [_normalize_json_value(v) for v in value]
    if isinstance(value, Mapping):
        return {str(k): _normalize_json_value(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    return str(value)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _extract_payload(reading: SensorReading | Mapping[str, Any]) -> Mapping[str, Any]:
    if isinstance(reading, SensorReading):
        return reading.payload
    if isinstance(reading, Mapping):
        return reading
    raise TypeError(f"Expected SensorReading or mapping payload, got {type(reading).__name__}")


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if value is None:
        return "null"
    s = str(value)
    if s == "" or any(ch in s for ch in (":", "#", "\n", "\r", '"', "'", "[", "]", "{", "}", ",", " ")):
        return json.dumps(s)
    return s


# ==============================================================================
# 1. Core Contracts (`SensorSpec`, `GateConstraint`, `SensorReading`)
# ==============================================================================
@dataclass(frozen=True)
class SensorSpec:
    """Typed `ROBOT.md` `sensors:` specification for a plug-and-play sensor."""

    sensor_id: str
    modality: str  # "spatial_3d" | "force_tactile" | "thermal_power" | "process_identity" | "vision_audio"
    frame_id: str = "base_link"
    extrinsic_xyz_rpy: tuple[float, ...] = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    freshness_ttl_ms: int = 500
    criticality: str = "hard_gate"  # "hard_gate" | "advisory"
    calibration_sha256: str = ""
    drift_bounds: dict[str, Any] = field(default_factory=dict)
    transport: str = "ros2_topic"

    def __post_init__(self) -> None:
        sid = str(self.sensor_id).strip()
        if not sid:
            raise ValueError("sensor_id must be a non-empty string")
        object.__setattr__(self, "sensor_id", sid)

        mod = str(self.modality).strip()
        if not mod:
            raise ValueError("modality must be a non-empty string")
        object.__setattr__(self, "modality", mod)

        fid = str(self.frame_id).strip() or "base_link"
        object.__setattr__(self, "frame_id", fid)

        ext_raw = tuple(self.extrinsic_xyz_rpy)
        if len(ext_raw) != 6:
            raise ValueError(f"extrinsic_xyz_rpy must have 6 finite floats (x,y,z,r,p,y), got {len(ext_raw)}")
        ext_vals: list[float] = []
        for v in ext_raw:
            fv = _as_finite_float(v)
            if fv is None:
                raise ValueError(f"extrinsic_xyz_rpy contains non-finite value: {v!r}")
            ext_vals.append(fv)
        object.__setattr__(self, "extrinsic_xyz_rpy", tuple(ext_vals))

        if isinstance(self.freshness_ttl_ms, bool) or not isinstance(self.freshness_ttl_ms, int) or self.freshness_ttl_ms <= 0:
            raise ValueError(f"freshness_ttl_ms must be a positive integer, got {self.freshness_ttl_ms!r}")

        crit = str(self.criticality).strip()
        if crit not in VALID_CRITICALITIES:
            raise ValueError(f"criticality must be one of {VALID_CRITICALITIES}, got {self.criticality!r}")
        object.__setattr__(self, "criticality", crit)

        object.__setattr__(self, "calibration_sha256", str(self.calibration_sha256).strip())
        object.__setattr__(self, "transport", str(self.transport).strip() or "ros2_topic")

        if not isinstance(self.drift_bounds, Mapping):
            raise ValueError("drift_bounds must be a mapping")
        object.__setattr__(self, "drift_bounds", dict(self.drift_bounds))

    def to_dict(self) -> dict[str, Any]:
        return {
            "sensor_id": self.sensor_id,
            "modality": self.modality,
            "frame_id": self.frame_id,
            "extrinsic_xyz_rpy": list(self.extrinsic_xyz_rpy),
            "freshness_ttl_ms": self.freshness_ttl_ms,
            "criticality": self.criticality,
            "calibration_sha256": self.calibration_sha256,
            "drift_bounds": _normalize_json_value(self.drift_bounds),
            "transport": self.transport,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SensorSpec:
        ext = data.get("extrinsic_xyz_rpy", (0.0, 0.0, 0.0, 0.0, 0.0, 0.0))
        return cls(
            sensor_id=str(data["sensor_id"]),
            modality=str(data["modality"]),
            frame_id=str(data.get("frame_id", "base_link")),
            extrinsic_xyz_rpy=tuple(float(v) for v in ext),
            freshness_ttl_ms=int(data.get("freshness_ttl_ms", 500)),
            criticality=str(data.get("criticality", "hard_gate")),
            calibration_sha256=str(data.get("calibration_sha256", "")),
            drift_bounds=dict(data.get("drift_bounds") or {}),
            transport=str(data.get("transport", "ros2_topic")),
        )


@dataclass(frozen=True)
class GateConstraint:
    """Deterministic constraint or fail-closed violation emitted by a SensorAdapter."""

    sensor_id: str
    code: str
    severity: str = "deny"  # "deny" | "keepout" | "warn"
    message: str = ""
    keepout_aabb: dict[str, Any] | None = None
    metrics: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "sensor_id": self.sensor_id,
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.keepout_aabb is not None:
            out["keepout_aabb"] = dict(self.keepout_aabb)
        if self.metrics:
            out["metrics"] = dict(self.metrics)
        return out


@dataclass(frozen=True)
class SensorReading:
    """Immutable timestamped sensor reading stored in the SensorFabric."""

    sensor_id: str
    payload: dict[str, Any]
    received_monotonic: float
    received_utc: str
    sequence: int


# ==============================================================================
# 2. Dual-Projection SensorAdapter ABC + 5 Built-In Concrete Adapters
# ==============================================================================
class SensorAdapter(ABC):
    """Dual-projection adapter turning raw sensor payloads into gate constraints + AI facts."""

    modality: str = ""
    advisory_only: bool = False

    @abstractmethod
    def deterministic_check(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any]
    ) -> list[GateConstraint]:
        """Fast deterministic check returning fail-closed violations or dynamic keep-outs."""

    @abstractmethod
    def semantic_summary(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any], age_ms: float
    ) -> dict[str, Any]:
        """Compact, bounded-token JSON summary for LLM/MCP reasoning (never raw clouds/images)."""


# ------------------------------------------------------------------------------
# Adapter 1: Spatial 3D (LiDAR, RGB-D, ToF, mmWave)
# ------------------------------------------------------------------------------
def _point_to_aabb_distance(
    bmin: tuple[float, float, float],
    bmax: tuple[float, float, float],
    ref: tuple[float, float, float] = (0.0, 0.0, 0.0),
) -> float:
    dx = max(bmin[0] - ref[0], 0.0, ref[0] - bmax[0])
    dy = max(bmin[1] - ref[1], 0.0, ref[1] - bmax[1])
    dz = max(bmin[2] - ref[2], 0.0, ref[2] - bmax[2])
    return math.sqrt(dx * dx + dy * dy + dz * dz)


def _rotation_matrix_rpy(roll: float, pitch: float, yaw: float) -> tuple[tuple[float, float, float], ...]:
    cr, sr = math.cos(roll), math.sin(roll)
    cp, sp = math.cos(pitch), math.sin(pitch)
    cy, sy = math.cos(yaw), math.sin(yaw)
    return (
        (cy * cp, cy * sp * sr - sy * cr, cy * sp * cr + sy * sr),
        (sy * cp, sy * sp * sr + cy * cr, sy * sp * cr - cy * sr),
        (-sp, cp * sr, cp * cr),
    )


class Spatial3DSensorAdapter(SensorAdapter):
    """Dual-projection adapter for LiDAR, RGB-D, ToF, and mmWave 3D spatial sensors."""

    modality = "spatial_3d"

    def _analyze(
        self, spec: SensorSpec, payload: Mapping[str, Any]
    ) -> tuple[list[dict[str, Any]], float | None, bool, int, bool]:
        """Return (keepout_boxes, nearest_m, occupied, obstacle_count, invalid_data)."""
        bounds = spec.drift_bounds
        min_clearance_m = _as_finite_float(bounds.get("min_clearance_m", 0.25))
        if min_clearance_m is None or min_clearance_m < 0.0:
            min_clearance_m = 0.25
        padding_m = _as_finite_float(bounds.get("keepout_padding_m", 0.05))
        if padding_m is None or padding_m < 0.0:
            padding_m = 0.05
        occ_thresh = _as_finite_float(bounds.get("occupied_threshold_m", max(min_clearance_m * 2.0, 1.0)))
        if occ_thresh is None or occ_thresh < 0.0:
            occ_thresh = 1.0

        ref_raw = bounds.get("reference_xyz", (0.0, 0.0, 0.0))
        if isinstance(ref_raw, (list, tuple)) and len(ref_raw) >= 3 and all(_is_finite_float(v) for v in ref_raw[:3]):
            ref = (float(ref_raw[0]), float(ref_raw[1]), float(ref_raw[2]))
        else:
            ref = (0.0, 0.0, 0.0)

        tx, ty, tz, roll, pitch, yaw = spec.extrinsic_xyz_rpy
        has_rot = (roll != 0.0) or (pitch != 0.0) or (yaw != 0.0)
        has_trans = (tx != 0.0) or (ty != 0.0) or (tz != 0.0)
        rot = _rotation_matrix_rpy(roll, pitch, yaw) if has_rot else None

        keepouts: list[dict[str, Any]] = []
        nearest_m: float | None = None
        invalid_data = False
        obstacle_count = 0

        # 1. Scalar distance reading (ToF / mmWave / rangefinder)
        for dist_key in ("distance_m", "nearest_m"):
            if dist_key in payload and payload[dist_key] is not None:
                d = _as_finite_float(payload[dist_key])
                if d is None or d < 0.0:
                    invalid_data = True
                else:
                    nearest_m = d if nearest_m is None else min(nearest_m, d)
                break

        # 2. Explicit obstacle boxes / AABBs
        raw_boxes = payload.get("boxes")
        if raw_boxes is None:
            raw_boxes = payload.get("obstacles")
        if isinstance(raw_boxes, Sequence) and not isinstance(raw_boxes, (str, bytes)):
            for idx, box in enumerate(raw_boxes):
                if not isinstance(box, Mapping):
                    invalid_data = True
                    continue
                bmin_raw = box.get("bmin", box.get("min"))
                bmax_raw = box.get("bmax", box.get("max"))
                if bmin_raw is None and "center" in box and "size" in box:
                    ctr = box["center"]
                    sz = box["size"]
                    if (
                        isinstance(ctr, Sequence)
                        and isinstance(sz, Sequence)
                        and len(ctr) >= 3
                        and len(sz) >= 3
                        and all(_is_finite_float(v) for v in ctr[:3])
                        and all(_is_finite_float(v) and float(v) >= 0.0 for v in sz[:3])
                    ):
                        bmin_raw = [float(ctr[i]) - 0.5 * float(sz[i]) for i in range(3)]
                        bmax_raw = [float(ctr[i]) + 0.5 * float(sz[i]) for i in range(3)]
                if (
                    not isinstance(bmin_raw, Sequence)
                    or not isinstance(bmax_raw, Sequence)
                    or len(bmin_raw) < 3
                    or len(bmax_raw) < 3
                    or not all(_is_finite_float(v) for v in bmin_raw[:3])
                    or not all(_is_finite_float(v) for v in bmax_raw[:3])
                ):
                    invalid_data = True
                    continue
                bmin = (float(bmin_raw[0]), float(bmin_raw[1]), float(bmin_raw[2]))
                bmax = (float(bmax_raw[0]), float(bmax_raw[1]), float(bmax_raw[2]))
                if bmin[0] > bmax[0] or bmin[1] > bmax[1] or bmin[2] > bmax[2]:
                    invalid_data = True
                    continue
                d_box = _point_to_aabb_distance(bmin, bmax, ref)
                nearest_m = d_box if nearest_m is None else min(nearest_m, d_box)
                obstacle_count += 1
                keepouts.append({
                    "box_id": str(box.get("id", f"{spec.sensor_id}_box_{idx}")),
                    "source_sensor": spec.sensor_id,
                    "frame_id": spec.frame_id,
                    "bmin": [round(bmin[0], 4), round(bmin[1], 4), round(bmin[2], 4)],
                    "bmax": [round(bmax[0], 4), round(bmax[1], 4), round(bmax[2], 4)],
                })

        # 3. Raw 3D point cloud (fast linear scan; NEVER retained in semantic summary)
        raw_points = payload.get("points")
        if isinstance(raw_points, Sequence) and not isinstance(raw_points, (str, bytes)) and len(raw_points) > 0:
            min_x = min_y = min_z = math.inf
            max_x = max_y = max_z = -math.inf
            min_dist_sq = math.inf
            rx, ry, rz = ref
            valid_pts = 0
            if rot is not None:
                r00, r01, r02 = rot[0]
                r10, r11, r12 = rot[1]
                r20, r21, r22 = rot[2]
                for pt in raw_points:
                    if not isinstance(pt, (list, tuple)) or len(pt) < 3:
                        continue
                    px, py, pz = pt[0], pt[1], pt[2]
                    if isinstance(px, bool) or isinstance(py, bool) or isinstance(pz, bool):
                        continue
                    try:
                        fx, fy, fz = float(px), float(py), float(pz)
                    except (TypeError, ValueError):
                        continue
                    if not (math.isfinite(fx) and math.isfinite(fy) and math.isfinite(fz)):
                        continue
                    wx = r00 * fx + r01 * fy + r02 * fz + tx
                    wy = r10 * fx + r11 * fy + r12 * fz + ty
                    wz = r20 * fx + r21 * fy + r22 * fz + tz
                    valid_pts += 1
                    if wx < min_x:
                        min_x = wx
                    if wy < min_y:
                        min_y = wy
                    if wz < min_z:
                        min_z = wz
                    if wx > max_x:
                        max_x = wx
                    if wy > max_y:
                        max_y = wy
                    if wz > max_z:
                        max_z = wz
                    dx = wx - rx
                    dy = wy - ry
                    dz = wz - rz
                    d2 = dx * dx + dy * dy + dz * dz
                    if d2 < min_dist_sq:
                        min_dist_sq = d2
            elif has_trans:
                for pt in raw_points:
                    if not isinstance(pt, (list, tuple)) or len(pt) < 3:
                        continue
                    px, py, pz = pt[0], pt[1], pt[2]
                    if isinstance(px, bool) or isinstance(py, bool) or isinstance(pz, bool):
                        continue
                    try:
                        fx, fy, fz = float(px), float(py), float(pz)
                    except (TypeError, ValueError):
                        continue
                    if not (math.isfinite(fx) and math.isfinite(fy) and math.isfinite(fz)):
                        continue
                    wx, wy, wz = fx + tx, fy + ty, fz + tz
                    valid_pts += 1
                    if wx < min_x:
                        min_x = wx
                    if wy < min_y:
                        min_y = wy
                    if wz < min_z:
                        min_z = wz
                    if wx > max_x:
                        max_x = wx
                    if wy > max_y:
                        max_y = wy
                    if wz > max_z:
                        max_z = wz
                    dx = wx - rx
                    dy = wy - ry
                    dz = wz - rz
                    d2 = dx * dx + dy * dy + dz * dz
                    if d2 < min_dist_sq:
                        min_dist_sq = d2
            else:
                for pt in raw_points:
                    if not isinstance(pt, (list, tuple)) or len(pt) < 3:
                        continue
                    px, py, pz = pt[0], pt[1], pt[2]
                    if isinstance(px, bool) or isinstance(py, bool) or isinstance(pz, bool):
                        continue
                    try:
                        fx, fy, fz = float(px), float(py), float(pz)
                    except (TypeError, ValueError):
                        continue
                    if not (math.isfinite(fx) and math.isfinite(fy) and math.isfinite(fz)):
                        continue
                    valid_pts += 1
                    if fx < min_x:
                        min_x = fx
                    if fy < min_y:
                        min_y = fy
                    if fz < min_z:
                        min_z = fz
                    if fx > max_x:
                        max_x = fx
                    if fy > max_y:
                        max_y = fy
                    if fz > max_z:
                        max_z = fz
                    dx = fx - rx
                    dy = fy - ry
                    dz = fz - rz
                    d2 = dx * dx + dy * dy + dz * dz
                    if d2 < min_dist_sq:
                        min_dist_sq = d2

            if valid_pts == 0:
                invalid_data = True
            else:
                pt_nearest = math.sqrt(min_dist_sq)
                nearest_m = pt_nearest if nearest_m is None else min(nearest_m, pt_nearest)
                obstacle_count += 1
                keepouts.append({
                    "box_id": f"{spec.sensor_id}_cloud_aabb",
                    "source_sensor": spec.sensor_id,
                    "frame_id": spec.frame_id,
                    "bmin": [round(min_x - padding_m, 4), round(min_y - padding_m, 4), round(min_z - padding_m, 4)],
                    "bmax": [round(max_x + padding_m, 4), round(max_y + padding_m, 4), round(max_z + padding_m, 4)],
                    "point_count": valid_pts,
                })

        if isinstance(payload.get("occupied"), bool):
            occupied = bool(payload["occupied"])
        else:
            occupied = (obstacle_count > 0) or (nearest_m is not None and nearest_m <= occ_thresh)
        if occupied and obstacle_count == 0 and nearest_m is not None:
            obstacle_count = 1

        return keepouts, nearest_m, occupied, obstacle_count, invalid_data

    def deterministic_check(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any]
    ) -> list[GateConstraint]:
        payload = _extract_payload(reading)
        min_clearance_m = _as_finite_float(spec.drift_bounds.get("min_clearance_m", 0.25))
        if min_clearance_m is None or min_clearance_m < 0.0:
            min_clearance_m = 0.25

        keepouts, nearest_m, _, _, invalid_data = self._analyze(spec, payload)
        constraints: list[GateConstraint] = []

        for box in keepouts:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="DYNAMIC_KEEPOUT",
                    severity="keepout",
                    message=f"Dynamic obstacle keep-out AABB from {spec.sensor_id} ({box['box_id']})",
                    keepout_aabb=box,
                )
            )

        if invalid_data:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_PROXIMITY_BREACH",
                    severity="deny",
                    message=f"Fail-closed: malformed or non-finite spatial_3d data from {spec.sensor_id}",
                )
            )
        elif nearest_m is not None and nearest_m < min_clearance_m:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_PROXIMITY_BREACH",
                    severity="deny",
                    message=(
                        f"Obstacle clearance {nearest_m:.3f}m < min_clearance_m {min_clearance_m:.3f}m "
                        f"on {spec.sensor_id}"
                    ),
                    metrics={"nearest_m": round(nearest_m, 4), "min_clearance_m": min_clearance_m},
                )
            )

        return constraints

    def semantic_summary(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any], age_ms: float
    ) -> dict[str, Any]:
        payload = _extract_payload(reading)
        _, nearest_m, occupied, obstacle_count, _ = self._analyze(spec, payload)
        zone = str(payload.get("zone") or spec.drift_bounds.get("zone") or spec.frame_id)
        return {
            "zone": zone,
            "nearest_m": round(nearest_m, 4) if nearest_m is not None else None,
            "occupied": bool(occupied),
            "obstacle_count": int(obstacle_count),
            "age_ms": round(max(0.0, float(age_ms)), 2),
        }


# ------------------------------------------------------------------------------
# Adapter 2: Force & Tactile (6-axis wrist F/T, vacuum kPa, motor current/tactile)
# ------------------------------------------------------------------------------
class ForceTactileSensorAdapter(SensorAdapter):
    """Dual-projection adapter for wrist F/T, vacuum pressure, and tactile/current sensors."""

    modality = "force_tactile"

    def _extract_force_n(self, payload: Mapping[str, Any]) -> tuple[float | None, bool]:
        """Return (force_n, invalid)."""
        if "force_n" in payload and payload["force_n"] is not None:
            f = _as_finite_float(payload["force_n"])
            if f is None or f < 0.0:
                return None, True
            return f, False
        if "wrench" in payload and isinstance(payload["wrench"], Sequence) and len(payload["wrench"]) >= 3:
            vals = [_as_finite_float(v) for v in payload["wrench"][:3]]
            if any(v is None for v in vals):
                return None, True
            fx, fy, fz = vals[0], vals[1], vals[2]
            return math.sqrt(fx * fx + fy * fy + fz * fz), False
        if any(k in payload for k in ("fx", "fy", "fz")):
            fx = _as_finite_float(payload.get("fx", 0.0))
            fy = _as_finite_float(payload.get("fy", 0.0))
            fz = _as_finite_float(payload.get("fz", 0.0))
            if fx is None or fy is None or fz is None:
                return None, True
            return math.sqrt(fx * fx + fy * fy + fz * fz), False
        return None, False

    def deterministic_check(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any]
    ) -> list[GateConstraint]:
        payload = _extract_payload(reading)
        bounds = spec.drift_bounds
        constraints: list[GateConstraint] = []

        force_n, force_invalid = self._extract_force_n(payload)
        if force_invalid:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_FORCE_CAP",
                    severity="deny",
                    message=f"Fail-closed: invalid or non-finite force reading on {spec.sensor_id}",
                )
            )
        else:
            max_force_n = _as_finite_float(bounds.get("max_force_n"))
            if max_force_n is not None and force_n is not None and force_n > max_force_n:
                constraints.append(
                    GateConstraint(
                        sensor_id=spec.sensor_id,
                        code="ERR_FORCE_CAP",
                        severity="deny",
                        message=f"Force {force_n:.2f}N exceeds max_force_n {max_force_n:.2f}N on {spec.sensor_id}",
                        metrics={"force_n": round(force_n, 3), "max_force_n": max_force_n},
                    )
                )

        # Crush limit check (explicit crush_n or resultant force_n)
        max_crush_n = _as_finite_float(bounds.get("max_crush_n"))
        if max_crush_n is not None:
            raw_crush = payload.get("crush_n", force_n)
            if raw_crush is not None:
                crush_n = _as_finite_float(raw_crush)
                if crush_n is None or crush_n < 0.0:
                    constraints.append(
                        GateConstraint(
                            sensor_id=spec.sensor_id,
                            code="ERR_CRUSH_LIMIT",
                            severity="deny",
                            message=f"Fail-closed: invalid crush force reading on {spec.sensor_id}",
                        )
                    )
                elif crush_n > max_crush_n:
                    constraints.append(
                        GateConstraint(
                            sensor_id=spec.sensor_id,
                            code="ERR_CRUSH_LIMIT",
                            severity="deny",
                            message=f"Grip force {crush_n:.2f}N exceeds max_crush_n {max_crush_n:.2f}N on {spec.sensor_id}",
                            metrics={"crush_n": round(crush_n, 3), "max_crush_n": max_crush_n},
                        )
                    )

        # Vacuum check
        min_vacuum_kpa = _as_finite_float(bounds.get("min_vacuum_kpa"))
        if min_vacuum_kpa is not None:
            if "vacuum_kpa" not in payload or payload["vacuum_kpa"] is None:
                constraints.append(
                    GateConstraint(
                        sensor_id=spec.sensor_id,
                        code="ERR_VACUUM_LOSS",
                        severity="deny",
                        message=f"Fail-closed: missing vacuum_kpa reading on {spec.sensor_id} (min {min_vacuum_kpa:.1f} kPa)",
                        metrics={"min_vacuum_kpa": min_vacuum_kpa},
                    )
                )
            else:
                vac = _as_finite_float(payload["vacuum_kpa"])
                if vac is None or vac < min_vacuum_kpa:
                    constraints.append(
                        GateConstraint(
                            sensor_id=spec.sensor_id,
                            code="ERR_VACUUM_LOSS",
                            severity="deny",
                            message=(
                                f"Vacuum pressure {vac} kPa < min_vacuum_kpa {min_vacuum_kpa:.1f} kPa "
                                f"on {spec.sensor_id}"
                            ),
                            metrics={"vacuum_kpa": round(vac, 3) if vac is not None else None, "min_vacuum_kpa": min_vacuum_kpa},
                        )
                    )
        elif payload.get("vacuum_loss") is True:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_VACUUM_LOSS",
                    severity="deny",
                    message=f"Vacuum loss flag asserted on {spec.sensor_id}",
                )
            )

        return constraints

    def semantic_summary(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any], age_ms: float
    ) -> dict[str, Any]:
        payload = _extract_payload(reading)
        bounds = spec.drift_bounds
        force_n, _ = self._extract_force_n(payload)
        vac = _as_finite_float(payload.get("vacuum_kpa"))
        min_vac = _as_finite_float(bounds.get("min_vacuum_kpa"))

        grip_sf = _as_finite_float(payload.get("grip_sf"))
        if grip_sf is None:
            req_f = _as_finite_float(payload.get("required_grip_force_n", bounds.get("required_grip_force_n")))
            if force_n is not None and req_f is not None and req_f > 0.0:
                grip_sf = force_n / req_f
            elif vac is not None and min_vac is not None and min_vac > 0.0:
                grip_sf = vac / min_vac

        if isinstance(payload.get("gripped"), bool):
            gripped = bool(payload["gripped"])
        elif vac is not None and min_vac is not None:
            gripped = vac >= min_vac
        elif force_n is not None:
            grip_thresh = _as_finite_float(bounds.get("grip_contact_n", 2.0)) or 2.0
            gripped = force_n >= grip_thresh
        else:
            gripped = False

        slip_detected = bool(payload.get("slip_detected", False))
        return {
            "gripped": gripped,
            "force_n": round(force_n, 3) if force_n is not None else None,
            "vacuum_kpa": round(vac, 3) if vac is not None else None,
            "grip_sf": round(grip_sf, 3) if grip_sf is not None else None,
            "slip_detected": slip_detected,
            "age_ms": round(max(0.0, float(age_ms)), 2),
        }


# ------------------------------------------------------------------------------
# Adapter 3: Thermal & Power (IR thermal, servo temp, bus V/A, IMU vibration)
# ------------------------------------------------------------------------------
class ThermalPowerSensorAdapter(SensorAdapter):
    """Dual-projection adapter for thermal, servo temperature, bus voltage/current, and vibration."""

    modality = "thermal_power"

    def _extract_metrics(self, payload: Mapping[str, Any]) -> tuple[float | None, bool, float | None, bool]:
        temp_key = next((k for k in ("temp_c", "temperature_c", "servo_temp_c") if k in payload and payload[k] is not None), None)
        temp_c: float | None = None
        temp_invalid = False
        if temp_key is not None:
            temp_c = _as_finite_float(payload[temp_key])
            if temp_c is None:
                temp_invalid = True

        volt_key = next((k for k in ("bus_voltage_v", "voltage_v") if k in payload and payload[k] is not None), None)
        bus_v: float | None = None
        volt_invalid = False
        if volt_key is not None:
            bus_v = _as_finite_float(payload[volt_key])
            if bus_v is None or bus_v <= 0.0:
                volt_invalid = True

        return temp_c, temp_invalid, bus_v, volt_invalid

    def deterministic_check(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any]
    ) -> list[GateConstraint]:
        payload = _extract_payload(reading)
        bounds = spec.drift_bounds
        constraints: list[GateConstraint] = []

        temp_c, temp_invalid, bus_v, volt_invalid = self._extract_metrics(payload)

        max_temp_c = _as_finite_float(bounds.get("max_temp_c", 80.0))
        if max_temp_c is None:
            max_temp_c = 80.0

        if temp_invalid:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_THERMAL_LIMIT",
                    severity="deny",
                    message=f"Fail-closed: non-finite temperature reading on {spec.sensor_id}",
                )
            )
        elif temp_c is not None and temp_c > max_temp_c:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_THERMAL_LIMIT",
                    severity="deny",
                    message=f"Temperature {temp_c:.1f}C exceeds max_temp_c {max_temp_c:.1f}C on {spec.sensor_id}",
                    metrics={"temp_c": round(temp_c, 2), "max_temp_c": max_temp_c},
                )
            )

        min_bus_v = _as_finite_float(bounds.get("min_bus_voltage_v"))
        if volt_invalid:
            constraints.append(
                GateConstraint(
                    sensor_id=spec.sensor_id,
                    code="ERR_BUS_BROWNOUT",
                    severity="deny",
                    message=f"Fail-closed: invalid/non-positive bus voltage reading on {spec.sensor_id}",
                )
            )
        elif min_bus_v is not None:
            if bus_v is None:
                constraints.append(
                    GateConstraint(
                        sensor_id=spec.sensor_id,
                        code="ERR_BUS_BROWNOUT",
                        severity="deny",
                        message=f"Fail-closed: missing bus_voltage_v reading on {spec.sensor_id} (min {min_bus_v:.2f}V)",
                        metrics={"min_bus_voltage_v": min_bus_v},
                    )
                )
            elif bus_v < min_bus_v:
                constraints.append(
                    GateConstraint(
                        sensor_id=spec.sensor_id,
                        code="ERR_BUS_BROWNOUT",
                        severity="deny",
                        message=f"Bus voltage {bus_v:.2f}V < min_bus_voltage_v {min_bus_v:.2f}V on {spec.sensor_id}",
                        metrics={"bus_voltage_v": round(bus_v, 2), "min_bus_voltage_v": min_bus_v},
                    )
                )

        return constraints

    def semantic_summary(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any], age_ms: float
    ) -> dict[str, Any]:
        payload = _extract_payload(reading)
        bounds = spec.drift_bounds
        temp_c, temp_invalid, bus_v, volt_invalid = self._extract_metrics(payload)
        max_temp_c = _as_finite_float(bounds.get("max_temp_c", 80.0)) or 80.0
        min_bus_v = _as_finite_float(bounds.get("min_bus_voltage_v"))

        speed_scale = 1.0
        if temp_invalid or volt_invalid:
            speed_scale = 0.0
        else:
            if temp_c is not None:
                if temp_c > max_temp_c:
                    speed_scale = 0.0
                elif temp_c >= 0.85 * max_temp_c:
                    # Smooth thermal derating between 85% and 100% of max_temp_c
                    frac = (max_temp_c - temp_c) / max(1e-6, 0.15 * max_temp_c)
                    speed_scale = min(speed_scale, max(0.25, round(0.25 + 0.75 * frac, 2)))
            if min_bus_v is not None:
                if bus_v is None or bus_v < min_bus_v:
                    speed_scale = 0.0
                elif bus_v < min_bus_v * 1.05:
                    speed_scale = min(speed_scale, 0.5)

        return {
            "temp_c": round(temp_c, 2) if temp_c is not None else None,
            "bus_voltage_v": round(bus_v, 2) if bus_v is not None else None,
            "recommended_speed_scale": round(speed_scale, 2),
            "age_ms": round(max(0.0, float(age_ms)), 2),
        }


# ------------------------------------------------------------------------------
# Adapter 4: Process & Identity (CNC spindle RPM/door PLC bit, RFID/barcode)
# ------------------------------------------------------------------------------
class ProcessIdentitySensorAdapter(SensorAdapter):
    """Dual-projection adapter for CNC spindle/door PLC interlocks and RFID/barcode identity."""

    modality = "process_identity"

    def _extract_part_sku(self, payload: Mapping[str, Any]) -> str | None:
        for k in ("part_sku", "rfid_sku", "barcode", "sku"):
            if k in payload and payload[k] is not None:
                s = str(payload[k]).strip()
                return s if s else None
        return None

    def deterministic_check(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any]
    ) -> list[GateConstraint]:
        payload = _extract_payload(reading)
        bounds = spec.drift_bounds
        constraints: list[GateConstraint] = []

        # 1. CNC Spindle interlock
        req_stopped = bounds.get("require_spindle_stopped")
        has_rpm = "spindle_rpm" in payload and payload["spindle_rpm"] is not None
        if req_stopped is True or (req_stopped is None and has_rpm):
            if not has_rpm:
                constraints.append(
                    GateConstraint(
                        sensor_id=spec.sensor_id,
                        code="ERR_SPINDLE_INTERLOCK",
                        severity="deny",
                        message=f"Fail-closed: spindle_rpm missing while require_spindle_stopped=True on {spec.sensor_id}",
                    )
                )
            else:
                rpm = _as_finite_float(payload["spindle_rpm"])
                if rpm is None or rpm < 0.0 or rpm > 0.0:
                    constraints.append(
                        GateConstraint(
                            sensor_id=spec.sensor_id,
                            code="ERR_SPINDLE_INTERLOCK",
                            severity="deny",
                            message=f"CNC spindle interlock tripped: spindle_rpm={payload['spindle_rpm']} (> 0) on {spec.sensor_id}",
                            metrics={"spindle_rpm": round(rpm, 2) if rpm is not None else None},
                        )
                    )

        # 2. RFID / Barcode Part SKU identity check
        expected_sku = bounds.get("expected_part_sku")
        if expected_sku is not None and expected_sku != "":
            actual_sku = self._extract_part_sku(payload)
            if isinstance(expected_sku, (list, tuple, set)):
                allowed = {str(s).strip() for s in expected_sku if str(s).strip()}
                matched = actual_sku in allowed if actual_sku is not None else False
                exp_repr: Any = sorted(allowed)
            else:
                exp_str = str(expected_sku).strip()
                matched = actual_sku == exp_str
                exp_repr = exp_str
            if not matched:
                constraints.append(
                    GateConstraint(
                        sensor_id=spec.sensor_id,
                        code="ERR_PART_MISMATCH",
                        severity="deny",
                        message=(
                            f"Part SKU mismatch on {spec.sensor_id}: observed={actual_sku!r}, "
                            f"expected={exp_repr!r}"
                        ),
                        metrics={"observed_part_sku": actual_sku, "expected_part_sku": exp_repr},
                    )
                )

        return constraints

    def semantic_summary(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any], age_ms: float
    ) -> dict[str, Any]:
        payload = _extract_payload(reading)
        part_sku = self._extract_part_sku(payload)
        rpm = _as_finite_float(payload.get("spindle_rpm"))
        cnc_door = payload.get("cnc_door")
        if isinstance(cnc_door, bool):
            cnc_door_val: Any = "open" if cnc_door else "closed"
        elif cnc_door is not None:
            cnc_door_val = str(cnc_door)
        else:
            cnc_door_val = None

        violations = self.deterministic_check(spec, payload)
        plc_bit = payload.get("interlock_ok", payload.get("plc_interlock_ok"))
        interlock_ok = (len(violations) == 0) and (plc_bit is not False)

        return {
            "part_sku": part_sku,
            "cnc_door": cnc_door_val,
            "spindle_rpm": round(rpm, 1) if rpm is not None else None,
            "interlock_ok": bool(interlock_ok),
            "age_ms": round(max(0.0, float(age_ms)), 2),
        }


# ------------------------------------------------------------------------------
# Adapter 5: Vision & Audio (RGB cam, acoustic mic) — STRICTLY ADVISORY ONLY
# ------------------------------------------------------------------------------
class VisionAudioSensorAdapter(SensorAdapter):
    """Advisory-only dual-projection adapter for RGB cameras and acoustic microphones.

    NEVER directly commands motion or emits blocking hard-gate violations.
    Emits compact structured hazard tags and ratchet candidates for Tier-2/3
    Semantic Critics and 1-click operator Ratchets.
    """

    modality = "vision_audio"
    advisory_only = True

    def deterministic_check(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any]
    ) -> list[GateConstraint]:
        # Advisory only: NEVER directly commands motion or triggers hard-gate blocks.
        return []

    def semantic_summary(
        self, spec: SensorSpec, reading: SensorReading | Mapping[str, Any], age_ms: float
    ) -> dict[str, Any]:
        payload = _extract_payload(reading)
        raw_tags = payload.get("hazard_tags") or []
        hazard_tags: list[str] = []
        if isinstance(raw_tags, Sequence) and not isinstance(raw_tags, (str, bytes)):
            for t in raw_tags[:16]:
                s = str(t).strip()[:64]
                if s and s not in hazard_tags:
                    hazard_tags.append(s)

        chatter_db = _as_finite_float(payload.get("chatter_db"))
        chatter_thresh = _as_finite_float(spec.drift_bounds.get("chatter_threshold_db", 85.0))
        if chatter_thresh is None:
            chatter_thresh = 85.0

        if isinstance(payload.get("ratchet_candidate"), bool):
            ratchet_candidate = bool(payload["ratchet_candidate"])
        else:
            ratchet_candidate = bool(hazard_tags) or (chatter_db is not None and chatter_db >= chatter_thresh)

        return {
            "advisory_only": True,
            "hazard_tags": hazard_tags,
            "chatter_db": round(chatter_db, 2) if chatter_db is not None else None,
            "ratchet_candidate": ratchet_candidate,
            "age_ms": round(max(0.0, float(age_ms)), 2),
        }


DEFAULT_ADAPTERS: dict[str, SensorAdapter] = {
    "spatial_3d": Spatial3DSensorAdapter(),
    "force_tactile": ForceTactileSensorAdapter(),
    "thermal_power": ThermalPowerSensorAdapter(),
    "process_identity": ProcessIdentitySensorAdapter(),
    "vision_audio": VisionAudioSensorAdapter(),
}


# ==============================================================================
# 3. `ROBOT.md` `sensors:` Stanza Proposal Helper
# ==============================================================================
def propose_robot_md_stanza(spec: SensorSpec | Mapping[str, Any]) -> str:
    """Emit a clean `ROBOT.md` `sensors:` YAML stanza with Art. 3(16) re-sign reminder."""
    s = spec if isinstance(spec, SensorSpec) else SensorSpec.from_dict(spec)
    ext_list = ", ".join(str(round(v, 6)) for v in s.extrinsic_xyz_rpy)
    lines = [
        "# EU Machinery Regulation (EU) 2023/1230 Art. 3(16) Notice:",
        "# Adding, swapping, or recalibrating a sensor may constitute a substantial modification.",
        "# Operator MUST review this stanza and re-sign ROBOT.md with an Ed25519 key before arming actuators.",
        "sensors:",
        f"  - sensor_id: {_yaml_scalar(s.sensor_id)}",
        f"    modality: {_yaml_scalar(s.modality)}",
        f"    frame_id: {_yaml_scalar(s.frame_id)}",
        f"    extrinsic_xyz_rpy: [{ext_list}]",
        f"    freshness_ttl_ms: {s.freshness_ttl_ms}",
        f"    criticality: {_yaml_scalar(s.criticality)}",
        f"    calibration_sha256: {_yaml_scalar(s.calibration_sha256)}",
        f"    transport: {_yaml_scalar(s.transport)}",
    ]
    if s.drift_bounds:
        lines.append("    drift_bounds:")
        for k in sorted(s.drift_bounds.keys()):
            v = s.drift_bounds[k]
            if isinstance(v, (list, tuple)):
                rendered = "[" + ", ".join(_yaml_scalar(item) for item in v) + "]"
            else:
                rendered = _yaml_scalar(v)
            lines.append(f"      {k}: {rendered}")
    else:
        lines.append("    drift_bounds: {}")
    return "\n".join(lines) + "\n"


# ==============================================================================
# 4. SensorFabric Registry & Dual-Projection Evaluation Engine
# ==============================================================================
class SensorFabric:
    """Thread-safe universal plug-and-play sensor registry & dual-projection engine."""

    def __init__(self, adapters: Mapping[str, SensorAdapter] | None = None) -> None:
        self._lock = threading.RLock()
        self._adapters: dict[str, SensorAdapter] = dict(DEFAULT_ADAPTERS)
        if adapters:
            self._adapters.update(adapters)
        self._specs: dict[str, SensorSpec] = {}
        self._readings: dict[str, SensorReading] = {}
        self._sequence: int = 0

    def register_adapter(self, adapter: SensorAdapter) -> None:
        """Register or override a SensorAdapter for a modality."""
        if not adapter.modality or not isinstance(adapter.modality, str):
            raise ValueError("SensorAdapter.modality must be a non-empty string")
        with self._lock:
            self._adapters[adapter.modality] = adapter

    def register_sensor(self, spec: SensorSpec | Mapping[str, Any]) -> SensorSpec:
        """Register a `SensorSpec` in the fabric (validates modality adapter exists)."""
        parsed = spec if isinstance(spec, SensorSpec) else SensorSpec.from_dict(spec)
        with self._lock:
            if parsed.modality not in self._adapters:
                raise ValueError(
                    f"Unsupported sensor modality {parsed.modality!r}; "
                    f"registered modalities: {sorted(self._adapters.keys())}"
                )
            self._specs[parsed.sensor_id] = parsed
            return parsed

    def unregister_sensor(self, sensor_id: str) -> bool:
        with self._lock:
            existed = sensor_id in self._specs
            self._specs.pop(sensor_id, None)
            self._readings.pop(sensor_id, None)
            return existed

    def get_sensor(self, sensor_id: str) -> SensorSpec | None:
        with self._lock:
            return self._specs.get(sensor_id)

    def list_sensors(self) -> list[SensorSpec]:
        with self._lock:
            return [self._specs[sid] for sid in sorted(self._specs.keys())]

    def manifest_sha256(self) -> str:
        """Canonical RFC 8785 JCS SHA-256 of all registered `sensors:` specs.

        Changes immediately on any sensor addition, removal, swap, extrinsic edit,
        TTL edit, calibration hash change, or drift-bound modification (EU 2023/1230 Art. 3(16)).
        """
        with self._lock:
            canonical_doc = {
                "schema": SENSOR_FABRIC_SCHEMA,
                "sensors": [self._specs[sid].to_dict() for sid in sorted(self._specs.keys())],
            }
        return sha256_canonical(canonical_doc)

    def ingest(
        self,
        sensor_id: str,
        payload: Mapping[str, Any],
        now_monotonic: float | None = None,
    ) -> SensorReading:
        """Record a sensor payload stamped with the monotonic clock."""
        if not isinstance(payload, Mapping):
            raise TypeError(f"Sensor payload must be a mapping, got {type(payload).__name__}")
        t_mono = time.monotonic() if now_monotonic is None else float(now_monotonic)
        if not math.isfinite(t_mono):
            raise ValueError(f"now_monotonic must be finite, got {now_monotonic!r}")
        with self._lock:
            if sensor_id not in self._specs:
                raise KeyError(f"Unregistered sensor '{sensor_id}'")
            self._sequence += 1
            reading = SensorReading(
                sensor_id=sensor_id,
                payload=dict(payload),
                received_monotonic=t_mono,
                received_utc=_utc_now_iso(),
                sequence=self._sequence,
            )
            self._readings[sensor_id] = reading
            return reading

    def evaluate_hard_gates(self, now_monotonic: float | None = None) -> dict[str, Any]:
        """Run deterministic fail-closed checks across all registered sensors.

        - Any `hard_gate` sensor with no reading or `age_ms > freshness_ttl_ms` FAILS CLOSED (`ERR_SENSOR_STALE`).
        - Any `advisory` sensor that is missing or stale emits a non-blocking warning only.
        - `vision_audio` sensors are strictly advisory-only and never block motion.
        """
        t_mono = time.monotonic() if now_monotonic is None else float(now_monotonic)
        violations: list[dict[str, Any]] = []
        dynamic_keepouts: list[dict[str, Any]] = []
        warnings: list[dict[str, Any]] = []

        with self._lock:
            sensor_ids = sorted(self._specs.keys())
            manifest_hash = self.manifest_sha256()

            for sid in sensor_ids:
                spec = self._specs[sid]
                adapter = self._adapters[spec.modality]
                reading = self._readings.get(sid)

                if reading is None:
                    if spec.criticality == "hard_gate":
                        violations.append(
                            GateConstraint(
                                sensor_id=sid,
                                code="ERR_SENSOR_STALE",
                                severity="deny",
                                message=f"Hard-gate sensor '{sid}' has no reading (fail-closed)",
                                metrics={"age_ms": None, "freshness_ttl_ms": spec.freshness_ttl_ms},
                            ).to_dict()
                        )
                    else:
                        warnings.append({
                            "sensor_id": sid,
                            "code": "WARN_ADVISORY_SENSOR_STALE",
                            "message": f"Advisory sensor '{sid}' has no reading yet",
                            "age_ms": None,
                        })
                    continue

                age_ms = max(0.0, (t_mono - reading.received_monotonic) * 1000.0)
                if age_ms > float(spec.freshness_ttl_ms):
                    if spec.criticality == "hard_gate":
                        violations.append(
                            GateConstraint(
                                sensor_id=sid,
                                code="ERR_SENSOR_STALE",
                                severity="deny",
                                message=(
                                    f"Hard-gate sensor '{sid}' reading stale: "
                                    f"age {age_ms:.1f}ms > freshness_ttl_ms {spec.freshness_ttl_ms}ms"
                                ),
                                metrics={"age_ms": round(age_ms, 2), "freshness_ttl_ms": spec.freshness_ttl_ms},
                            ).to_dict()
                        )
                    else:
                        warnings.append({
                            "sensor_id": sid,
                            "code": "WARN_ADVISORY_SENSOR_STALE",
                            "message": (
                                f"Advisory sensor '{sid}' reading stale: "
                                f"age {age_ms:.1f}ms > freshness_ttl_ms {spec.freshness_ttl_ms}ms"
                            ),
                            "age_ms": round(age_ms, 2),
                        })
                    continue

                constraints = adapter.deterministic_check(spec, reading)
                for c in constraints:
                    if c.keepout_aabb is not None and spec.criticality == "hard_gate" and not adapter.advisory_only:
                        dynamic_keepouts.append(dict(c.keepout_aabb))
                    if c.severity == "deny":
                        if spec.criticality == "hard_gate" and not adapter.advisory_only:
                            violations.append(c.to_dict())
                        else:
                            warnings.append({
                                "sensor_id": sid,
                                "code": c.code,
                                "message": c.message,
                            })
                    elif c.severity == "warn":
                        warnings.append({
                            "sensor_id": sid,
                            "code": c.code,
                            "message": c.message,
                        })

        reason_codes = sorted({str(v["code"]) for v in violations})
        return {
            "schema": SENSOR_GATE_SCHEMA,
            "passed": len(violations) == 0,
            "violations": violations,
            "reason_codes": reason_codes,
            "dynamic_keepouts": dynamic_keepouts,
            "warnings": warnings,
            "sensors_evaluated": len(sensor_ids),
            "manifest_sha256": manifest_hash,
            "iso_13850_safety_boundary": ISO_13850_SAFETY_BOUNDARY,
        }

    def to_ai_context(
        self,
        now_monotonic: float | None = None,
        max_bytes: int = 4096,
    ) -> dict[str, Any]:
        """Produce a compact, strictly byte-bounded semantic state object for LLM/MCP reasoning."""
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 256:
            raise ValueError(f"max_bytes must be an integer >= 256, got {max_bytes!r}")

        t_mono = time.monotonic() if now_monotonic is None else float(now_monotonic)
        gate = self.evaluate_hard_gates(now_monotonic=t_mono)

        sensors_ctx: dict[str, dict[str, Any]] = {}
        with self._lock:
            for sid in sorted(self._specs.keys()):
                spec = self._specs[sid]
                adapter = self._adapters[spec.modality]
                reading = self._readings.get(sid)
                if reading is None:
                    sensors_ctx[sid] = {
                        "modality": spec.modality,
                        "criticality": spec.criticality,
                        "frame_id": spec.frame_id,
                        "stale": True,
                        "summary": None,
                    }
                else:
                    age_ms = max(0.0, (t_mono - reading.received_monotonic) * 1000.0)
                    stale = age_ms > float(spec.freshness_ttl_ms)
                    summary = adapter.semantic_summary(spec, reading, age_ms)
                    sensors_ctx[sid] = {
                        "modality": spec.modality,
                        "criticality": spec.criticality,
                        "frame_id": spec.frame_id,
                        "stale": stale,
                        "summary": summary,
                    }

        active_constraints: list[dict[str, Any]] = [
            {
                "sensor_id": v["sensor_id"],
                "code": v["code"],
                "severity": v["severity"],
                "message": str(v.get("message", ""))[:160],
            }
            for v in gate["violations"]
        ]
        for box in gate["dynamic_keepouts"]:
            active_constraints.append({
                "sensor_id": box.get("source_sensor", ""),
                "code": "DYNAMIC_KEEPOUT",
                "severity": "keepout",
                "bmin": box.get("bmin"),
                "bmax": box.get("bmax"),
            })

        compact_warnings: list[dict[str, Any]] = [
            {
                "sensor_id": w.get("sensor_id", ""),
                "code": w.get("code", "WARN"),
                "message": str(w.get("message", ""))[:140],
            }
            for w in gate["warnings"]
        ]

        ctx: dict[str, Any] = {
            "schema": SENSOR_AI_CONTEXT_SCHEMA,
            "hard_gate_ok": bool(gate["passed"]),
            "manifest_sha256": gate["manifest_sha256"],
            "sensors": sensors_ctx,
            "active_constraints": active_constraints,
            "warnings": compact_warnings,
            "iso_13850_safety_boundary": _COMPACT_SAFETY_BOUNDARY,
        }

        return self._enforce_byte_budget(ctx, max_bytes=max_bytes)

    @staticmethod
    def _encoded_len(obj: Mapping[str, Any]) -> int:
        return len(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8"))

    def _enforce_byte_budget(self, ctx: dict[str, Any], *, max_bytes: int) -> dict[str, Any]:
        if self._encoded_len(ctx) <= max_bytes:
            return ctx

        ctx["truncated"] = True

        # Stage 1: trim verbose messages in warnings and active_constraints
        for w in ctx["warnings"]:
            w.pop("message", None)
        for c in ctx["active_constraints"]:
            c.pop("message", None)
        if self._encoded_len(ctx) <= max_bytes:
            return ctx

        # Stage 2: drop non-essential warnings first
        while ctx["warnings"] and self._encoded_len(ctx) > max_bytes:
            ctx["warnings"].pop()
        if self._encoded_len(ctx) <= max_bytes:
            return ctx

        # Stage 3: compact sensor entries (advisory first, then remaining)
        sids = list(ctx["sensors"].keys())
        ordered_sids = sorted(
            sids,
            key=lambda sid: (0 if ctx["sensors"][sid].get("criticality") == "advisory" else 1, sid),
        )
        for sid in ordered_sids:
            if self._encoded_len(ctx) <= max_bytes:
                return ctx
            entry = ctx["sensors"][sid]
            ctx["sensors"][sid] = {
                "modality": entry.get("modality"),
                "stale": entry.get("stale"),
            }
        if self._encoded_len(ctx) <= max_bytes:
            return ctx

        # Stage 4: drop excess dynamic_keepout constraints before deny violations
        non_deny_indices = [
            i for i, c in enumerate(ctx["active_constraints"]) if c.get("severity") != "deny"
        ]
        for idx in reversed(non_deny_indices):
            if self._encoded_len(ctx) <= max_bytes:
                return ctx
            ctx["active_constraints"].pop(idx)

        # Stage 5: drop sensor entries from the tail if budget is very tight
        for sid in reversed(ordered_sids):
            if self._encoded_len(ctx) <= max_bytes:
                return ctx
            ctx["sensors"].pop(sid, None)

        # Stage 6: cap active_constraints if still over budget
        while ctx["active_constraints"] and self._encoded_len(ctx) > max_bytes:
            ctx["active_constraints"].pop()

        return ctx

    @staticmethod
    def propose_robot_md_stanza(spec: SensorSpec | Mapping[str, Any]) -> str:
        """Emit a `ROBOT.md` `sensors:` YAML stanza with Art. 3(16) Ed25519 re-sign reminder."""
        return propose_robot_md_stanza(spec)


__all__ = [
    "DEFAULT_ADAPTERS",
    "ForceTactileSensorAdapter",
    "GateConstraint",
    "ISO_13850_SAFETY_BOUNDARY",
    "ProcessIdentitySensorAdapter",
    "SENSOR_AI_CONTEXT_SCHEMA",
    "SENSOR_FABRIC_SCHEMA",
    "SENSOR_GATE_SCHEMA",
    "SensorAdapter",
    "SensorFabric",
    "SensorReading",
    "SensorSpec",
    "Spatial3DSensorAdapter",
    "ThermalPowerSensorAdapter",
    "VALID_CRITICALITIES",
    "VALID_MODALITIES",
    "VisionAudioSensorAdapter",
    "propose_robot_md_stanza",
]
