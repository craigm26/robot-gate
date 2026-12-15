"""Live Qwiic MLX90640 / AMG8833 thermal array store and Unix socket client for MicroDuck.

Models Pollen Robotics' `tofd` separation pattern (`duckkit/Sources/DuckKit/DuckToF.swift`):
  - On MicroDuck, `thermald` owns the Qwiic MLX90640 (I2C 0x33 on `/dev/i2c-pihat`, 32x24,
    110x75 deg FOV, -40..300 C) on its own `/run/thermald.sock` socket — completely decoupled
    from `robotd`'s 50 Hz locomotion control loop.
  - `robot-gate` ingests live frames over `POST /v1/microduck/thermal` (or pulls from
    `/run/thermald.sock`), validates finite temperatures and sensor health fail-closed, fuses
    hotspot bearings with MicroDuck's central 45x45 deg 8x8 VL53L5CX ToF grid when supplied,
    and serves both full 24x32 grids (`GET /v1/microduck/thermal`) and compact zero-pixel
    summaries (`?include_grid=false` and inside `GET /v1/microduck/status`).

Safety boundary:
  - Strictly 0 PL/SIL software perception telemetry.
  - Never widens signed `ROBOT.md` / Envelope 0.2 bounds, never overrides a deterministic
    `DENY` or `HOLD`, and never replaces a hardwired ISO 13850 emergency stop.
  - Fail-closed sensor trustworthiness: a failed I2C read (`status != "ok"` or
    `valid_fraction < 0.5`) or stale frame (`age_s > max_age_s`) is explicitly marked
    `trustworthy=False` / `stale=True` and NEVER silently reported as "cool / all clear".
"""

from __future__ import annotations

from collections import deque
import datetime
import json
import math
import socket
import threading
import time
from typing import Any, Mapping, Sequence

from . import SAFETY_BOUNDARY_STATEMENT

THERMAL_FRAME_SCHEMA: str = "graft.microduck_thermal/0.1"
SAFETY_CREDIT: str = "0_PL_SIL"

MLX90640_SENSOR: str = "mlx90640_qwiic_110deg"
MLX90640_ROWS: int = 24
MLX90640_COLS: int = 32
MLX90640_HFOV_DEG: float = 110.0
MLX90640_VFOV_DEG: float = 75.0
MLX90640_DEFAULT_ADDR: str = "0x33"
MLX90640_DEFAULT_BUS: str = "/dev/i2c-pihat"
MLX90640_MIN_C: float = -40.0
MLX90640_MAX_C: float = 300.0

AMG8833_SENSOR: str = "amg8833_qwiic_60deg"
AMG8833_ROWS: int = 8
AMG8833_COLS: int = 8
AMG8833_HFOV_DEG: float = 60.0
AMG8833_VFOV_DEG: float = 60.0
AMG8833_DEFAULT_ADDR: str = "0x69"
AMG8833_MIN_C: float = 0.0
AMG8833_MAX_C: float = 80.0

DEFAULT_THERMALD_SOCKET: str = "/run/thermald.sock"
DEFAULT_THERMAL_TTL_S: float = 5.0
DEFAULT_HOTSPOT_THRESHOLD_C: float = 55.0
DEFAULT_COLD_LEAK_THRESHOLD_C: float = 14.5
MIN_VALID_FRACTION: float = 0.5

VALID_THERMAL_SENSORS: frozenset[str] = frozenset({MLX90640_SENSOR, AMG8833_SENSOR})
VALID_THERMAL_STATUSES: frozenset[str] = frozenset({"ok", "degraded", "i2c_error", "unavailable"})


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check_finite_number(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
        raise ValueError(f"{name} must be a finite number (got {val!r})")
    return float(val)


def _extract_grid(payload: Mapping[str, Any]) -> tuple[str, int, int, list[list[float]]]:
    """Validate and extract a 2D temperature matrix from MLX90640 (24x32) or AMG8833 (8x8) payloads."""
    raw_sensor = str(payload.get("sensor") or "").strip().lower()

    if "grid_24x32_c" in payload and payload["grid_24x32_c"] is not None:
        raw_grid = payload["grid_24x32_c"]
        sensor = raw_sensor or MLX90640_SENSOR
        expected_rows, expected_cols = MLX90640_ROWS, MLX90640_COLS
    elif "grid_8x8_c" in payload and payload["grid_8x8_c"] is not None:
        raw_grid = payload["grid_8x8_c"]
        sensor = raw_sensor or AMG8833_SENSOR
        expected_rows, expected_cols = AMG8833_ROWS, AMG8833_COLS
    elif "grid_c" in payload and payload["grid_c"] is not None:
        raw_grid = payload["grid_c"]
        if not isinstance(raw_grid, list) or not raw_grid:
            raise ValueError("grid_c must be a non-empty 2D list of finite temperatures")
        expected_rows = len(raw_grid)
        expected_cols = len(raw_grid[0]) if isinstance(raw_grid[0], list) else 0
        sensor = raw_sensor or (AMG8833_SENSOR if (expected_rows, expected_cols) == (8, 8) else MLX90640_SENSOR)
    elif "temps_c" in payload and payload["temps_c"] is not None:
        flat = payload["temps_c"]
        if not isinstance(flat, list) or not flat:
            raise ValueError("temps_c must be a non-empty list of finite temperatures")
        rows_raw = payload.get("rows")
        cols_raw = payload.get("cols")
        if rows_raw is not None and cols_raw is not None:
            if isinstance(rows_raw, bool) or isinstance(cols_raw, bool):
                raise ValueError("rows and cols must be integers")
            expected_rows = int(rows_raw)
            expected_cols = int(cols_raw)
        elif len(flat) == MLX90640_ROWS * MLX90640_COLS:
            expected_rows, expected_cols = MLX90640_ROWS, MLX90640_COLS
        elif len(flat) == AMG8833_ROWS * AMG8833_COLS:
            expected_rows, expected_cols = AMG8833_ROWS, AMG8833_COLS
        else:
            raise ValueError(
                f"temps_c length {len(flat)} does not match MLX90640 (768) or AMG8833 (64)"
            )
        if len(flat) != expected_rows * expected_cols:
            raise ValueError(
                f"temps_c length {len(flat)} does not match rows*cols ({expected_rows}*{expected_cols})"
            )
        raw_grid = [
            flat[r * expected_cols : (r + 1) * expected_cols]
            for r in range(expected_rows)
        ]
        sensor = raw_sensor or (AMG8833_SENSOR if (expected_rows, expected_cols) == (8, 8) else MLX90640_SENSOR)
    else:
        raise ValueError(
            "thermal payload must include one of 'grid_24x32_c', 'grid_8x8_c', 'grid_c', or 'temps_c'"
        )

    if sensor not in VALID_THERMAL_SENSORS:
        raise ValueError(f"unsupported thermal sensor {sensor!r} (expected one of {sorted(VALID_THERMAL_SENSORS)})")

    if sensor == MLX90640_SENSOR and (expected_rows, expected_cols) != (MLX90640_ROWS, MLX90640_COLS):
        raise ValueError(
            f"{MLX90640_SENSOR} requires shape 24x32, got {expected_rows}x{expected_cols}"
        )
    if sensor == AMG8833_SENSOR and (expected_rows, expected_cols) != (AMG8833_ROWS, AMG8833_COLS):
        raise ValueError(
            f"{AMG8833_SENSOR} requires shape 8x8, got {expected_rows}x{expected_cols}"
        )

    if not isinstance(raw_grid, list) or len(raw_grid) != expected_rows:
        raise ValueError(f"thermal grid must have exactly {expected_rows} rows")

    grid: list[list[float]] = []
    for r_idx, row in enumerate(raw_grid):
        if not isinstance(row, list) or len(row) != expected_cols:
            raise ValueError(f"thermal grid row {r_idx} must have exactly {expected_cols} columns")
        out_row: list[float] = []
        for c_idx, val in enumerate(row):
            out_row.append(_check_finite_number(val, f"grid[{r_idx}][{c_idx}]"))
        grid.append(out_row)

    return sensor, expected_rows, expected_cols, grid


def _fuse_tof_hotspot_dist(
    tof_grid_8x8_m: Any,
    *,
    hotspot_az_deg: float,
    hotspot_el_deg: float,
) -> float | None:
    """Project hotspot (az, el) into MicroDuck's central 45x45 deg 8x8 VL53L5CX ToF cone."""
    if tof_grid_8x8_m is None:
        return None
    if abs(hotspot_az_deg) > 22.5 or abs(hotspot_el_deg) > 22.5:
        return None
    if not isinstance(tof_grid_8x8_m, Sequence) or len(tof_grid_8x8_m) != 8:
        return None
    tc = max(0, min(7, int(round(((hotspot_az_deg + 22.5) / 45.0) * 7.0))))
    tr = max(0, min(7, int(round(((hotspot_el_deg + 22.5) / 45.0) * 7.0))))
    row = tof_grid_8x8_m[tr]
    if not isinstance(row, Sequence) or len(row) != 8:
        return None
    val = row[tc]
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
        return None
    dist = float(val)
    if dist <= 0.0:
        return None
    return round(dist, 3)


def normalize_thermal_frame(
    payload: Mapping[str, Any],
    *,
    received_mono: float | None = None,
    received_utc: str | None = None,
) -> dict[str, Any]:
    """Validate and normalize a MicroDuck Qwiic MLX90640 / AMG8833 frame (fail closed on bad data)."""
    if not isinstance(payload, Mapping):
        raise ValueError("thermal payload must be a JSON object")

    status = str(payload.get("status") or "ok").strip().lower()
    if status not in VALID_THERMAL_STATUSES:
        raise ValueError(
            f"unsupported thermal status {status!r} (expected one of {sorted(VALID_THERMAL_STATUSES)})"
        )

    hotspot_threshold_c = _check_finite_number(
        payload.get("hotspot_threshold_c", DEFAULT_HOTSPOT_THRESHOLD_C),
        "hotspot_threshold_c",
    )
    cold_leak_threshold_c = _check_finite_number(
        payload.get("cold_leak_threshold_c", DEFAULT_COLD_LEAK_THRESHOLD_C),
        "cold_leak_threshold_c",
    )

    seq_raw = payload.get("seq", 0)
    if isinstance(seq_raw, bool) or not isinstance(seq_raw, int) or seq_raw < 0:
        raise ValueError(f"seq must be a non-negative integer (got {seq_raw!r})")
    at_us_raw = payload.get("at_us", 0)
    if isinstance(at_us_raw, bool) or not isinstance(at_us_raw, int) or at_us_raw < 0:
        raise ValueError(f"at_us must be a non-negative integer (got {at_us_raw!r})")

    latency_ms = _check_finite_number(payload.get("latency_ms", 0.0), "latency_ms")
    if latency_ms < 0.0:
        raise ValueError("latency_ms must be >= 0")

    now_mono = time.monotonic() if received_mono is None else float(received_mono)
    now_utc = _utc_now() if received_utc is None else str(received_utc)
    source = str(payload.get("source") or "thermald").strip() or "thermald"
    unusable_reason = str(payload.get("unusable_reason") or "").strip() or None

    # Allow explicit sensor-down frames (i2c_error / unavailable) without requiring pixel data,
    # while marking them strictly untrustworthy so consumers never read them as "cool / all clear".
    has_grid = any(payload.get(k) is not None for k in ("grid_24x32_c", "grid_8x8_c", "grid_c", "temps_c"))
    if not has_grid:
        if status in ("i2c_error", "unavailable"):
            raw_sensor = str(payload.get("sensor") or MLX90640_SENSOR).strip().lower()
            if raw_sensor not in VALID_THERMAL_SENSORS:
                raise ValueError(f"unsupported thermal sensor {raw_sensor!r}")
            is_amg = raw_sensor == AMG8833_SENSOR
            rows = AMG8833_ROWS if is_amg else MLX90640_ROWS
            cols = AMG8833_COLS if is_amg else MLX90640_COLS
            hfov = AMG8833_HFOV_DEG if is_amg else MLX90640_HFOV_DEG
            vfov = AMG8833_VFOV_DEG if is_amg else MLX90640_VFOV_DEG
            return {
                "schema": THERMAL_FRAME_SCHEMA,
                "sensor": raw_sensor,
                "qwiic_bus": str(payload.get("qwiic_bus") or MLX90640_DEFAULT_BUS),
                "i2c_addr": str(payload.get("i2c_addr") or (AMG8833_DEFAULT_ADDR if is_amg else MLX90640_DEFAULT_ADDR)),
                "fov_deg": [hfov, vfov],
                "shape": [rows, cols],
                "seq": int(seq_raw),
                "at_us": int(at_us_raw),
                "status": status,
                "valid_fraction": 0.0,
                "trustworthy": False,
                "unusable_reason": unusable_reason or f"sensor reported status={status}",
                "max_temp_c": None,
                "min_temp_c": None,
                "mean_temp_c": None,
                "hotspot_rc": None,
                "hotspot_az_deg": None,
                "hotspot_el_deg": None,
                "hot_spot_detected": False,
                "cold_leak_detected": False,
                "human_presence_detected": False,
                "fused_hotspot_dist_m": None,
                "grid_c": None,
                "latency_ms": round(latency_ms, 3),
                "source": source,
                "received_utc": now_utc,
                "received_mono": now_mono,
                "safety_credit": SAFETY_CREDIT,
                "software_pl_sil_credit": 0,
                "is_hardware_estop": False,
                "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
            }
        raise ValueError(
            "thermal payload with status='ok' must include pixel data ('grid_24x32_c', 'grid_8x8_c', 'grid_c', or 'temps_c')"
        )

    sensor, rows, cols, grid = _extract_grid(payload)
    is_amg = sensor == AMG8833_SENSOR
    min_bound = AMG8833_MIN_C if is_amg else MLX90640_MIN_C
    max_bound = AMG8833_MAX_C if is_amg else MLX90640_MAX_C
    hfov = AMG8833_HFOV_DEG if is_amg else MLX90640_HFOV_DEG
    vfov = AMG8833_VFOV_DEG if is_amg else MLX90640_VFOV_DEG

    total_px = rows * cols
    in_range = 0
    max_c = -1e9
    min_c = 1e9
    total_c = 0.0
    max_rc = [0, 0]
    rounded_grid: list[list[float]] = []

    for r_idx in range(rows):
        out_row: list[float] = []
        for c_idx in range(cols):
            raw_t = grid[r_idx][c_idx]
            if min_bound <= raw_t <= max_bound:
                in_range += 1
            clamped = max(min_bound, min(max_bound, raw_t))
            out_row.append(round(clamped, 1))
            total_c += clamped
            if clamped > max_c:
                max_c = clamped
                max_rc = [r_idx, c_idx]
            if clamped < min_c:
                min_c = clamped
        rounded_grid.append(out_row)

    computed_valid_frac = in_range / float(total_px)
    if "valid_fraction" in payload and payload["valid_fraction"] is not None:
        supplied_vf = _check_finite_number(payload["valid_fraction"], "valid_fraction")
        if not (0.0 <= supplied_vf <= 1.0):
            raise ValueError(f"valid_fraction must be within [0, 1] (got {supplied_vf!r})")
        valid_fraction = min(computed_valid_frac, supplied_vf)
    else:
        valid_fraction = computed_valid_frac

    mean_c = total_c / float(total_px)
    hs_az = -hfov / 2.0 + (max_rc[1] / float(cols - 1)) * hfov
    hs_el = vfov / 2.0 - (max_rc[0] / float(rows - 1)) * vfov

    fused_dist = _fuse_tof_hotspot_dist(
        payload.get("tof_grid_8x8_m"),
        hotspot_az_deg=hs_az,
        hotspot_el_deg=hs_el,
    )
    if fused_dist is None and payload.get("fused_hotspot_dist_m") is not None:
        fd = _check_finite_number(payload["fused_hotspot_dist_m"], "fused_hotspot_dist_m")
        if fd > 0.0:
            fused_dist = round(fd, 3)

    trustworthy = bool(status == "ok" and valid_fraction >= MIN_VALID_FRACTION)
    if not trustworthy and unusable_reason is None:
        unusable_reason = (
            f"valid_fraction={valid_fraction:.2f} below {MIN_VALID_FRACTION:.2f}"
            if status == "ok"
            else f"sensor reported status={status}"
        )

    return {
        "schema": THERMAL_FRAME_SCHEMA,
        "sensor": sensor,
        "qwiic_bus": str(payload.get("qwiic_bus") or MLX90640_DEFAULT_BUS),
        "i2c_addr": str(payload.get("i2c_addr") or (AMG8833_DEFAULT_ADDR if is_amg else MLX90640_DEFAULT_ADDR)),
        "fov_deg": [hfov, vfov],
        "shape": [rows, cols],
        "seq": int(seq_raw),
        "at_us": int(at_us_raw),
        "status": status,
        "valid_fraction": round(valid_fraction, 4),
        "trustworthy": trustworthy,
        "unusable_reason": unusable_reason,
        "max_temp_c": round(max_c, 2),
        "min_temp_c": round(min_c, 2),
        "mean_temp_c": round(mean_c, 2),
        "hotspot_rc": max_rc,
        "hotspot_az_deg": round(hs_az, 1),
        "hotspot_el_deg": round(hs_el, 1),
        "hot_spot_detected": bool(trustworthy and max_c >= hotspot_threshold_c),
        "cold_leak_detected": bool(trustworthy and min_c <= cold_leak_threshold_c),
        "human_presence_detected": bool(
            trustworthy and 31.5 <= max_c <= 40.5 and (max_c - mean_c) >= 4.0
        ),
        "fused_hotspot_dist_m": fused_dist,
        "grid_c": rounded_grid,
        "latency_ms": round(latency_ms, 3),
        "source": source,
        "received_utc": now_utc,
        "received_mono": now_mono,
        "safety_credit": SAFETY_CREDIT,
        "software_pl_sil_credit": 0,
        "is_hardware_estop": False,
        "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
    }


def summarize_thermal_frame(
    frame: Mapping[str, Any] | None,
    *,
    now_mono: float | None = None,
    max_age_s: float = DEFAULT_THERMAL_TTL_S,
    frames_received: int = 0,
    dropped_invalid: int = 0,
    seq_gaps: int = 0,
) -> dict[str, Any]:
    """Build a compact zero-pixel thermal status summary (<1 KB, safe for status & BrainsKit)."""
    now = time.monotonic() if now_mono is None else float(now_mono)
    ttl = max(0.1, float(max_age_s))
    if frame is None:
        return {
            "schema": THERMAL_FRAME_SCHEMA,
            "connected": False,
            "stale": True,
            "trustworthy": False,
            "status": "unavailable",
            "unusable_reason": "no thermal frame received yet",
            "sensor": MLX90640_SENSOR,
            "qwiic_bus": MLX90640_DEFAULT_BUS,
            "i2c_addr": MLX90640_DEFAULT_ADDR,
            "shape": [MLX90640_ROWS, MLX90640_COLS],
            "seq": 0,
            "age_s": None,
            "max_age_s": ttl,
            "max_temp_c": None,
            "min_temp_c": None,
            "mean_temp_c": None,
            "hotspot_rc": None,
            "hotspot_az_deg": None,
            "hotspot_el_deg": None,
            "hot_spot_detected": False,
            "cold_leak_detected": False,
            "human_presence_detected": False,
            "fused_hotspot_dist_m": None,
            "frames_received": int(frames_received),
            "dropped_invalid": int(dropped_invalid),
            "seq_gaps": int(seq_gaps),
            "pixels_included": False,
            "safety_credit": SAFETY_CREDIT,
            "software_pl_sil_credit": 0,
            "is_hardware_estop": False,
            "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
        }

    age_s = max(0.0, now - float(frame["received_mono"]))
    stale = age_s > ttl
    trustworthy = bool(frame.get("trustworthy", False) and not stale)
    reason = frame.get("unusable_reason")
    if stale:
        reason = f"thermal frame stale ({age_s:.2f}s > {ttl:.2f}s)"

    return {
        "schema": frame["schema"],
        "connected": not stale,
        "stale": stale,
        "trustworthy": trustworthy,
        "status": frame["status"],
        "unusable_reason": reason,
        "sensor": frame["sensor"],
        "qwiic_bus": frame["qwiic_bus"],
        "i2c_addr": frame["i2c_addr"],
        "fov_deg": list(frame["fov_deg"]),
        "shape": list(frame["shape"]),
        "seq": int(frame["seq"]),
        "at_us": int(frame["at_us"]),
        "age_s": round(age_s, 3),
        "max_age_s": ttl,
        "valid_fraction": float(frame["valid_fraction"]),
        "max_temp_c": frame["max_temp_c"],
        "min_temp_c": frame["min_temp_c"],
        "mean_temp_c": frame["mean_temp_c"],
        "hotspot_rc": list(frame["hotspot_rc"]) if frame["hotspot_rc"] is not None else None,
        "hotspot_az_deg": frame["hotspot_az_deg"],
        "hotspot_el_deg": frame["hotspot_el_deg"],
        "hot_spot_detected": bool(trustworthy and frame["hot_spot_detected"]),
        "cold_leak_detected": bool(trustworthy and frame["cold_leak_detected"]),
        "human_presence_detected": bool(trustworthy and frame["human_presence_detected"]),
        "fused_hotspot_dist_m": frame["fused_hotspot_dist_m"],
        "latency_ms": frame["latency_ms"],
        "source": frame["source"],
        "received_utc": frame["received_utc"],
        "frames_received": int(frames_received),
        "dropped_invalid": int(dropped_invalid),
        "seq_gaps": int(seq_gaps),
        "pixels_included": False,
        "safety_credit": SAFETY_CREDIT,
        "software_pl_sil_credit": 0,
        "is_hardware_estop": False,
        "iso_13850_notice": SAFETY_BOUNDARY_STATEMENT,
    }


class MicroDuckThermalStore:
    """Thread-safe RAM-only cache for live MicroDuck MLX90640 / AMG8833 frames (0 PL/SIL)."""

    def __init__(self, *, max_history: int = 32, default_ttl_s: float = DEFAULT_THERMAL_TTL_S) -> None:
        self._lock = threading.RLock()
        self._latest: dict[str, Any] | None = None
        self._history: deque[dict[str, Any]] = deque(maxlen=max(1, int(max_history)))
        self._default_ttl_s: float = max(0.1, float(default_ttl_s))
        self._frames_received: int = 0
        self._dropped_invalid: int = 0
        self._seq_gaps: int = 0
        self._last_seq: int | None = None

    def ingest(
        self,
        payload: Mapping[str, Any],
        *,
        now_mono: float | None = None,
        now_utc: str | None = None,
    ) -> dict[str, Any]:
        """Validate, store in RAM, and return a compact summary (raises ValueError on bad input)."""
        try:
            frame = normalize_thermal_frame(payload, received_mono=now_mono, received_utc=now_utc)
        except Exception:
            with self._lock:
                self._dropped_invalid += 1
            raise

        with self._lock:
            seq = int(frame["seq"])
            if self._last_seq is not None and seq > self._last_seq + 1:
                self._seq_gaps += seq - self._last_seq - 1
            if seq > 0:
                self._last_seq = seq
            self._frames_received += 1
            self._latest = frame
            summary = summarize_thermal_frame(
                frame,
                now_mono=frame["received_mono"],
                max_age_s=self._default_ttl_s,
                frames_received=self._frames_received,
                dropped_invalid=self._dropped_invalid,
                seq_gaps=self._seq_gaps,
            )
            self._history.append(summary)
            return {"ok": True, **summary}

    def summary(
        self,
        *,
        max_age_s: float | None = None,
        now_mono: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            ttl = self._default_ttl_s if max_age_s is None else float(max_age_s)
            return summarize_thermal_frame(
                self._latest,
                now_mono=now_mono,
                max_age_s=ttl,
                frames_received=self._frames_received,
                dropped_invalid=self._dropped_invalid,
                seq_gaps=self._seq_gaps,
            )

    def latest(
        self,
        *,
        include_grid: bool = True,
        max_age_s: float | None = None,
        now_mono: float | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            ttl = self._default_ttl_s if max_age_s is None else float(max_age_s)
            out = summarize_thermal_frame(
                self._latest,
                now_mono=now_mono,
                max_age_s=ttl,
                frames_received=self._frames_received,
                dropped_invalid=self._dropped_invalid,
                seq_gaps=self._seq_gaps,
            )
            if include_grid and self._latest is not None and self._latest.get("grid_c") is not None:
                grid_key = (
                    "grid_8x8_c"
                    if self._latest["sensor"] == AMG8833_SENSOR
                    else "grid_24x32_c"
                )
                out[grid_key] = [list(r) for r in self._latest["grid_c"]]
            return {"ok": True, **out}

    def history(self, *, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            cap = max(1, min(int(limit), len(self._history) or 1))
            return [dict(item) for item in list(self._history)[-cap:]]


class ThermalSocketError(RuntimeError):
    """Raised when the local MicroDuck `thermald` Unix socket cannot be reached or decoded."""


class ThermalSocketClient:
    """Stdlib-only NDJSON JSON-RPC 2.0 client for MicroDuck's `/run/thermald.sock` daemon."""

    def __init__(
        self,
        socket_path: str = DEFAULT_THERMALD_SOCKET,
        *,
        timeout_s: float = 2.0,
    ) -> None:
        self.socket_path = str(socket_path)
        self.timeout_s = float(timeout_s)
        self._sock: socket.socket | None = None
        self._buf: bytes = b""
        self._req_id: int = 0

    def __enter__(self) -> ThermalSocketClient:
        self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_s)
        try:
            sock.connect(self.socket_path)
        except OSError as exc:
            sock.close()
            raise ThermalSocketError(
                f"Could not connect to thermald Unix socket {self.socket_path}: {exc}"
            ) from exc
        self._sock = sock

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._buf = b""

    def _read_json_line(self) -> dict[str, Any]:
        if self._sock is None:
            raise ThermalSocketError("ThermalSocketClient is not connected")
        max_bytes = 262144
        while b"\n" not in self._buf:
            try:
                chunk = self._sock.recv(4096)
            except OSError as exc:
                raise ThermalSocketError(f"thermald read failed: {exc}") from exc
            if not chunk:
                raise ThermalSocketError("thermald closed connection before newline")
            self._buf += chunk
            if len(self._buf) > max_bytes:
                raise ThermalSocketError("Oversized thermald NDJSON frame (>256 KB) refused")
        line, self._buf = self._buf.split(b"\n", 1)
        try:
            obj = json.loads(line.decode("utf-8"))
        except Exception as exc:
            raise ThermalSocketError(f"Invalid JSON line from thermald: {exc}") from exc
        if not isinstance(obj, dict):
            raise ThermalSocketError("Expected JSON object line from thermald")
        return obj

    def _send_json(self, obj: Mapping[str, Any]) -> None:
        if self._sock is None:
            raise ThermalSocketError("ThermalSocketClient is not connected")
        raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self._sock.sendall(raw)
        except OSError as exc:
            raise ThermalSocketError(f"thermald send failed: {exc}") from exc

    def call(self, method: str, params: Mapping[str, Any] | None = None) -> Any:
        self._req_id += 1
        req_id = self._req_id
        self._send_json(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": dict(params) if params is not None else {},
            }
        )
        for _ in range(128):
            msg = self._read_json_line()
            if msg.get("id") == req_id:
                if "error" in msg and msg["error"] is not None:
                    raise ThermalSocketError(f"thermald refused '{method}': {msg['error']}")
                return msg.get("result")
        raise ThermalSocketError(f"Timed out waiting for thermald response to '{method}'")

    def health(self) -> dict[str, Any]:
        res = self.call("thermal.health", {})
        return dict(res) if isinstance(res, dict) else {"ok": False, "raw": res}

    def latest(self, *, include_grid: bool = True) -> dict[str, Any]:
        res = self.call("thermal.latest", {"include_grid": bool(include_grid)})
        if not isinstance(res, dict):
            raise ThermalSocketError(f"Unexpected thermal.latest result: {res!r}")
        return res

    def subscribe(self, *, hz: int | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {}
        if hz is not None:
            params["hz"] = int(hz)
        res = self.call("thermal.stream", params)
        return dict(res) if isinstance(res, dict) else {"accepted": False, "raw": res}

    def read_notification(self) -> dict[str, Any]:
        msg = self._read_json_line()
        if msg.get("method") == "thermal.frame" and isinstance(msg.get("params"), dict):
            return dict(msg["params"])
        return msg


__all__ = [
    "AMG8833_COLS",
    "AMG8833_DEFAULT_ADDR",
    "AMG8833_HFOV_DEG",
    "AMG8833_MAX_C",
    "AMG8833_MIN_C",
    "AMG8833_ROWS",
    "AMG8833_SENSOR",
    "AMG8833_VFOV_DEG",
    "DEFAULT_COLD_LEAK_THRESHOLD_C",
    "DEFAULT_HOTSPOT_THRESHOLD_C",
    "DEFAULT_THERMALD_SOCKET",
    "DEFAULT_THERMAL_TTL_S",
    "MIN_VALID_FRACTION",
    "MLX90640_COLS",
    "MLX90640_DEFAULT_ADDR",
    "MLX90640_DEFAULT_BUS",
    "MLX90640_HFOV_DEG",
    "MLX90640_MAX_C",
    "MLX90640_MIN_C",
    "MLX90640_ROWS",
    "MLX90640_SENSOR",
    "MLX90640_VFOV_DEG",
    "MicroDuckThermalStore",
    "SAFETY_CREDIT",
    "THERMAL_FRAME_SCHEMA",
    "ThermalSocketClient",
    "ThermalSocketError",
    "VALID_THERMAL_SENSORS",
    "VALID_THERMAL_STATUSES",
    "normalize_thermal_frame",
    "summarize_thermal_frame",
]
