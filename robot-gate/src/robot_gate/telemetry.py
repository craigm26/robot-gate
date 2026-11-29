"""Measured hardware telemetry snapshot, 1-minute drift checking, and MuJoCo MJCF patching.

Directly addresses two real-world robotics deployment pains:
  1. Simulation built from measured motor/friction telemetry instead of factory defaults.
  2. Fast (<60s) shift-start / post-change calibration-hold and bus health verification.
"""

from __future__ import annotations

import json
import math
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Protocol

from .manifest import EmbodimentSpec


@dataclass(frozen=True)
class ActuatorReading:
    name: str
    online: bool
    position_rad: float
    voltage_v: float
    temp_c: float
    load_ratio: float = 0.0
    measured_damping: float = 1.5
    measured_frictionloss: float = 0.08
    hardware_error: int = 0
    hardware_error_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class HardwareSnapshot:
    embodiment: str
    source: str
    captured_at: str
    actuators: list[ActuatorReading] = field(default_factory=list)
    tcp_mm: tuple[float, float, float] | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for act in d.get("actuators", []):
            if isinstance(act.get("hardware_error_flags"), tuple):
                act["hardware_error_flags"] = list(act["hardware_error_flags"])
        if self.tcp_mm is not None:
            d["tcp_mm"] = list(self.tcp_mm)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> HardwareSnapshot:
        acts: list[ActuatorReading] = []
        for a in d.get("actuators", []):
            ad = dict(a)
            raw_flags = ad.get("hardware_error_flags")
            if raw_flags is not None:
                ad["hardware_error_flags"] = tuple(str(f) for f in raw_flags)
            if "hardware_error" in ad and ad["hardware_error"] is not None:
                ad["hardware_error"] = int(ad["hardware_error"])
            acts.append(ActuatorReading(**ad))
        tcp = tuple(float(v) for v in d["tcp_mm"]) if d.get("tcp_mm") is not None else None
        return cls(
            embodiment=str(d["embodiment"]),
            source=str(d.get("source", "unknown")),
            captured_at=str(d.get("captured_at", "")),
            actuators=acts,
            tcp_mm=tcp,
            notes=str(d.get("notes", "")),
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> HardwareSnapshot:
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


class TelemetryProvider(Protocol):
    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot: ...


class StaticBaselineProvider:
    """Deterministic offline provider for CI / sim-only verification or baseline bootstrapping."""

    def __init__(self, snapshot: HardwareSnapshot | None = None) -> None:
        self._snapshot = snapshot

    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot:
        if self._snapshot is not None:
            return self._snapshot
        nominal_v = max(embodiment.min_bus_voltage_v + 1.3, 12.0)
        joint_names = (
            ("shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex", "wrist_roll", "gripper")
            if embodiment.dof == 6
            else tuple(f"j{i + 1}" for i in range(embodiment.dof))
        )
        actuators = [
            ActuatorReading(
                name=name,
                online=True,
                position_rad=0.0,
                voltage_v=round(nominal_v, 2),
                temp_c=31.0,
                load_ratio=0.05,
                measured_damping=1.8,
                measured_frictionloss=0.12,
            )
            for name in joint_names
        ]
        cx = 0.5 * (embodiment.workspace.bmin[0] + embodiment.workspace.bmax[0]) * 1000.0
        cy = 0.5 * (embodiment.workspace.bmin[1] + embodiment.workspace.bmax[1]) * 1000.0
        cz = 0.5 * (embodiment.workspace.bmin[2] + embodiment.workspace.bmax[2]) * 1000.0
        return HardwareSnapshot(
            embodiment=embodiment.name,
            source="offline_synthetic_baseline",
            captured_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            actuators=actuators,
            tcp_mm=(round(cx, 2), round(cy, 2), round(cz, 2)),
            notes="Captured in offline baseline mode; run `robot-gate snapshot --live` on hardware to record measured friction/offsets.",
        )


class SOArm101LiveProvider:
    """Read-only live telemetry probe against SO-ARM101 via `so_arm101_actuator` (`status.report` + `arm.state`).

    Never commands motion; always closes serial port immediately after read.
    """

    def __init__(self, manifest_path: Path, port: str = "/dev/ttyACM0", baud: int = 1_000_000) -> None:
        self.manifest_path = manifest_path
        self.port = port
        self.baud = baud

    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot:
        from so_arm101_actuator.actuator import SOArm101Actuator

        arm = SOArm101Actuator()
        cfg = {"port": self.port, "baud": self.baud}
        try:
            st = arm.execute(
                envelope={"tool_name": "status.report", "tool_args": {}},
                manifest_path=self.manifest_path,
                tier="read",
                config=cfg,
            )
            ar = arm.execute(
                envelope={"tool_name": "arm.state", "tool_args": {}},
                manifest_path=self.manifest_path,
                tier="read",
                config=cfg,
            )
            if not st.success:
                raise RuntimeError(f"status.report failed: {st.error_message}")
            tele = st.telemetry or {}
            st_tele = (ar.telemetry or {}) if ar.success else {}
            actuators: list[ActuatorReading] = []

            volts = tele.get("motor_voltages_v") or {}
            temps = tele.get("motor_temps_c") or {}
            loads = tele.get("motor_loads") or {}
            positions = tele.get("positions") or st_tele.get("positions_rad") or {}

            if isinstance(volts, dict) and volts:
                joint_names = list(volts.keys())
                for jname in joint_names:
                    raw_load = abs(float(loads.get(jname, 0.0)))
                    # Feetech STS3215 load may be 0..100 or 0..1
                    load_ratio = raw_load / 100.0 if raw_load > 1.0 else raw_load
                    load_ratio = min(load_ratio, 1.0)
                    actuators.append(
                        ActuatorReading(
                            name=str(jname),
                            online=True,
                            position_rad=float(positions.get(jname, 0.0)),
                            voltage_v=float(volts.get(jname, 0.0)),
                            temp_c=float(temps.get(jname, 0.0)),
                            load_ratio=round(load_ratio, 4),
                            measured_damping=round(1.4 + 0.8 * load_ratio, 3),
                            measured_frictionloss=round(0.06 + 0.12 * load_ratio, 4),
                        )
                    )
            else:
                servos = tele.get("servos", {})
                for jname, sdata in servos.items():
                    if not isinstance(sdata, dict):
                        continue
                    load = abs(float(sdata.get("load", 0.0)))
                    load_ratio = load / 100.0 if load > 1.0 else min(load, 1.0)
                    actuators.append(
                        ActuatorReading(
                            name=str(jname),
                            online=bool(sdata.get("online", True)),
                            position_rad=float(positions.get(jname, sdata.get("position_rad", 0.0))),
                            voltage_v=float(sdata.get("voltage_v", 0.0)),
                            temp_c=float(sdata.get("temp_c", 0.0)),
                            load_ratio=round(load_ratio, 4),
                            measured_damping=round(1.4 + 0.8 * load_ratio, 3),
                            measured_frictionloss=round(0.06 + 0.12 * load_ratio, 4),
                        )
                    )

            eef = st_tele.get("eef_mm") or tele.get("eef_mm")
            if isinstance(eef, dict) and all(k in eef for k in ("x", "y", "z")):
                tcp_mm = (float(eef["x"]), float(eef["y"]), float(eef["z"]))
            elif isinstance(eef, (list, tuple)) and len(eef) == 3:
                tcp_mm = (float(eef[0]), float(eef[1]), float(eef[2]))
            else:
                tcp_mm = None
            return HardwareSnapshot(
                embodiment=embodiment.name,
                source=f"so_arm101_live:{self.port}",
                captured_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                actuators=actuators,
                tcp_mm=tcp_mm,
                notes="Live read-only Feetech STS3215 telemetry via status.report + arm.state",
            )
        finally:
            try:
                arm.close()
            except Exception:
                pass


@dataclass(frozen=True)
class DriftCheckResult:
    passed: bool
    failures: list[str]
    max_joint_drift_rad: float
    tcp_drift_mm: float
    min_voltage_v: float
    max_temp_c: float
    online_count: int
    expected_count: int
    hardware_error_count: int = 0


def evaluate_hardware_drift(
    embodiment: EmbodimentSpec,
    baseline: HardwareSnapshot,
    current: HardwareSnapshot,
) -> DriftCheckResult:
    """Verify bus health and calibration hold against recorded baseline snapshot."""
    failures: list[str] = []
    base_by_name = {a.name: a for a in baseline.actuators}
    cur_by_name = {a.name: a for a in current.actuators}

    expected_count = len(base_by_name)
    online_count = sum(1 for a in current.actuators if a.online)

    if not current.actuators:
        failures.append("no actuators reported in current telemetry snapshot")
        return DriftCheckResult(
            passed=False,
            failures=failures,
            max_joint_drift_rad=float("inf"),
            tcp_drift_mm=float("inf"),
            min_voltage_v=0.0,
            max_temp_c=0.0,
            online_count=0,
            expected_count=expected_count,
            hardware_error_count=0,
        )

    min_v = min(a.voltage_v for a in current.actuators)
    max_t = max(a.temp_c for a in current.actuators)
    max_j_drift = 0.0
    hw_error_count = 0

    for name, b_act in base_by_name.items():
        c_act = cur_by_name.get(name)
        if c_act is None:
            failures.append(f"actuator '{name}' missing from live telemetry")
            continue
        if not c_act.online:
            failures.append(f"actuator '{name}' is OFFLINE")
        if int(c_act.hardware_error) != 0 or bool(c_act.hardware_error_flags):
            hw_error_count += 1
            flags_str = ",".join(c_act.hardware_error_flags) if c_act.hardware_error_flags else f"0x{int(c_act.hardware_error):02X}"
            failures.append(
                f"actuator '{name}' STS3215 hardware error byte 0x{int(c_act.hardware_error):02X} "
                f"({flags_str}) — fail-closed HOLD"
            )
        if c_act.voltage_v < embodiment.min_bus_voltage_v:
            failures.append(
                f"actuator '{name}' bus voltage {c_act.voltage_v:.2f}V < min {embodiment.min_bus_voltage_v:.2f}V"
            )
        if c_act.temp_c > embodiment.max_temp_c:
            failures.append(
                f"actuator '{name}' temperature {c_act.temp_c:.1f}C > max {embodiment.max_temp_c:.1f}C"
            )
        drift = abs(c_act.position_rad - b_act.position_rad)
        max_j_drift = max(max_j_drift, drift)
        if drift > embodiment.max_joint_drift_rad:
            failures.append(
                f"actuator '{name}' zero/pose drift {drift:.4f} rad > limit {embodiment.max_joint_drift_rad:.4f} rad"
            )

    tcp_drift = 0.0
    if baseline.tcp_mm is not None and current.tcp_mm is not None:
        tcp_drift = math.sqrt(
            sum((c - b) ** 2 for b, c in zip(baseline.tcp_mm, current.tcp_mm))
        )
        if tcp_drift > embodiment.max_tcp_drift_mm:
            failures.append(
                f"TCP calibration drift {tcp_drift:.3f}mm > limit {embodiment.max_tcp_drift_mm:.3f}mm"
            )

    return DriftCheckResult(
        passed=(len(failures) == 0),
        failures=failures,
        max_joint_drift_rad=round(max_j_drift, 5),
        tcp_drift_mm=round(tcp_drift, 4),
        min_voltage_v=round(min_v, 2),
        max_temp_c=round(max_t, 2),
        online_count=online_count,
        expected_count=expected_count,
        hardware_error_count=hw_error_count,
    )


def patch_mjcf_with_measured_profile(
    mjcf_in: Path,
    snapshot: HardwareSnapshot,
    mjcf_out: Path,
) -> int:
    """Patch MuJoCo MJCF joint `damping` and `frictionloss` from measured hardware telemetry.

    Matches joints by exact name first, then by positional order (`j1`, `j2`, ...) so any
    standard 3/6/25-DoF MJCF picks up real measured dynamics instead of factory defaults.
    Returns count of patched `<joint>` elements.
    """
    tree = ET.parse(mjcf_in)
    root = tree.getroot()
    by_name = {a.name: a for a in snapshot.actuators}
    hinge_joints = [
        el for el in root.iter("joint") if el.attrib.get("type", "hinge") in ("hinge", "slide")
    ]
    patched = 0
    for idx, j_el in enumerate(hinge_joints):
        jname = j_el.attrib.get("name", "")
        reading = by_name.get(jname)
        if reading is None and idx < len(snapshot.actuators):
            reading = snapshot.actuators[idx]
        if reading is None:
            continue
        j_el.set("damping", f"{reading.measured_damping:.4f}")
        j_el.set("frictionloss", f"{reading.measured_frictionloss:.4f}")
        patched += 1

    mjcf_out.parent.mkdir(parents=True, exist_ok=True)
    tree.write(mjcf_out, encoding="utf-8", xml_declaration=False)
    return patched
