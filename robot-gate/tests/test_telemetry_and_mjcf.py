from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from robot_gate.manifest import load_manifest, render_preset_manifest
from robot_gate.telemetry import (
    ActuatorReading,
    HardwareSnapshot,
    StaticBaselineProvider,
    evaluate_hardware_drift,
    patch_mjcf_with_measured_profile,
)

SAMPLE_MJCF = """<mujoco model="test_arm">
  <worldbody>
    <body name="b1">
      <joint name="shoulder_pan" type="hinge" axis="0 0 1" damping="0.1"/>
      <body name="b2">
        <joint name="j2" type="hinge" axis="0 1 0" damping="0.1"/>
      </body>
    </body>
  </worldbody>
</mujoco>
"""


def test_hardware_drift_pass_and_failures(tmp_path: Path) -> None:
    p = tmp_path / "ROBOT.md"
    p.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    emb = load_manifest(p).get_embodiment()
    baseline = StaticBaselineProvider().read_snapshot(emb)

    ok_res = evaluate_hardware_drift(emb, baseline, baseline)
    assert ok_res.passed
    assert ok_res.online_count == 6

    # Inject low voltage, overtemp, joint drift, and TCP drift
    drifted_acts = list(baseline.actuators)
    drifted_acts[0] = ActuatorReading(
        name=drifted_acts[0].name,
        online=True,
        position_rad=0.12,  # > 0.04 rad limit
        voltage_v=9.2,  # < 10.5V limit
        temp_c=71.0,  # > 65C limit
        load_ratio=0.5,
        measured_damping=2.4,
        measured_frictionloss=0.19,
    )
    drifted = HardwareSnapshot(
        embodiment=baseline.embodiment,
        source="injected_fault",
        captured_at=baseline.captured_at,
        actuators=drifted_acts,
        tcp_mm=(baseline.tcp_mm[0] + 3.5, baseline.tcp_mm[1], baseline.tcp_mm[2]),  # type: ignore[index]
    )
    fail_res = evaluate_hardware_drift(emb, baseline, drifted)
    assert not fail_res.passed
    joined = "\n".join(fail_res.failures)
    assert "bus voltage" in joined
    assert "temperature" in joined
    assert "zero/pose drift" in joined
    assert "TCP calibration drift" in joined


def test_patch_mjcf_with_measured_profile(tmp_path: Path) -> None:
    mjcf_in = tmp_path / "arm.xml"
    mjcf_out = tmp_path / "arm.measured.xml"
    mjcf_in.write_text(SAMPLE_MJCF, encoding="utf-8")

    snap = HardwareSnapshot(
        embodiment="so_arm101",
        source="measured_live",
        captured_at="2026-11-25T19:00:00Z",
        actuators=[
            ActuatorReading("shoulder_pan", True, 0.0, 12.0, 30.0, 0.2, 2.35, 0.175),
            ActuatorReading("shoulder_lift", True, 0.0, 12.0, 31.0, 0.3, 3.10, 0.220),
        ],
    )
    patched = patch_mjcf_with_measured_profile(mjcf_in, snap, mjcf_out)
    assert patched == 2
    root = ET.parse(mjcf_out).getroot()
    joints = list(root.iter("joint"))
    assert joints[0].attrib["damping"] == "2.3500"
    assert joints[0].attrib["frictionloss"] == "0.1750"
    assert joints[1].attrib["damping"] == "3.1000"
    assert joints[1].attrib["frictionloss"] == "0.2200"
