"""The Microduck facts table is the one source for duck numbers in robot-gate."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from robot_gate import microduck_facts as facts
from robot_gate import microduck_bridge_client, microduck_mapper
from robot_gate.manifest import PRESET_EMBODIMENTS

SRC = Path(__file__).resolve().parents[1] / "src" / "robot_gate"
SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def test_conservative_values_until_confirmed() -> None:
    # D4: conservative envelope and battery floor until the operator confirms production numbers.
    assert facts.MAX_VX_MPS == pytest.approx(0.20)
    assert facts.MAX_VY_MPS == pytest.approx(0.10)
    assert facts.MAX_VYAW_RPS == pytest.approx(1.0)
    assert facts.MIN_BATTERY_V == pytest.approx(7.0)
    # The floor holds before robotd's own sit-down point.
    assert facts.MIN_BATTERY_V > facts.ROBOTD_SIT_DOWN_V


def test_every_fact_has_source_and_flag() -> None:
    keys = set()
    for f in facts.FACTS:
        assert f.source.strip(), f.key
        assert isinstance(f.verified, bool), f.key
        assert f.key not in keys
        keys.add(f.key)
        assert set(f.to_dict()) == {"key", "value", "unit", "source", "verified"}
    # Numbers that change robot behaviour stay unverified until checked on the production duck.
    for f in (facts.MAX_VX, facts.MAX_VY, facts.MAX_VYAW, facts.BATTERY_FLOOR, facts.SERVO_FAMILY):
        assert f.verified is False
        assert f.key in facts.unverified_keys()
    assert len(facts.facts_table()) == len(facts.FACTS)


def test_every_module_reads_the_same_numbers() -> None:
    assert microduck_bridge_client.MAX_VX_MPS == facts.MAX_VX_MPS
    assert microduck_bridge_client.MAX_VY_MPS == facts.MAX_VY_MPS
    assert microduck_bridge_client.MAX_VYAW_RPS == facts.MAX_VYAW_RPS
    assert microduck_mapper.DEFAULT_MIN_BATTERY_V == facts.MIN_BATTERY_V
    assert microduck_mapper.DEFAULT_SERVO_FAMILY == facts.SERVO
    preset = PRESET_EMBODIMENTS["microduck"]
    assert preset["max_tcp_velocity_mps"] == facts.MAX_VX_MPS
    assert preset["min_bus_voltage_v"] == facts.MIN_BATTERY_V
    assert preset["dof"] == facts.DOF_COUNT


def test_connect_labels_use_the_display_name() -> None:
    from robot_gate import cli, mcp_server

    assert cli._CONNECT_ROBOTS["microduck"]["label"] == facts.CONNECT_LABEL
    assert mcp_server._CONNECT_ROBOT_PROFILES["microduck"]["label"] == facts.CONNECT_LABEL
    assert "Microduck" in facts.CONNECT_LABEL
    assert "Open Duck" not in facts.CONNECT_LABEL


def test_bridge_client_clamps_to_table() -> None:
    sent: list[dict] = []
    client = microduck_bridge_client.MicroDuckBridgeClient.__new__(microduck_bridge_client.MicroDuckBridgeClient)
    client._send_json = sent.append  # type: ignore[attr-defined]
    client.move(5.0, -5.0, 9.0)
    params = sent[-1]["params"]
    assert params == {"vx": facts.MAX_VX_MPS, "vy": -facts.MAX_VY_MPS, "vyaw": facts.MAX_VYAW_RPS}


_DUCK_FILES = [
    SRC / "microduck_bridge_client.py",
    SRC / "microduck_mapper.py",
    SCRIPTS / "run_microduck_live.py",
]
_VOLTAGE_LITERAL = re.compile(r"(?<![\d.])6\.6(?![\d])|(?<![\d.])7\.0\s*V")
_VELOCITY_LITERAL = re.compile(r"(?<![\d.])0\.(?:20?|10?)(?![\d])\s*(?:m/s|mps)|MAX_V\w*\s*(?::\s*\w+\s*)?=\s*-?\d")


@pytest.mark.parametrize("path", _DUCK_FILES, ids=lambda p: p.name)
def test_no_stray_duck_literals(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    assert not _VOLTAGE_LITERAL.findall(text), f"battery literal outside microduck_facts in {path.name}"
    assert not _VELOCITY_LITERAL.findall(text), f"envelope literal outside microduck_facts in {path.name}"
    assert "Open Duck Mini" not in text


def test_manifest_preset_has_no_duck_literals() -> None:
    text = (SRC / "manifest.py").read_text(encoding="utf-8")
    block = text[text.index('"microduck": {') :]
    block = block[: block.index('"max_tcp_drift_mm"')]
    assert "6.6" not in block
    assert "0.20" not in block
    assert "microduck_facts" in block


def test_no_open_duck_mini_in_user_facing_labels() -> None:
    for name in ("cli.py", "mcp_server.py", "manifest.py", "microduck_facts.py"):
        text = (SRC / name).read_text(encoding="utf-8")
        hits = [ln for ln in text.splitlines() if "Open Duck Mini" in ln and "replaces the older" not in ln]
        assert not hits, (name, hits)


def test_live_runner_operator_text_names_no_power_switch_or_battery_chemistry():
    """D3: until the physical stop is confirmed, operator-facing text says 'pick the duck up'."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "scripts" / "run_microduck_live.py").read_text()
    assert "pick the duck up" in text
    for pattern in (r"cutoff", r"power switch", r"XT30", r"XT60", r"LiPo"):
        assert not re.search(pattern, text, re.IGNORECASE), f"runner still says {pattern!r}"
