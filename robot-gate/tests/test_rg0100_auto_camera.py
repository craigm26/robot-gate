"""robot-gate 0.10.0: phone on and phone pair turn the camera on by themselves (Craig 12-12).

gate.yaml gets phone_link: {camera: true} when the gate names a camera source and gate.yaml does
not already say false; --no-camera writes false. Only while the robot is not armed. The edit keeps
every other line and comment. systemctl is faked; the gate is a mock on a random port.
"""

from __future__ import annotations

import json

import pytest
import yaml
from test_phone_cli import (  # noqa: F401 - fixtures used by name
    KEY_FP,
    UNIT,
    FakeSystemd,
    _never_undumpable,
    _private_temp_folder,
    args,
    env,
    run,
)
from test_phone_cli_camera import cenv  # noqa: F401 - fixture used by name

from robot_gate import gate_yaml_edit as gye
from robot_gate import phone_cli

SOURCES = {"sources": ["wrist", "oakd"]}

GATE_YAML = """# Bob's cell. Keep this comment.
robot_id: bob
embodiment: so_arm101   # the arm

serial_port: /nonexistent/fake  # set by hand
watched_paths:
- ROBOT.md
- gate.yaml
"""


# --- the minimal edit --------------------------------------------------------------------------


def test_append_keeps_every_line() -> None:
    out = gye.set_camera_text(GATE_YAML, True)
    assert out.startswith(GATE_YAML) and out[len(GATE_YAML):] == "phone_link:\n  camera: true\n"
    assert yaml.safe_load(out)["phone_link"] == {"camera": True}


def test_insert_into_an_existing_block_and_replace_a_value_keep_comments() -> None:
    text = GATE_YAML + "phone_link:   # the phone link\n    bind: lan  # LAN only\n"
    out = gye.set_camera_text(text, True)
    assert out == GATE_YAML + "phone_link:   # the phone link\n    camera: true\n    bind: lan  # LAN only\n"
    text2 = GATE_YAML + "phone_link:\n  camera: false   # off for now\n  bind: lan\n"
    out2 = gye.set_camera_text(text2, True)
    assert out2 == GATE_YAML + "phone_link:\n  camera: true   # off for now\n  bind: lan\n"
    assert gye.set_camera_text(out2, False) == text2.replace("false   #", "false   #")


def test_unsafe_shapes_are_refused_not_rewritten() -> None:
    with pytest.raises(gye.GateYamlEditError):
        gye.set_camera_text(GATE_YAML + "phone_link: {camera: false}\n", True)
    with pytest.raises(gye.GateYamlEditError):
        gye.set_camera_text("- a list\n", True)
    with pytest.raises(gye.GateYamlEditError):
        gye.set_camera_text(GATE_YAML + "phone_link: yes\n", True)


def test_write_keeps_the_file_mode(tmp_path) -> None:
    p = tmp_path / "gate.yaml"
    p.write_text(GATE_YAML)
    p.chmod(0o640)
    assert gye.write_camera(p, True) is True
    assert oct(p.stat().st_mode & 0o777) == "0o640"
    assert gye.write_camera(p, True) is False  # already says true: untouched


# --- phone on ----------------------------------------------------------------------------------


def _ready(cenv, *, mode: str = "disarmed", full_auto: bool = False, camera=SOURCES) -> None:  # noqa: F811
    cenv.gate.ready_status = 200
    cenv.gate.ready_doc = {"mode": mode, "full_auto": full_auto, **({"camera": camera} if camera else {})}


def test_phone_on_turns_the_camera_on_and_keeps_gate_yaml(cenv) -> None:  # noqa: F811
    (cenv.cell / "gate.yaml").write_text(GATE_YAML)
    _ready(cenv)
    rc, out = run(phone_cli.cmd_on, args(cenv), wait_s=2.0)
    assert rc == 0, out
    text = (cenv.cell / "gate.yaml").read_text()
    assert text == GATE_YAML + "phone_link:\n  camera: true\n"
    assert "--camera" in phone_cli.unit_exec_argv((cenv.home / ".config/systemd/user" / UNIT).read_text())
    lines = out.splitlines()
    assert any(ln.startswith("  Camera:      on: wrote phone_link: camera: true") for ln in lines), out
    assert any("live check" in ln for ln in lines), out
    rc, out = run(phone_cli.cmd_on, args(cenv, json=True), wait_s=2.0)
    doc = json.loads(out)
    assert doc["camera"] is True and doc["camera_change"]["action"] == "kept"


def test_an_explicit_false_is_kept_and_no_source_changes_nothing(cenv) -> None:  # noqa: F811
    (cenv.cell / "gate.yaml").write_text(GATE_YAML + "phone_link:\n  camera: false\n")
    _ready(cenv)
    assert run(phone_cli.cmd_on, args(cenv), wait_s=2.0)[0] == 0
    assert (cenv.cell / "gate.yaml").read_text().endswith("camera: false\n")
    (cenv.cell / "gate.yaml").write_text(GATE_YAML)
    _ready(cenv, camera={"sources": []})
    assert run(phone_cli.cmd_on, args(cenv), wait_s=2.0)[0] == 0
    assert (cenv.cell / "gate.yaml").read_text() == GATE_YAML


@pytest.mark.parametrize("mode,full_auto", [("armed", False), ("disarmed", True)])
def test_armed_or_full_auto_changes_nothing_and_says_how(cenv, mode, full_auto) -> None:  # noqa: F811
    (cenv.cell / "gate.yaml").write_text(GATE_YAML)
    _ready(cenv, mode=mode, full_auto=full_auto)
    rc, out = run(phone_cli.cmd_on, args(cenv), wait_s=2.0)
    assert (cenv.cell / "gate.yaml").read_text() == GATE_YAML
    assert phone_cli.CAMERA_ARMED_LINE in out, out


def test_no_camera_writes_false(cenv) -> None:  # noqa: F811
    (cenv.cell / "gate.yaml").write_text(GATE_YAML + "phone_link:\n  camera: true  # on\n")
    _ready(cenv)
    rc, out = run(phone_cli.cmd_on, args(cenv, camera=False), wait_s=2.0)
    assert rc == 0, out
    assert (cenv.cell / "gate.yaml").read_text() == GATE_YAML + "phone_link:\n  camera: false  # on\n"
    assert "--camera" not in phone_cli.unit_exec_argv((cenv.home / ".config/systemd/user" / UNIT).read_text())


def test_auto_camera_alone_asks_the_gate_get_only(cenv) -> None:  # noqa: F811
    (cenv.cell / "gate.yaml").write_text(GATE_YAML)
    _ready(cenv)
    ch = phone_cli.auto_camera(cenv.cell, cenv.gate.url if hasattr(cenv.gate, "url") else
                               f"http://127.0.0.1:{cenv.gate.port}", None)
    assert ch.action == "turned_on" and ch.changed and ch.live_check_again
    assert all(r["method"] == "GET" for r in cenv.gate.requests)
