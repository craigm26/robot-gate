"""Turning the phone link's camera route on at the robot (robot-gate 0.9.1): gate.yaml
``phone_link.camera: true`` or ``phone serve --camera``; ``phone on --camera`` writes the flag
into the unit's ExecStart and ``phone status`` says Camera: on or off.

systemctl is faked (the FakeSystemd of tests/test_phone_cli.py, which here starts its link with
the camera flag the unit names); folders are temporary; the gate is a mock on a random port.
"""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import pytest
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

from robot_gate import cli
from robot_gate import phone_cli
from robot_gate import phone_link as pl


def _unit_path(e) -> Path:
    return e.home / ".config" / "systemd" / "user" / UNIT


class CameraSystemd(FakeSystemd):
    """``restart`` starts the link with ``camera`` set as the unit's ExecStart says."""

    def __call__(self, argv: list[str], **kw: Any) -> phone_cli.ToolResult:
        res = super().__call__(argv, **kw)
        if argv[0] == "systemctl" and argv[2] == "restart":
            self.stop_link()
            text = (Path.home() / ".config" / "systemd" / "user" / UNIT).read_text(encoding="utf-8")
            camera = "--camera" in (phone_cli.unit_exec_argv(text) or [])
            self.link = pl.PhoneLink(pl.Config(cell_dir=self.cell, bind="127.0.0.1", port=0,
                                               upstream_port=self.gate_port, advertise="cell.local",
                                               detect_lan=False, detect_mdns=False, log_stream=io.StringIO(),
                                               camera=camera))
            self.link_port = self.link.start()
            self.active = "active"
        return res


@pytest.fixture()
def cenv(env, monkeypatch: pytest.MonkeyPatch):  # noqa: F811
    env.fake.stop_link()
    fake = CameraSystemd(env.cell, gate_port=env.gate.port)
    monkeypatch.setattr(phone_cli, "run_service_tool", fake)
    env.fake = fake
    try:
        yield env
    finally:
        fake.stop_link()


# --- the parser ------------------------------------------------------------------------------


def test_parser_flags() -> None:
    p = cli.build_parser()
    a = p.parse_args(["phone", "serve", "--camera"])
    assert a.camera is True
    assert p.parse_args(["phone", "serve"]).camera is False
    assert p.parse_args(["phone", "on", "--camera"]).camera is True
    assert p.parse_args(["phone", "on", "--no-camera"]).camera is False
    assert p.parse_args(["phone", "on"]).camera is None, "phone on decides by itself (0.10.0 automatic camera)"
    # 0.10.0: phone pair takes --camera / --no-camera too.
    assert p.parse_args(["phone", "pair", "--camera"]).camera is True
    assert p.parse_args(["phone", "pair", "--no-camera"]).camera is False
    assert p.parse_args(["phone", "pair"]).camera is None


# --- the unit --------------------------------------------------------------------------------


def test_serve_argv_and_unit_carry_the_flag() -> None:
    argv = phone_cli.serve_argv(exe="/opt/rg/bin/robot-gate", cell=Path("/home/u/cell"), gate_port=8785, port=8795,
                                bind="lan", host=None, ip=None, camera=True)
    assert argv[-1] == "--camera"
    text = phone_cli.render_unit(exec_argv=argv, gate_unit=None, gate_port=8785, port=8795)
    assert "--bind lan --camera" in text
    plain = phone_cli.serve_argv(exe="/opt/rg/bin/robot-gate", cell=Path("/home/u/cell"), gate_port=8785, port=8795,
                                 bind="lan", host=None, ip=None)
    assert "--camera" not in plain


# --- phone serve -----------------------------------------------------------------------------


def _serve_cfg(e, monkeypatch: pytest.MonkeyPatch, **kw: Any) -> pl.Config:
    got: list[pl.Config] = []
    monkeypatch.setattr(pl, "run_link", lambda cfg, out=None: got.append(cfg) or 0)
    a = args(e, pose=None, gate_uid=None, port=0, **kw)
    out = io.StringIO()
    rc = phone_cli.cmd_serve(a, out)
    assert rc == 0, out.getvalue()
    return got[0]


@pytest.mark.parametrize("yaml_text, flag, want", [
    ("robot_id: test\n", None, False),
    ("robot_id: test\n", False, False),
    ("robot_id: test\n", True, True),
    ("robot_id: test\nphone_link:\n  camera: true\n", None, True),
    ("robot_id: test\nphone_link:\n  camera: false\n", True, True),
    ("robot_id: test\nphone_link:\n  camera: \"yes\"\n", None, False),
    ("robot_id: test\nphone_link: true\n", None, False),
    ("robot_id: [unclosed\n", None, False),
])
def test_serve_camera_from_flag_or_gate_yaml(env, monkeypatch, yaml_text, flag, want) -> None:  # noqa: F811
    (env.cell / "gate.yaml").write_text(yaml_text)
    cfg = _serve_cfg(env, monkeypatch, camera=flag)
    assert cfg.camera is want


def test_camera_in_gate_yaml_helper(tmp_path: Path) -> None:
    assert phone_cli.camera_in_gate_yaml(tmp_path) is False  # no gate.yaml
    (tmp_path / "gate.yaml").write_text("phone_link:\n  camera: true\n")
    assert phone_cli.camera_in_gate_yaml(tmp_path) is True


# --- phone on and phone status ---------------------------------------------------------------


def test_on_with_camera_writes_the_flag_and_status_says_on(cenv) -> None:
    # FIXLIST-091 C2: the gate sends frames only when gate.yaml offers the camera.
    (cenv.cell / "gate.yaml").write_text("robot_id: test\nphone_link:\n  camera: true\n")
    rc, out = run(phone_cli.cmd_on, args(cenv, camera=True), wait_s=2.0)
    assert rc == 0, out
    text = _unit_path(cenv).read_text()
    assert "--camera" in phone_cli.unit_exec_argv(text)
    assert any(ln.startswith("  Camera:      on") for ln in out.splitlines()), out
    rc, out = run(phone_cli.cmd_status, args(cenv))
    assert "  Camera:      on" in out.splitlines(), out
    rc, out = run(phone_cli.cmd_status, args(cenv, json=True))
    assert '"camera": true' in out


def test_on_without_the_flag_keeps_the_unit_setting_and_no_camera_turns_it_off(cenv) -> None:
    assert run(phone_cli.cmd_on, args(cenv, camera=True), wait_s=2.0)[0] == 0
    # phone pair and go-live call phone on with their own arguments (no camera member): kept.
    rc, out = run(phone_cli.cmd_on, phone_cli.SimpleArgs(args(cenv), camera=None), wait_s=2.0)
    assert rc == 0, out
    assert "--camera" in phone_cli.unit_exec_argv(_unit_path(cenv).read_text())
    # 0.10.0: --no-camera writes camera: false to gate.yaml and drops the flag.
    rc, out = run(phone_cli.cmd_on, args(cenv, camera=False), wait_s=2.0)
    assert rc == 0, out
    assert "--camera" not in phone_cli.unit_exec_argv(_unit_path(cenv).read_text())
    cam = [ln for ln in out.splitlines() if ln.startswith("  Camera:")]
    assert cam == ["  Camera:      off: wrote phone_link: camera: false to gate.yaml"], out
    assert phone_cli.camera_in_gate_yaml(cenv.cell) is False
    rc, out = run(phone_cli.cmd_status, args(cenv))
    assert "  Camera:      off" in out.splitlines(), out


def test_status_says_off_by_default(cenv) -> None:
    assert run(phone_cli.cmd_on, args(cenv), wait_s=2.0)[0] == 0
    assert "--camera" not in phone_cli.unit_exec_argv(_unit_path(cenv).read_text())
    rc, out = run(phone_cli.cmd_status, args(cenv))
    assert "  Camera:      off" in out.splitlines(), out


def test_on_with_camera_turns_it_on_and_an_armed_robot_keeps_gate_yaml_as_it_is(cenv) -> None:
    """0.10.0: --camera writes phone_link: camera: true (the gate still decides from gate.yaml).
    While the robot is armed, gate.yaml is not changed and phone on says why."""
    (cenv.cell / "gate.yaml").write_text("robot_id: test\nphone_link:\n  camera: false\n")
    cenv.gate.ready_status = 200
    cenv.gate.ready_doc = {"mode": "armed", "full_auto": False, "camera": {"sources": ["wrist", "oakd"]}}
    rc, out = run(phone_cli.cmd_on, args(cenv, camera=True), wait_s=2.0)
    assert rc == 0, out
    assert (cenv.cell / "gate.yaml").read_text() == "robot_id: test\nphone_link:\n  camera: false\n"
    cam = [ln for ln in out.splitlines() if ln.startswith("  Camera:")]
    assert len(cam) == 1 and "armed" in cam[0] and "not changed" in cam[0], out
    rc, out = run(phone_cli.cmd_status, args(cenv))
    assert "  Camera:      off" in out.splitlines(), out
    cenv.gate.ready_doc = {"mode": "disarmed", "full_auto": False, "camera": {"sources": ["wrist", "oakd"]}}
    rc, out = run(phone_cli.cmd_on, args(cenv, camera=True, json=True), wait_s=2.0)
    assert '"camera": true' in out, out
    rc, out = run(phone_cli.cmd_status, args(cenv))
    assert "  Camera:      on" in out.splitlines(), out

