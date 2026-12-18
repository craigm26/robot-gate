"""Tests for robot-gate status, setup, upgrade, serial_port gate.yaml edits, and UI copy helper."""

from __future__ import annotations

import io
import json
import os
import stat
from argparse import Namespace
from pathlib import Path
from typing import Any

import pytest

from robot_gate import __version__
from robot_gate import changes as chg_mod
from robot_gate import gate_yaml_edit as gye
from robot_gate import maintain
from robot_gate import phone_cli as pc
from robot_gate import serial_port as sp_mod
from robot_gate.cli import build_parser, main
from robot_gate.ui import MISSION_CONTROL_HTML


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


class _PipeTTY:
    """Real readable pipe FD with isatty() == True so PairTerminal.read_line() works in tests."""

    def __init__(self, data: str = "") -> None:
        r_fd, w_fd = os.pipe()
        os.write(w_fd, data.encode("utf-8"))
        os.close(w_fd)
        self._fh = os.fdopen(r_fd, "r", encoding="utf-8")

    def isatty(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._fh.fileno()

    def readline(self) -> str:
        return self._fh.readline()

    def close(self) -> None:
        self._fh.close()


def _clean_env() -> dict[str, str]:
    return {"PATH": os.environ.get("PATH", ""), "USER": "testuser", "HOME": str(Path.home())}


def _stub_offline(monkeypatch: pytest.MonkeyPatch, *, user_mgr: bool = False) -> None:
    monkeypatch.setattr(
        pc,
        "probe_gate",
        lambda port, uid=None: pc.GateProbe(port, f"http://127.0.0.1:{port}", "none", None, "offline"),
    )
    monkeypatch.setattr(pc, "user_manager_running", lambda: user_mgr)
    monkeypatch.setattr(pc, "unit_state", lambda unit=pc.UNIT_NAME: "")
    monkeypatch.setattr(pc, "unit_active", lambda unit=pc.UNIT_NAME: False)
    monkeypatch.setattr(pc, "linger_enabled", lambda user: None)
    monkeypatch.setattr(pc, "link_state", lambda cell, state_dir=None, gate_port=None: {"on": False})


# --- 1. gate_yaml_edit.write_serial_port ----------------------------------------------------


def test_write_serial_port_appends_and_replaces_keeping_comments(tmp_path: Path) -> None:
    gy = tmp_path / "gate.yaml"
    gy.write_text("# Cell config\nembodiment: so_arm101\n# Keep this comment\n", encoding="utf-8")
    port1 = "/dev/serial/by-id/usb-1a86_USB_Single_Serial_5AB0181167-if00"
    assert gye.write_serial_port(gy, port1) is True
    text1 = gy.read_text(encoding="utf-8")
    assert "# Keep this comment" in text1
    assert gye.serial_port_value(text1) == port1
    # Idempotent repeat write returns False
    assert gye.write_serial_port(gy, port1) is False

    # Replace existing line and preserve inline comment
    gy.write_text(f"embodiment: so_arm101\nserial_port: \"{port1}\"  # bob bus\n", encoding="utf-8")
    port2 = "/dev/serial/by-id/usb-1a86_USB_Single_Serial_99999-if00"
    assert gye.write_serial_port(gy, port2) is True
    text2 = gy.read_text(encoding="utf-8")
    assert "# bob bus" in text2
    assert gye.serial_port_value(text2) == port2

    # Refuses invalid values without touching the file
    with pytest.raises(gye.GateYamlEditError):
        gye.set_serial_port_text(text2, "/dev/ttyACM0\nevil: true")


# --- 2. Unit discovery & upgrade allowlist --------------------------------------------------


def test_find_gate_unit_for_cell_supports_custom_bob_unit_and_home_expansion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    bob_dir = fake_home / "bob"
    bob_dir.mkdir(parents=True)
    unit_dir = tmp_path / "systemd-user"
    unit_dir.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))

    # Phone link unit must be ignored
    (unit_dir / "robot-gate-phone.service").write_text(
        "[Service]\nExecStart=%h/.local/bin/robot-gate phone serve --dir %h/bob --port 8795\n",
        encoding="utf-8",
    )
    # Unrelated cell unit must be ignored
    (unit_dir / "other-cell.service").write_text(
        "[Service]\nExecStart=%h/.local/bin/robot-gate serve --dir %h/other --port 8786\n",
        encoding="utf-8",
    )
    # Bob's custom serve unit
    (unit_dir / "bob-robot-gate-serve.service").write_text(
        "[Service]\nExecStart=%h/.local/bin/robot-gate serve --dir %h/bob --host 127.0.0.1 --port 8785\n",
        encoding="utf-8",
    )

    found = maintain.find_gate_unit_for_cell(bob_dir, unit_dir=unit_dir)
    assert found is not None
    assert found["unit"] == "bob-robot-gate-serve.service"
    assert found["port"] == 8785
    assert Path(found["dir"]) == bob_dir.resolve()
    assert found["exe"] == str(fake_home / ".local/bin/robot-gate")

    # Standard robot-gate.service is preferred when both target the same cell
    (unit_dir / "robot-gate.service").write_text(
        "[Service]\nExecStart=%h/.local/bin/robot-gate serve --dir %h/bob --port 8785\n",
        encoding="utf-8",
    )
    preferred = maintain.find_gate_unit_for_cell(bob_dir, unit_dir=unit_dir)
    assert preferred is not None and preferred["unit"] == "robot-gate.service"


def test_upgrade_allowlist_is_strict_and_phone_cli_guard_stays_intact(tmp_path: Path) -> None:
    # Existing phone_cli security invariant MUST stay intact
    with pytest.raises(ValueError):
        pc.check_service_argv(["systemctl", "--user", "stop", "robot-gate.service"])
    with pytest.raises(ValueError):
        pc.check_service_argv(["systemctl", "--user", "restart", "robot-gate.service"], allow_gate_start=True)

    # Upgrade allowlist accepts only exact unit and exact upgrade commands
    maintain.check_upgrade_argv(["systemctl", "--user", "stop", "bob-robot-gate-serve.service"], unit="bob-robot-gate-serve.service")
    maintain.check_upgrade_argv(["systemctl", "--user", "start", "bob-robot-gate-serve.service"], unit="bob-robot-gate-serve.service")
    maintain.check_upgrade_argv(["uv", "tool", "install", "--force", "--refresh", "robot-gate[robot]==0.13.1"], unit="bob-robot-gate-serve.service")
    maintain.check_upgrade_argv(["/home/u/.local/bin/robot-gate", "--version"], unit=None)
    maintain.check_upgrade_argv(
        ["/home/u/.local/bin/robot-gate", "phone", "on", "--dir", str(tmp_path), "--gate-port", "8785"],
        unit=None,
    )

    # Rejects wrong unit, dangerous verbs, arbitrary packages, arbitrary subcommands
    for bad in (
        ["systemctl", "--user", "stop", "other.service"],
        ["systemctl", "--user", "disable", "bob-robot-gate-serve.service"],
        ["systemctl", "stop", "bob-robot-gate-serve.service"],
        ["uv", "tool", "install", "--force", "not-robot-gate"],
        ["/home/u/.local/bin/robot-gate", "hold", "release", "--dir", str(tmp_path)],
        ["rm", "-rf", "/"],
    ):
        with pytest.raises(ValueError):
            maintain.check_upgrade_argv(bad, unit="bob-robot-gate-serve.service")

    for bad_unit in ("", "../evil.service", "a/b.service", "bad unit.service"):
        with pytest.raises(ValueError):
            maintain.validate_unit_name(bad_unit)


# --- 3. robot-gate status -------------------------------------------------------------------


def test_status_empty_dir_and_offline_signed_cell_in_agent_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_offline(monkeypatch)
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("ANTIGRAVITY_CONVERSATION_ID", "conv-test")

    empty = tmp_path / "empty"
    buf = io.StringIO()
    rc = maintain.cmd_status(Namespace(dir=str(empty), gate_port=8785, state_dir=None, json=False, strict=False), out=buf)
    assert rc == 1
    out = buf.getvalue()
    assert "not set up" in out
    assert "robot-gate setup" in out
    assert "0 PL/SIL" in out

    # Scaffold a signed cell and verify status passes offline (even in AI agent env)
    cell = tmp_path / "cell"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    buf2 = io.StringIO()
    rc2 = maintain.cmd_status(Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=True, strict=False), out=buf2)
    assert rc2 == 0
    doc = json.loads(buf2.getvalue())
    assert doc["ok"] is True
    assert doc["exists"] is True
    assert doc["integrity"]["manifest"]["valid"] is True
    assert doc["integrity"]["manifest"]["status"] == "signed_valid"

    # --strict requires the gate to be running and ready
    buf_strict = io.StringIO()
    rc_strict = maintain.cmd_status(
        Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=False, strict=True), out=buf_strict
    )
    assert rc_strict == 1

    # Tampering ROBOT.md fails status and suggests re-signing
    md = cell / "ROBOT.md"
    md.write_text(md.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
    buf3 = io.StringIO()
    rc3 = maintain.cmd_status(Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=True, strict=False), out=buf3)
    assert rc3 == 1
    doc3 = json.loads(buf3.getvalue())
    assert doc3["integrity"]["manifest"]["valid"] is False
    assert "robot-gate sign" in doc3["next"]["command"]


def test_status_live_gate_detects_version_mismatch_and_hold(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cell = tmp_path / "bob"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    (unit_dir / "bob-robot-gate-serve.service").write_text(
        f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {cell} --port 8785\n",
        encoding="utf-8",
    )

    health_doc = {"status": "ok", "version": "0.13.0", "workspace": str(cell), "mode": "safe_sim", "trust_level": "L0_OBSERVE"}
    ready_doc = {
        "ready": False,
        "mode": "safe_sim",
        "trust_level": "L0_OBSERVE",
        "estop_latched": True,
        "hold_latched": True,
        "checklist": [{"id": "hold_release", "status": "now", "title": "Release HOLD", "cmd": "robot-gate hold release"}],
    }
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(port, f"http://127.0.0.1:{port}", "ok", health_doc, None))
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    monkeypatch.setattr(pc, "unit_state", lambda unit=pc.UNIT_NAME: "active")
    monkeypatch.setattr(pc, "linger_enabled", lambda user: True)
    monkeypatch.setattr(pc, "link_state", lambda c, state_dir=None, gate_port=None: {"on": True, "address": "pi.local", "port": 8795, "camera": True})

    def fake_fetch(url: str, timeout: float = 2.5) -> tuple[dict[str, Any] | None, str | None]:
        if url.endswith("/v1/ready"):
            return ready_doc, None
        if url.endswith("/v1/pair/devices"):
            return {"devices": [{"device_id": "p1", "approver_fingerprint": "abc"}]}, None
        return None, "not mocked"

    monkeypatch.setattr(pc, "fetch_json", fake_fetch)

    buf = io.StringIO()
    rc = maintain.cmd_status(
        Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=False, strict=False),
        out=buf,
        unit_dir=unit_dir,
    )
    assert rc == 1
    out = buf.getvalue()
    assert "bob-robot-gate-serve.service: active" in out
    assert f"[CLI is {__version__}]" in out
    assert "HOLD latched" in out
    assert "robot-gate upgrade" in out

    # Once versions match, latched HOLD becomes the single Next command
    health_doc["version"] = __version__
    buf2 = io.StringIO()
    rc2 = maintain.cmd_status(
        Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=True, strict=False),
        out=buf2,
        unit_dir=unit_dir,
    )
    assert rc2 == 1
    doc2 = json.loads(buf2.getvalue())
    assert doc2["gate"]["version_mismatch"] is False
    assert doc2["gate"]["hold_latched"] is True
    assert "robot-gate hold release" in doc2["next"]["command"]
    assert doc2["phone"]["devices"]["paired"] == 1


# --- 4. robot-gate setup --------------------------------------------------------------------


def test_setup_check_and_agent_refusal_and_idempotent_person_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _stub_offline(monkeypatch, user_mgr=False)
    cell = tmp_path / "new-cell"
    by_id_choice = sp_mod.ServoPortChoice(
        port="/dev/serial/by-id/usb-1a86_USB_Single_Serial_5AB0181167-if00",
        source=sp_mod.SOURCE_BY_ID,
        candidates=1,
    )

    # 1. --check works read-only in AI agent env without creating files
    buf_chk = io.StringIO()
    rc_chk = maintain.cmd_setup(
        Namespace(dir=str(cell), preset="so-arm101", org="Test Shop", kid="k1", gate_port=8785, check=True, json=False),
        out=buf_chk,
        env={**_clean_env(), "CLAUDECODE": "1"},
        serial_choice=by_id_choice,
    )
    assert rc_chk == 1
    assert not cell.exists()
    assert "[now ]" in buf_chk.getvalue()

    # 2. Mutating setup refuses cleanly in an AI agent shell
    buf_ref = io.StringIO()
    rc_ref = maintain.cmd_setup(
        Namespace(dir=str(cell), preset="so-arm101", org="Test Shop", kid="k1", gate_port=8785, check=False, json=False, yes=True),
        out=buf_ref,
        stdin=_FakeTTY(),
        stdout=_FakeTTY(),
        env={**_clean_env(), "CLAUDECODE": "1"},
        serial_choice=by_id_choice,
    )
    assert rc_ref == 2
    assert "AI agent session" in buf_ref.getvalue()
    assert not cell.exists()

    # 3. Person at a terminal runs full setup: init + serial pin + stop_means + baseline change record
    buf_run = _FakeTTY()
    pipe_in = _PipeTTY("yes\n")
    try:
        rc_run = maintain.cmd_setup(
            Namespace(
                dir=str(cell),
                preset="so-arm101",
                org="Test Shop",
                kid="k1",
                gate_port=8785,
                stop_means="battery_or_unplug",
                stop_reason="Bench arm powered by 12V barrel plug",
                by="Craig",
                no_service=True,
                no_change_baseline=False,
                no_pin_serial=False,
                check=False,
                json=False,
                yes=True,
            ),
            out=buf_run,
            stdin=pipe_in,
            stdout=buf_run,
            env=_clean_env(),
            serial_choice=by_id_choice,
        )
    finally:
        pipe_in.close()
    assert rc_run == 0, buf_run.getvalue()
    assert (cell / "ROBOT.md").is_file()
    assert gye.serial_port_value((cell / "gate.yaml").read_text(encoding="utf-8")) == by_id_choice.port
    assert "battery_or_unplug" in (cell / "ROBOT.md").read_text(encoding="utf-8")
    assert len(chg_mod.list_records(cell)) == 1

    # 4. Second check shows all core stages done (idempotent!)
    buf_again = io.StringIO()
    rc_again = maintain.cmd_setup(
        Namespace(
            dir=str(cell),
            preset="so-arm101",
            org="Test Shop",
            kid="k1",
            gate_port=8785,
            no_service=True,
            check=True,
            json=True,
        ),
        out=buf_again,
        serial_choice=sp_mod.ServoPortChoice(port=by_id_choice.port, source=sp_mod.SOURCE_GATE_YAML, candidates=1),
    )
    assert rc_again == 0
    plan = json.loads(buf_again.getvalue())
    assert plan["core_ready"] is True
    assert all(st["status"] in ("done", "optional") for st in plan["stages"] if st["id"] != "go_live")


# --- 5. robot-gate upgrade ------------------------------------------------------------------


def test_upgrade_refuses_while_armed_and_flags_hold_up_front(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cell = tmp_path / "bob"
    cell.mkdir()
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    (unit_dir / "bob-robot-gate-serve.service").write_text(
        f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {cell} --port 8785\n",
        encoding="utf-8",
    )
    health_doc = {"status": "ok", "version": "0.13.0", "workspace": str(cell)}
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(port, f"http://127.0.0.1:{port}", "ok", health_doc, None))
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    monkeypatch.setattr(pc, "unit_state", lambda unit=pc.UNIT_NAME: "active")
    monkeypatch.setattr(pc, "unit_active", lambda unit=pc.UNIT_NAME: True)

    # Armed -> hard refusal even on --check
    monkeypatch.setattr(pc, "gate_motion", lambda url: (True, False))
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: ({"estop_latched": False}, None))
    buf_armed = io.StringIO()
    rc_armed = maintain.cmd_upgrade(
        Namespace(dir=str(cell), gate_port=8785, state_dir=None, version="0.13.1", from_path=None, extras="robot", service=None, check=True, yes=False, json=False),
        out=buf_armed,
        unit_dir=unit_dir,
    )
    assert rc_armed == 1
    assert "armed" in buf_armed.getvalue().lower()

    # Disarmed + HOLD latched -> dry-run succeeds, detects bob unit, flags HOLD release up front
    monkeypatch.setattr(pc, "gate_motion", lambda url: (False, False))
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: ({"estop_latched": True}, None))
    buf_hold = io.StringIO()
    rc_hold = maintain.cmd_upgrade(
        Namespace(dir=str(cell), gate_port=8785, state_dir=None, version="0.13.1", from_path=None, extras="robot", service=None, check=True, yes=False, json=False),
        out=buf_hold,
        unit_dir=unit_dir,
        env={**_clean_env(), "CLAUDECODE": "1"},
    )
    assert rc_hold == 0
    out_hold = buf_hold.getvalue()
    assert "bob-robot-gate-serve.service" in out_hold
    assert "robot-gate hold release" in out_hold
    assert "--version 0.13.1" in out_hold

    # Mutating run refuses in AI agent shell
    buf_agent = io.StringIO()
    rc_agent = maintain.cmd_upgrade(
        Namespace(dir=str(cell), gate_port=8785, state_dir=None, version="0.13.1", from_path=None, extras="robot", service=None, check=False, yes=True, json=False),
        out=buf_agent,
        stdin=_FakeTTY(),
        stdout=_FakeTTY(),
        env={**_clean_env(), "CLAUDECODE": "1"},
        unit_dir=unit_dir,
    )
    assert rc_agent == 2
    assert "AI agent session" in buf_agent.getvalue()


def test_upgrade_full_mocked_flow_tightens_secrets_restarts_and_recovers_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cell = tmp_path / "bob"
    keys_dir = cell / ".robot-gate" / "keys"
    keys_dir.mkdir(parents=True)
    os.chmod(cell / ".robot-gate", 0o775)
    os.chmod(keys_dir, 0o755)

    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    (unit_dir / "bob-robot-gate-serve.service").write_text(
        f"[Service]\nExecStart=/home/u/.local/bin/robot-gate serve --dir {cell} --port 8785\n",
        encoding="utf-8",
    )

    health_before = {"status": "ok", "version": "0.13.0", "workspace": str(cell)}
    health_after = {"status": "ok", "version": "0.13.1", "workspace": str(cell)}
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(port, f"http://127.0.0.1:{port}", "ok", health_before, None))
    monkeypatch.setattr(pc, "gate_motion", lambda url: (False, False))
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    monkeypatch.setattr(pc, "unit_state", lambda unit=pc.UNIT_NAME: "active")
    monkeypatch.setattr(pc, "unit_active", lambda unit=pc.UNIT_NAME: True)
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: ({"estop_latched": True}, None))
    monkeypatch.setattr(pc, "link_state", lambda c, state_dir=None, gate_port=None: {"on": False})
    monkeypatch.setattr(maintain, "_wait_for_gate_health", lambda port, wait_s=15.0: health_after)

    calls: list[list[str]] = []

    def fake_tool(argv: list[str], *, unit: str | None = None, timeout: float = 180.0) -> pc.ToolResult:
        maintain.check_upgrade_argv(argv, unit=unit)
        calls.append(list(argv))
        if argv[-1] == "--version":
            return pc.ToolResult(0, "robot-gate 0.13.1\n", "")
        return pc.ToolResult(0, "ok\n", "")

    monkeypatch.setattr(maintain, "run_maintain_tool", fake_tool)

    buf = io.StringIO()
    rc = maintain.cmd_upgrade(
        Namespace(
            dir=str(cell),
            gate_port=8785,
            state_dir=None,
            version="0.13.1",
            from_path=None,
            extras="robot",
            service=None,
            check=False,
            yes=True,
            json=False,
        ),
        out=buf,
        stdin=_FakeTTY(),
        stdout=_FakeTTY(),
        env=_clean_env(),
        unit_dir=unit_dir,
        wait_s=1.0,
    )
    assert rc == 0, buf.getvalue()
    assert calls == [
        ["systemctl", "--user", "stop", "bob-robot-gate-serve.service"],
        ["uv", "tool", "install", "--force", "--refresh", "robot-gate[robot]==0.13.1"],
        ["/home/u/.local/bin/robot-gate", "--version"],
        ["systemctl", "--user", "start", "bob-robot-gate-serve.service"],
        ["/home/u/.local/bin/robot-gate", "phone", "on", "--dir", str(cell), "--gate-port", "8785"],
    ]
    # Loose keys dir was tightened to 0700
    assert stat.S_IMODE(keys_dir.stat().st_mode) & 0o077 == 0
    assert "0.13.0 -> 0.13.1" in buf.getvalue()
    assert f"Next: robot-gate hold release --dir {cell}" in buf.getvalue()

    # If uv install fails after stop, previous unit is restarted automatically
    calls.clear()

    def failing_install(argv: list[str], *, unit: str | None = None, timeout: float = 180.0) -> pc.ToolResult:
        maintain.check_upgrade_argv(argv, unit=unit)
        calls.append(list(argv))
        if argv[0] == "uv":
            return pc.ToolResult(1, "", "network unreachable")
        return pc.ToolResult(0, "ok\n", "")

    monkeypatch.setattr(maintain, "run_maintain_tool", failing_install)
    buf_fail = io.StringIO()
    rc_fail = maintain.cmd_upgrade(
        Namespace(
            dir=str(cell),
            gate_port=8785,
            state_dir=None,
            version="0.13.1",
            from_path=None,
            extras="robot",
            service=None,
            check=False,
            yes=True,
            json=False,
        ),
        out=buf_fail,
        stdin=_FakeTTY(),
        stdout=_FakeTTY(),
        env=_clean_env(),
        unit_dir=unit_dir,
    )
    assert rc_fail == 1
    assert calls == [
        ["systemctl", "--user", "stop", "bob-robot-gate-serve.service"],
        ["uv", "tool", "install", "--force", "--refresh", "robot-gate[robot]==0.13.1"],
        ["systemctl", "--user", "start", "bob-robot-gate-serve.service"],
    ]


# --- 6. Cell Console UI & CLI Help Hygiene --------------------------------------------------


def test_console_next_step_has_copy_button_and_cli_help_lists_new_commands() -> None:
    html = MISSION_CONTROL_HTML
    assert 'id="nextStepCopyBtn"' in html
    assert "function copyNextStepCmd()" in html
    assert 'id="nextStepMeta"' in html
    card = html.index('id="nextStepCard"')
    assert "<details" in html[card : card + 1200]

    help_text = build_parser().format_help()
    for word in ("setup", "status", "upgrade", "go-live", "change", "hold"):
        assert word in help_text
    assert "\u2014" not in help_text
    assert "\u2013" not in help_text
