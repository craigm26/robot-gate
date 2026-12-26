"""Tests for robot-gate status, setup, upgrade, serial_port gate.yaml edits, and UI copy helper."""

from __future__ import annotations

import io
import json
import os
import re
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
    assert out.startswith("[!] AMBER  empty: This folder is not a robot cell yet.")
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
    signed = md.read_text(encoding="utf-8")
    assert "max_contact_force_n: 15.0" in signed
    md.write_text(signed.replace("max_contact_force_n: 15.0", "max_contact_force_n: 999.0", 1), encoding="utf-8")
    buf3 = io.StringIO()
    rc3 = maintain.cmd_status(Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=True, strict=False), out=buf3)
    assert rc3 == 1
    doc3 = json.loads(buf3.getvalue())
    assert doc3["integrity"]["manifest"]["valid"] is False
    assert "robot-gate sign" in doc3["next"]["command"]

    # robot-gate sign refuses a ROBOT.md it cannot read, so the next step names the bad line instead.
    md.write_text(signed + "\n# tampered\n", encoding="utf-8")
    assert main(["sign", "--dir", str(cell)]) == 2
    buf4 = io.StringIO()
    assert maintain.cmd_status(Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=True, strict=False), out=buf4) == 1
    assert "robot-gate verify" in json.loads(buf4.getvalue())["next"]["command"]


def recorded(name: str) -> dict[str, Any]:
    """A real ``GET /v1/ready`` reply (tests/fixtures/glance/vectors.json, recorded from an
    in-process gate by tests/test_glance.py). Never a made-up one: a made-up reply once hid that
    this command read fields the gate does not send, so it said "HOLD clear" during a HOLD."""
    doc = json.loads((Path(__file__).parent / "fixtures" / "glance" / "vectors.json").read_text(encoding="utf-8"))
    return next(v["ready"] for v in doc["vectors"] if v["name"] == name)


def older(ready: dict[str, Any]) -> dict[str, Any]:
    """The same reply from robot-gate 0.14.0 or before, which sends no glance."""
    return {k: v for k, v in ready.items() if k != "glance"}


@pytest.fixture()
def live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A signed cell whose gate answers with the reply the test names. ``run(name)`` returns
    (exit code, printed text, --json document)."""
    cell = tmp_path / "bob"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    (unit_dir / "bob-robot-gate-serve.service").write_text(
        f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {cell} --port 8785\n",
        encoding="utf-8",
    )
    # GET /v1/health on 127.0.0.1, as the gate sends it (server.py, health()).
    health = {"ok": True, "version": __version__, "mode": "sim", "workspace": str(cell), "estop_latched": False}
    box: dict[str, Any] = {"ready": None}
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(port, f"http://127.0.0.1:{port}", "ok", health, None))
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    monkeypatch.setattr(pc, "unit_state", lambda unit=pc.UNIT_NAME: "active")
    monkeypatch.setattr(pc, "linger_enabled", lambda user: True)
    monkeypatch.setattr(pc, "link_state", lambda c, state_dir=None, gate_port=None: {"on": True, "address": "pi.local", "port": 8795, "camera": True})

    def fake_fetch(url: str, timeout: float = 2.5) -> tuple[dict[str, Any] | None, str | None]:
        if url.endswith("/v1/ready"):
            return (box["ready"], None) if box["ready"] is not None else (None, "no answer")
        if url.endswith("/v1/pair/devices"):
            return {"devices": [{"device_id": "p1", "approver_fingerprint": "abc"}]}, None
        return None, "not mocked"

    monkeypatch.setattr(pc, "fetch_json", fake_fetch)

    def run(ready: dict[str, Any] | None, *, details: bool = False, strict: bool = False) -> tuple[int, str, dict[str, Any]]:
        box["ready"] = ready
        out = []
        for as_json in (False, True):
            buf = io.StringIO()
            rc = maintain.cmd_status(
                Namespace(dir=str(cell), gate_port=8785, state_dir=None, json=as_json, strict=strict, details=details),
                out=buf, unit_dir=unit_dir,
            )
            out.append((rc, buf.getvalue()))
        assert out[0][0] == out[1][0]
        return out[0][0], out[0][1], json.loads(out[1][1])

    return Namespace(cell=cell, health=health, run=run)


@pytest.mark.parametrize("age", ["this gate", "an older gate"])
def test_status_says_hold_while_a_hold_is_on(live: Any, age: str) -> None:
    reply = recorded("hold_console")
    rc, out, doc = live.run(reply if age == "this gate" else older(reply), details=True)
    assert rc == 1
    assert out.startswith("[X] ON HOLD  bob: ")
    assert "HOLD latched" in out and "HOLD clear" not in out
    assert f"    robot-gate hold release --dir {live.cell}\n" in out
    assert doc["gate"]["hold_latched"] is True and doc["glance"]["status"] == "hold"
    assert "robot-gate hold release" in doc["next"]["command"]
    assert "bob-robot-gate-serve.service: active" in out
    assert doc["phone"]["devices"]["paired"] == 1


def test_status_names_the_real_trust_level_and_motors(live: Any) -> None:
    rc, out, doc = live.run(recorded("ready"), details=True)
    assert rc == 0
    assert out.startswith("[OK] GREEN  bob: Every check is good. The motors are on.")
    assert "  L1 · ATOMIC ASSIST: motors on\n" in out
    assert "State     : L1_ATOMIC_ASSIST (armed) | HOLD clear" in out and "L0" not in out
    assert doc["gate"]["trust_level"] == "L1_ATOMIC_ASSIST" and doc["gate"]["ready"] is True


def test_strict_passes_only_when_the_cell_is_ready(live: Any) -> None:
    assert live.run(recorded("ready"), strict=True)[0] == 0
    for name in ("arm", "live_check_missing", "motors_on_expired", "hold_console", "change_hold"):
        assert live.run(recorded(name), strict=True)[0] == 1, name


def test_motors_on_with_an_old_check_comes_before_file_problems(live: Any) -> None:
    md = live.cell / "ROBOT.md"
    signed = md.read_text(encoding="utf-8")
    assert "max_contact_force_n: 15.0" in signed
    md.write_text(signed.replace("max_contact_force_n: 15.0", "max_contact_force_n: 999.0", 1), encoding="utf-8")
    _rc, out, _doc = live.run(recorded("motors_on_expired"))
    assert out.startswith("[!] AMBER  bob: The motors are on, but the live check is out of date.")
    # The file problem is not lost: it is the next line to look at.
    assert "  Also: ROBOT.md changed after it was signed. Check the change to ROBOT.md. Then sign it.\n" in out
    # Without the motors, the file problem is the one to fix first.
    _rc, out, _doc = live.run(recorded("arm"))
    assert out.startswith("[!] AMBER  bob: ROBOT.md changed after it was signed.")
    # Each kind of problem is named as what it is, never all as "sign it again".
    md.write_text(signed.split("<!-- ROBOT-MD-SIG")[0], encoding="utf-8")
    assert live.run(recorded("arm"))[1].startswith("[!] AMBER  bob: ROBOT.md is not signed.")
    md.write_text(signed + "\n: not yaml :\n\t- x\n", encoding="utf-8")
    assert live.run(recorded("arm"))[1].startswith("[!] AMBER  bob: The gate cannot read ROBOT.md.")


def test_a_gate_that_does_not_say_is_never_read_as_clear(live: Any) -> None:
    del live.health["estop_latched"]
    rc, out, doc = live.run(None, details=True)
    assert rc == 1 and doc["gate"]["hold_latched"] is None and doc["gate"]["trust_level"] is None
    assert out.startswith("[!] AMBER  bob: ") and "HOLD not known" in out and "trust level not known" in out
    assert "HOLD clear" not in out and "L0_OBSERVE" not in out
    # /v1/health alone is enough to say HOLD.
    live.health["estop_latched"] = True
    rc, out, doc = live.run(None)
    assert rc == 1 and out.startswith("[X] ON HOLD  bob: HOLD is on. The gate refuses every move.")


def test_status_shows_a_version_mismatch(live: Any) -> None:
    live.health["version"] = "0.13.0"
    rc, out, doc = live.run(older(recorded("arm")), details=True)
    assert rc == 1 and doc["gate"]["version_mismatch"] is True
    assert out.startswith(f"[!] AMBER  bob: The gate runs 0.13.0, but this command is {__version__}.")
    assert f"[CLI is {__version__}]" in out and "robot-gate upgrade" in doc["next"]["command"]
    # A HOLD still comes first; the mismatch follows it.
    rc, out, _doc = live.run(older(recorded("hold_console")))
    assert out.startswith("[X] ON HOLD  bob: ") and "  Also: The gate runs 0.13.0" in out


def test_status_is_calm_by_default(live: Any) -> None:
    """One status, one reason, one next step, the trust line, the stop line, and where the rest is."""
    _rc, out, _doc = live.run(recorded("live_check_missing"))
    lines = out.splitlines()
    assert lines == [
        "[!] AMBER  bob: No live check has been run yet.",
        "  Next, on the Pi: Put the arm at rest with servo power on. Then run the live check.",
        f"    robot-gate go-live --dir {live.cell}",
        "  L0 · OBSERVE: motors locked",
        "  Software only (0 PL/SIL). In an emergency, use the red E-stop.",
        f"  Details: robot-gate status --details --dir {live.cell}",
    ]


# --- What a gate that does not answer, and a folder that is no cell, may not turn into good news --


def _probe(monkeypatch: pytest.MonkeyPatch, listener: str) -> None:
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(
        port, f"http://127.0.0.1:{port}", listener, None, "timed out"))


def _press_hold(cell: Path) -> None:
    """The HOLD file as the gate writes it (server.write_hold_file)."""
    from robot_gate.server import write_hold_file

    write_hold_file(cell, "person pressed HOLD on the phone")


def test_a_hold_saved_by_a_stopped_gate_comes_first(live: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, "none")
    rc, out, doc = live.run(None)
    assert rc == 0 and out.startswith("[!] AMBER  bob: The gate is not running.")
    _press_hold(live.cell)
    rc, out, doc = live.run(None)
    assert rc == 1 and doc["gate"]["answer"] == "stopped" and doc["gate"]["hold_saved"]["reason"]
    first, step, command = out.splitlines()[:3]
    assert re.fullmatch(r"\[X\] ON HOLD  bob: HOLD since .* at .*m\. This cell's gate is not running\. "
                        r"HOLD stays on when it starts\.", first)
    assert step == "  Next, on the Pi: Start the gate. Then release the HOLD at the robot."
    assert command == "    systemctl --user start bob-robot-gate-serve.service"
    assert "The gate is not running. Start the gate." not in out


def test_a_slow_gate_is_not_a_stopped_gate(live: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    _probe(monkeypatch, "ok")
    _rc, out, doc = live.run(None, details=True)
    assert out.startswith("[!] AMBER  bob: The gate runs, but it did not answer in time.")
    assert "not running" not in out and "systemctl --user start" not in out
    assert doc["gate"]["answer"] == "slow" and doc["gate"]["hold_latched"] is None
    _press_hold(live.cell)
    rc, out, _doc = live.run(None)
    assert rc == 1 and out.startswith("[X] ON HOLD  bob: HOLD since ") and "did not answer in time." in out


def test_a_wrong_folder_names_the_cells_this_computer_has(live: Any, monkeypatch: pytest.MonkeyPatch,
                                                          tmp_path: Path) -> None:
    _probe(monkeypatch, "none")
    wrong = tmp_path / "downloads"
    wrong.mkdir()
    units = tmp_path / "units"

    def status() -> str:
        buf = io.StringIO()
        assert maintain.cmd_status(Namespace(dir=str(wrong), gate_port=8785, state_dir=None, json=False, strict=False),
                                   out=buf, unit_dir=units) == 1
        return buf.getvalue()

    out = status()
    assert out.startswith("[!] AMBER  downloads: This folder is not a robot cell.\n"
                          "  Next, on the Pi: Look at the cell on this computer: bob.\n"
                          f"    robot-gate status --dir {live.cell}\n")
    assert f"  Also: To make a new cell in this folder: robot-gate setup --dir {wrong}\n" in out
    # Two cells: both are named. A service whose folder is gone is not a cell.
    second = tmp_path / "rover"
    assert main(["init", "--dir", str(second), "--preset", "so-arm101"]) == 0
    for name, folder in (("rover", second), ("zz-gone", tmp_path / "gone")):
        (units / f"{name}.service").write_text(
            f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {folder} --port 8786\n", encoding="utf-8")
    out = status()
    assert f"robot-gate status --dir {live.cell}\n" in out and f"  Also: rover: robot-gate status --dir {second}\n" in out
    assert "gone" not in out


def test_details_say_what_to_run_when_no_stop_means_is_declared(live: Any) -> None:
    _rc, out, doc = live.run(recorded("estop_declare"), details=True)
    assert doc["stop_means"]["declared"] is False
    assert f"  Stop means: not declared yet. Run: robot-gate stop-means set --dir {live.cell}\n" in out
    assert "[missing]" not in out and "hardwired E-stop." not in out


def _setup_check(live: Any, tmp_path: Path, *, as_json: bool = False) -> str:
    buf = io.StringIO()
    maintain.cmd_setup(
        Namespace(dir=str(live.cell), preset="so-arm101", org="x", kid="k1", gate_port=8785, check=True, json=as_json),
        out=buf, env=_clean_env(), unit_dir=tmp_path / "units",
        serial_choice=sp_mod.ServoPortChoice(port="/dev/ttyFAKE", source=sp_mod.SOURCE_ENV, candidates=1))
    return buf.getvalue()


@pytest.mark.parametrize("name, done", [("ready", True), ("arm", False), ("live_check_missing", False),
                                        ("change_hold", False), ("hold_console", False)])
def test_setup_knows_a_ready_cell_from_the_gates_own_reply(live: Any, tmp_path: Path, name: str, done: bool,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded(name), None))
    plan = json.loads(_setup_check(live, tmp_path, as_json=True))
    last = plan["stages"][-1]
    assert last["id"] == "go_live" and (last["status"] == "done") is done, last
    if not done:
        assert last["title"] == f"Go live. {recorded(name)['glance']['reason']}"


def test_setup_names_a_hold_first_and_last(live: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded("hold_watchdog_not_told"), None))
    out = _setup_check(live, tmp_path)
    assert out.startswith("[X] ON HOLD  bob: HOLD is on, but the watchdog did not get the stop.\nSetup checklist for ")
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded("hold_console"), None))
    assert _setup_check(live, tmp_path).splitlines()[-1] == f"  robot-gate hold release --dir {live.cell}"


def _upgrade_check(live: Any, tmp_path: Path) -> tuple[int, str]:
    buf = io.StringIO()
    rc = maintain.cmd_upgrade(
        Namespace(dir=str(live.cell), gate_port=8785, state_dir=None, version=None, from_path=None, extras="robot",
                  service=None, check=True, yes=False, json=False),
        out=buf, unit_dir=tmp_path / "units", env=_clean_env())
    return rc, buf.getvalue()


def test_a_refused_upgrade_says_where_to_disarm(live: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pc, "unit_active", lambda unit=pc.UNIT_NAME: False)
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded("ready"), None))
    rc, out = _upgrade_check(live, tmp_path)
    assert rc == 1
    assert out.splitlines()[-1] == ("Next, on the phone: HearAura, Robot tab, Go live, then Drop to L0 and disarm. "
                                    f"Then run: robot-gate upgrade --dir {live.cell}")
    # A gate that runs and says nothing may have its motors on.
    _probe(monkeypatch, "ok")
    rc, out = _upgrade_check(live, tmp_path)
    assert rc == 1 and "cannot tell whether the motors are on" in out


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
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded("ready"), None))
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
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded("hold_console"), None))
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
    monkeypatch.setattr(pc, "fetch_json", lambda url, timeout=2.5: (recorded("hold_console"), None))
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
    assert '"gg-copy"' in html and "navigator.clipboard.writeText(code.textContent)" in html  # the status block's Copy
    card = html.index('id="nextStepCard"')
    assert "<details" in html[card : card + 1200]

    help_text = build_parser().format_help()
    for word in ("setup", "status", "upgrade", "go-live", "change", "hold"):
        assert word in help_text
    assert "\u2014" not in help_text
    assert "\u2013" not in help_text
