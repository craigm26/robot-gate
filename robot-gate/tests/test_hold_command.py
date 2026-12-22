"""``robot-gate hold`` sends a HOLD at once and says "HOLD is on" only when the gate said so, and
``robot-gate hold release`` never says there is nothing to release because the gate was silent.

The gate is robot-gate's real app on a random loopback port (``phone_link_support.RealGateRig``),
or a socket that never answers. No reply here is made up. Software only (0 PL/SIL).
"""

from __future__ import annotations

import io
import json
import socket
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from phone_link_support import RealGateRig  # noqa: E402
from test_golive import ScriptTerm  # noqa: E402

from robot_gate import gate_state, golive  # noqa: E402
from robot_gate import mcp_server  # noqa: E402
from robot_gate import phone_cli as pc  # noqa: E402
from robot_gate.cli import build_parser, main  # noqa: E402
from robot_gate.gate import acquire_serve_lock  # noqa: E402
from robot_gate.server import write_hold_file  # noqa: E402


@pytest.fixture(autouse=True)
def _no_agent_and_no_real_units(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(pc, "make_undumpable", lambda: True)
    monkeypatch.setattr(pc, "limit_core_dumps", lambda: None)
    monkeypatch.setattr(golive, "_limit_core_dumps", lambda: None)
    monkeypatch.setattr(pc, "user_unit_dir", lambda: tmp_path / "units")
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    (tmp_path / "units").mkdir()


@pytest.fixture()
def rig(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    r = RealGateRig(tmp_path / "bob", monkeypatch)
    lock = acquire_serve_lock(r.root)
    lock.write_info(host="127.0.0.1", port=r.gate_port)
    try:
        yield r
    finally:
        lock.release()
        r.close()


def hold(*argv: str, env: dict[str, str] | None = None) -> tuple[int, str]:
    """``robot-gate hold ...`` parsed by the real parser."""
    args = build_parser().parse_args(["hold", *argv])
    out = io.StringIO()
    rc = golive.cmd_hold(type("A", (), {"dir": args.hold_dir, "gate_port": args.hold_gate_port,
                                        "reason": args.hold_reason, "json": args.hold_json})(), out, env=env or {})
    return rc, out.getvalue()


def test_hold_is_sent_at_once_and_the_gate_confirms_it(rig: RealGateRig) -> None:
    rc, out = hold("--dir", str(rig.root), "--reason", "belt slipped")
    assert rc == 0, out
    lines = out.splitlines()
    assert lines[0] == "[X] ON HOLD  bob: HOLD is on. The gate refuses every move."
    assert f"    robot-gate hold release --dir {rig.root}" in lines
    assert lines[-1] == "  Software only (0 PL/SIL). In an emergency, use the red E-stop."
    assert rig.runtime.estop_latched is True and rig.runtime.last_hold["reason"] == "belt slipped"


@pytest.mark.parametrize("env, reason", [({}, golive.HOLD_REASON), ({"CLAUDECODE": "1"}, golive.HOLD_REASON_AGENT)])
def test_hold_now_works_for_a_person_and_in_an_ai_session(rig: RealGateRig, env: dict[str, str], reason: str) -> None:
    rc, out = hold("now", "--dir", str(rig.root), env=env)
    assert rc == 0, out
    assert rig.runtime.estop_latched is True and rig.runtime.last_hold["reason"] == reason


def test_hold_says_when_a_stop_step_failed(rig: RealGateRig) -> None:
    rig.runtime.watchdog_url = "http://127.0.0.1:9"  # set up, and nothing answers there
    rc, out = hold("--dir", str(rig.root))
    assert rc == 1 and rig.runtime.estop_latched is True
    assert out.startswith("[X] ON HOLD  bob: HOLD is on, but the watchdog did not get the stop.\n")
    assert "Press the red E-stop now." in out


def test_hold_that_nothing_confirms_is_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = tmp_path / "bob"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    monkeypatch.setattr(golive, "HOLD_TIMEOUT_S", 0.5)
    quiet = socket.socket()
    quiet.bind(("127.0.0.1", 0))
    quiet.listen(4)  # accepts, never answers
    lock = acquire_serve_lock(cell)
    lock.write_info(host="127.0.0.1", port=quiet.getsockname()[1])
    try:
        rc, out = hold("--dir", str(cell))
        rc_json, out_json = hold("--dir", str(cell), "--json")
    finally:
        lock.release()
        quiet.close()
    assert rc == 1
    lines = out.splitlines()
    assert lines[0] == ("[!!] HOLD FAILED  bob: HOLD was sent, but the gate did not confirm it. "
                        "The robot may still move.")
    # No E-stop is declared in this new cell, so no line names a red one.
    assert lines[1] == "  Cut the robot's power now." and "red E-stop" not in out
    assert lines[2] == f"  Then run robot-gate hold again --dir {cell}."
    assert "HOLD is on" not in out
    doc = json.loads(out_json)
    assert rc_json == 1 and doc["ok"] is False and doc["hold_latched"] is False and doc["sent"][0]["confirmed"] is False


def test_hold_with_no_gate_running_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = tmp_path / "bob"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(port, "http://127.0.0.1:1", "none", None, "x"))
    monkeypatch.setattr(mcp_server, "_hold_serving_gate", lambda *a, **k: pytest.fail("sent a HOLD to nobody"))
    rc, out = hold("--dir", str(cell))
    assert rc == 1
    assert out.splitlines()[:2] == ["[!!] HOLD FAILED  bob: HOLD reached nothing: this cell's gate is not running.",
                                    "  If the robot can move: Cut the robot's power now."]


def test_hold_without_a_cell_name_reaches_every_running_cell(rig: RealGateRig, tmp_path: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "units" / "bob-gate.service").write_text(
        f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {rig.root} --port {rig.gate_port}\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    rc, out = hold("--gate-port", str(rig.gate_port))
    assert rc == 0 and out.startswith("[X] ON HOLD  bob: HOLD is on."), out
    assert rig.runtime.estop_latched is True
    assert [r for r in rig.requests if r[1] == "/v1/hold"] == [("POST", "/v1/hold")]  # once, not twice


def test_hold_dir_never_stops_another_cell(rig: RealGateRig, tmp_path: Path) -> None:
    other = tmp_path / "rover"
    assert main(["init", "--dir", str(other), "--preset", "so-arm101"]) == 0
    rc, out = hold("--dir", str(other), "--gate-port", str(rig.gate_port))
    assert rc == 1 and "rover: HOLD reached nothing: this cell's gate is not running." in out
    assert rig.runtime.estop_latched is False


def test_the_cell_given_before_release_is_kept(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[Any] = []
    monkeypatch.setattr(golive, "cmd_hold_release", lambda args: seen.append((args.dir, args.gate_port)) or 0)
    assert main(["hold", "--dir", "/x", "--gate-port", "9000", "release"]) == 0
    assert main(["hold", "release", "--dir", "/y"]) == 0
    assert seen == [("/x", 9000), ("/y", 8785)]


# --- hold release when the gate says nothing -------------------------------------------------------


def _release(monkeypatch: pytest.MonkeyPatch, cell: Path, listener: str) -> tuple[int, str]:
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(
        port, f"http://127.0.0.1:{port}", listener, None, "timed out"))
    term = ScriptTerm([])
    rc = golive.cmd_hold_release(type("A", (), {"gate_port": 18785, "dir": str(cell), "by": None})(), term=term, env={})
    return rc, term.text()


def test_hold_release_with_the_gate_stopped_or_slow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = tmp_path / "bob"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    unit = tmp_path / "units" / "bob-gate.service"
    unit.write_text(f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {cell} --port 18785\n", encoding="utf-8")
    write_hold_file(cell, "console_operator_hold")
    rc, out = _release(monkeypatch, cell, "none")
    assert rc == 2 and "no HOLD to release" not in out
    assert "A HOLD is saved in the cell folder (since " in out and "It is on when the gate starts." in out
    assert out.splitlines()[-1] == ("Next: start the gate (systemctl --user start bob-gate.service), then run "
                                    f"robot-gate hold release --dir {cell}")
    rc, out = _release(monkeypatch, cell, "ok")
    assert rc == 2 and "did not answer in time. The HOLD is still on. Nothing was done." in out
    assert out.splitlines()[-1] == f"Next: wait 10 seconds, then run robot-gate hold release --dir {cell}"


def test_hold_release_says_when_a_stop_step_failed(rig: RealGateRig) -> None:
    rig.runtime.watchdog_url = "http://127.0.0.1:9"
    assert hold("--dir", str(rig.root))[0] == 1
    term = ScriptTerm(["Craig", "no"])
    rc = golive.cmd_hold_release(type("A", (), {"gate_port": rig.gate_port, "dir": None, "by": None})(), term=term, env={})
    out = term.text()
    assert rc == 1 and "[!!] HOLD is on, but the watchdog did not get the stop.\n   Press the red E-stop now." in out
    assert out.index("did not get the stop") < out.index("within your reach")
    assert gate_state.read(rig.root, rig.gate_port).hold is True
