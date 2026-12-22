"""go-live as a person sees it (no ``--details``): the glance first, one list, one last line.

Replies are recorded ones (tests/fixtures/glance/vectors.json) or come from robot-gate's real app.
Software only (0 PL/SIL).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from phone_link_support import RealGateRig  # noqa: E402
from test_golive import (  # noqa: E402,F401 - fixtures by name
    FakeGate,
    _safe_process,
    closing,
    fake_cell,
    go,
    link_on,
)

from robot_gate import bringup, gate_state, golive  # noqa: E402
from robot_gate import phone_cli as pc  # noqa: E402
from robot_gate.cli import main  # noqa: E402
from robot_gate.server import write_hold_file  # noqa: E402

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "glance" / "vectors.json").read_text())["vectors"]


@pytest.fixture(autouse=True)
def _own_unit_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "units").mkdir()
    monkeypatch.setattr(pc, "user_unit_dir", lambda: tmp_path / "units")
    monkeypatch.setattr(pc, "user_manager_running", lambda: True)


def _check(fake_cell: Path, ready: dict[str, Any], **kw: Any) -> str:
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, ready)})
    try:
        _rc, term = go(gate, check=True, details=False, **kw)
    finally:
        gate.close()
    assert {r[0] for r in gate.requests} == {"GET"}
    return term.text()


# The short reply for a phone that waits for its match code goes to that phone only, never to go-live.
@pytest.mark.parametrize("name", [v["name"] for v in VECTORS if v["name"] != "enroll_this_phone"])
def test_every_recorded_state_has_one_start_one_list_and_one_ending(name: str, fake_cell: Path, link_on: None,
                                                                   tmp_path: Path) -> None:
    ready = json.loads(json.dumps(next(v["ready"] for v in VECTORS if v["name"] == name)))
    serial = tmp_path / "tty"
    serial.write_text("")
    ready["live_check"]["serial_port"] = str(serial)
    g = ready["glance"]
    out = _check(fake_cell, ready)
    lines = out.rstrip().splitlines()
    assert lines[0].endswith(f"fakecell: {g['reason']}"), out
    assert out.count("Bring-up steps (the same list the phone and the console page show):") == 1
    assert sum(" NOW" in ln for ln in lines) == 1
    assert "Next:" not in out and "Next, " not in out  # one ending
    starts = tuple(bringup.HANDOVER_WORDS.values())
    assert [ln for ln in lines if ln.startswith(starts)] == [lines[-1]], out
    if g["code"] != "estop_statement":  # that one names the test at the arm before the phone
        assert lines[-1].startswith(bringup.HANDOVER_WORDS[g["action"]["place"]]), out
    if g["action"].get("command"):
        assert g["action"]["command"].split(" --dir ")[0] in lines[-1], out


def test_a_hold_with_a_failed_stop_step_says_it_first(fake_cell: Path, link_on: None) -> None:
    ready = next(v["ready"] for v in VECTORS if v["name"] == "hold_watchdog_not_told")
    out = _check(fake_cell, ready)
    assert out.startswith(f"[X] ON HOLD  fakecell: {ready['glance']['reason']}\n")
    assert "Press the red E-stop now." in out
    assert closing(out).startswith(bringup.HANDOVER_WORDS[ready["glance"]["action"]["place"]])


def test_a_hold_comes_first_on_a_gate_of_another_version(fake_cell: Path) -> None:
    ready = next(v["ready"] for v in VECTORS if v["name"] == "hold_console")
    gate = FakeGate(fake_cell, {
        ("GET", "/v1/ready"): lambda b, h: (200, ready),
        ("GET", "/v1/health"): lambda b, h: (200, {"ok": True, "version": "0.0.1", "workspace": str(fake_cell)})})
    try:
        rc, term = go(gate, details=False)
    finally:
        gate.close()
    out = term.text()
    assert rc == 2 and out.startswith(f"[X] ON HOLD  fakecell: {ready['glance']['reason']}\n")
    assert "[!!] The running gate is 0.0.1 and this command is " in out
    assert closing(out).startswith("Now, on the Pi: ") and "robot-gate hold release" in closing(out)


def test_hold_comes_before_every_other_next_step(fake_cell: Path) -> None:
    ready = dict(next(v["ready"] for v in VECTORS if v["name"] == "hold_console"))
    link = SimpleNamespace(state="not_itself")
    assert golive.next_line(ready, loose=[("folder", "x")], link=link, serial=None).startswith("robot-gate hold release")


def _stopped(monkeypatch: pytest.MonkeyPatch, listener: str = "none") -> None:
    monkeypatch.setattr(pc, "probe_gate", lambda port, uid=None: pc.GateProbe(
        port, f"http://127.0.0.1:{port}", listener, None, "no answer"))


def test_a_stopped_gate_that_keeps_a_hold(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = tmp_path / "bob"
    assert main(["init", "--dir", str(cell), "--preset", "so-arm101"]) == 0
    (tmp_path / "units" / "bob-gate.service").write_text(
        f"[Service]\nExecStart=/usr/bin/robot-gate serve --dir {cell} --port 18785\n", encoding="utf-8")
    write_hold_file(cell, "console_operator_hold")
    _stopped(monkeypatch)
    rc, term = go(SimpleNamespace(port=18785), dir=str(cell), details=False)
    out = term.text()
    assert rc == 2 and out.startswith("[X] ON HOLD  bob: ")
    assert "[!!] The gate is not running. Start it: systemctl --user start bob-gate.service" in out
    assert "install-systemd" not in out and "<cell>" not in out
    _stopped(monkeypatch, "ok")
    rc, term = go(SimpleNamespace(port=18785), dir=str(cell), details=False)
    assert rc == 2 and "[!!] The gate runs, but it did not answer in time. Nothing was done." in term.text()


def test_in_a_wrong_folder_go_live_names_the_cells_it_knows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.chdir(empty)
    monkeypatch.setattr(gate_state, "known_cells", lambda **k: [])
    _stopped(monkeypatch)
    rc, term = go(SimpleNamespace(port=18785), details=False)
    assert rc == 2 and closing(term.text()) == f"Now, on the Pi: set up the cell. Run: robot-gate setup --dir {empty}"
    monkeypatch.setattr(gate_state, "known_cells", lambda **k: [
        {"dir": "/home/x/bob", "unit": None, "port": 8785}, {"dir": "/home/x/rover", "unit": None, "port": 8786}])
    rc, term = go(SimpleNamespace(port=18785), details=False)
    out = term.text()
    assert rc == 2 and "robot-gate setup" not in out and "install-systemd" not in out
    assert "   bob: robot-gate go-live --dir /home/x/bob\n   rover: robot-gate go-live --dir /home/x/rover\n" in out
    assert closing(out) == "Now, on the Pi: run robot-gate go-live --dir /home/x/bob"
    assert list(empty.iterdir()) == []


def test_details_adds_the_facts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    r = RealGateRig(tmp_path / "bob", monkeypatch)
    try:
        short = go(r, check=True, details=False)[1].text()
        full = go(r, check=True, details=True)[1].text()
    finally:
        r.close()
    assert "[  ] Pair a phone with this robot" in full and "[  ] Pair a phone with this robot" not in short
    assert len(short) < len(full) and closing(short) == closing(full)
