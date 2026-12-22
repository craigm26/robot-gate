"""``change status`` says what the gate does with an open change, and a damaged audit log ends with
a next step. Software only (0 PL/SIL)."""

from __future__ import annotations

from pathlib import Path

import pytest

from robot_gate.audit import append_audit_record
from robot_gate.cli import main


@pytest.fixture()
def cell(tmp_path: Path) -> Path:
    root = tmp_path / "bob"
    assert main(["init", "--dir", str(root), "--preset", "so-arm101"]) == 0
    return root


def test_change_status_says_what_the_gate_does(cell: Path, capsys: pytest.CaptureFixture[str],
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NO_COLOR", "1")
    capsys.readouterr()
    assert main(["change", "status", "--dir", str(cell)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("robot-gate change status: CHANGE NOT ACCEPTED YET  (no change records yet;")
    assert "  The gate does not stop moves for this (gate.yaml hold_motion_on_open_changes is off)." in out
    with (cell / "gate.yaml").open("a", encoding="utf-8") as f:
        f.write("\nhold_motion_on_open_changes: true\n")
    assert main(["change", "status", "--dir", str(cell)]) == 1
    out = capsys.readouterr().out
    assert out.startswith("robot-gate change status: NOT OK TO RUN  (")
    assert "  The gate refuses every move until this is done (gate.yaml hold_motion_on_open_changes: true)." in out


def _log(cell: Path) -> Path:
    log = cell / ".robot-gate" / "audit_log.jsonl"
    for i in range(3):
        append_audit_record(log, event="test.row", decision="ALLOW", details={"i": i})
    return log


def test_a_line_cut_short_names_the_repair(cell: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = _log(cell)
    log.write_bytes(log.read_bytes()[:-40])
    append_audit_record(log, event="test.row", decision="ALLOW", details={"i": 4})
    capsys.readouterr()
    assert main(["verify-audit", "--dir", str(cell)]) == 1
    err = capsys.readouterr().err.splitlines()
    assert err[0].startswith("TAMPERED/INVALID: ")
    assert err[-1] == f"Next: robot-gate audit repair --dir {cell}"
    assert main(["audit", "repair", "--dir", str(cell)]) == 0  # and the command it names works
    assert main(["verify-audit", "--dir", str(cell)]) == 0


def test_other_damage_needs_a_person(cell: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = _log(cell)
    log.write_text(log.read_text().replace('"i":1', '"i":9').replace('"i": 1', '"i": 9'), encoding="utf-8")
    capsys.readouterr()
    assert main(["verify-audit", "--dir", str(cell)]) == 1
    err = capsys.readouterr().err
    assert "Next: robot-gate audit repair" not in err
    assert err.splitlines()[-1] == f"Next: a person must look at {log} before the robot runs."


def test_the_bare_command_shows_where_to_start(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 2
    err = capsys.readouterr().err
    assert "robot-gate status" in err and "robot-gate hold" in err and len(err.splitlines()) <= 6
