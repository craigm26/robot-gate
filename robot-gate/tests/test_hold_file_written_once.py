"""One HOLD writes its file once (FV1 F3, second half).

The HOLD file is written in the same step that sets the latch. The step ``hold_file`` under the
runtime lock writes it again only when that is needed: the earlier write failed, the file is gone
(a release may have removed it), or it does not hold this HOLD's reason yet (the stop routes
latch with their default reason before they read the request's own). A HOLD whose file this gate
already wrote with that reason does not write and fsync it again, repeats included.

Must stay: the flags before any I/O, a failed write never undoes the latch, and
``hold_complete`` is true only with the file on disk.

Temp cells only. robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate import server as server_mod  # noqa: E402
from robot_gate.server import HOLD_FILE_REL, HoldFileError  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


@pytest.fixture()
def writes(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []
    real = server_mod.write_hold_file

    def counted(root: Path, reason: str) -> None:
        seen.append(reason)
        real(root, reason)

    monkeypatch.setattr(server_mod, "write_hold_file", counted)
    return seen


DEFAULT = "operator_software_hold"


def _hold(cell: SimpleNamespace, reason: str | None = "cup on the mat") -> Any:
    body = {"reason": reason} if reason is not None else {}
    r = TestClient(cell.app, client=LOOPBACK).post("/v1/hold", json=body)
    assert r.status_code == 200, r.text
    return r.json()


def _file_reason(cell: SimpleNamespace) -> str:
    import json

    return json.loads((cell.root / HOLD_FILE_REL).read_text(encoding="utf-8"))["reason"]


def _release(cell: SimpleNamespace) -> None:
    r = TestClient(cell.app, client=LOOPBACK).post(
        "/v1/release",
        json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
        headers={"X-Graft-Clear-Token": cell.app.state.clear_token},
    )
    assert r.status_code == 200, r.text


def test_one_hold_writes_its_file_once(cell: SimpleNamespace, writes: list[str]) -> None:
    body = _hold(cell, None)
    assert body["hold_latched"] is True and body["hold_complete"] is True
    assert writes == [DEFAULT]
    assert _file_reason(cell) == DEFAULT


def test_a_hold_with_its_own_reason_keeps_that_reason_in_the_file(cell: SimpleNamespace, writes: list[str]) -> None:
    body = _hold(cell)
    assert body["hold_complete"] is True
    assert writes == [DEFAULT, "cup on the mat"]  # the latch first, then this HOLD's reason
    assert _file_reason(cell) == "cup on the mat"


@pytest.mark.parametrize("first", [None, "cup on the mat"])
def test_a_repeat_hold_does_not_write_the_file_again(
    cell: SimpleNamespace, writes: list[str], first: str | None
) -> None:
    _hold(cell, first)
    writes.clear()
    body = _hold(cell, first)
    assert body["hold_latched"] is True and body["hold_complete"] is True
    assert writes == []
    assert _file_reason(cell) == (first or DEFAULT)


def test_a_repeat_hold_with_another_reason_records_it(cell: SimpleNamespace, writes: list[str]) -> None:
    _hold(cell)
    writes.clear()
    body = _hold(cell, "again")
    assert body["hold_complete"] is True and writes == ["again"]
    assert _file_reason(cell) == "again"


def test_a_hold_after_a_release_writes_its_file_again(cell: SimpleNamespace, writes: list[str]) -> None:
    _hold(cell, None)
    _release(cell)
    assert not (cell.root / HOLD_FILE_REL).exists()
    body = _hold(cell, None)
    assert body["hold_complete"] is True and writes == [DEFAULT, DEFAULT]
    assert (cell.root / HOLD_FILE_REL).is_file()


def test_a_file_gone_before_the_step_is_written_again(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, writes: list[str]
) -> None:
    real = server_mod.write_hold_file  # the counting one

    def write_then_lose(root: Path, reason: str) -> None:
        real(root, reason)
        if len(writes) == 1:
            (Path(root) / HOLD_FILE_REL).unlink()  # as a release between the two steps would

    monkeypatch.setattr(server_mod, "write_hold_file", write_then_lose)
    body = _hold(cell, None)
    assert len(writes) == 2
    assert body["hold_complete"] is True and (cell.root / HOLD_FILE_REL).is_file()


def test_a_first_write_that_failed_is_tried_again_in_the_step(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, writes: list[str]
) -> None:
    real = server_mod.write_hold_file  # the counting one

    def fail_once(root: Path, reason: str) -> None:
        if not writes:
            writes.append("failed")
            raise HoldFileError("the HOLD record could not be written (OSError)")
        real(root, reason)

    monkeypatch.setattr(server_mod, "write_hold_file", fail_once)
    body = _hold(cell, None)
    assert writes == ["failed", DEFAULT]
    assert body["hold_complete"] is True and (cell.root / HOLD_FILE_REL).is_file()
    assert cell.runtime.estop_latched is True


def test_a_restored_hold_writes_its_file_at_the_next_hold(cell: SimpleNamespace, writes: list[str]) -> None:
    """A gate that started latched from the file never wrote it: the next HOLD writes it."""
    _hold(cell, "before the restart")
    cell.runtime.shutdown()
    cell.runtime.full_auto.stop_watchdog()
    app = server_mod.create_app(cell.root, cell.cfg)
    cell.app, cell.runtime = app, app.state.runtime
    assert cell.runtime.estop_latched is True
    writes.clear()
    body = _hold(cell, "before the restart")
    assert body["hold_complete"] is True and writes == ["before the restart"]
