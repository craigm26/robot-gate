"""A software HOLD survives a restart of the gate (RS2-05).

The HOLD is kept in ``<cell>/.robot-gate/hold.json``, written in the same step that sets the
latch. A gate that starts with that file comes up latched; a file it cannot read also means
latched. Only the console release removes it. A cell made by 0.8.0 has no such file and starts
unlatched. Writing the file never makes a HOLD fail: a write that fails is reported like any
other failed HOLD step, and the latch still holds in memory.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate.server import HOLD_FILE_REL, RobotGateRuntime, create_app  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _stop(app: Any) -> None:
    app.state.runtime.shutdown()
    app.state.runtime.full_auto.stop_watchdog()


def _restart(cell: SimpleNamespace) -> Any:
    """Stop the cell's gate and start a new one on the same folder, as a restart does."""
    _stop(cell.app)
    app = create_app(cell.root, cell.cfg)
    cell.app, cell.runtime = app, app.state.runtime
    cell.client = TestClient(app)
    return app


def _console(app: Any) -> TestClient:
    return TestClient(app, client=LOOPBACK)


def _release(app: Any) -> Any:
    return _console(app).post(
        "/v1/release",
        json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
        headers={"X-Graft-Clear-Token": app.state.clear_token},
    )


def _hold_path(cell: SimpleNamespace) -> Path:
    return cell.root / HOLD_FILE_REL


@pytest.mark.parametrize("route", ["/v1/hold", "/v1/estop"])
def test_a_hold_survives_a_restart(cell: SimpleNamespace, route: str) -> None:
    r = _console(cell.app).post(route, json={"reason": "cup on the mat"})
    assert r.status_code == 200, r.text
    assert r.json()["hold_complete"] is True, r.json()
    doc = json.loads(_hold_path(cell).read_text(encoding="utf-8"))
    assert doc["latched"] is True and doc["reason"] == "cup on the mat"

    app = _restart(cell)
    assert app.state.runtime.estop_latched is True
    assert app.state.runtime.estop_reason == "cup on the mat"
    assert app.state.runtime.mode == "sim"
    ready = _console(app).get("/v1/ready").json()
    assert ready["hold_latched"] is True
    assert ready["next"] == "hold_latched" and ready["blocked_by"] == "hold_latched"
    # The restored latch keeps the motors disarmed like any other HOLD.
    app.state.runtime.mode = "armed"
    assert app.state.runtime.mode == "sim"
    assert app.state.runtime._commit_armed() is False


def test_the_file_is_written_when_the_latch_is_set(cell: SimpleNamespace) -> None:
    assert not _hold_path(cell).exists()
    assert cell.runtime.latch_hold_flags("operator_software_hold") is True
    assert _hold_path(cell).is_file()


def test_a_cell_without_a_hold_file_starts_unlatched(cell: SimpleNamespace) -> None:
    """A 0.8.0 cell has no hold.json: the first start under this code is unlatched."""
    assert not _hold_path(cell).exists()
    app = _restart(cell)
    assert app.state.runtime.estop_latched is False
    assert _console(app).get("/v1/ready").json()["hold_latched"] is False
    assert not _hold_path(cell).exists()


@pytest.mark.parametrize("kind", ["garbage", "not_an_object", "directory", "dangling_link"])
def test_a_hold_file_that_cannot_be_read_means_latched(cell: SimpleNamespace, kind: str) -> None:
    path = _hold_path(cell)
    if kind == "garbage":
        path.write_bytes(b"\x00\xff{not json")
    elif kind == "not_an_object":
        path.write_text("[1, 2]", encoding="utf-8")
    elif kind == "directory":
        path.mkdir()
    else:
        path.symlink_to(cell.root / "missing-target")
    app = _restart(cell)
    assert app.state.runtime.estop_latched is True
    assert _console(app).get("/v1/ready").json()["next"] == "hold_latched"


def test_only_the_console_release_removes_the_file(cell: SimpleNamespace) -> None:
    assert _console(cell.app).post("/v1/hold", json={}).status_code == 200
    assert _hold_path(cell).is_file()
    # A refused release leaves it.
    bad = _console(cell.app).post("/v1/release", json={"tier": "commission", "operator": "craig",
                                                      "physical_estop_verified": True})
    assert bad.status_code == 401
    assert _hold_path(cell).is_file()
    # The restart keeps it and the latch.
    app = _restart(cell)
    assert app.state.runtime.estop_latched is True and _hold_path(cell).is_file()
    # The console release removes it; the next start is unlatched.
    r = _release(app)
    assert r.status_code == 200, r.text
    assert r.json()["hold_latched"] is False
    assert not _hold_path(cell).exists()
    app = _restart(cell)
    assert app.state.runtime.estop_latched is False


def test_a_release_that_cannot_remove_the_file_keeps_the_hold(cell: SimpleNamespace) -> None:
    path = _hold_path(cell)
    path.mkdir()
    (path / "x").write_text("x", encoding="utf-8")
    app = _restart(cell)
    assert app.state.runtime.estop_latched is True
    r = _release(app)
    assert r.status_code == 403, r.text
    assert "hold.json" in r.json()["detail"] and str(cell.root) not in r.json()["detail"]
    assert app.state.runtime.estop_latched is True


def test_a_hold_file_that_cannot_be_written_never_fails_the_hold(cell: SimpleNamespace) -> None:
    path = _hold_path(cell)
    path.mkdir()
    (path / "x").write_text("x", encoding="utf-8")  # os.replace cannot put a file there
    r = _console(cell.app).post("/v1/hold", json={"reason": "test"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["hold_latched"] is True and body["estop_latched"] is True
    assert body["hold_complete"] is False
    errs = [e for e in body["hold_step_errors"] if e.startswith("hold_file")]
    assert len(errs) == 1 and str(cell.root) not in errs[0], body["hold_step_errors"]
    assert cell.runtime.estop_latched is True and cell.runtime.mode == "sim"
    assert cell.runtime.last_hold["complete"] is False


def test_a_non_serving_runtime_reads_the_hold_and_writes_nothing(cell: SimpleNamespace) -> None:
    assert _console(cell.app).post("/v1/hold", json={"reason": "r1"}).status_code == 200
    before = _hold_path(cell).read_bytes()
    other = RobotGateRuntime(cell.root, cell.cfg)
    try:
        assert other.estop_latched is True and other.estop_reason == "r1"
    finally:
        other.shutdown()
    assert _hold_path(cell).read_bytes() == before
