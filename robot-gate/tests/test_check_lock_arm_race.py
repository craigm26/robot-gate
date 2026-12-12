"""Arming and a check that starts at the same moment never leave the motors armed without the
check lock (FV1 F6).

While armed, the gate holds the cell's check lock. A check that starts while an arm commits must
not let go of the lock the arm has just taken: the check is refused (409 ``CHECK_NOT_NOW``) and
the arm keeps its lock. And an arm that ends with the motors armed but without the lock is undone
at once.

The two threads are put in order with hooks; nothing else is changed. Temp cells, mock servo bus.
robot-gate is a software check (0 PL/SIL).
"""

from __future__ import annotations

import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from robot_gate import server as server_mod  # noqa: E402
from robot_gate.gate import CheckBusy, check_lock_busy, check_single_flight  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402

WAIT_S = 5.0


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def test_a_check_that_starts_while_an_arm_commits_never_drops_the_arms_lock(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = cell.runtime
    took = threading.Event()
    checker_in_check = threading.Event()
    real_take = rt._take_armed_check_lock
    real_check = server_mod.run_gate_check

    def take() -> bool:
        ok = real_take()
        took.set()
        # The arm has its lock and has not set the mode yet: let the check run up to its
        # own lock now.
        checker_in_check.wait(WAIT_S)
        return ok

    def check(*a: Any, **kw: Any) -> Any:
        checker_in_check.set()
        return real_check(*a, **kw)

    monkeypatch.setattr(rt, "_take_armed_check_lock", take)
    monkeypatch.setattr(server_mod, "run_gate_check", check)
    res: dict[str, Any] = {}

    def arm() -> None:
        with rt._lock:
            res["commit"] = rt._commit_armed()

    def run() -> None:
        took.wait(WAIT_S)
        res["check"] = rt.run_check(live=False)

    ta = threading.Thread(target=arm)
    tc = threading.Thread(target=run)
    ta.start()
    tc.start()
    ta.join(4 * WAIT_S)
    tc.join(4 * WAIT_S)
    assert not ta.is_alive() and not tc.is_alive()
    assert res["commit"] is True and rt.mode == "armed"
    # Armed means this gate holds the check lock, and no other check can take it.
    assert rt._armed_lock_fd is not None
    assert check_lock_busy(cell.root) is True
    with pytest.raises(CheckBusy):
        with check_single_flight(cell.root, wait=False):
            pass
    status, body = res["check"]
    assert status == 409 and body["code"] == "CHECK_NOT_NOW", body
    rt.disarm()
    assert rt._armed_lock_fd is None and check_lock_busy(cell.root) is False


def test_armed_without_the_lock_handle_is_undone_at_once(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = cell.runtime
    monkeypatch.setattr(rt, "_take_armed_check_lock", lambda: True)  # says taken, holds nothing
    with rt._lock:
        ok = rt._commit_armed()
    assert ok is False
    assert rt.mode == "sim"
    assert rt._last_commit_refusal == "CHECK_NOT_NOW"


def test_a_check_while_disarmed_still_runs_and_an_arm_after_it_holds_the_lock(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    status, body = rt.run_check(live=False)
    assert status == 200, body
    with rt._lock:
        assert rt._commit_armed() is True
    assert rt._armed_lock_fd is not None and check_lock_busy(cell.root) is True
    status, body = rt.run_check(live=False)
    assert status == 409 and body["code"] == "CHECK_NOT_NOW"
    rt.disarm()
    assert rt._armed_lock_fd is None
