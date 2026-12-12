"""The software HOLD path latches first and never fails on its records; status polls never check
the audit chain while holding the lock a HOLD needs; refusals without credentials are coalesced.

robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop. In-process gates,
throwaway keys and temp folders only. No assertion measures wall-clock time: each waits on an
event with a generous timeout and checks what happened while the other request was still blocked.
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

rh = pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from robot_gate import audit as audit_mod  # noqa: E402
from robot_gate import autonomy_runner as runner_mod  # noqa: E402
from robot_gate import full_auto as full_auto_mod  # noqa: E402
from robot_gate import hitl as hitl_mod  # noqa: E402
from robot_gate import interop as interop_mod  # noqa: E402
from robot_gate import server as server_mod  # noqa: E402
from robot_gate.audit import verify_audit_chain  # noqa: E402
from robot_gate.server import _resolve_clear_token  # noqa: E402
from test_hitl_authorize import _go_live, make_cell  # noqa: E402

LOOPBACK = ("127.0.0.1", 50001)
WAIT_S = 20.0  # only an upper bound for a broken build; a passing run never waits this long


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _audit_path(cell: SimpleNamespace) -> Path:
    return cell.root / cell.cfg.audit_path


def _rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if not _audit_path(cell).exists():
        return out
    for ln in _audit_path(cell).read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(ln))
        except ValueError:
            pass
    return out


def _spy(monkeypatch: pytest.MonkeyPatch, obj: Any, name: str, calls: list[str]) -> None:
    real = getattr(obj, name)

    def wrapper(*a: Any, **k: Any) -> Any:
        calls.append(name)
        return real(*a, **k)

    monkeypatch.setattr(obj, name, wrapper)


def _live_with_statement(cell: SimpleNamespace) -> None:
    _go_live(cell)
    if cell.runtime.hitl.current_attestation() is None:
        cell.cockpit.ensure_attested(strict=False)
    assert cell.runtime.mode == "armed"
    assert cell.runtime.hitl.current_attestation() is not None, "an E-stop statement must be current"


# --- 4. a HOLD never fails on its records ------------------------------------------------------


def test_hold_succeeds_and_runs_every_side_effect_when_audit_writes_fail(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _live_with_statement(cell)
    rt = cell.runtime
    calls: list[str] = []
    _spy(monkeypatch, rt.full_auto, "on_hold", calls)
    _spy(monkeypatch, rt.autonomy_runner, "on_software_hold", calls)
    _spy(monkeypatch, rt.zone_lease_manager, "revoke_holder", calls)
    monkeypatch.setattr(rt, "watchdog_url", "http://127.0.0.1:9")
    monkeypatch.setattr(rt, "_notify_watchdog_stop", lambda reason: calls.append("watchdog_stop") or True)

    def disk_full(*a: Any, **k: Any) -> Any:
        raise OSError(28, "No space left on device")

    for mod in (server_mod, hitl_mod, full_auto_mod, runner_mod, interop_mod, audit_mod):
        monkeypatch.setattr(mod, "append_audit_record", disk_full)
    monkeypatch.setattr(rt.hitl.decisions, "append", disk_full)

    r = cell.client.post("/v1/hold", json={"reason": "audit_broken"})
    assert r.status_code == 200, r.text  # 0.8.0: 500, and the side effects after the void were skipped
    body = r.json()
    assert body["hold_latched"] is True and body["estop_latched"] is True
    assert body["audit_hash"] is None
    assert "could not be written" in body["audit_error"]
    assert any(e.startswith("audit_row") for e in body["hold_step_errors"])
    assert {"watchdog_stop", "revoke_holder", "on_software_hold", "on_hold"} <= set(calls)
    assert rt.estop_latched is True and rt.mode == "sim"
    assert rt.hitl.current_attestation() is None, "the E-stop statement is voided even without its row"
    assert rt.full_auto.session is None


def test_hold_answers_with_a_torn_audit_tail_and_status_reports_the_damage(cell: SimpleNamespace) -> None:
    _live_with_statement(cell)
    p = _audit_path(cell)
    p.write_bytes(p.read_bytes()[:-40])
    r = cell.client.post("/v1/hold", json={"reason": "torn"})
    assert r.status_code == 200, r.text  # 0.8.0: 500 (JSONDecodeError on append)
    assert r.json()["audit_error"] is None and r.json()["audit_hash"]
    st = cell.client.get("/v1/status").json()
    assert st["estop_latched"] is True
    assert st["audit_valid"] is False and "invalid JSON" in st["audit_error"]
    assert verify_audit_chain(p).valid is False


def test_hold_latches_while_another_request_holds_the_runtime_lock(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    holding, release = threading.Event(), threading.Event()

    def slow_work() -> None:
        with rt._lock:
            holding.set()
            release.wait(WAIT_S)

    worker = threading.Thread(target=slow_work)
    worker.start()
    assert holding.wait(WAIT_S)
    result: dict[str, Any] = {}
    hold = threading.Thread(target=lambda: result.setdefault("r", cell.client.post("/v1/hold", json={"reason": "busy"})))
    hold.start()
    try:
        latched = threading.Event()
        for _ in range(int(WAIT_S / 0.01)):
            if rt.estop_latched:
                latched.set()
                break
            hold.join(0.01)
        # The latch is set while the lock is still held by the slow request (0.8.0: only after).
        assert latched.is_set() and worker.is_alive()
        assert rt.mode == "sim" and rt.hitl.stop_problem() is not None
    finally:
        release.set()
        worker.join(WAIT_S)
        hold.join(WAIT_S)
    assert result["r"].status_code == 200


@pytest.mark.parametrize("poll", ["status", "console_state", "get_audit_receipts"])
def test_hold_is_not_blocked_by_a_long_chain_check(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, poll: str
) -> None:
    rt = cell.runtime
    entered, release = threading.Event(), threading.Event()
    real_full = server_mod.verify_audit_chain
    real_cached = getattr(server_mod, "check_audit_chain_cached", None)

    def slow_full(*a: Any, **k: Any) -> Any:
        entered.set()
        release.wait(WAIT_S)
        return real_full(*a, **k)

    def slow_cached(*a: Any, **k: Any) -> Any:
        entered.set()
        release.wait(WAIT_S)
        return real_cached(*a, **k)

    monkeypatch.setattr(server_mod, "verify_audit_chain", slow_full)
    monkeypatch.setattr(server_mod, "check_audit_chain_cached", slow_cached, raising=False)
    poller = threading.Thread(target=getattr(rt, poll))
    poller.start()
    try:
        assert entered.wait(WAIT_S)
        hold = threading.Thread(target=rt.engage_hold, args=("during_check",))
        hold.start()
        hold.join(WAIT_S)
        # The HOLD finished while the chain check was still running (0.8.0: it waited for it).
        assert not hold.is_alive() and poller.is_alive()
        assert rt.estop_latched is True
    finally:
        release.set()
        poller.join(WAIT_S)


def test_stop_routes_do_not_wait_for_the_shared_worker_threads(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    import anyio.to_thread

    rt = cell.runtime
    entered, release = threading.Event(), threading.Event()
    real_status = rt.status

    def blocked_status(**k: Any) -> Any:
        entered.set()
        release.wait(WAIT_S)
        return real_status(**k)

    monkeypatch.setattr(rt, "status", blocked_status)
    with TestClient(cell.app) as client:
        limiter_tokens = client.portal.call(lambda: anyio.to_thread.current_default_thread_limiter().total_tokens)

        def _set_tokens(n: int) -> None:
            anyio.to_thread.current_default_thread_limiter().total_tokens = n

        client.portal.call(_set_tokens, 1)  # every sync route now shares one worker thread
        try:
            busy = threading.Thread(target=lambda: client.get("/v1/status"))
            busy.start()
            assert entered.wait(WAIT_S)
            out: dict[str, Any] = {}
            hold = threading.Thread(target=lambda: out.setdefault("r", client.post("/v1/hold", json={"reason": "pool_busy"})))
            hold.start()
            hold.join(WAIT_S)
            assert not hold.is_alive(), "the HOLD waited for a shared worker thread"
            assert busy.is_alive()
            assert out["r"].status_code == 200 and out["r"].json()["hold_latched"] is True
        finally:
            release.set()
            busy.join(WAIT_S)
            client.portal.call(_set_tokens, limiter_tokens)


# --- 2. one check per poll, never under the runtime lock --------------------------------------


def test_a_console_poll_checks_the_chain_once_and_never_under_the_runtime_lock(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    rt = cell.runtime
    calls: list[bool] = []
    real_cached = server_mod.check_audit_chain_cached

    def counted(*a: Any, **k: Any) -> Any:
        calls.append(rt._lock._is_owned())
        return real_cached(*a, **k)

    def no_full_verify(*a: Any, **k: Any) -> Any:
        raise AssertionError("a poll must not run the full chain verify")

    monkeypatch.setattr(server_mod, "check_audit_chain_cached", counted)
    monkeypatch.setattr(server_mod, "verify_audit_chain", no_full_verify)

    state = rt.console_state()
    assert len(calls) == 1 and calls == [False]
    assert state["audit_valid"] is True and state["audit_checked_at"]
    calls.clear()
    rt.status()
    rt.get_audit_receipts(limit=10)
    assert calls == [False, False]

    audit_mod.audit_io_stats.reset()
    rt.status()
    assert audit_mod.audit_io_stats.snapshot()["verify_rows_checked"] == 0  # cached: nothing re-parsed


# --- 5. refusals without credentials -----------------------------------------------------------


def test_refusals_without_credentials_are_coalesced_and_accepted_events_are_not(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    clear = {"X-Graft-Clear-Token": _resolve_clear_token(cell.app.state)}
    console = TestClient(cell.app, client=LOOPBACK)
    before = len(_rows(cell))
    for _ in range(40):
        assert cell.client.post("/v1/pair/complete", json={"one_time_code": "000000"}).status_code in (401, 403, 404, 410)
        assert cell.client.post("/v1/plan/dry-run", json={}, headers={"Authorization": "Bearer rgd_not_a_device"}).status_code == 401
        assert cell.client.post("/v1/release", json={}, headers={"X-Graft-Clear-Token": "wrong"}).status_code == 401
        assert cell.client.post("/v1/pair/begin", json={}, headers=clear).status_code == 403  # not at the console
    for _ in range(3):
        assert console.post("/v1/pair/begin", json={}, headers=clear).status_code == 200

    new = _rows(cell)[before:]
    by_event: dict[str, list[dict[str, Any]]] = {}
    for r in new:
        by_event.setdefault(r["event"], []).append(r)
    # 0.8.0 wrote 40 rows for each kind.
    assert len(by_event["pair.complete"]) == 1
    assert len(by_event["device.bearer"]) == 1
    assert len(by_event["hold.release.denied"]) == 1
    assert len(by_event["console.denied"]) == 1
    assert len(by_event["pair.begin"]) == 3, "accepted events are never coalesced"

    # When the window has passed, the held-back counts are written by the next status read.
    rt.refusal_rows._clock = lambda: 10**9
    rt.status()
    after = _rows(cell)[before:]
    for event in ("pair.complete", "device.bearer", "hold.release.denied", "console.denied"):
        rows = [r for r in after if r["event"] == event]
        assert sum(r["details"]["count"] for r in rows) == 40, event
    assert verify_audit_chain(_audit_path(cell)).valid
