"""A software HOLD wins against everything in flight, and its outcome is kept and shown.

* The latch wins: nothing commits "armed", a promotion or a full-auto activation while it is set,
  even when the HOLD lands in the middle of the slow part of an arm or a promotion; a release
  sets the mode to sim before it clears the latch.
* A stop never answers "latched" unless the gate is latched at that moment.
* The rest of a HOLD does not wait for the caller's body (at most 1 s).
* One watchdog stop per HOLD, and ``watchdog_notified`` is true exactly when it was sent.
* A HOLD that lands during a release's watchdog clear leaves the watchdog stopped.
* The last HOLD's outcome is in /v1/status and /v1/ready, and the stop reply says whether
  every step of the HOLD worked.

robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop. In-process gates,
throwaway keys, temp folders, 127.0.0.1 on random ports, a stand-in watchdog. No assertion
measures wall-clock time: each one waits for an event with a generous upper bound.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import gate_clean_dry_run  # noqa: E402
from hold_support import (  # noqa: E402
    WAIT_S,
    FakeWatchdog,
    LiveServer,
    audit_rows,
    build_cell,
    dead_url,
    read_reply,
    release,
    wait_for,
)
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import _go_live  # noqa: E402


def _estop_rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    return [r for r in audit_rows(cell) if r.get("event") == "harness.estop"]


def _tier(cell: SimpleNamespace) -> TrustLevel:
    return cell.runtime.trust_ladder.get(cell.runtime.hitl.cell_id()).level


# --- H1: the latch wins over an arm ----------------------------------------------------------


def test_the_mode_never_becomes_armed_while_the_latch_is_set(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    rt.latch_hold_flags("test hold")
    rt.mode = "armed"
    assert rt.mode == "sim"
    assert rt.estop_latched is True


def test_a_release_sets_sim_before_it_clears_the_latch(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    _go_live(cell)
    cell.cockpit.ensure_attested(strict=False)
    assert rt.mode == "armed"
    # The state an arm racing a HOLD could leave in 0.9 stage 1: latched, yet armed.
    rt.latch_hold_flags("test hold")
    rt._mode = "armed"
    rel = release(cell)
    assert rel.status_code == 200, rel.text
    assert rel.json()["mode"] == "sim"
    assert rt.mode == "sim" and rt.estop_latched is False
    assert rt.hitl.current_attestation() is None, "leaving armed voids the E-stop statement"


def _to_disarmed_live_cell(cell: SimpleNamespace, wd: FakeWatchdog) -> None:
    rt = cell.runtime
    _go_live(cell)
    assert cell.client.post("/v1/hold", json={"reason": "setup"}).status_code == 200
    assert release(cell).status_code == 200
    assert rt.mode == "sim" and not rt.estop_latched and wd.state == "ARMED"


def test_an_arm_in_flight_is_refused_when_a_hold_latches_and_a_release_leaves_sim(
    tmp_path: Path, monkeypatch: Any
) -> None:
    wd = FakeWatchdog()
    srv = None
    try:
        cell = build_cell(tmp_path, monkeypatch, watchdog_url=wd.url, enable_watchdog_pusher=False)
        rt = cell.runtime
        _to_disarmed_live_cell(cell, wd)
        view = cell.cockpit.request(arm=True, to_level=int(cell.client.get("/v1/pending").json()["trust_level"]))
        auth = cell.phone.sign(view)
        srv = LiveServer(cell.app)
        # The arm's own watchdog check is slow (inside the gate's 0.25 s timeout): the HOLD lands
        # while the arm is past its first latch check.
        wd.health_delay = 0.2
        out: dict[str, Any] = {}
        t = threading.Thread(target=lambda: out.update(r=cell.client.post("/v1/arm", json={"authorization": auth})))
        t.start()
        assert wd.health_entered.wait(WAIT_S)
        s = srv.send_stop("/v1/hold", b'{"reason":"hold during arm"}', send_body=False)
        assert wait_for(lambda: rt.estop_latched, 5)
        t.join(WAIT_S)
        wd.health_delay = 0.0
        r = out["r"]
        assert r.status_code == 412, r.json()
        assert r.json()["code"] == "SOFTWARE_HOLD_LATCHED"
        assert rt.mode == "sim"
        rel = release(cell)
        assert rel.status_code == 200
        assert rel.json()["mode"] == "sim" and rt.mode == "sim"
        s.close()
        # Whatever order the rest of the HOLD and the release ran in, the cell is never armed.
        assert wait_for(lambda: len(_estop_rows(cell)) >= 2, 10)
        assert rt.mode == "sim"
    finally:
        if srv is not None:
            srv.close()
        wd.close()


def test_an_arm_is_refused_when_a_hold_latches_after_its_approval_is_spent(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    _go_live(cell)
    assert cell.client.post("/v1/disarm").status_code == 200
    assert rt.mode == "sim"
    view = cell.cockpit.request(arm=True, to_level=int(cell.client.get("/v1/pending").json()["trust_level"]))
    auth = cell.phone.sign(view)
    real_spend = rt.hitl.spend

    def spend_then_hold(*a: Any, **k: Any) -> Any:
        out = real_spend(*a, **k)
        rt.latch_hold_flags("hold right after the spend")  # what POST /v1/hold does first
        return out

    monkeypatch.setattr(rt.hitl, "spend", spend_then_hold)
    r = cell.client.post("/v1/arm", json={"authorization": auth})
    assert r.status_code == 412, r.json()
    assert r.json()["code"] == "SOFTWARE_HOLD_LATCHED"
    assert rt.mode == "sim"
    # The approval is used up: after a release it cannot arm the motors.
    monkeypatch.setattr(rt.hitl, "spend", real_spend)
    assert release(cell).status_code == 200
    again = cell.client.post("/v1/arm", json={"authorization": auth})
    assert again.status_code != 200, again.json()
    assert rt.mode == "sim"


def test_a_promotion_with_arm_in_flight_never_leaves_the_cell_armed(tmp_path: Path, monkeypatch: Any) -> None:
    wd = FakeWatchdog()
    srv = None
    try:
        cell = build_cell(tmp_path, monkeypatch, watchdog_url=wd.url, enable_watchdog_pusher=False)
        rt = cell.runtime
        c = cell.client
        gate_clean_dry_run(c)
        assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
        view = cell.cockpit.request(arm=True)
        assert view is not None
        auth = cell.phone.sign(view)
        srv = LiveServer(cell.app)
        wd.health_delay = 0.2
        out: dict[str, Any] = {}
        t = threading.Thread(target=lambda: out.update(r=c.post("/v1/trust/promote", json={"authorization": auth})))
        t.start()
        assert wd.health_entered.wait(WAIT_S)
        s = srv.send_stop("/v1/hold", b'{"reason":"hold during promote"}', send_body=False)
        assert wait_for(lambda: rt.estop_latched, 5)
        t.join(WAIT_S)
        wd.health_delay = 0.0
        body = out["r"].json()
        assert body.get("armed") is not True, body
        assert rt.mode == "sim"
        assert release(cell).json()["mode"] == "sim"
        s.close()
        assert wait_for(lambda: len(_estop_rows(cell)) >= 1, 10)
        assert rt.mode == "sim"
    finally:
        if srv is not None:
            srv.close()
        wd.close()


# --- M8 / RT2-18: a promotion re-checks the latch before it commits --------------------------


@pytest.mark.parametrize("slow_step", ["approval_check", "servo_read"])
def test_a_promotion_is_refused_when_a_hold_latches_during_its_slow_step(
    tmp_path: Path, monkeypatch: Any, slow_step: str
) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    gate_clean_dry_run(cell.client)
    view = cell.cockpit.request(arm=False)
    auth = cell.phone.sign(view)
    if slow_step == "approval_check":
        real = rt.hitl.check_promotion

        def slow(*a: Any, **k: Any) -> Any:
            rt.latch_hold_flags("hold during the approval check")  # what POST /v1/hold does first
            return real(*a, **k)

        monkeypatch.setattr(rt.hitl, "check_promotion", slow)
    else:
        real_read = rt.servo_bus.read_all_servos

        def slow_read(*a: Any, **k: Any) -> Any:
            rt.latch_hold_flags("hold during the servo read")
            return real_read(*a, **k)

        monkeypatch.setattr(rt.servo_bus, "read_all_servos", slow_read)
    r = cell.client.post("/v1/trust/promote", json={"authorization": auth})
    assert r.status_code == 412, r.json()
    assert r.json()["code"] == "SOFTWARE_HOLD_LATCHED"
    assert _tier(cell) == TrustLevel.L0_OBSERVE
    # The approval was spent: it cannot be used after the HOLD is released.
    assert release(cell).status_code == 200
    again = cell.client.post("/v1/trust/promote", json={"authorization": auth})
    assert again.status_code == 403, again.json()
    assert _tier(cell) == TrustLevel.L0_OBSERVE


def test_full_auto_activation_is_refused_when_a_hold_latches_during_it(tmp_path: Path, monkeypatch: Any) -> None:
    from test_full_auto_lease import _request, make_fa

    fa = make_fa(tmp_path, monkeypatch)
    rt = fa.runtime
    r = _request(fa)
    assert r.status_code == 200, r.json()
    view = r.json()
    real_read = rt.servo_bus.read_all_servos

    def slow_read(*a: Any, **k: Any) -> Any:
        rt.latch_hold_flags("hold during activation")
        return real_read(*a, **k)

    monkeypatch.setattr(rt.servo_bus, "read_all_servos", slow_read)
    act = fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": fa.phone.sign(view)})
    assert act.status_code == 403, act.json()
    assert act.json()["code"] == "SOFTWARE_HOLD_LATCHED"
    assert rt.full_auto.session is None
    assert rt.trust_ladder.get("so_arm101").level == TrustLevel.L2_SUPERVISED_CHAIN


def test_the_runner_start_is_refused_when_a_hold_latches_during_it(tmp_path: Path, monkeypatch: Any) -> None:
    from test_full_auto_lease import _unlock, make_fa

    fa = make_fa(tmp_path, monkeypatch)
    rt = fa.runtime
    _unlock(fa)
    runner = rt.autonomy_runner
    real = rt.validate_latch

    def slow_validate(*a: Any, **k: Any) -> Any:
        rt.latch_hold_flags("hold during runner start")
        return real(*a, **k)

    monkeypatch.setattr(rt, "validate_latch", slow_validate)
    status, body = runner.start(dry_run=False)
    assert body["ok"] is False, body
    assert body["code"] == "SOFTWARE_ESTOP_LATCHED"
    assert runner.running is False


# --- H2: a stop never answers "latched" unless the gate is latched now ----------------------


def test_a_rate_limited_stop_after_a_release_runs_the_full_stop(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    srv = LiveServer(cell.app)
    try:
        for _ in range(5):  # five stops from 127.0.0.1 inside the rate window
            st, _ = srv.stop("/v1/hold", b'{"reason":"tap"}')
            assert st == 200
        assert rt.estop_latched
        # A sixth stop's headers arrive while latched; a release lands before its body.
        s6 = srv.send_stop("/v1/hold", b'{"reason":"tap 6"}', send_body=False)
        time.sleep(0.2)
        assert release(cell).status_code == 200 and not rt.estop_latched
        s6.sendall(b'{"reason":"tap 6"}')
        status, body = read_reply(s6)
        s6.close()
        assert status == 200
        assert body["hold_latched"] is True
        assert rt.estop_latched is True, "the reply said latched, so the gate must be latched"
        assert body.get("rate_limited") is False
    finally:
        srv.close()


def test_the_fast_path_is_taken_only_while_the_gate_is_latched(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime
    monkeypatch.setattr(rt.hold_limiter, "admit", lambda source, *, latch_clear, now_s=None: (False, 0))
    srv = LiveServer(cell.app)
    try:
        assert cell.client.post("/v1/hold", json={"reason": "first"}).status_code == 200
        assert rt.estop_latched
        s = srv.send_stop("/v1/estop", b'{"reason":"second"}', send_body=False)
        time.sleep(0.2)
        assert release(cell).status_code == 200 and not rt.estop_latched
        s.sendall(b'{"reason":"second"}')
        status, body = read_reply(s)
        s.close()
        assert status == 200
        assert rt.estop_latched is True
        assert body["estop_latched"] is True and body.get("rate_limited") is False
    finally:
        srv.close()


# --- M1: the rest of a HOLD does not wait for the caller's body -----------------------------


def test_the_rest_of_a_hold_runs_while_the_body_is_withheld(tmp_path: Path, monkeypatch: Any) -> None:
    wd = FakeWatchdog()
    srv = None
    try:
        cell = build_cell(tmp_path, monkeypatch, watchdog_url=wd.url, enable_watchdog_pusher=False)
        rt = cell.runtime
        calls: list[str] = []
        real_on_hold = rt.full_auto.on_hold
        monkeypatch.setattr(rt.full_auto, "on_hold", lambda reason: (calls.append(reason), real_on_hold(reason))[1])
        srv = LiveServer(cell.app)
        s = srv.send_stop("/v1/hold", b'{"reason":"never arrives"}', send_body=False)
        try:
            assert wait_for(lambda: rt.estop_latched, 5)
            # The connection stays open, the body never comes: the HOLD still finishes.
            assert wait_for(lambda: len(wd.stops) == 1 and len(_estop_rows(cell)) == 1 and calls, 8)
            status, body = read_reply(s)
            assert status == 200 and body["hold_latched"] is True
            assert _estop_rows(cell)[-1]["details"]["reason"] == "operator_software_hold"
            assert calls == ["operator_software_hold"]
        finally:
            s.close()
    finally:
        if srv is not None:
            srv.close()
        wd.close()


# --- M2: one watchdog stop per HOLD, watchdog_notified truthful ------------------------------


@pytest.mark.parametrize("path", ["/v1/hold", "/v1/estop"])
def test_one_watchdog_stop_per_hold_with_the_pusher_on(tmp_path: Path, monkeypatch: Any, path: str) -> None:
    wd = FakeWatchdog()
    srv = None
    try:
        cell = build_cell(
            tmp_path, monkeypatch, watchdog_url=wd.url, enable_watchdog_pusher=True, watchdog_heartbeat_interval_s=0.05
        )
        rt = cell.runtime
        assert wait_for(lambda: wd.heartbeats > 0)
        srv = LiveServer(cell.app)
        # A body 300 ms after its headers: the pusher sees the latch first and sends the stop.
        s = srv.send_stop(path, b'{"reason":"slow body"}', body_delay_s=0.3)
        status, body = read_reply(s)
        s.close()
        assert status == 200
        time.sleep(0.3)  # anything still to send would go out here
        assert len(wd.stops) == 1, wd.stops
        assert body["watchdog_notified"] is True
        assert _estop_rows(cell)[-1]["details"]["watchdog_notified"] is True
        # Whole requests, a release between each: one stop each time, always reported.
        for i in range(4):
            assert release(cell).status_code == 200
            assert wait_for(lambda: wd.state == "ARMED" and not rt.watchdog_pusher._stop_sent_for_hold, 5)
            n0 = len(wd.stops)
            st, b = srv.stop(path, b'{"reason":"whole %d"}' % i)
            assert st == 200
            time.sleep(0.2)
            assert len(wd.stops) == n0 + 1, wd.stops[n0:]
            assert b["watchdog_notified"] is True
            assert _estop_rows(cell)[-1]["details"]["watchdog_notified"] is True
    finally:
        if srv is not None:
            srv.close()
        wd.close()


@pytest.mark.parametrize("path", ["/v1/hold", "/v1/estop"])
def test_a_repeat_stop_tells_the_watchdog_again_and_says_so(tmp_path: Path, monkeypatch: Any, path: str) -> None:
    wd = FakeWatchdog()
    try:
        cell = build_cell(
            tmp_path, monkeypatch, watchdog_url=wd.url, enable_watchdog_pusher=True, watchdog_heartbeat_interval_s=0.05
        )
        rt = cell.runtime
        assert cell.client.post("/v1/hold", json={"reason": "first"}).json()["watchdog_notified"] is True
        assert wait_for(lambda: rt.watchdog_pusher._stop_sent_for_hold, 5)
        n0 = len(wd.stops)
        again = cell.client.post(path, json={"reason": "again"}).json()
        assert len(wd.stops) == n0 + 1
        assert again["watchdog_notified"] is True and again["hold_complete"] is True
    finally:
        wd.close()


def test_watchdog_notified_is_false_when_the_stop_did_not_arrive(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(
        tmp_path, monkeypatch, watchdog_url=dead_url(), enable_watchdog_pusher=True, watchdog_heartbeat_interval_s=0.05
    )
    for path in ("/v1/hold", "/v1/estop", "/v1/hold"):
        body = cell.client.post(path, json={"reason": "watchdog down"}).json()
        assert body["watchdog_notified"] is False and body["hold_complete"] is False
        assert _estop_rows(cell)[-1]["details"]["watchdog_notified"] is False


# --- M3: a HOLD during a release's watchdog clear leaves the watchdog stopped ----------------


def test_a_hold_during_the_release_clear_leaves_the_watchdog_stopped(tmp_path: Path, monkeypatch: Any) -> None:
    wd = FakeWatchdog()
    srv = None
    try:
        cell = build_cell(
            tmp_path, monkeypatch, watchdog_url=wd.url, enable_watchdog_pusher=True, watchdog_heartbeat_interval_s=0.02
        )
        rt = cell.runtime
        srv = LiveServer(cell.app)
        srv.stop("/v1/estop")
        assert rt.estop_latched and wait_for(lambda: wd.state == "TRIPPED", 5)
        wd.clear_delay = 0.1  # the watchdog applies /clear a moment after it receives it
        th = threading.Thread(target=lambda: release(cell))
        th.start()
        assert wait_for(lambda: not rt.estop_latched, 5, 0.001)
        time.sleep(0.03)
        st, body = srv.stop("/v1/estop")
        th.join(WAIT_S)
        assert st == 200
        assert wait_for(lambda: wd.state == "TRIPPED", 5)
        time.sleep(0.3)
        assert rt.estop_latched is True
        assert wd.state == "TRIPPED"
    finally:
        if srv is not None:
            srv.close()
        wd.close()


# --- H3, V2: the last HOLD's outcome is kept and shown ---------------------------------------


def test_a_complete_hold_is_shown_as_complete(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    st0 = cell.client.get("/v1/status").json()
    assert st0["last_hold"] is None
    assert cell.client.get("/v1/ready").json()["hold"] == {"latched": False, "complete": None, "watchdog_notified": None}
    r = cell.client.post("/v1/hold", json={"reason": "all good"})
    assert r.status_code == 200
    assert r.json()["hold_complete"] is True
    last = cell.client.get("/v1/status").json()["last_hold"]
    assert set(last) == {"at", "reason", "complete", "watchdog_notified", "step_errors", "audit_error"}
    assert last["reason"] == "all good" and last["complete"] is True
    assert last["step_errors"] == [] and last["audit_error"] is None
    assert last["watchdog_notified"] is False  # no watchdog configured: nothing to tell
    assert cell.client.get("/v1/ready").json()["hold"] == {"latched": True, "complete": True, "watchdog_notified": False}
    e = cell.client.post("/v1/estop", json={"reason": "again"})
    assert e.json()["hold_complete"] is True


def test_a_hold_whose_watchdog_was_not_told_is_shown_as_incomplete(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch, watchdog_url=dead_url(), enable_watchdog_pusher=False)
    r = cell.client.post("/v1/hold", json={"reason": "watchdog down"})
    assert r.status_code == 200
    body = r.json()
    assert body["hold_latched"] is True
    assert body["watchdog_notified"] is False and body["hold_complete"] is False
    st = cell.client.get("/v1/status").json()
    assert st["last_hold"]["complete"] is False and st["last_hold"]["watchdog_notified"] is False
    assert st["watchdog"]["state"] == "UNREACHABLE"
    assert st["watchdog"]["reachable"] is False
    assert st["watchdog"]["software_hold_latched"] is True
    assert cell.client.get("/v1/ready").json()["hold"] == {"latched": True, "complete": False, "watchdog_notified": False}


@pytest.mark.parametrize("pusher", [False, True])
@pytest.mark.parametrize("step", ["_hold_file_step", "void_hardware_interlock_attestation"])
def test_a_watchdog_that_was_not_told_is_named_before_a_disk_that_failed(
    tmp_path: Path, monkeypatch: Any, pusher: bool, step: str
) -> None:
    """The robot may still move then, so the stop comes first, not the disk."""
    cell = build_cell(tmp_path, monkeypatch, watchdog_url=dead_url(), enable_watchdog_pusher=pusher)

    def full(*_a: Any, **_k: Any) -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr(cell.runtime, step, full)
    assert cell.client.post("/v1/hold", json={"reason": "both"}).json()["hold_complete"] is False
    g = cell.client.get("/v1/ready").json()["glance"]
    assert (g["code"], g["variant"]) == ("hold_incomplete", "watchdog")
    assert g["action"]["text"].startswith(g["stop_now"])


def test_a_disk_that_failed_with_no_watchdog_set_up_is_still_a_disk_problem(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)

    def full() -> None:
        raise OSError("no space left on device")

    monkeypatch.setattr(cell.runtime, "_hold_file_step", full)
    cell.client.post("/v1/hold", json={"reason": "disk"})
    assert cell.client.get("/v1/ready").json()["glance"]["variant"] == "not_saved"


def test_a_hold_with_a_failed_step_is_incomplete_and_names_the_step(tmp_path: Path, monkeypatch: Any) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    rt = cell.runtime

    def broken(*a: Any, **k: Any) -> Any:
        raise RuntimeError("zone lease store unavailable")

    monkeypatch.setattr(rt.zone_lease_manager, "revoke_holder", broken)
    r = cell.client.post("/v1/hold", json={"reason": "step fails"})
    assert r.status_code == 200 and r.json()["hold_complete"] is False
    last = cell.client.get("/v1/status").json()["last_hold"]
    assert last["complete"] is False
    assert any(e.startswith("zone_lease_revoke") for e in last["step_errors"])
    assert rt.estop_latched is True and rt.mode == "sim"
