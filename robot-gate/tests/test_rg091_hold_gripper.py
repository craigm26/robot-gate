"""0.9.1, item 4 (decision 2 of 2026-12-12): a HOLD in the middle of a bob.sequence that holds a
piece opens the gripper, once, after the latch.

The latch is set first and never waits; then ONE bounded gripper-open write, only while a
bob.sequence runs and its current or last executed step holds a piece. The HOLD reply and the
``harness.estop`` audit row carry ``gripper_released``: true, false or "not_needed". Every other
servo write is refused at once, as before.

In-process gate, mock servos, throwaway keys. No assertion depends on a tight wall-clock bound
except where the bound itself is the subject; the measured numbers are printed for the report.
robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from test_rg091_bob_sequence import (  # noqa: E402
    WAIT_S,
    approve,
    arm_writes,
    audit,
    chess_plan,
    dry,
    to_l2_armed,
    track_readback,
    wait_state,
)
from test_hitl_authorize import make_cell  # noqa: E402

from robot_gate.hitl import HitlBusGuardError  # noqa: E402
from robot_gate.server import FeetechSTS3215Bus  # noqa: E402


@pytest.fixture()
def l2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    c = make_cell(tmp_path, monkeypatch)
    c.runtime.sequence_settle_max_s = 0.0
    track_readback(c, monkeypatch)
    c.releases = []
    c.release_ok = True
    c.release_gate = None  # an Event the fake open waits on, when set

    def fake_open(self: Any, **kw: Any) -> bool:
        c.releases.append({**kw, "latched_at_call": c.runtime.estop_latched, "t": time.monotonic()})
        if c.release_gate is not None:
            c.release_gate.wait(WAIT_S)
        return c.release_ok

    monkeypatch.setattr(FeetechSTS3215Bus, "open_gripper_bounded", fake_open)
    to_l2_armed(c)
    return c


def _pause_after_step(l2: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, k: int) -> tuple[threading.Event, threading.Event]:
    """After the k-th arm write returns, the sequence thread waits (outside every lock, like a
    real settle wait) until the test lets it go."""
    reached, go = threading.Event(), threading.Event()
    rt = l2.runtime
    real_settle = rt._sequence_settle
    count = {"n": 0}

    def settle(run: Any, *a: Any, **kw: Any) -> None:
        count["n"] += 1
        if count["n"] == k:
            reached.set()
            go.wait(WAIT_S)
        real_settle(run, *a, **kw)

    monkeypatch.setattr(rt, "_sequence_settle", settle)
    return reached, go


def _harness_rows(l2: SimpleNamespace) -> list[dict[str, Any]]:
    return [r for r in audit(l2) if r["event"] == "harness.estop"]


def test_hold_while_the_chain_holds_a_piece_opens_the_gripper_once(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    reached, go = _pause_after_step(l2, monkeypatch, 4)  # step 4 "lift from g8": gripper 18
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    r = l2.client.post("/v1/hold", json={"reason": "a hand on the board"})
    go.set()
    body = r.json()
    assert r.status_code == 200 and body["hold_latched"] is True and body["gripper_released"] is True, body
    assert len(l2.releases) == 1 and l2.releases[0]["latched_at_call"] is True
    assert l2.releases[0]["target_steps"] == l2.runtime.servo_bus.pct_to_gripper_steps(70.0)
    assert _harness_rows(l2)[-1]["details"]["gripper_released"] is True
    act = wait_state(l2, "stopped", "done")
    assert act["state"] == "stopped" and act["last_result"]["code"] == "SOFTWARE_HOLD_LATCHED"
    assert len(arm_writes(l2)) == 4
    # A second HOLD does not write again; it reports the first one's result.
    again = l2.client.post("/v1/hold", json={"reason": "again"}).json()
    assert len(l2.releases) == 1 and again.get("gripper_released", True) in (True, "not_needed")


def test_hold_while_the_gripper_is_open_is_not_needed(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    reached, go = _pause_after_step(l2, monkeypatch, 2)  # step 2 "down to g8": gripper 70
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    body = l2.client.post("/v1/hold", json={"reason": "stop"}).json()
    go.set()
    assert body["gripper_released"] == "not_needed" and l2.releases == []
    assert _harness_rows(l2)[-1]["details"]["gripper_released"] == "not_needed"
    wait_state(l2, "stopped", "done")


def test_hold_with_no_sequence_is_not_needed(l2) -> None:
    body = l2.client.post("/v1/hold", json={"reason": "stop"}).json()
    assert body["gripper_released"] == "not_needed" and l2.releases == []


def test_hold_after_a_finished_sequence_is_not_needed(l2) -> None:
    approve(l2, dry(l2, chess_plan()).json())
    assert wait_state(l2, "done", "stopped")["state"] == "done"
    body = l2.client.post("/v1/hold", json={"reason": "stop"}).json()
    assert body["gripper_released"] == "not_needed" and l2.releases == []


def test_a_gripper_write_that_fails_says_false_and_the_hold_still_holds(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    l2.release_ok = False
    reached, go = _pause_after_step(l2, monkeypatch, 5)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    body = l2.client.post("/v1/estop", json={"reason": "stop"}).json()
    go.set()
    assert body["estop_latched"] is True and body["gripper_released"] is False
    assert l2.runtime.estop_latched is True
    wait_state(l2, "stopped", "done")


def test_the_latch_is_set_before_and_never_waits_for_the_gripper_write(l2, monkeypatch: pytest.MonkeyPatch,
                                                                       capsys: pytest.CaptureFixture[str]) -> None:
    """The gripper write is made to hang. The latch is already set, the bus guard refuses every
    other servo write at once, and the HOLD reply comes only after the bounded step returns."""
    rt = l2.runtime
    l2.release_gate = threading.Event()
    reached, go = _pause_after_step(l2, monkeypatch, 4)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    out: dict[str, Any] = {}
    t0 = time.monotonic()
    hold = threading.Thread(target=lambda: out.setdefault("r", l2.client.post("/v1/hold", json={"reason": "hand"})))
    hold.start()
    try:
        t_latch = None
        while time.monotonic() - t0 < WAIT_S:
            if rt.estop_latched:
                t_latch = time.monotonic()
                break
            time.sleep(0.0005)
        assert t_latch is not None
        # Wait until the gripper write is in progress (and hung).
        while not l2.releases and time.monotonic() - t0 < WAIT_S:
            time.sleep(0.001)
        assert l2.releases and l2.releases[0]["latched_at_call"] is True
        assert l2.releases[0]["t"] >= t_latch
        # Every other servo write is refused at once while the gripper write hangs.
        t1 = time.monotonic()
        with pytest.raises(HitlBusGuardError):
            rt.servo_bus.write_arm_goal_positions(joints_deg={"shoulder_pan": 0.0})
        with pytest.raises(HitlBusGuardError):
            rt.servo_bus.write_gripper_goal_position(target_steps=2000)
        refuse_ms = (time.monotonic() - t1) * 1000
        assert refuse_ms < 1000, f"other servo writes waited {refuse_ms:.0f} ms behind the gripper step"
        assert hold.is_alive(), "the HOLD reply did not wait for its bounded gripper step"
        assert rt.mode == "sim" and rt.hitl.stop_problem() is not None
    finally:
        l2.release_gate.set()
        go.set()
        hold.join(WAIT_S)
    latch_ms = (t_latch - t0) * 1000
    with capsys.disabled():
        print(f"\n[HOLD timing] request start to latch set: {latch_ms:.1f} ms; latch to gripper write start: "
              f"{(l2.releases[0]['t'] - t_latch) * 1000:.1f} ms; two refused writes while the gripper write hung: "
              f"{refuse_ms:.2f} ms")
    assert out["r"].json()["gripper_released"] is True
    assert len(arm_writes(l2)) == 4 and not [w for w in l2.writes if w["kind"] == "gripper"]
    wait_state(l2, "stopped", "done")


def test_the_real_gripper_open_is_bounded_when_the_bus_is_busy(tmp_path: Path,
                                                               capsys: pytest.CaptureFixture[str]) -> None:
    """``open_gripper_bounded`` waits at most its lock timeout for a busy bus, then gives up."""
    port = tmp_path / "fake-port"
    port.write_text("")
    bus = FeetechSTS3215Bus(default_port=str(port))
    held, done = threading.Event(), threading.Event()

    def hog() -> None:
        with bus._bus_lock:
            held.set()
            done.wait(WAIT_S)

    t = threading.Thread(target=hog)
    t.start()
    try:
        assert held.wait(WAIT_S)
        t0 = time.monotonic()
        ok = bus.open_gripper_bounded(target_steps=2500, lock_timeout_s=0.2)
        took = time.monotonic() - t0
    finally:
        done.set()
        t.join(WAIT_S)
    with capsys.disabled():
        print(f"\n[HOLD timing] gripper open with the bus busy gave up after {took * 1000:.0f} ms (bound 200 ms)")
    assert ok is False and 0.15 <= took < 1.0


def test_the_real_gripper_open_never_raises_without_a_port(tmp_path: Path) -> None:
    bus = FeetechSTS3215Bus(default_port=str(tmp_path / "missing"))
    assert bus.open_gripper_bounded(target_steps=2500) is False


def test_the_hold_reply_keeps_every_member_it_had(l2) -> None:
    body = l2.client.post("/v1/hold", json={"reason": "stop"}).json()
    for key in ("estop_latched", "mode", "watchdog_notified", "hold_complete", "audit_hash", "audit_error",
                "hold_step_errors", "safety_note", "hold_latched", "reason", "latch_kind", "is_hardware_estop",
                "iso_13850_notice", "watchdog", "auto_demoted", "auto_demote", "rate_limited"):
        assert key in body, key
    assert json.dumps(body)
