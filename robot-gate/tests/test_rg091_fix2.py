"""0.9.1 fix list 2 (FIXLIST-091-2), the sequence and HOLD items: N1, N2, S1 window, N3, L1.

Each test failed at 20eb31d and passes with the fix it names. They are the re-check's own
reproductions (review-scratch R1, r1-check) turned into tests. In-process gate (``make_cell``),
mock servo writers and reads, throwaway keys, temp cells. Nothing reaches a device or a running
gate. robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import sys
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from test_rg091_bob_sequence import WAIT_S, approve, arm_writes, audit, chess_plan, dry, wait_state  # noqa: E402
from test_rg091_fix_s import _hook_preflight, _pause_in_settle, _wrap_inner, l2  # noqa: E402,F401

from robot_gate import sequence as seqmod  # noqa: E402

TRIPPED = "WATCHDOG_TRIPPED: graft-watchdog state=TRIPPED (heartbeat_age_ms=9999)"
UNREACHABLE = "WATCHDOG_UNREACHABLE (http://127.0.0.1:1): timed out"


def _stopped_row(c: SimpleNamespace) -> dict[str, Any]:
    rows = [r for r in audit(c) if r["event"] == "bob.sequence" and r["decision"] == "STOPPED"]
    assert rows, "the chain did not stop"
    return rows[-1]["details"]


def _estop_rows(c: SimpleNamespace) -> list[dict[str, Any]]:
    return [r for r in audit(c) if r["event"] == "harness.estop"]


def _fault_mid_chain(c: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, kind: str) -> dict[str, Any]:
    """After the 4th arm write ('lift from g8', a piece held), step 5 ('over f6') meets a fault
    inside move_bob: a tripped or silent watchdog, or a live check that is no longer valid."""
    rt = c.runtime
    state = {"on": False}
    _wrap_inner(c, monkeypatch, after=lambda k, kw: state.__setitem__("on", True) if k == 4 else None)
    if kind in ("tripped", "unreachable"):
        real = rt._watchdog_blocks_motion
        msg = TRIPPED if kind == "tripped" else UNREACHABLE
        monkeypatch.setattr(rt, "_watchdog_blocks_motion", lambda: (True, msg, {}) if state["on"] else real())
    else:
        real_vl = rt.validate_latch
        monkeypatch.setattr(rt, "validate_latch",
                            lambda *a, **k: (False, "receipt expired", None) if state["on"] else real_vl(*a, **k))
    approve(c, dry(c, chess_plan()).json())
    view = wait_state(c, "stopped", "done", "refused")
    time.sleep(0.2)
    return view


# --- N1: a fault inside a step mid-chain is a fault (HOLD + one gripper open) --------------------


@pytest.mark.parametrize("kind,code", [
    ("tripped", "WATCHDOG_TRIPPED"),
    ("unreachable", "WATCHDOG_UNREACHABLE"),
    ("receipt", "HARD_RECEIPT_LATCH_INVALID"),
])
def test_n1_a_fault_that_disarms_inside_a_step_mid_chain_latches_hold_and_opens_the_gripper(
        l2, monkeypatch, kind: str, code: str) -> None:
    rt = l2.runtime
    view = _fault_mid_chain(l2, monkeypatch, kind)
    assert len(arm_writes(l2)) == 4
    assert view["state"] == "stopped" and view["last_result"]["code"] == code, view["last_result"]
    assert view["last_result"]["words"] == seqmod.words_for(code)
    assert view["last_result"]["words"] != "The motors were turned off"
    assert rt.estop_latched is True, "a fault after a step moved must latch HOLD"
    assert len(l2.releases) == 1, "the gripper must be opened once while a piece is held"
    assert _stopped_row(l2)["hold_latched_by_sequence"] is True
    rows = _estop_rows(l2)
    assert len(rows) == 1 and rows[0]["details"]["gripper_released"] is True


@pytest.mark.parametrize("cause", ["watchdog", "latch"])
def test_n1_a_concurrent_request_disarming_on_a_fault_mid_chain_reads_as_a_fault(l2, monkeypatch, cause: str) -> None:
    """The second look's case: another request's invoke() disarms on a tripped watchdog or an
    invalid live check while the chain waits between steps 4 and 5 (a piece held)."""
    rt = l2.runtime
    reached, go = _pause_in_settle(l2, monkeypatch, 4)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    bad = {"on": True}
    real_wd, real_vl = rt._watchdog_blocks_motion, rt.validate_latch
    if cause == "watchdog":
        monkeypatch.setattr(rt, "_watchdog_blocks_motion", lambda: (True, TRIPPED, {}) if bad["on"] else real_wd())
    else:
        monkeypatch.setattr(rt, "validate_latch",
                            lambda *a, **k: (False, "workspace changed", None) if bad["on"] else real_vl(*a, **k))
    r = l2.client.post("/v1/invoke", json={"target_xyz_m": [0.1, 0.0, 0.1]}).json()
    bad["on"] = False  # the watchdog and the live check are fine again; the disarm stands
    assert r["decision"] == "DENY" and rt.mode == "sim"
    go.set()
    view = wait_state(l2, "stopped", "done", "refused")
    time.sleep(0.2)
    want = "WATCHDOG_TRIPPED" if cause == "watchdog" else "HARD_RECEIPT_LATCH_INVALID"
    assert len(arm_writes(l2)) == 4
    assert view["state"] == "stopped" and view["last_result"]["code"] == want, view["last_result"]
    assert rt.estop_latched is True
    assert len(l2.releases) == 1
    assert _stopped_row(l2)["hold_latched_by_sequence"] is True


def test_n1_an_owners_disarm_between_steps_still_reads_disarmed_with_no_hold(l2, monkeypatch) -> None:
    rt = l2.runtime
    reached, go = _pause_in_settle(l2, monkeypatch, 4)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    rt.disarm()
    go.set()
    view = wait_state(l2, "stopped", "done", "refused")
    time.sleep(0.2)
    assert view["state"] == "stopped" and view["last_result"]["code"] == "SEQUENCE_DISARMED"
    assert rt.estop_latched is False and l2.releases == []


def test_n1_a_hold_inside_a_step_reads_hold_latched_with_no_second_hold(l2, monkeypatch) -> None:
    rt = l2.runtime
    _hook_preflight(l2, monkeypatch, lambda k: rt.latch_hold_flags("hand") if k == 5 else None)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(arm_writes(l2)) == 4
    assert view["last_result"]["code"] == "SOFTWARE_HOLD_LATCHED"
    assert _stopped_row(l2)["hold_latched_by_sequence"] is False


@pytest.mark.parametrize("code", ["WATCHDOG_TRIPPED", "WATCHDOG_UNREACHABLE"])
def test_n1_the_watchdog_codes_have_their_own_words(code: str) -> None:
    words = seqmod.words_for(code)
    assert words not in ("The gate refused it", "The motors were turned off")
    assert "watchdog" in words.lower()


# --- N2: a step that changes the gripper waits for the jaw ---------------------------------------


def _jaw_s(c: SimpleNamespace, speed_steps_s: float, a: float, b: float) -> float:
    bus = c.runtime.servo_bus
    return abs(bus.pct_to_gripper_steps(a) - bus.pct_to_gripper_steps(b)) / max(50.0, min(float(speed_steps_s), 600.0))


def test_n2_the_lift_after_a_grip_waits_for_the_jaw(l2, monkeypatch) -> None:
    """'grip at g8' changes only the gripper (70 to 18); the arm is already there. 'lift from g8'
    goes out only after the jaw's travel; the same for 'let go on f6' then 'rise from f6'."""
    c = l2
    c.runtime.sequence_settle_max_s = 10.0  # the gate's default
    stamps: list[tuple[float, Any]] = []
    _wrap_inner(c, monkeypatch, before=lambda k, kw: stamps.append((time.monotonic(), kw.get("speed_steps_s"))))
    approve(c, dry(c, chess_plan()).json())
    view = wait_state(c, "stopped", "done", "refused")
    assert view["state"] == "done"
    gaps = [stamps[i + 1][0] - stamps[i][0] for i in range(len(stamps) - 1)]
    jaw = _jaw_s(c, stamps[2][1], 70, 18)
    assert jaw > 0.5
    assert gaps[2] >= jaw, f"grip to lift {gaps[2]:.3f} s; the jaw needs {jaw:.3f} s"
    assert gaps[6] >= jaw, f"let go to rise {gaps[6]:.3f} s; the jaw needs {jaw:.3f} s"
    assert gaps[1] < jaw, "a step that leaves the gripper where it was waits only for the arm"


def test_n2_a_hold_ends_the_jaw_wait_at_once(l2, monkeypatch) -> None:
    c = l2
    rt = c.runtime
    rt.sequence_settle_max_s = 10.0
    _wrap_inner(c, monkeypatch, after=lambda k, kw: None)
    plan = chess_plan()
    plan["steps"] = plan["steps"][:4]
    approve(c, dry(c, plan).json())
    end = time.monotonic() + WAIT_S
    while len(arm_writes(c)) < 3 and time.monotonic() < end:
        time.sleep(0.002)
    time.sleep(0.05)
    t0 = time.monotonic()
    c.client.post("/v1/hold", json={"reason": "hand"})
    view = wait_state(c, "stopped", "done", "refused")
    assert time.monotonic() - t0 < 0.6
    assert view["state"] == "stopped" and len(arm_writes(c)) == 3


# --- S1 window: the stop check runs inside the guarded write, under the runtime lock -----------


@pytest.mark.parametrize("hold_s", [0.05, 0.3])
def test_s1_a_robot_md_change_while_the_step_waits_for_the_runtime_lock_sends_nothing(
        l2, monkeypatch, hold_s: float) -> None:
    c = l2
    rt = c.runtime
    md = c.root / "ROBOT.md"
    real = rt._sequence_stop_reason
    fired = {"done": False}

    def wrapped(run: Any, **kw: Any) -> Any:
        out = real(run, **kw)
        caller = sys._getframe(1).f_code.co_name
        if caller == "_sequence_dispatch" and run.current == 3 and not fired["done"] and out is None:
            fired["done"] = True
            got = threading.Event()

            def other_request() -> None:
                with rt._lock:  # any request that holds the runtime lock (/v1/status, invoke, ...)
                    got.set()
                    md.write_text(md.read_text() + "\n# tightened while step 4 waited\n")
                    time.sleep(hold_s)

            threading.Thread(target=other_request).start()
            got.wait(5)
        return out

    monkeypatch.setattr(rt, "_sequence_stop_reason", wrapped)
    approve(c, dry(c, chess_plan()).json())
    view = wait_state(c, "stopped", "done", "refused")
    assert fired["done"]
    assert len(arm_writes(c)) == 3, "step 4 was written after ROBOT.md changed"
    assert view["state"] == "stopped" and view["last_result"]["code"] == "MANIFEST_CHANGED"
    assert rt.estop_latched is True


# --- N3: for steps k > 0 the stop check runs before the step's gate-decision ALLOW ---------------


def test_n3_a_step_refused_by_the_recheck_leaves_no_allow_decision(l2, monkeypatch) -> None:
    c = l2
    rt = c.runtime
    md = c.root / "ROBOT.md"
    allows: list[int] = []
    real = rt.hitl.record_decision

    def spy(**kw: Any) -> Any:
        cmd = kw.get("cmd") or {}
        if str(kw.get("decision")).lower() == "allow" and "sequence_step" in cmd:
            allows.append(int(cmd["sequence_step"]))
        return real(**kw)

    monkeypatch.setattr(rt.hitl, "record_decision", spy)
    _hook_preflight(c, monkeypatch, lambda k: md.write_text(md.read_text() + "\n# tightened\n") if k == 3 else None)
    approve(c, dry(c, chess_plan()).json())
    view = wait_state(c, "stopped", "done", "refused")
    assert view["last_result"]["code"] == "MANIFEST_CHANGED" and len(arm_writes(c)) == 2
    assert allows == [1], f"gate-decision ALLOW rows for sequence steps {allows}; step index 2 was never written"


# --- L1: a second HOLD while the first one's gripper open is in flight -----------------------------


def test_l1_a_second_hold_while_the_open_is_in_flight_reports_in_progress(l2, monkeypatch) -> None:
    c = l2
    in_open, let_go = threading.Event(), threading.Event()

    def slow_open(self: Any, **kw: Any) -> bool:
        in_open.set()
        let_go.wait(WAIT_S)
        return True

    c.release_hook = slow_open
    reached, go = _pause_in_settle(c, monkeypatch, 4)
    approve(c, dry(c, chess_plan()).json())
    assert reached.wait(WAIT_S)
    first: dict[str, Any] = {}
    th = threading.Thread(target=lambda: first.setdefault("r", c.client.post("/v1/hold", json={"reason": "a"}).json()))
    th.start()
    assert in_open.wait(WAIT_S)
    second = c.client.post("/v1/estop", json={"reason": "b"}).json()
    let_go.set()
    th.join(WAIT_S)
    go.set()
    wait_state(c, "stopped", "done", "refused")
    assert second["gripper_released"] == "in_progress", second.get("gripper_released")
    assert first["r"]["gripper_released"] is True
    assert len(c.releases) == 1, "still exactly one gripper write"
