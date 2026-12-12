"""FIXLIST-091-2 follow-ups from the F2 check (F2-1, F2-2, F2-3).

F2-1: an owner's demotion to L0 inside a step's window reads SEQUENCE_DISARMED: no HOLD, no gripper open.
F2-2: a concurrent POST /v1/arm that finds a tripped watchdog or an invalid live check records it
      on the running sequence as a fault (HOLD, one gripper open while a piece is held).
F2-3: a device bearer's open MJPEG stream ends when gate.yaml stops offering the camera.
"""

from __future__ import annotations

import socket
import threading
import time

import pytest

pytest.importorskip("rcan.hitl")

from test_rg091_bob_sequence import WAIT_S, approve, audit, chess_plan, dry, wait_state  # noqa: E402
from test_rg091_fix_s import _pause_in_settle, l2  # noqa: E402,F401

TRIPPED = "WATCHDOG_TRIPPED: graft-watchdog state=TRIPPED (heartbeat_age_ms=9999)"


def _code(view) -> str | None:
    return (view.get("last_result") or {}).get("code")


# --- F2-1 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("index", [4, 5])
def test_owner_demote_to_l0_in_step_window_is_a_disarm_not_a_fault(l2, monkeypatch, index: int) -> None:
    rt = l2.runtime
    real_at = rt.activity.at_step
    fired = {"n": 0}

    def at_step(run, i, *a, **k):
        out = real_at(run, i, *a, **k)
        if i == index and not fired["n"]:
            fired["n"] += 1
            rt.trust_demote(operator="owner", reason="owner_demote", target_level=0)
        return out

    monkeypatch.setattr(rt.activity, "at_step", at_step)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    time.sleep(0.3)
    assert fired["n"] == 1
    assert _code(view) == "SEQUENCE_DISARMED"
    assert rt.estop_latched is False
    assert l2.releases == []


def test_owner_demote_to_l0_via_route_in_step_window(l2, monkeypatch) -> None:
    rt = l2.runtime
    real_at = rt.activity.at_step
    reached, done = threading.Event(), threading.Event()

    def at_step(run, i, *a, **k):
        out = real_at(run, i, *a, **k)
        if i == 4 and not reached.is_set():
            reached.set()
            done.wait(WAIT_S)
        return out

    monkeypatch.setattr(rt.activity, "at_step", at_step)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    r = l2.client.post("/v1/trust/demote", json={"target_level": 0, "operator": "owner"})
    done.set()
    view = wait_state(l2, "stopped", "done", "refused")
    time.sleep(0.3)
    assert r.status_code < 300
    assert _code(view) == "SEQUENCE_DISARMED"
    assert rt.estop_latched is False
    assert l2.releases == []


# --- F2-2 -------------------------------------------------------------------------------------


@pytest.mark.parametrize("cause,want", [("watchdog", "WATCHDOG_TRIPPED"), ("latch", "HARD_RECEIPT_LATCH_INVALID")])
def test_concurrent_arm_on_a_fault_stops_the_chain_as_a_fault(l2, monkeypatch, cause: str, want: str) -> None:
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
    r = l2.client.post("/v1/arm", json={})
    bad["on"] = False
    assert rt.mode == "sim"
    go.set()
    view = wait_state(l2, "stopped", "done", "refused")
    time.sleep(0.2)
    assert r.status_code >= 400
    assert _code(view) == want
    assert rt.estop_latched is True
    assert len(l2.releases) == 1


def test_arm_with_no_sequence_on_a_tripped_watchdog_still_refuses_and_stays_in_sim(l2, monkeypatch) -> None:
    rt = l2.runtime
    monkeypatch.setattr(rt, "_watchdog_blocks_motion", lambda: (True, TRIPPED, {}))
    r = l2.client.post("/v1/arm", json={})
    assert r.status_code >= 400
    assert rt.mode == "sim"
    assert rt.estop_latched is False
    assert not [row for row in audit(l2) if row["event"] == "harness.estop"]


# --- F2-3 -------------------------------------------------------------------------------------


def test_an_open_device_stream_ends_when_gate_yaml_turns_the_camera_off(tmp_path, monkeypatch) -> None:
    from phone_link_support import RealGateRig
    from test_rg091_fix2_camera import REAL, _gate_yaml, _put

    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    try:
        _gate_yaml(rig.root, True)
        _r, phone = rig.runtime.device_bearers.issue(label="p", kind="phone")
        _put(rig.runtime)
        s = socket.create_connection(("127.0.0.1", rig.gate_port), timeout=3)
        s.sendall((f"GET /v1/camera/stream.mjpg HTTP/1.1\r\nHost: 127.0.0.1:{rig.gate_port}\r\n"
                   f"Authorization: Bearer {phone}\r\n\r\n").encode())

        def read_for(sec: float) -> tuple[bytes, bool]:
            end, buf, closed = time.monotonic() + sec, b"", False
            while time.monotonic() < end:
                _put(rig.runtime)
                try:
                    got = s.recv(65536)
                except socket.timeout:
                    break
                if not got:
                    closed = True
                    break
                buf += got
                if b"0\r\n\r\n" in buf[-16:]:  # the chunked body's end
                    closed = True
                    break
            return buf, closed

        on, _ = read_for(1.0)
        assert on.count(REAL) >= 2
        _gate_yaml(rig.root, False)
        time.sleep(0.05)
        off, closed = read_for(3.0)
        s.close()
        assert off.count(REAL) <= 1  # at most the frame already on its way
        assert closed
    finally:
        rig.close()
