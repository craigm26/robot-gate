"""0.9.1 fix list, section S (FIXLIST-091): bob.sequence, HOLD and motion.

Each test failed at cc04297 and passes with the fix it names (S1 to S11). In-process gate
(``make_cell``), mock servo writers and reads, throwaway keys, temp cells. Where the real
servo writers are the subject they write to a pseudo-terminal (``os.openpty``), never to a
device. robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
import tty
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from test_hitl_authorize import make_cell  # noqa: E402
from test_rg091_bob_sequence import (  # noqa: E402
    ABOVE,
    WAIT_S,
    approve,
    arm_writes,
    audit,
    chess_plan,
    clean_runs,
    dry,
    to_l2_armed,
    track_readback,
    wait_state,
)

from robot_gate import sequence as seqmod  # noqa: E402
from robot_gate.server import (  # noqa: E402
    GRIPPER_SERVO_ID,
    HOLD_FILE_REL,
    FeetechSTS3215Bus,
    RobotGateRuntime,
)

# The real servo writers, kept before any fixture replaces them with mocks.
REAL_ARM = FeetechSTS3215Bus.write_arm_goal_positions
REAL_GRIPPER = FeetechSTS3215Bus.write_gripper_goal_position
REAL_OPEN = FeetechSTS3215Bus.open_gripper_bounded
REG_GOAL = 0x2A


@pytest.fixture()
def l2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    c = make_cell(tmp_path, monkeypatch)
    c.runtime.sequence_settle_max_s = 0.0
    track_readback(c, monkeypatch)
    c.releases = []
    c.release_ok = True
    c.release_hook = None

    def fake_open(self: Any, **kw: Any) -> bool:
        c.releases.append({**kw, "latched": c.runtime.estop_latched, "t": time.monotonic()})
        if c.release_hook is not None:
            return c.release_hook(self, **kw)
        return c.release_ok

    monkeypatch.setattr(FeetechSTS3215Bus, "open_gripper_bounded", fake_open)
    to_l2_armed(c)
    return c


def _wrap_inner(l2: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, before: Any = None, after: Any = None,
                inner: Any = None) -> None:
    """Hook the k-th arm write inside the bus guard (the runtime lock is held there)."""
    bus = l2.runtime.servo_bus
    mock = bus.write_arm_goal_positions.__wrapped__
    count = {"n": 0}

    def hooked(**kw: Any) -> Any:
        count["n"] += 1
        if before:
            before(count["n"], kw)
        out = inner(count["n"], mock, **kw) if inner else mock(**kw)
        if after:
            after(count["n"], kw)
        return out

    monkeypatch.setattr(bus, "write_arm_goal_positions", l2.runtime.hitl._guarded(hooked, "write_arm_goal_positions"))


def _hook_preflight(l2: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, action: Any) -> None:
    """Run ``action(k)`` inside the k-th live preflight read of a running sequence (between the
    step's checks at the top of move_bob and its dispatch)."""
    real = FeetechSTS3215Bus.read_all_servos
    count = {"n": 0}
    rt = l2.runtime

    def reading(self: Any, **kw: Any) -> Any:
        out = real(self, **kw)
        run = rt._sequence_run
        if run is not None and run.running and kw.get("min_voltage_v") is not None:
            count["n"] += 1
            action(count["n"])
        return out

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", reading)


def _pause_in_settle(l2: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, k: int) -> tuple[threading.Event, threading.Event]:
    reached, go = threading.Event(), threading.Event()
    rt = l2.runtime
    real_settle = rt._sequence_settle
    count = {"n": 0}

    def settle(run: Any, *a: Any, **kw: Any) -> Any:
        count["n"] += 1
        if count["n"] == k:
            reached.set()
            go.wait(WAIT_S)
        return real_settle(run, *a, **kw)

    monkeypatch.setattr(rt, "_sequence_settle", settle)
    return reached, go


def _pty_bus(bus: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, list[int]]]:
    """Point ``bus`` at a pseudo-terminal (no device) and record every packet written to it, in
    order, as ``(thread name, body)``."""
    port = tmp_path / "fake-port"
    port.write_text("")
    master, slave = os.openpty()
    tty.setraw(slave)
    os.set_blocking(master, False)
    fds: set[int] = set()
    sent: list[tuple[str, list[int]]] = []
    lock = threading.Lock()

    def open_port(_p: Any) -> int:
        fd = os.dup(slave)
        fds.add(fd)
        return fd

    real_write = os.write

    def write(fd: int, data: Any) -> int:
        if fd in fds:
            b = bytes(data)
            with lock:
                sent.append((threading.current_thread().name, list(b[2:-1])))
        n = real_write(fd, data)
        if fd in fds:
            try:
                while os.read(master, 4096):
                    pass
            except BlockingIOError:
                pass
        return n

    monkeypatch.setattr(os, "write", write)
    bus.default_port = str(port)
    monkeypatch.setattr(bus, "resolve_port", lambda port_=None, **_k: str(port), raising=False)
    monkeypatch.setattr(bus, "_open_port", open_port, raising=False)
    return sent


def _goal_packets(sent: list[tuple[str, list[int]]]) -> list[tuple[str, int, int]]:
    """(thread, servo id, goal steps) of every goal-position write."""
    out = []
    for th, body in sent:
        if len(body) >= 6 and body[2] == 0x03 and body[3] == REG_GOAL:
            out.append((th, body[0], body[4] | (body[5] << 8)))
    return out


# --- S1: the stop check again right before a step's write ------------------------------------


def test_s1_a_robot_md_change_during_a_steps_preflight_sends_nothing(l2, monkeypatch) -> None:
    rt = l2.runtime
    md = l2.root / "ROBOT.md"
    _hook_preflight(l2, monkeypatch, lambda k: md.write_text(md.read_text() + "\n# tightened\n") if k == 3 else None)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(arm_writes(l2)) == 2, "step 3 was written after ROBOT.md changed"
    assert view["state"] == "stopped" and view["last_result"]["code"] == "MANIFEST_CHANGED"
    assert rt.estop_latched is True  # a fault after a step moved


def test_s1_the_120s_limit_passing_during_a_steps_preflight_sends_nothing(l2, monkeypatch) -> None:
    rt = l2.runtime

    def act(k: int) -> None:
        if k == 3:
            rt._sequence_run.deadline_monotonic = time.monotonic() + 0.05
            time.sleep(0.15)  # a slow preflight read

    _hook_preflight(l2, monkeypatch, act)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(arm_writes(l2)) == 2
    assert view["state"] == "stopped" and view["last_result"]["code"] == "SEQUENCE_TIMEOUT"


def test_s1_a_disarm_during_a_steps_preflight_stops_with_no_hold(l2, monkeypatch) -> None:
    rt = l2.runtime
    _hook_preflight(l2, monkeypatch, lambda k: rt.disarm() if k == 3 else None)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(arm_writes(l2)) == 2 and view["state"] == "stopped"
    assert rt.estop_latched is False  # a disarm never latches HOLD


# --- S2: a step write cleared by the guard never lands after a HOLD --------------------------


def test_s2_the_real_writers_refuse_on_the_bus_hold_flag_and_the_release_ignores_it(tmp_path, monkeypatch) -> None:
    bus = FeetechSTS3215Bus(default_port=str(tmp_path / "fake-port"))
    sent = _pty_bus(bus, tmp_path, monkeypatch)
    bus.hold_latched = True
    with pytest.raises(Exception) as arm_exc:
        REAL_ARM(bus, joints_deg={"shoulder_pan": 5.0}, gripper_pct=18.0)
    with pytest.raises(Exception) as grip_exc:
        REAL_GRIPPER(bus, target_steps=bus.pct_to_gripper_steps(18.0))
    assert sent == [], "a packet went out with the bus hold flag set"
    assert "HOLD" in str(arm_exc.value) and "HOLD" in str(grip_exc.value)
    assert REAL_OPEN(bus, target_steps=bus.pct_to_gripper_steps(70.0), lock_timeout_s=0.5) is True
    assert {b[0] for _t, b in sent} == {GRIPPER_SERVO_ID} and len(sent) == 3


def test_s2_latch_sets_the_bus_flag_and_a_release_clears_it(l2) -> None:
    rt = l2.runtime
    assert getattr(rt.servo_bus, "hold_latched", None) is False
    rt.engage_hold("hand")
    assert rt.servo_bus.hold_latched is True
    ok, _ = rt.release_hold(tier="commission", operator="t", physical_estop_verified=True)
    assert ok and rt.servo_bus.hold_latched is False


def _forced_order(l2: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, *, bypass_flag: bool) -> tuple[list, dict]:
    """Step 3 'grip at g8' (gripper 18) has passed the guard's check under the runtime lock.
    Before its real write takes the bus lock, a HOLD latches and its real release takes the bus
    first (``threading.Lock`` is not FIFO, so this order is legal)."""
    rt = l2.runtime
    bus = rt.servo_bus
    sent = _pty_bus(bus, l2.root, monkeypatch)
    released = threading.Event()

    def release(self: Any, **kw: Any) -> bool:
        ok = REAL_OPEN(self, **kw)
        released.set()
        return ok

    l2.release_hook = release
    hold_out: dict[str, Any] = {}

    def inner(k: int, mock: Any, **kw: Any) -> Any:
        if k != 3:
            return mock(**kw)
        th = threading.Thread(
            target=lambda: hold_out.setdefault("r", l2.client.post("/v1/hold", json={"reason": "hand"}).json()),
            name="hold-request",
        )
        th.start()
        assert released.wait(WAIT_S)
        if bypass_flag:
            bus.hold_latched = False  # a write the flag did not stop
        return REAL_ARM(bus, **kw)

    _wrap_inner(l2, monkeypatch, inner=inner)
    approve(l2, dry(l2, chess_plan()).json())
    wait_state(l2, "stopped", "done", "refused")
    end = time.monotonic() + WAIT_S
    while "r" not in hold_out and time.monotonic() < end:
        time.sleep(0.01)
    return _goal_packets(sent), hold_out["r"]


def test_s2_a_cleared_step_write_waiting_for_the_bus_never_lands_after_the_hold_release(l2, monkeypatch) -> None:
    goals, reply = _forced_order(l2, monkeypatch, bypass_flag=False)
    rel = [i for i, g in enumerate(goals) if g[0] != "bob-sequence"]
    assert len(rel) == 1, goals
    assert goals[rel[0]][1] == GRIPPER_SERVO_ID
    assert goals[rel[0] + 1:] == [], f"goal writes after the HOLD's gripper open: {goals[rel[0] + 1:]}"
    assert reply["gripper_released"] is True
    assert l2.runtime.estop_latched is True


def test_s2_gripper_released_is_true_only_when_the_release_was_the_last_gripper_write(l2, monkeypatch) -> None:
    goals, reply = _forced_order(l2, monkeypatch, bypass_flag=True)
    rel = [i for i, g in enumerate(goals) if g[0] != "bob-sequence"][0]
    assert [g for g in goals[rel + 1:] if g[1] == GRIPPER_SERVO_ID], "the test did not force a later gripper write"
    assert reply["gripper_released"] is False
    row = [r for r in audit(l2) if r["event"] == "harness.estop"][-1]
    assert row["details"]["gripper_released"] is False


# --- S3: a stop during the last step's motion reads stopped and records no clean run ----------


def test_s3_a_hold_right_after_the_last_write_reads_stopped_with_no_clean_run(l2, monkeypatch) -> None:
    rt = l2.runtime
    n = len(chess_plan()["steps"])
    _wrap_inner(l2, monkeypatch, after=lambda k, kw: rt.latch_hold_flags("hand") if k == n else None)
    before = clean_runs(l2)
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "done", "stopped", "refused")
    rows = [r["decision"] for r in audit(l2) if r["event"] == "bob.sequence"]
    assert act["state"] == "stopped" and act["last_result"]["code"] == "SOFTWARE_HOLD_LATCHED"
    assert clean_runs(l2) == before and "ALLOW" not in rows


def test_s3_a_hold_while_the_last_step_moves_reads_stopped(l2, monkeypatch) -> None:
    rt = l2.runtime
    rt.sequence_settle_max_s = 5.0
    l2.arrive_after_s = 0.6  # the last step's motion takes a while
    n = len(chess_plan()["steps"])

    def after(k: int, kw: dict) -> None:
        if k == n:
            threading.Thread(target=lambda: (time.sleep(0.05), l2.client.post("/v1/hold", json={"reason": "x"}))).start()

    _wrap_inner(l2, monkeypatch, after=after)
    before = clean_runs(l2)
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "done", "stopped", "refused")
    time.sleep(0.2)
    assert rt.estop_latched is True
    assert act["state"] == "stopped" and clean_runs(l2) == before


def test_s3_a_disarm_during_the_last_steps_motion_reads_stopped(l2, monkeypatch) -> None:
    rt = l2.runtime
    rt.sequence_settle_max_s = 5.0
    l2.arrive_after_s = 0.6
    n = len(chess_plan()["steps"])
    _wrap_inner(l2, monkeypatch, after=lambda k, kw: threading.Thread(
        target=lambda: (time.sleep(0.05), rt.disarm())).start() if k == n else None)
    before = clean_runs(l2)
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "done", "stopped", "refused")
    assert act["state"] == "stopped" and clean_runs(l2) == before
    assert rt.estop_latched is False


# --- S4: no second sequence dry run while one runs --------------------------------------------


def test_s4_a_sequence_dry_run_while_one_runs_is_refused_and_activity_keeps_the_run(l2, monkeypatch) -> None:
    rt = l2.runtime
    seen: list[Any] = []
    reached, go = _pause_in_settle(l2, monkeypatch, 3)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    other = chess_plan()
    other["goal"] = "Bob plays e5: pawn e7 to e5"
    other["chess"] = {"uci": "e7e5", "san": "e5"}
    r = dry(l2, other)
    seen.append(l2.client.get("/v1/activity").json())
    pending = l2.client.get("/v1/pending").json()["pending"]
    go.set()
    done = wait_state(l2, "done", "stopped")
    body = r.json()
    assert body["code"] == seqmod.CODE_RUNNING and body["approved"] is False and not body.get("pending_auth")
    assert pending is None
    assert seen[0]["state"] == "running" and seen[0]["goal"].startswith("Bob plays Nf6")
    assert done["state"] == "done" and done["goal"].startswith("Bob plays Nf6")
    assert rt.hitl.current_pending() is None


def test_s4_activity_writes_are_keyed_to_the_running_plan() -> None:
    act = seqmod.Activity()
    plan = seqmod.canonical_sequence({k: v for k, v in chess_plan().items() if k not in ("proposer_id", "model_id")})
    run = seqmod.SequenceRun(plan=plan, plan_hash="a" * 64, approval=None, proposer_id="p", started_ms=0,
                             deadline_monotonic=0.0, gripper_after=[], open_pct=70.0)
    act.running(run)
    act.waiting({"goal": "Bob plays e5"}, "b" * 64, "q", 2**62)
    assert act.view()["state"] == "running" and act.view()["plan_hash"] == "a" * 64
    other = seqmod.SequenceRun(plan=plan, plan_hash="c" * 64, approval=None, proposer_id="p", started_ms=0,
                               deadline_monotonic=0.0, gripper_after=[], open_pct=70.0)
    act.at_step(other, 3)
    act.done(other)
    assert act.view()["state"] == "running" and act.view()["current"] == 0
    act.done(run)
    assert act.view()["state"] == "done"


# --- S5: the E-stop statement bound at execute is still the current one at every step ---------


def test_s5_an_estop_statement_that_expires_mid_chain_stops_it_with_hold(l2, monkeypatch) -> None:
    rt = l2.runtime

    def after(k: int, kw: dict) -> None:
        if k == 2:
            rt.hitl._attestation.get(rt.hitl.cell_id()).expires_at_ms = 1

    _wrap_inner(l2, monkeypatch, after=after)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(arm_writes(l2)) == 2
    assert view["state"] == "stopped" and view["last_result"]["code"] == "ESTOP_STATEMENT_EXPIRED"
    assert view["last_result"]["words"] == "The E-stop statement is no longer current"
    assert rt.estop_latched is True


def test_s5_an_estop_statement_that_expires_before_step_0_moves_is_refused(l2, monkeypatch) -> None:
    rt = l2.runtime

    def act(k: int) -> None:
        if k == 1:
            rt.hitl._attestation.get(rt.hitl.cell_id()).expires_at_ms = 1

    _hook_preflight(l2, monkeypatch, act)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert arm_writes(l2) == [] and view["state"] == "refused"
    assert view["last_result"]["code"] == "ESTOP_STATEMENT_EXPIRED" and rt.estop_latched is False


def test_s5_a_new_estop_statement_mid_chain_is_not_the_one_approved(l2, monkeypatch) -> None:
    rt = l2.runtime

    def after(k: int, kw: dict) -> None:
        if k == 2:
            att = rt.hitl._attestation.get(rt.hitl.cell_id())
            att.attest_id = att.attest_id + "-renewed"

    _wrap_inner(l2, monkeypatch, after=after)
    approve(l2, dry(l2, chess_plan()).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(arm_writes(l2)) == 2 and view["last_result"]["code"] == "ESTOP_STATEMENT_EXPIRED"


# --- S6: gripper_released describes this HOLD only ---------------------------------------------


def test_s6_a_later_hold_with_no_sequence_says_not_needed(l2, monkeypatch) -> None:
    rt = l2.runtime
    reached, go = _pause_in_settle(l2, monkeypatch, 4)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    first = l2.client.post("/v1/hold", json={"reason": "piece held"}).json()
    go.set()
    wait_state(l2, "stopped", "done")
    assert first["gripper_released"] is True and len(l2.releases) == 1
    ok, _res = rt.release_hold(tier="commission", operator="t", physical_estop_verified=True)
    assert ok and rt.estop_latched is False
    later = l2.client.post("/v1/hold", json={"reason": "nothing running"}).json()
    row = [r for r in audit(l2) if r["event"] == "harness.estop"][-1]
    assert later["gripper_released"] == "not_needed"
    assert row["details"]["gripper_released"] == "not_needed" and len(l2.releases) == 1


# --- S7: a sequence refused before step 0 moved spends its approval and clears the card -------


def test_s7_a_sequence_refused_before_step_0_cannot_run_later_on_the_same_authorize(l2, monkeypatch) -> None:
    state = {"bad": True}
    real = FeetechSTS3215Bus.read_all_servos

    def read(self: Any, **kw: Any) -> Any:
        out = real(self, **kw)
        if state["bad"]:
            out = dict(out)
            out["online_servos"] = 5
            out["servos"] = out["servos"][:5]
        return out

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", read)
    seq = dry(l2, chess_plan()).json()
    auth = l2.phone.sign(seq)
    spent_before = sum(1 for r in audit(l2) if r["event"] == "hitl.spent")
    l2.client.post("/v1/plan/execute", json={"plan_hash": seq["plan_hash"], "authorization": auth})
    v1 = wait_state(l2, "refused", "stopped", "done")
    assert v1["state"] == "refused" and v1["last_result"]["code"].startswith("BUS_PREFLIGHT_FAILED")
    assert l2.client.get("/v1/pending").json()["pending"] is None
    state["bad"] = False
    r = l2.client.post("/v1/plan/execute", json={"plan_hash": seq["plan_hash"], "authorization": auth}).json()
    time.sleep(0.2)
    assert r["allowed"] is False and arm_writes(l2) == []
    assert sum(1 for x in audit(l2) if x["event"] == "hitl.spent") - spent_before == 1


# --- S8: the next step waits until the servos read the commanded joints -----------------------


def test_s8_a_step_the_arm_never_reaches_stops_the_chain_with_hold(l2, monkeypatch) -> None:
    rt = l2.runtime
    rt.sequence_arrive_margin_s = 0.3
    l2.never_arrive = True
    stamps: list[float] = []
    _wrap_inner(l2, monkeypatch, before=lambda k, kw: stamps.append(time.monotonic()))
    plan = chess_plan()
    plan["steps"] = plan["steps"][:3]
    approve(l2, dry(l2, plan).json())
    view = wait_state(l2, "stopped", "done", "refused")
    assert len(stamps) == 1, "the next step was sent before the arm reached the last one"
    assert view["state"] == "stopped" and view["last_result"]["code"] == "SEQUENCE_NOT_ARRIVED"
    assert rt.estop_latched is True


def test_s8_the_next_step_waits_for_the_readback_not_for_a_time_estimate(l2, monkeypatch) -> None:
    l2.arrive_after_s = 0.4
    stamps: list[float] = []
    _wrap_inner(l2, monkeypatch, before=lambda k, kw: stamps.append(time.monotonic()))
    plan = chess_plan()
    plan["steps"] = plan["steps"][:3]  # "down to g8" then "grip at g8" at the same point
    approve(l2, dry(l2, plan).json())
    view = wait_state(l2, "stopped", "done", "refused")
    gaps = [stamps[i + 1] - stamps[i] for i in range(len(stamps) - 1)]
    assert view["state"] == "done" and len(stamps) == 3
    assert min(gaps) >= 0.4, gaps


def test_s8_a_hold_ends_the_arrival_wait_at_once(l2, monkeypatch) -> None:
    rt = l2.runtime
    l2.never_arrive = True
    rt.sequence_arrive_margin_s = 20.0
    approve(l2, dry(l2, chess_plan()).json())
    end = time.monotonic() + WAIT_S
    while not arm_writes(l2) and time.monotonic() < end:
        time.sleep(0.005)
    time.sleep(0.1)
    t0 = time.monotonic()
    l2.client.post("/v1/hold", json={"reason": "x"})
    view = wait_state(l2, "stopped", "done", "refused")
    assert time.monotonic() - t0 < 2.0
    assert view["state"] == "stopped" and len(arm_writes(l2)) == 1


# --- S9: a point the IK cannot reach is refused; the checks use the commanded joints' FK -------

UNREACHABLE = [0.20, 0.02, 0.09]  # the IK's best joints land about 7 cm away (0.10.0 URDF model)


def test_s9_a_bob_move_dry_run_to_an_unreachable_point_is_refused_before_any_card(l2) -> None:
    r = l2.client.post("/v1/plan/dry-run", json={"kind": "bob.move", "args": {"xyz_m": UNREACHABLE}}).json()
    assert r.get("decision") == "DENY" and not r.get("pending_auth")
    assert r["verdict"]["code"] == "IK_UNREACHABLE" and r["failures"][0].startswith("IK_UNREACHABLE")
    assert "mm away" in r["failures"][0]
    assert l2.client.get("/v1/pending").json()["pending"] is None


def test_s9_a_sequence_with_an_unreachable_step_draws_no_card(l2) -> None:
    plan = chess_plan()
    plan["steps"][1]["xyz_m"] = UNREACHABLE
    view = dry(l2, plan).json()
    assert view["approved"] is False and "pending_auth" not in view
    assert view["verdicts"][1]["decision"] == "DENY" and "IK_UNREACHABLE" in view["verdicts"][1]["reason"]
    assert l2.client.get("/v1/pending").json()["pending"] is None


def test_s9_a_live_bob_move_to_an_unreachable_point_writes_nothing(l2) -> None:
    code, body = l2.runtime.move_bob(xyz_m=UNREACHABLE, live_hardware=True, authorization=None)
    assert body["allowed"] is False and body.get("code") == "IK_UNREACHABLE" and arm_writes(l2) == []


def test_s9_the_card_and_the_checks_describe_the_commanded_joints(l2) -> None:
    point = [0.26, 0.0, 0.05]  # at the edge of reach (0.10.0 URDF model): the IK's joints land 4.2 mm away
    code, v = l2.runtime.move_bob(xyz_m=point, preview_only=True)
    assert v["decision"] == "ALLOW"
    fk = RobotGateRuntime._bob_fk_xyz_m(v["joints_deg"])
    assert v["target_xyz_m"] == [round(x, 4) for x in fk]
    assert 0.003 < math.dist(fk, point) <= 0.005


# --- S10: /v1/activity says refused only when the card is gone or spent ------------------------


def test_s10_a_refused_execute_that_leaves_the_card_waiting_keeps_waiting_approval(l2) -> None:
    view = dry(l2, chess_plan()).json()
    bad = l2.client.post("/v1/plan/execute", json={"plan_hash": view["plan_hash"]}).json()
    act = l2.client.get("/v1/activity").json()
    assert bad["code"] == "HITL_AUTHORIZATION_REQUIRED" and bad["state"] == "refused"
    assert act["state"] == "waiting_approval" and act["plan_hash"] == view["plan_hash"]
    assert l2.runtime.hitl.current_pending() is not None


def test_s10_a_refused_execute_after_the_card_is_gone_reads_refused(l2) -> None:
    view = dry(l2, chess_plan()).json()
    auth = l2.phone.sign(view)
    item = l2.runtime.hitl.current_pending()
    with l2.runtime.hitl._lock:
        l2.runtime.hitl._pending.pop(l2.runtime.hitl.cell_id(), None)
    code, body = l2.runtime.start_bob_sequence(item, auth)
    act = l2.client.get("/v1/activity").json()
    assert body["state"] == "refused" and act["state"] == "refused"


# --- S11: the watchdog stop goes before the gripper release; the latch never leaves "armed" ----


def test_s11_without_the_pusher_the_watchdog_stop_goes_before_the_gripper_release(l2, monkeypatch) -> None:
    rt = l2.runtime
    stamps: list[float] = []

    def notify(reason: str) -> bool:
        stamps.append(time.monotonic())
        return True

    monkeypatch.setattr(rt, "_notify_watchdog_stop", notify)
    l2.release_hook = lambda self, **kw: (time.sleep(0.3), True)[1]
    reached, go = _pause_in_settle(l2, monkeypatch, 4)
    approve(l2, dry(l2, chess_plan()).json())
    assert reached.wait(WAIT_S)
    rt.watchdog_url = "http://watchdog.invalid"  # never contacted: _notify_watchdog_stop is replaced
    rt.watchdog_pusher = None
    r = l2.client.post("/v1/hold", json={"reason": "hand"}).json()
    go.set()
    wait_state(l2, "stopped", "done")
    assert len(l2.releases) == 1 and len(stamps) == 1
    assert stamps[0] < l2.releases[0]["t"], "the watchdog stop waited for the gripper release"
    assert r["watchdog_notified"] is True and r["gripper_released"] is True


def test_s11_a_raising_holds_piece_never_leaves_the_mode_armed(l2) -> None:
    rt = l2.runtime
    rt._sequence_run = SimpleNamespace(running=True, holds_piece=lambda: 1 / 0, release_wanted=False,
                                       release_tried=False, release_result=None)
    try:
        rt.latch_hold_flags("x")
    finally:
        rt._sequence_run = None
    assert rt.estop_latched is True and rt.mode == "sim"
    assert (rt.root / HOLD_FILE_REL).exists()


# --- HOLD timing: the latch cost must not grow ---------------------------------------------------


def test_hold_latch_timing(l2, capsys) -> None:
    rt = l2.runtime
    plan = seqmod.canonical_sequence({k: v for k, v in chess_plan().items() if k not in ("proposer_id", "model_id")})
    run = seqmod.SequenceRun(plan=plan, plan_hash="x", approval=None, proposer_id="p", started_ms=0,
                             deadline_monotonic=0.0, gripper_after=seqmod.gripper_after_each_step(plan, {}),
                             open_pct=70.0)
    run.current, run.last_executed = 4, 3
    cost: dict[str, float] = {}
    persist = rt._persist_hold
    rt._persist_hold = lambda: None  # the flag work only, not the hold file write
    try:
        for label, r in (("no sequence", None), ("sequence holding a piece", run)):
            rt._sequence_run = r
            n, t0 = 2000, time.perf_counter()
            for _ in range(n):
                rt.estop_latched = False
                rt.latch_hold_flags("bench")
            cost[label] = (time.perf_counter() - t0) / n * 1e6
    finally:
        rt._persist_hold = persist
        rt._sequence_run = None
        rt.estop_latched = False
    times = []
    for _ in range(5):
        t0 = time.monotonic()
        th = threading.Thread(target=lambda: l2.client.post("/v1/hold", json={"reason": "x"}))
        th.start()
        while not rt.estop_latched:
            time.sleep(0.0001)
        times.append((time.monotonic() - t0) * 1000)
        th.join(WAIT_S)
        rt.estop_latched = False
    with capsys.disabled():
        print(f"\n[HOLD timing S] latch_hold_flags us: {json.dumps({k: round(v, 2) for k, v in cost.items()})}; "
              f"HTTP request to latch ms: {sorted(round(t, 2) for t in times)}")
    assert max(cost.values()) < 1000
