"""0.9.1, items 2 and 3: ``bob.sequence`` (one approval per chain at L2) and ``GET /v1/activity``.

In-process gate (``make_cell``): mock servo writer and reads, throwaway keys and approvers.
Nothing opens a serial port or talks to a running gate. robot-gate is a software check
(0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import base64
import json
import math
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import record_gate_run  # noqa: E402
from test_hitl_authorize import _go_live, _healthy_servos, make_cell  # noqa: E402

from robot_gate import sequence as seqmod  # noqa: E402
from robot_gate.server import BOB_STS3215_JOINTS, FeetechSTS3215Bus  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402

WAIT_S = 20.0

# Points inside the so-arm101 preset box (x -0.2..0.34, y -0.34..0.34, z 0..0.25), clear of the
# table keep-out (z <= 0), and ones the gate's IK reaches exactly (its forward kinematics lands on
# the point). The gate refuses a point the IK misses by more than 5 mm (IK_UNREACHABLE).
ABOVE = [0.33, 0.02, 0.09]
DOWN = [0.33, 0.02, 0.03]
OVER = [0.32, -0.05, 0.09]
LOWER = [0.32, -0.05, 0.035]


def chess_plan(n_extra_pairs: int = 0) -> dict[str, Any]:
    """A quiet chess move: 9 named steps, gripper 70 open and 18 closed (as chessplan.py)."""
    steps = [
        {"name": "above g8", "xyz_m": ABOVE, "gripper_pct": 70},
        {"name": "down to g8", "xyz_m": DOWN, "gripper_pct": 70},
        {"name": "grip at g8", "xyz_m": DOWN, "gripper_pct": 18},
        {"name": "lift from g8", "xyz_m": ABOVE, "gripper_pct": 18},
        {"name": "over f6", "xyz_m": OVER, "gripper_pct": 18},
        {"name": "lower onto f6", "xyz_m": LOWER, "gripper_pct": 18},
        {"name": "let go on f6", "xyz_m": LOWER, "gripper_pct": 70},
        {"name": "rise from f6", "xyz_m": OVER, "gripper_pct": 70},
    ]
    for k in range(n_extra_pairs):
        steps.append({"name": f"extra above {k}", "xyz_m": ABOVE, "gripper_pct": 70})
        steps.append({"name": f"extra over {k}", "xyz_m": OVER, "gripper_pct": 70})
    steps.append({"name": "back to rest", "pose": "ready"})
    return {
        "kind": "bob.sequence",
        "goal": "Bob plays Nf6: knight g8 to f6",
        "speed_pct": 20,
        "steps": steps,
        "chess": {"uci": "g8f6", "san": "Nf6", "fen_before": "rnbqkbnr/pppppppp/8/8/4P3/8/PPPP1PPP/RNBQKBNR b KQkq - 0 1"},
        "proposer_id": "bridge:bob-chess",
        "model_id": "none",
    }


def to_l2_armed(cell: SimpleNamespace) -> None:
    rt, c = cell.runtime, cell.client
    _go_live(cell)
    for _ in range(3):
        record_gate_run(c, "execute_receipt")
    prom = cell.cockpit.promote()
    assert prom.status_code == 200, prom.json()
    assert rt.trust_ladder.get("so_arm101").level == TrustLevel.L2_SUPERVISED_CHAIN
    if rt.mode != "armed":
        assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
        arm = cell.cockpit.arm()
        assert arm.status_code == 200, arm.json()
    cell.cockpit.ensure_attested()
    assert rt.mode == "armed"


def track_readback(c: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """The mock servos read back the arm joints they were last told to go to, as real servos do
    once they get there. ``c.arrive_after_s``: how long after a new arm write they get there;
    ``c.never_arrive``: they never do (a blocked arm). Until then they read their zero position."""
    rt = c.runtime
    c.arrive_after_s = 0.0
    c.never_arrive = False
    seen = {"n": -1, "t": 0.0}

    def read(self: Any, **_kw: Any) -> dict[str, Any]:
        out = _healthy_servos()
        n = len([w for w in c.writes if w["kind"] == "arm"])
        now = time.monotonic()
        if n != seen["n"]:
            seen["n"], seen["t"] = n, now
        if n == 0 or c.never_arrive or now - seen["t"] < float(c.arrive_after_s):
            return out
        cmd = dict(rt._last_commanded_joints_deg)
        for row in out["servos"]:
            if row["name"] in cmd and row["name"] != "gripper":
                steps, _deg = self.joint_deg_to_steps(row["name"], cmd[row["name"]])
                zero = next(z for _i, jn, z in BOB_STS3215_JOINTS if jn == row["name"])
                row["position_steps"] = steps
                row["position_rad"] = round((steps - zero) / 4096.0 * 2.0 * math.pi, 4)
        return out

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", read)


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    c = make_cell(tmp_path, monkeypatch)
    c.runtime.sequence_settle_max_s = 0.0  # mock servos arrive at once
    track_readback(c, monkeypatch)
    c.releases = []

    def fake_open(self: Any, **kw: Any) -> bool:
        c.releases.append(kw)
        return True

    monkeypatch.setattr(FeetechSTS3215Bus, "open_gripper_bounded", fake_open)
    return c


@pytest.fixture()
def l2(cell: SimpleNamespace) -> SimpleNamespace:
    to_l2_armed(cell)
    return cell


def dry(cell: SimpleNamespace, plan: dict[str, Any]) -> Any:
    return cell.client.post("/v1/plan/dry-run", json=plan)


def wait_state(cell: SimpleNamespace, *states: str) -> dict[str, Any]:
    deadline = time.monotonic() + WAIT_S
    while time.monotonic() < deadline:
        view = cell.client.get("/v1/activity").json()
        if view["state"] in states:
            run = cell.runtime._sequence_run
            if run is None or not run.running:
                return view
        time.sleep(0.01)
    raise AssertionError(f"activity never reached {states}: {cell.client.get('/v1/activity').json()}")


def arm_writes(cell: SimpleNamespace) -> list[dict[str, Any]]:
    return [w for w in cell.writes if w["kind"] == "arm"]


def audit(cell: SimpleNamespace) -> list[dict[str, Any]]:
    path = cell.root / cell.cfg.audit_path
    return [json.loads(ln) for ln in path.read_text().splitlines() if ln.strip()]


def clean_runs(cell: SimpleNamespace) -> int:
    return int(cell.runtime.trust_ladder.get("so_arm101").clean_runs_at_level)


def approve(cell: SimpleNamespace, view: dict[str, Any]) -> Any:
    auth = cell.phone.sign(view)
    return cell.client.post("/v1/plan/execute", json={"plan_hash": view["plan_hash"], "authorization": auth}), auth


# --- 2. bob.sequence --------------------------------------------------------------------------


def test_dry_run_checks_every_step_and_draws_one_card_whose_bytes_carry_goal_and_names(l2) -> None:
    r = dry(l2, chess_plan())
    view = r.json()
    assert r.status_code == 200 and view["approved"] is True and view["decision"] == "ALLOW", view
    assert view["plan_kind"] == "bob.sequence" and view["total_steps"] == 9
    assert [v["decision"] for v in view["verdicts"]] == ["ALLOW"] * 9
    assert [v["name"] for v in view["verdicts"]][:3] == ["above g8", "down to g8", "grip at g8"]
    assert isinstance(view["min_margin_m"], float) and view["pending_auth"] is not None
    raw = json.loads(base64.b64decode(view["canonical_plan_bytes"]))
    assert raw["goal"] == "Bob plays Nf6: knight g8 to f6"
    assert [s["name"] for s in raw["steps"]][-1] == "back to rest"
    assert raw["chess"]["san"] == "Nf6" and raw["steps"][2]["gripper_pct"] == 18
    assert "proposer_id" not in raw and "model_id" not in raw
    params = view["pending_auth"]["original_command"]["parameters"]
    assert params["plan"]["goal"] == raw["goal"] and params["goal"] == raw["goal"] and params["steps"] == 9
    assert l2.client.get("/v1/pending").json()["pending"]["plan_kind"] == "bob.sequence"
    assert arm_writes(l2) == []


def test_each_step_is_checked_from_the_previous_steps_target(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    rt = l2.runtime
    seen: list[Any] = []
    real = rt.move_bob

    def spy(**kw: Any) -> Any:
        if kw.get("preview_only"):
            seen.append((kw.get("_sequence") or {}).get("preview_from"))
        return real(**kw)

    monkeypatch.setattr(rt, "move_bob", spy)
    view = dry(l2, chess_plan()).json()
    assert view["approved"] is True
    targets = [tuple(v["target_xyz_m"]) for v in view["verdicts"]]
    assert seen[1:] == targets[:-1]


def test_a_step_outside_the_envelope_is_denied_and_no_card_is_drawn(l2) -> None:
    plan = chess_plan()
    plan["steps"][3]["xyz_m"] = [0.20, 0.02, -0.02]
    view = dry(l2, plan).json()
    assert view["approved"] is False and view["decision"] == "DENY"
    assert view["verdicts"][3]["decision"] == "DENY" and "ENVELOPE" in view["verdicts"][3]["reason"]
    assert view["failures"][0].startswith("step 4 (lift from g8)")
    assert "pending_auth" not in view and l2.client.get("/v1/pending").json()["pending"] is None


@pytest.mark.parametrize("change,word", [
    (lambda p: p.update(goal="x" * 81), "goal"),
    (lambda p: p["steps"][0].update(name="y" * 41), "name"),
    (lambda p: p.update(steps=p["steps"] * 3), "24"),
    (lambda p: p["steps"][0].update(note="free text from the proposer"), "unknown member"),
    (lambda p: p.update(caption="free text from the proposer"), "unknown member"),
    (lambda p: p["steps"][0].update(pose="ready"), "exactly one"),
    (lambda p: p["steps"][0].update(gripper_pct=120), "gripper_pct"),
    (lambda p: p.update(goal="Bob plays‮ Nf6"), "control"),
])
def test_a_plan_outside_the_shape_is_refused_at_dry_run(l2, change: Any, word: str) -> None:
    plan = chess_plan()
    change(plan)
    r = dry(l2, plan)
    assert r.status_code == 422 and r.json()["code"] == "PLAN_INVALID" and word in r.json()["reason"], r.json()
    assert l2.client.get("/v1/pending").json()["pending"] is None
    assert "free text" not in json.dumps(l2.client.get("/v1/activity").json())


def test_at_l1_the_gate_refuses_a_sequence_one_action_per_approval(cell) -> None:
    _go_live(cell)
    assert cell.runtime.hitl.trust_tier_name() == "L1_ATOMIC_ASSIST"
    view = dry(cell, chess_plan()).json()
    assert view["approved"] is False and view["code"] == seqmod.CODE_NEEDS_L2
    assert "one approval only at L2" in view["reason"] and "at L1 each move needs its own approval" in view["reason"]
    assert view["pending_auth"] is None and cell.client.get("/v1/pending").json()["pending"] is None
    assert [v["decision"] for v in view["verdicts"]] == ["ALLOW"] * 9  # the steps themselves were fine


def test_a_17_step_sequence_runs_under_one_authorize_spent_once(l2) -> None:
    runs_before = clean_runs(l2)
    view = dry(l2, chess_plan(n_extra_pairs=4)).json()
    assert view["approved"] is True and view["total_steps"] == 17
    spent_before = sum(1 for r in audit(l2) if r["event"] == "hitl.spent")
    r, auth = approve(l2, view)
    assert r.status_code == 200 and r.json()["accepted"] is True and r.json()["state"] == "running", r.json()
    done = wait_state(l2, "done", "stopped", "refused")
    assert done["state"] == "done", done
    assert len(arm_writes(l2)) == 17
    rows = audit(l2)
    assert sum(1 for row in rows if row["event"] == "hitl.spent") - spent_before == 1
    live = [row for row in rows if row["event"] == "bob.move" and row["decision"] == "ALLOW"
            and row["details"].get("mode") == "live_hardware"]
    assert [row["details"]["sequence_step"] for row in live] == list(range(17))
    assert {row["details"]["authority"] for row in live} == {auth["message_id"]}
    # Decision 4: one finished sequence is one clean run, never one per step.
    assert clean_runs(l2) == runs_before + 1
    assert l2.runtime.estop_latched is False
    # The same AUTHORIZE again: refused, nothing moves.
    again = l2.client.post("/v1/plan/execute", json={"plan_hash": view["plan_hash"], "authorization": auth})
    assert again.json()["allowed"] is False and again.json()["code"] == "HITL_NO_PENDING_ITEM"
    assert len(arm_writes(l2)) == 17 and clean_runs(l2) == runs_before + 1


def test_a_replayed_authorize_for_a_new_card_of_the_same_plan_is_refused(l2) -> None:
    view = dry(l2, chess_plan()).json()
    r, auth = approve(l2, view)
    wait_state(l2, "done")
    view2 = dry(l2, chess_plan()).json()
    again = l2.client.post("/v1/plan/execute", json={"plan_hash": view2["plan_hash"], "authorization": auth})
    assert again.json()["allowed"] is False and again.json()["code"].startswith("HITL_")
    assert len(arm_writes(l2)) == 9


def test_an_unauthorized_sequence_is_refused_with_no_hold(l2) -> None:
    view = dry(l2, chess_plan()).json()
    r = l2.client.post("/v1/plan/execute", json={"plan_hash": view["plan_hash"]})
    body = r.json()
    assert body["allowed"] is False and body["code"] == "HITL_AUTHORIZATION_REQUIRED" and body["state"] == "refused"
    assert body["words"] == "No approval came with it"
    # The card still waits for the phone, so /v1/activity still says so (FIXLIST-091 S10).
    act = l2.client.get("/v1/activity").json()
    assert act["state"] == "waiting_approval" and act["plan_hash"] == view["plan_hash"]
    assert l2.runtime.estop_latched is False and arm_writes(l2) == []


def test_a_step_that_fails_mid_sequence_stops_there_and_latches_hold(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    bus = l2.runtime.servo_bus
    inner = bus.write_arm_goal_positions.__wrapped__
    count = {"n": 0}

    def failing(**kw: Any) -> Any:
        count["n"] += 1
        if count["n"] == 5:
            raise RuntimeError("servo 3 did not answer")
        return inner(**kw)

    monkeypatch.setattr(bus, "write_arm_goal_positions", l2.runtime.hitl._guarded(failing, "write_arm_goal_positions"))
    view = dry(l2, chess_plan()).json()
    approve(l2, view)
    act = wait_state(l2, "stopped", "done", "refused")
    assert act["state"] == "stopped" and act["current"] == 4, act
    assert [s["status"] for s in act["steps"]][:6] == ["done", "done", "done", "done", "current", "next"]
    assert act["last_result"]["step"] == "over f6" and act["last_result"]["code"] == "HARDWARE_WRITE_ERROR"
    assert l2.runtime.estop_latched is True and "bob.sequence stopped at step 5" in l2.runtime.estop_reason
    assert len(arm_writes(l2)) == 4
    # The HOLD came while the chain held a piece (step 4 closed the gripper to 18): it opened it.
    assert len(l2.releases) == 1


def _hook_at_step(l2: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, k: int, action: Any) -> None:
    bus = l2.runtime.servo_bus
    inner = bus.write_arm_goal_positions.__wrapped__
    count = {"n": 0}

    def hooked(**kw: Any) -> Any:
        out = inner(**kw)
        count["n"] += 1
        if count["n"] == k:
            action()
        return out

    monkeypatch.setattr(bus, "write_arm_goal_positions", l2.runtime.hitl._guarded(hooked, "write_arm_goal_positions"))


def test_a_disarm_stops_the_chain_without_a_hold(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    _hook_at_step(l2, monkeypatch, 2, lambda: l2.runtime.disarm())
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "stopped", "done")
    assert act["state"] == "stopped" and act["current"] == 2 and act["last_result"]["code"] == "SEQUENCE_DISARMED"
    assert l2.runtime.estop_latched is False and len(arm_writes(l2)) == 2


def test_a_demotion_stops_the_chain(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    rt = l2.runtime

    def demote() -> None:
        rec = rt.trust_ladder.get("so_arm101")
        rec.level = TrustLevel.L1_ATOMIC_ASSIST

    _hook_at_step(l2, monkeypatch, 3, demote)
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "stopped", "done")
    assert act["state"] == "stopped" and act["last_result"]["code"] == "SEQUENCE_DEMOTED" and len(arm_writes(l2)) == 3


def test_a_changed_robot_md_stops_the_chain_and_latches_hold(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    md = l2.root / "ROBOT.md"
    _hook_at_step(l2, monkeypatch, 2, lambda: md.write_text(md.read_text() + "\n# changed\n"))
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "stopped", "done")
    assert act["state"] == "stopped" and act["last_result"]["code"] == "MANIFEST_CHANGED"
    assert l2.runtime.estop_latched is True and len(arm_writes(l2)) == 2


def test_an_operator_hold_mid_chain_stops_it_with_no_second_hold(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    holds: list[Any] = []
    real = l2.runtime.engage_hold

    def counted(*a: Any, **k: Any) -> Any:
        holds.append(a)
        return real(*a, **k)

    monkeypatch.setattr(l2.runtime, "engage_hold", counted)
    posts: list[threading.Thread] = []

    def press_hold() -> None:
        # As the HOLD route does: the latch first (no lock), the rest on another thread. The
        # write in flight holds the runtime lock, so the rest of the HOLD runs after it returns.
        l2.runtime.latch_hold_flags("hand on the board")
        t = threading.Thread(target=lambda: l2.client.post("/v1/hold", json={"reason": "hand on the board"}))
        t.start()
        posts.append(t)

    _hook_at_step(l2, monkeypatch, 3, press_hold)
    approve(l2, dry(l2, chess_plan()).json())
    act = wait_state(l2, "stopped", "done")
    for t in posts:
        t.join(WAIT_S)
    assert act["state"] == "stopped" and act["last_result"]["code"] == "SOFTWARE_HOLD_LATCHED"
    assert act["last_result"]["words"] == "HOLD latched"
    assert len(holds) == 1 and len(arm_writes(l2)) == 3


def test_no_other_live_move_runs_in_the_middle_of_a_sequence(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    got: dict[str, Any] = {}

    def try_move() -> None:
        code, body = l2.runtime.move_bob(pose="home", live_hardware=True, authorization={"x": 1})
        got["move"] = body
        code, body = l2.runtime.command_gripper(action="open", live_hardware=True, authorization={"x": 1})
        got["grip"] = body

    _hook_at_step(l2, monkeypatch, 2, try_move)
    approve(l2, dry(l2, chess_plan()).json())
    assert wait_state(l2, "done", "stopped")["state"] == "done"
    assert got["move"]["code"] == seqmod.CODE_RUNNING and got["grip"]["code"] == seqmod.CODE_RUNNING
    assert len(arm_writes(l2)) == 9 and not [w for w in l2.writes if w["kind"] == "gripper"]


def test_the_single_bob_move_path_is_unchanged(l2) -> None:
    runs = clean_runs(l2)
    r = l2.cockpit.live_move({"pose": "ready"})
    assert r.status_code == 200 and r.json()["executed_on_hardware"] is True, r.json()
    assert "sequence_step" not in [row for row in audit(l2) if row["event"] == "bob.move"][-1]["details"]
    assert clean_runs(l2) == runs + 1


def test_a_sequence_is_not_proposed_through_a_device_bearer(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate import server as server_mod

    route = next(r for r in l2.app.routes if getattr(r, "path", "") == "/v1/plan/dry-run")
    req = SimpleNamespace(state=SimpleNamespace(device=object()), client=SimpleNamespace(host="127.0.0.1"),
                          headers={})
    res = route.endpoint(req, chess_plan())
    body = json.loads(res.body)
    assert res.status_code == 422 and body["code"] == seqmod.CODE_DEVICE
    del server_mod


# --- 3. GET /v1/activity ----------------------------------------------------------------------


ACTIVITY_KEYS = {"schema", "state", "plan_hash", "goal", "proposer_id", "steps", "current", "started_ms",
                 "last_result", "updated_ms"}


def test_activity_is_idle_with_every_member(cell) -> None:
    r = cell.client.get("/v1/activity")
    body = r.json()
    assert r.status_code == 200 and set(body) == ACTIVITY_KEYS
    assert body["state"] == "idle" and body["steps"] == [] and body["current"] is None
    assert isinstance(body["updated_ms"], int)


def test_activity_follows_a_sequence_in_order(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    view = dry(l2, chess_plan()).json()
    act = l2.client.get("/v1/activity").json()
    assert act["state"] == "waiting_approval" and act["goal"] == "Bob plays Nf6: knight g8 to f6"
    assert act["proposer_id"] == "bridge:bob-chess" and act["plan_hash"] == view["plan_hash"]
    assert [s["status"] for s in act["steps"]] == ["next"] * 9
    seen: list[tuple[int, list[str]]] = []
    bus = l2.runtime.servo_bus
    inner = bus.write_arm_goal_positions.__wrapped__

    def watching(**kw: Any) -> Any:
        a = l2.runtime.activity.view()
        seen.append((a["current"], [s["status"] for s in a["steps"]]))
        return inner(**kw)

    monkeypatch.setattr(bus, "write_arm_goal_positions", l2.runtime.hitl._guarded(watching, "write_arm_goal_positions"))
    approve(l2, view)
    done = wait_state(l2, "done", "stopped")
    assert [c for c, _ in seen] == list(range(9))
    for c, statuses in seen:
        assert statuses == ["done"] * c + ["current"] + ["next"] * (8 - c)
    assert done["state"] == "done" and done["current"] is None and [s["status"] for s in done["steps"]] == ["done"] * 9
    assert done["last_result"]["words"] == "Done: Bob plays Nf6: knight g8 to f6"
    assert isinstance(done["started_ms"], int) and set(done) == ACTIVITY_KEYS


def test_a_rejected_card_reads_refused(l2) -> None:
    view = dry(l2, chess_plan()).json()
    rej = l2.client.post("/v1/pending/reject", json={"authorization": l2.phone.sign(view, approve=False)})
    assert rej.status_code == 200, rej.json()
    act = l2.client.get("/v1/activity").json()
    assert act["state"] == "refused" and act["last_result"]["words"] == "It was rejected on the phone"


def test_a_card_replaced_by_another_reads_refused(l2) -> None:
    dry(l2, chess_plan())
    assert l2.cockpit.dry_run("bob.move", {"pose": "ready"})["approved"] is True
    act = l2.client.get("/v1/activity").json()
    assert act["state"] == "refused" and act["last_result"]["code"] == "CARD_REPLACED"


def test_an_expired_card_reads_refused(l2) -> None:
    dry(l2, chess_plan())
    l2.runtime.activity._expires_ms = 1
    act = l2.client.get("/v1/activity").json()
    assert act["state"] == "refused" and act["last_result"]["code"] == "CARD_EXPIRED"


def test_activity_reads_no_servo_and_waits_on_no_lock_a_hold_takes(l2, monkeypatch: pytest.MonkeyPatch) -> None:
    dry(l2, chess_plan())
    rt = l2.runtime
    reads = {"n": 0}
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: reads.__setitem__("n", reads["n"] + 1))
    holding, release = threading.Event(), threading.Event()

    def hog() -> None:
        with rt._lock, rt.hitl._lock:
            holding.set()
            release.wait(WAIT_S)

    t = threading.Thread(target=hog)
    t.start()
    try:
        assert holding.wait(WAIT_S)
        out: dict[str, Any] = {}
        reader = threading.Thread(target=lambda: out.setdefault("r", l2.client.get("/v1/activity")))
        reader.start()
        reader.join(5.0)
        assert not reader.is_alive(), "GET /v1/activity waited on the runtime or approval lock"
        assert out["r"].status_code == 200 and out["r"].json()["state"] == "waiting_approval"
    finally:
        release.set()
        t.join(WAIT_S)
    assert reads["n"] == 0
