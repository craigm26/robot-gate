"""gate.yaml ``hold_motion_on_open_changes``: the serving gate holds motion while
``robot-gate change status`` is not OK.

Everything runs in process (a TestClient gate, a mock servo writer, throwaway keys; see
test_hitl_authorize.make_cell). Nothing opens a serial port or talks to a running gate.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("rcan.hitl")

from test_hitl_authorize import _go_live, make_cell  # noqa: E402

from robot_gate import golive  # noqa: E402
from robot_gate.changes import decide, record_change  # noqa: E402
from robot_gate.gate import GateConfig  # noqa: E402
from robot_gate.hitl import CODE_CELL_CHANGE_HOLD, HitlDenied  # noqa: E402


BEHAVIOUR = "sources:\n  - {{name: planner, kind: model, id: {model}}}\n"


def _turn_on(cell: SimpleNamespace) -> GateConfig:
    """Write the setting to gate.yaml and give it to the running gate, then record the baseline."""
    cfg = dataclasses.replace(cell.cfg, hold_motion_on_open_changes=True)
    cfg.save(cell.root / "gate.yaml")
    (cell.root / cfg.behaviour_path).write_text(BEHAVIOUR.format(model="test/model-a"), encoding="utf-8")
    cell.runtime.config = cfg
    cell.cfg = cfg
    res = record_change(cell.root, cfg, receipt=None, sim_only=False)
    assert res.record is not None and res.record["verdict"] == "baseline"
    return cfg


def _change_the_cell(cell: SimpleNamespace) -> None:
    """Swap the planner model in behaviour.yaml. The live receipt does not cover this file, so
    without the change hold the armed arm keeps moving."""
    (cell.root / cell.cfg.behaviour_path).write_text(BEHAVIOUR.format(model="test/model-b"), encoding="utf-8")


def _loosen_a_policy_and_recheck(cell: SimpleNamespace) -> None:
    """Change a watched file, then re-run the live check, so the receipt is good again but the
    change is not recorded."""
    assert cell.client.post("/v1/disarm").status_code == 200
    pol = cell.root / "policies"
    pol.mkdir(exist_ok=True)
    (pol / "new_policy.yaml").write_text("name: looser\nmax_speed_pct: 90\n", encoding="utf-8")
    chk = cell.client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True, chk.json()


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


@pytest.fixture()
def held_cell(cell: SimpleNamespace) -> SimpleNamespace:
    _turn_on(cell)
    _go_live(cell)
    assert cell.client.get("/v1/status").json()["change_hold"]["held"] is False
    return cell


def test_unrecorded_change_refuses_a_live_move_with_the_new_code(held_cell: SimpleNamespace) -> None:
    cell = held_cell
    # A card drawn before the change: its signed approval is refused too, before it is spent.
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    assert view.get("pending_auth"), view
    auth = cell.phone.sign(view)
    _change_the_cell(cell)
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": auth})
    body = r.json()
    assert body["decision"] == "DENY" and body["code"] == CODE_CELL_CHANGE_HOLD, body
    assert "not recorded yet" in body["reason"] and "robot-gate change status" in body["reason"]
    assert body["executed_on_hardware"] is False
    # The gripper and the cockpit path (no card is drawn while held) are refused the same way.
    g = cell.cockpit.live_grip({"action": "set", "position_pct": 40.0}).json()
    assert g["decision"] == "DENY" and g["code"] == CODE_CELL_CHANGE_HOLD, g
    m = cell.cockpit.live_move({"pose": "ready"}).json()
    assert m["decision"] == "DENY" and m["code"] == CODE_CELL_CHANGE_HOLD, m
    assert cell.writes == []
    # GET /v1/status says why the arm will not move.
    ch = cell.client.get("/v1/status").json()["change_hold"]
    assert ch["enabled"] is True and ch["held"] is True and ch["ok"] is False
    assert ch["code"] == CODE_CELL_CHANGE_HOLD and ch["unrecorded_changes"] >= 1
    assert "robot-gate change" in ch["next_step"]
    assert cell.client.get("/v1/ready").json()["blocked_by"] == "change_hold"


def test_dispatch_refuses_when_the_cell_changed_after_the_approval_check(held_cell: SimpleNamespace) -> None:
    cell = held_cell
    _change_the_cell(cell)
    with pytest.raises(HitlDenied) as exc:
        cell.runtime.hitl._refuse_if_stopped("dispatch")
    assert exc.value.code == CODE_CELL_CHANGE_HOLD
    assert "nothing was written to the bus" in exc.value.reason


def test_recorded_and_confirmed_change_lets_the_move_through(held_cell: SimpleNamespace) -> None:
    cell = held_cell
    _change_the_cell(cell)
    res = record_change(cell.root, cell.cfg, receipt=None, sim_only=False)
    assert res.record is not None and res.record["verdict"] == "review"
    waiting = cell.cockpit.live_move({"pose": "ready"}).json()
    assert waiting["code"] == CODE_CELL_CHANGE_HOLD and "waiting for a person" in waiting["reason"], waiting
    assert "change confirm" in cell.client.get("/v1/status").json()["change_hold"]["next_step"]
    decide(cell.root, cell.cfg, seq=int(res.record["seq"]), decision="confirmed", by="Test Person")
    ok = cell.cockpit.live_move({"pose": "ready"}).json()
    assert ok["decision"] == "ALLOW" and ok["executed_on_hardware"] is True, ok
    assert [w["kind"] for w in cell.writes] == ["arm"]
    assert cell.client.get("/v1/status").json()["change_hold"]["held"] is False


def test_hold_estop_disarm_and_simulation_still_work_while_held(held_cell: SimpleNamespace) -> None:
    cell = held_cell
    _change_the_cell(cell)
    assert cell.client.post("/v1/bob/move", json={"pose": "ready"}).json()["decision"] == "ALLOW"  # simulation
    assert cell.client.post("/v1/hold", json={}).json()["hold_latched"] is True
    assert cell.client.post("/v1/estop", json={}).json()["estop_latched"] is True
    assert cell.runtime.mode == "sim"
    assert cell.client.post("/v1/disarm").status_code == 200
    assert cell.writes == []


def test_arming_and_promotion_are_refused_after_an_unrecorded_change_and_a_new_check(
    held_cell: SimpleNamespace,
) -> None:
    cell = held_cell
    _loosen_a_policy_and_recheck(cell)
    cell.cockpit.ensure_attested()
    arm_req = cell.client.post(
        "/v1/trust/request-promotion",
        json={"arm": True, "to_level": 1, "auth_qr_session_id": "qr-test-1"},
    )
    assert arm_req.status_code == 412 and arm_req.json()["code"] == CODE_CELL_CHANGE_HOLD, arm_req.json()
    a = cell.client.post("/v1/arm", json={})
    assert a.status_code == 412 and a.json()["code"] == CODE_CELL_CHANGE_HOLD, a.json()
    assert "robot-gate change status" in a.json()["detail"]
    assert cell.runtime.mode == "sim"
    prom = cell.client.post("/v1/trust/request-promotion", json={"arm": False, "auth_qr_session_id": "qr-test-1"})
    assert prom.status_code == 412 and prom.json()["code"] == CODE_CELL_CHANGE_HOLD, prom.json()


def test_without_the_setting_an_unrecorded_change_and_a_new_check_arm_again(cell: SimpleNamespace) -> None:
    """The gap the setting closes: without it the motors arm on the changed cell."""
    record_change(cell.root, cell.cfg, receipt=None, sim_only=False)
    _go_live(cell)
    _loosen_a_policy_and_recheck(cell)
    assert cell.cockpit.arm().status_code == 200
    assert cell.runtime.mode == "armed"


def test_setting_off_keeps_the_old_behaviour(cell: SimpleNamespace) -> None:
    assert cell.cfg.hold_motion_on_open_changes is False
    record_change(cell.root, cell.cfg, receipt=None, sim_only=False)
    _go_live(cell)
    _change_the_cell(cell)
    r = cell.cockpit.live_move({"pose": "ready"}).json()
    assert r["decision"] == "ALLOW" and r["executed_on_hardware"] is True, r
    ch = cell.client.get("/v1/status").json()["change_hold"]
    assert ch["enabled"] is False and ch["held"] is False
    assert "hold_motion_on_open_changes" not in (cell.root / "gate.yaml").read_text(encoding="utf-8")


def test_gate_yaml_setting_is_true_or_false_only(tmp_path: Path) -> None:
    path = tmp_path / "gate.yaml"
    path.write_text("hold_motion_on_open_changes: true\n", encoding="utf-8")
    assert GateConfig.load(path).hold_motion_on_open_changes is True
    path.write_text("hold_motion_on_open_changes: 'true'\n", encoding="utf-8")
    with pytest.raises(ValueError, match="hold_motion_on_open_changes"):
        GateConfig.load(path)
    path.write_text("signing_kid: k\n", encoding="utf-8")
    assert GateConfig.load(path).hold_motion_on_open_changes is False


def test_go_live_check_has_a_change_line_when_the_setting_is_on() -> None:
    base = {"next": "ready", "steps": [], "gate": {"approvals_available": True}}
    serial = golive.SerialCheck(port="/dev/null", source="gate.yaml", candidates=1, problem=None)
    off = golive.change_hold_row({**base, "change_hold": {"enabled": False, "held": False}})
    assert off is None
    ok = golive.change_hold_row({**base, "change_hold": {"enabled": True, "held": False}})
    assert ok is not None and ok.sign == golive.OK
    held_ready = {**base, "change_hold": {"enabled": True, "held": True, "reason": "1 change(s) not recorded yet"}}
    held = golive.change_hold_row(held_ready)
    assert held is not None and held.sign == golive.TODO
    assert "robot-gate change" in held.text and "change confirm" in held.text
    assert golive.change_hold_blocks(held_ready) is True
    rows = golive.checklist(held_ready, link=None, loose=[], serial=serial)
    ids = [r.id for r in rows]
    assert "change_hold" in ids and "ready" not in ids
    nxt = golive.next_line(held_ready, link={"address": "x", "port": 1}, loose=[], serial=serial)
    assert nxt is not None and "robot-gate change" in nxt
    cleared = {**base, "change_hold": {"enabled": True, "held": False}}
    assert "ready" in [r.id for r in golive.checklist(cleared, link=None, loose=[], serial=serial)]
