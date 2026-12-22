"""One glance (robot_gate.glance): one status, one plain reason, one next step for every screen.

The states are real: an in-process gate (``create_app`` on a temporary cell with throwaway keys
and a mock servo bus) is walked into each one and asked ``GET /v1/ready``. The replies are kept in
``tests/fixtures/glance/vectors.json``, the shared test file of the Cell Console, HearAura and the
Even G2 app, so every screen is tested against the same real replies. To record them again::

    ROBOT_GATE_GLANCE_VECTORS=<file> pytest tests/test_glance.py -k record

Device ids, keys, hashes and times come from a temporary gate and mean nothing outside it.
"""

from __future__ import annotations

import copy
import json
import os
import re
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

import test_change_hold as tch  # noqa: E402
import test_full_auto_lease as tfa  # noqa: E402
import test_rg091_bob_sequence as tseq  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from hitl_support import Cockpit, gate_clean_dry_run  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_hold_survives_restart import _restart  # noqa: E402
from test_pairing_v2 import LOOPBACK, _enroll  # noqa: E402
from test_ready import (  # noqa: E402
    EVIDENCE_PLAN,
    BlockingProvider,
    bearer,
    console,
    pair_phone,
    run_in_thread,
    set_estop_location,
)
from test_ready_fixtures_more import _tamper  # noqa: E402
from test_stop_means import set_kind  # noqa: E402

from robot_gate import bringup, server as server_mod  # noqa: E402
from robot_gate import glance as gl  # noqa: E402
from robot_gate import stop_means as sm  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402

VECTORS = Path(__file__).parent / "fixtures" / "glance" / "vectors.json"
SOURCE = (
    "robot-gate tests/test_glance.py: real GET /v1/ready replies of an in-process gate (create_app on "
    "a temporary cell, throwaway keys, mock servo bus). Never edited by hand."
)
TZ = "America/Los_Angeles"
AT = "2026-12-22T05:41:00Z"  # 9:41 pm on Dec 21 in Sacramento
#: Words no screen may use about a software check, and marks the shop-manual style leaves out.
BANNED = re.compile(r"\bsafe(ty|ly)?\b|certif|guarante|\bsecure|\u2014|\u2013|!", re.I)
RECORDED: dict[str, dict[str, Any]] = {}


@pytest.fixture(autouse=True)
def _one_time_zone(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("TZ", TZ)
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return _no_serial(make_cell(tmp_path, monkeypatch), tmp_path)


def _no_serial(c: SimpleNamespace, tmp_path: Path) -> SimpleNamespace:
    """The recorded replies never show this machine's serial devices."""
    from robot_gate.serial_port import choose_servo_port

    by_id = tmp_path / "serial-by-id"
    by_id.mkdir(exist_ok=True)
    c.runtime.servo_port_choice = choose_servo_port(None, by_id_dir=by_id, dev_dir=by_id)
    return c


def _inputs(rt: Any) -> dict[str, Any]:
    """What the gate adds to the reply's own fields when it works out the glance."""
    return {
        "last_hold": copy.deepcopy(rt._hold_for_words(bool(rt.estop_latched))),
        "labels": rt._device_labels(),
        "activity": rt.activity.view(),
        "moves_in_flight": rt.hitl.moves_in_flight(),
    }


def record(c: SimpleNamespace, name: str, code: str, token: str | None = None, variant: Any = ...) -> dict[str, Any]:
    """Ask the gate, check the code, keep the reply. Returns the glance."""
    c.runtime._ready_cache.clear()
    inputs = _inputs(c.runtime)
    r = c.client.get("/v1/ready", headers=bearer(token) if token else {})
    assert r.status_code == 200, r.text
    doc = r.json()
    g = doc["glance"]
    assert g["code"] == code, (name, g, doc["now"], doc["next"], doc["blocked_by"])
    assert variant is ... or g["variant"] == variant, (name, g)
    check_words(g)
    blob = json.dumps(doc)
    assert "rgd_" not in blob and str(c.root) not in blob, name
    RECORDED[name] = {"name": name, "inputs": inputs, "ready": doc}
    return g


def check_words(g: dict[str, Any]) -> None:
    """Every rule a line on a screen has to keep."""
    assert g["schema"] == gl.SCHEMA and g["code"] in gl.CODES
    assert g["status"] == ("hold" if g["code"] in gl.HOLD_CODES else "green" if g["code"] in gl.GREEN_CODES else "amber")
    texts = {"short": g["short"], "reason": g["reason"], "action": g["action"]["text"]}
    assert g["also"] is None or (g["also"].endswith(".") and len(g["also"]) <= gl.REASON_MAX and not g["hold"])
    for key, limit in (("short", gl.SHORT_MAX), ("reason", gl.REASON_MAX), ("action", gl.ACTION_MAX)):
        assert 0 < len(texts[key]) <= limit, (key, len(texts[key]), texts[key])
    for key in ("reason", "action"):
        assert texts[key].endswith("."), texts[key]
        assert texts[key][0].isupper() or texts[key][0].isdigit() or g["hold"], texts[key]
    assert not texts["short"].endswith("."), texts["short"]
    for text in (*texts.values(), g["trust"]["line"], g["trust"]["gloss"] or "", g["stop_line"]):
        plain = re.sub(r'"[^"]*"', "", text)  # a reason someone gave is quoted, not ours
        assert not BANNED.search(plain), text
    assert "0 PL/SIL" in g["stop_line"]
    told = g["variant"] != "this_phone"  # a phone that is not confirmed is told neither the stop nor the motors
    assert g["stop_now"].endswith(".") and (g["stop_kind"] is not None) == told
    assert not told or (g["stop_kind"] == "hardwired_estop") == ("red E-stop" in g["stop_now"])
    assert g["action"]["place"] in bringup.PLACES
    assert g["action"]["place_words"] == bringup.PLACE_WORDS[g["action"]["place"]]
    assert (g["action"]["screen"] is not None) == (g["action"]["place"] == "phone")
    # The motors are never called "off": a locked arm can still be held stiff by its servos.
    everything = json.dumps(g)
    assert "motors are off" not in everything and "motors off" not in everything
    # A HOLD does not stop a servo that already has its goal: no line may say it does.
    assert not re.search(r"HOLD (stops|to stop) (it|the arm|the robot)\b", everything)
    assert g["trust"]["motors"] in (("on", "locked") if told else (None,))
    assert (g["hold"] is not None) == (g["status"] == "hold")


# --- The walk: every state a real gate can be asked in -------------------------------------------


def test_record_the_bring_up(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    rt = cell.runtime
    g = record(cell, "pair", "pair")
    assert g["status"] == "amber" and g["action"]["command"] == "robot-gate phone pair"
    assert g["trust"]["line"] == "L0 · OBSERVE: motors locked"

    # A phone whose match code is not typed yet reads only its own state, and its glance claims no
    # more: not the trust level, the motors, a HOLD, or which stop the robot has.
    mine = pair_phone(cell, cell.phone, confirm=False)
    g = record(cell, "enroll_this_phone", "enroll", mine["bearer"], variant="this_phone")
    doc = RECORDED["enroll_this_phone"]["ready"]
    assert doc["phone"]["provisional"] is True and not {"tier", "mode", "hold_latched", "stop_means"} & set(doc)
    assert g["trust"] == gl.UNKNOWN_TRUST and g["hold"] is None and g["stop_kind"] is None
    assert gl.terminal_lines(g)[:2] == ["[!] AMBER  This phone is not confirmed yet.",
                                        "  Next, on the Pi: Type the match code at the robot."]
    assert _enroll(cell.app, mine["pairing_id"], code=mine["match_code"]).status_code == 200
    tok = mine["bearer"]

    set_estop_location(cell, "TODO: where it is mounted, within reach of the operator")
    g = record(cell, "estop_declare", "estop_declare", tok)
    # Nobody has declared a red E-stop, so no line may send a person to one.
    assert g["stop_kind"] == "undeclared" and "use the red E-stop" not in g["stop_line"]
    set_estop_location(cell, "bench edge")

    record(cell, "baseline", "baseline", tok)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    record(cell, "live_check_missing", "live_check", tok, variant="missing")

    blocker = BlockingProvider()
    blocker.root = str(cell.root)  # type: ignore[attr-defined]
    with monkeypatch.context() as m:
        m.setattr(rt, "live_telemetry_provider", lambda: blocker)
        t, _box = run_in_thread(lambda: TestClient(cell.app, client=LOOPBACK).post("/v1/check", json={"live": True}))
        try:
            assert blocker.started.wait(20)
            record(cell, "checking", "checking", tok)
        finally:
            blocker.release.set()
            t.join(20)

    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    g = record(cell, "estop_statement", "estop_statement", tok)
    # The list's own step here is "wire the red E-stop"; for the person it is one job: test, sign.
    assert rt.ready()["now"] == "estop_wire" and g["action"]["place"] == "phone"

    asked = cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1"})
    assert asked.status_code == 200, asked.text
    g = record(cell, "card_estop_statement", "card_waiting", tok, variant="safety.estop_attest")
    assert g["action"]["text"] == "Read the statement on the phone. Sign it only if it is true."
    Cockpit(cell.client, cell.phone).attest()
    record(cell, "evidence", "evidence", tok)
    ev = console(cell).post(
        "/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False}
    )
    assert ev.status_code == 200 and ev.json()["approved"] is True

    g = record(cell, "arm", "arm", tok)
    assert g["status"] == "green" and g["trust"]["motors"] == "locked"
    assert cell.client.post(
        "/v1/trust/request-promotion", json={"arm": True, "auth_qr_session_id": "qr-test-1"}, headers=bearer(tok)
    ).status_code == 200
    record(cell, "card_motors", "card_waiting", tok, variant="trust.promote")
    prom = Cockpit(cell.client, cell.phone).promote(arm=True)
    assert prom.status_code == 200 and prom.json()["armed"] is True, prom.json()

    g = record(cell, "ready", "ready", tok)
    assert g["status"] == "green" and g["moving"] is None
    assert g["trust"]["line"] == "L1 · ATOMIC ASSIST: motors on"

    # The motors stay on after the live check runs out: the state Bob was in on 2026-12-21.
    real = time.time
    with monkeypatch.context() as m:
        m.setattr(server_mod.time, "time", lambda: real() + cell.cfg.receipt_ttl_s + 5)
        g = record(cell, "motors_on_expired", "motors_on", tok, variant="expired")
    assert g["reason"] == "The motors are on, but the live check is out of date."

    # A card that waits behind the motors line is not hidden, and an AI plan is not called a move.
    with monkeypatch.context() as m:
        m.setattr(server_mod.time, "time", lambda: real() + cell.cfg.receipt_ttl_s + 5)
        drawn = cell.client.post("/v1/plan/dry-run", json=EVIDENCE_PLAN).json()
        assert drawn["approved"] is True and drawn["pending_auth"], drawn
        g = record(cell, "motors_on_card_plan", "motors_on", tok, variant="expired")
        assert g["also"] == "An AI plan is waiting for approval."
        # The gate's own sentence sends nobody to the arm while the motors are on.
        said = rt.ready()["plain"]["live_check"]
        assert said == "The motors are on, but the live check is out of date. Drop to L0 and disarm, or press HOLD."
    g = record(cell, "card_plan", "card_waiting", tok, variant="intent.plan")
    assert g["reason"] == "An AI plan is waiting for approval." and g["also"] is None
    ends = rt.ready()["card"]
    assert ends["plan_kind"] == "intent.plan" and ends["expires_at_ms"] > real() * 1000
    rt.hitl._pending.clear()

    # Something is wrong with the cell while the motors are on. The next step is always to lock the
    # motors, on the phone; what is wrong is said first, and its own fix comes after that.
    md = cell.root / cell.cfg.manifest_path
    signed = md.read_text(encoding="utf-8")
    _tamper(cell)
    armed = [record(cell, "manifest_invalid_motors_on", "manifest_invalid", tok, variant="motors_on")]
    md.write_text(signed, encoding="utf-8")
    with monkeypatch.context() as m:
        m.setattr(rt.hitl, "cell_public", lambda: None)
        armed.append(record(cell, "approvals_motors_on", "approvals", tok, variant="motors_on"))
    rt.watchdog_url = "http://127.0.0.1:9"
    armed.append(record(cell, "watchdog_motors_on", "watchdog", tok, variant="motors_on"))
    for g in armed:
        assert g["reason"].startswith("The motors are on, but ") and g["trust"]["motors"] == "on"
        assert g["action"] == {"text": gl.LOCK_THE_MOTORS, "place": "phone", "place_words": "On the phone",
                               "screen": bringup.PHONE_SCREEN, "command": None}

    # A HOLD whose watchdog stop does not arrive: it holds, but the screen says what failed.
    assert cell.client.post("/v1/hold", json={"reason": "fixture"}).status_code == 200
    g = record(cell, "hold_watchdog_not_told", "hold_incomplete", tok, variant="watchdog")
    assert g["action"]["text"] == "Press the red E-stop now. Then read the HOLD details."
    rt.watchdog_url = None


def _hold(c: SimpleNamespace, reason: str) -> None:
    r = console(c).post("/v1/hold", json={"reason": reason})
    assert r.status_code == 200 and r.json()["hold_complete"] is True, r.text
    c.runtime.last_hold["at"] = AT  # a fixed time, so the words can be read here


def test_record_the_holds(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, cell.phone)
    tok = got["bearer"]
    _hold(cell, f"phone_hold:via-phone-link:{got['device_id']}")
    g = record(cell, "hold_phone", "hold_latched", tok, variant="phone")
    assert g["status"] == "hold"
    assert g["reason"] == f"{g['hold']['name']} pressed HOLD on Dec 21 at 9:41 pm."
    assert got["device_id"] not in g["reason"]  # the id stays in plain.hold, for the details
    assert got["device_id"] in cell.runtime.ready()["plain"]["hold"]
    assert g["action"]["command"] == "robot-gate hold release" and g["action"]["place"] == "terminal"
    assert "with the red E-stop within reach" in g["action"]["text"]

    # HearAura sends the same HOLD once more without its pairing. The name is kept, whichever
    # of the two came last.
    named = g["reason"]
    _hold(cell, "phone_hold:via-phone-link:unpaired@192.168.68.60")
    assert cell.runtime.last_hold["reason"].endswith("unpaired@192.168.68.60")
    plain = cell.runtime.ready()
    assert plain["glance"]["reason"] == named and got["device_id"] in plain["plain"]["hold"]

    # Without a named one just before it, nobody can say whose phone it was.
    cell.runtime._hold_named = None
    _hold(cell, "phone_hold:via-phone-link:unpaired@192.168.68.60")
    g = record(cell, "hold_unnamed_phone", "hold_latched", variant="unnamed_phone")
    assert g["reason"] == "A phone pressed HOLD on Dec 21 at 9:41 pm."
    assert "192.168.68.60" in cell.runtime.ready()["plain"]["hold"] and "192.168.68.60" not in g["reason"]

    _hold(cell, "console_operator_hold")
    g = record(cell, "hold_console", "hold_latched", variant="console")
    assert g["reason"] == "Someone pressed HOLD on the console page on Dec 21 at 9:41 pm."

    _hold(cell, "cup on the mat")
    g = record(cell, "hold_reason_given", "hold_latched", variant="other")
    assert g["reason"] == 'On HOLD since Dec 21 at 9:41 pm. Reason given: "cup on the mat".'

    # A restart keeps the HOLD, its reason and its time.
    path = cell.root / server_mod.HOLD_FILE_REL
    kept = {**json.loads(path.read_text(encoding="utf-8")), "at": AT}
    path.write_text(json.dumps(kept), encoding="utf-8")
    _restart(cell)
    assert cell.runtime.last_hold is None
    g = record(cell, "hold_after_restart", "hold_latched", variant="other")
    assert g["reason"] == 'On HOLD since Dec 21 at 9:41 pm. Reason given: "cup on the mat".'


def test_record_other_blockers(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate.pairing import edit_manifest_safety_text
    from robot_gate.manifest import sign_manifest

    tok = pair_phone(cell, cell.phone)["bearer"]
    md = cell.root / cell.cfg.manifest_path
    signed = md.read_text(encoding="utf-8")

    def drop(safety: dict[str, Any]) -> None:
        safety["hitl_approvers"] = [a for a in safety["hitl_approvers"] if a["principal_id"] != cell.phone.principal_id]

    md.write_text(edit_manifest_safety_text(signed, drop), encoding="utf-8")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    record(cell, "enroll", "enroll", tok)
    md.write_text(signed, encoding="utf-8")

    _tamper(cell)
    record(cell, "manifest_invalid", "manifest_invalid", tok)
    md.write_text(signed, encoding="utf-8")

    monkeypatch.setattr(cell.runtime.hitl, "cell_public", lambda: None)
    record(cell, "approvals_no_key", "approvals", tok, variant="missing")
    monkeypatch.undo()

    cell.runtime.watchdog_url = "http://127.0.0.1:9"
    record(cell, "watchdog", "watchdog", tok, variant=None)
    cell.runtime.watchdog_url = None


def test_record_l3_and_change_hold(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    pair_phone(cell, cell.phone)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    Cockpit(cell.client, cell.phone).attest()
    rec = rt.trust_ladder.get(rt.hitl.cell_id())
    rec.level = TrustLevel.L3_AUTONOMOUS_FROZEN
    g = record(cell, "l3_not_offered", "l3_not_offered")
    assert g["trust"]["line"] == "L3 · AUTONOMOUS FROZEN: motors locked"
    rec.level = TrustLevel.L0_OBSERVE
    tch._turn_on(cell)
    tch._change_the_cell(cell)
    record(cell, "change_hold", "change_hold")


def test_record_a_change_while_the_motors_are_on(cell: SimpleNamespace) -> None:
    """``next`` still says "ready" here, and the gate refuses every move. A screen that reads
    ``next`` alone would show Green."""
    tok = pair_phone(cell, cell.phone)["bearer"]
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    tch._turn_on(cell)
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    phone = Cockpit(cell.client, cell.phone)
    phone.attest()
    gate_clean_dry_run(cell.client)
    assert phone.promote(arm=True).status_code == 200
    phone.ensure_attested(strict=False)
    tch._change_the_cell(cell)
    cell.runtime._change_hold_cache = None
    g = record(cell, "change_hold_motors_on", "change_hold", tok, variant="motors_on")
    assert g["status"] == "amber" and g["trust"]["motors"] == "on"
    assert RECORDED["change_hold_motors_on"]["ready"]["next"] == "ready"


@pytest.mark.parametrize("kind", [sm.POWER_SWITCH, sm.BATTERY_OR_UNPLUG, sm.NONE])
def test_record_the_other_stop_means(cell: SimpleNamespace, kind: str) -> None:
    pair_phone(cell, cell.phone)
    set_kind(cell, kind)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    g = record(cell, f"estop_statement_{kind}", "estop_statement")
    assert g["stop_kind"] == kind and "red E-stop" not in json.dumps(g)
    _hold(cell, "console_operator_hold")
    g = record(cell, f"hold_{kind}", "hold_latched")
    assert "red E-stop" not in json.dumps(g)


def test_record_a_sequence_and_its_card(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    c = _no_serial(make_cell(tmp_path, monkeypatch), tmp_path)
    c.runtime.sequence_settle_max_s = 0.0
    tseq.track_readback(c, monkeypatch)
    c.releases = []
    pair_phone(c, c.phone)
    assert console(c).post("/v1/snapshot", json={"live": True}).status_code == 200
    tseq.to_l2_armed(c)
    view = tseq.dry(c, tseq.chess_plan()).json()
    seen: dict[str, Any] = {}
    g = record(c, "card_move", "card_waiting", variant="plan.execute")
    assert g["reason"] == "A move is waiting for approval."
    tseq._hook_at_step(c, monkeypatch, 3, lambda: seen.setdefault("g", record(c, "moving", "moving", variant="step")))
    tseq.approve(c, view)
    tseq.wait_state(c, "done", "stopped")
    assert seen["g"]["reason"] == "The robot is moving: step 3 of 9." and seen["g"]["status"] == "green"
    assert seen["g"]["moving"] == {"step": 3, "steps": 9, "words": "Moving: step 3 of 9"}
    assert record(c, "ready_after_a_move", "ready")["moving"] is None


def test_record_full_auto(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    to_l2 = tfa._to_l2_armed

    def with_a_phone_and_a_baseline(c: SimpleNamespace) -> None:
        pair_phone(c, c.phone)
        assert console(c).post("/v1/snapshot", json={"live": True}).status_code == 200
        to_l2(c)

    monkeypatch.setattr(tfa, "_to_l2_armed", with_a_phone_and_a_baseline)
    c = _no_serial(tfa.make_fa(tmp_path, monkeypatch), tmp_path)
    tfa._unlock(c)
    g = record(c, "full_auto", "full_auto")
    assert g["status"] == "green" and g["trust"]["motors"] == "on"


def test_write_the_recorded_vectors() -> None:
    """Runs last in this file. With ``ROBOT_GATE_GLANCE_VECTORS`` set it writes what the tests
    above recorded; without it, it checks that they still cover the committed file."""
    if not RECORDED:
        pytest.skip("the recording tests did not run")
    dest = os.environ.get("ROBOT_GATE_GLANCE_VECTORS")
    if dest:
        path = Path(dest)
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = ",\n".join(json.dumps(RECORDED[n], ensure_ascii=False, separators=(",", ":")) for n in sorted(RECORDED))
        path.write_text(
            f'{{"_source":{json.dumps(SOURCE)},\n"schema":{json.dumps(gl.SCHEMA)},\n"tz":{json.dumps(TZ)},\n'
            f'"vectors":[\n{rows}\n]}}\n', encoding="utf-8")


# --- The shared file ------------------------------------------------------------------------------


def _vectors() -> list[dict[str, Any]]:
    return json.loads(VECTORS.read_text(encoding="utf-8"))["vectors"]


def test_every_shared_reply_gives_its_glance_again() -> None:
    rows = _vectors()
    for v in rows:
        ready = {k: x for k, x in v["ready"].items() if k != "glance"}
        assert gl.glance(ready, **v["inputs"]) == v["ready"]["glance"], v["name"]
        check_words(v["ready"]["glance"])
    # Every code a gate can be walked into is in the file; the rest are in the test below.
    assert set(gl.CODES) - {v["ready"]["glance"]["code"] for v in rows} == {"unknown"}
    assert len({v["name"] for v in rows}) == len(rows)


def test_a_screen_can_work_it_out_for_an_older_gate() -> None:
    """robot-gate 0.14.0 and before send no glance: the same reply gives the same status, code and
    next step (only who pressed HOLD, and what failed in it, is not in that reply)."""
    for v in _vectors():
        sent = v["ready"]["glance"]
        old = {k: x for k, x in v["ready"].items() if k != "glance"}
        g = gl.of_ready(old)
        assert g["status"] == sent["status"], v["name"]
        if sent["code"] not in ("moving", "hold_incomplete"):
            assert (g["code"], g["action"]) == (sent["code"], sent["action"]), v["name"]
        assert gl.of_ready(v["ready"]) == sent


# --- Never Green by mistake -----------------------------------------------------------------------


@pytest.mark.parametrize("doc", [
    None, {}, [], {"hold_latched": None}, {"hold_latched": "false"}, {"hold_latched": 0}, {"hold_latched": False},
    {"hold_latched": False, "mode": "armed"}, {"hold_latched": False, "steps": "x", "checklist": 3},
    {"hold_latched": False, "steps": [None, 1, {"id": 3}]}, {"hold_latched": False, "stop_means": "x", "estop": []},
])
def test_a_reply_that_cannot_be_read_is_never_green(doc: Any) -> None:
    g = gl.of_ready(doc)
    assert g["status"] == "amber"
    check_words(g)


def test_every_missing_fact_turns_green_off() -> None:
    """Take a real Green reply and drop, or spoil, one fact at a time."""
    green = next(v["ready"] for v in _vectors() if v["name"] == "ready")
    base = {k: x for k, x in green.items() if k != "glance"}
    assert gl.glance(base)["status"] == "green"
    for key in ("hold_latched", "steps", "mode"):
        for bad in ("gone", None, "x", 1, []):
            doc = copy.deepcopy(base)
            if bad == "gone":
                doc.pop(key)
            else:
                doc[key] = bad
            assert gl.glance(doc)["status"] == "amber", (key, bad)
    for i, step in enumerate(base["steps"]):
        for bad in (False, None, "true", 1):
            doc = copy.deepcopy(base)
            doc["steps"][i]["done"] = bad
            assert gl.glance(doc)["code"] != "ready", (step["id"], bad)


def test_a_hold_always_wins() -> None:
    for v in _vectors():
        doc = {k: x for k, x in v["ready"].items() if k != "glance"}
        doc["hold_latched"] = True
        g = gl.glance(doc, activity={"state": "running", "steps": [{}], "current": 0}, moves_in_flight=3)
        assert g["status"] == "hold", v["name"]


# --- Words that depend on more than the reply -----------------------------------------------------


def test_what_failed_in_a_hold_is_named() -> None:
    held = {k: x for k, x in next(v["ready"] for v in _vectors() if v["name"] == "hold_console").items() if k != "glance"}

    def g(**last: Any) -> dict[str, Any]:
        out = gl.glance(held, last_hold={"reason": "x", "at": AT, **last})
        check_words(out)
        return out

    # While a HOLD is still running its steps, ``complete`` is False and nothing has failed.
    going = {"complete": False, "watchdog_notified": False, "step_errors": [], "audit_error": None}
    assert g(**going, running=True)["code"] == "hold_latched"
    # Finished and not complete, with no step error: the watchdog did not get the stop.
    assert g(**going, running=False)["variant"] == "watchdog"
    assert g(**{**going, "complete": True}, running=False)["code"] == "hold_latched"
    assert g(step_errors=["watchdog_stop: TimeoutError: x"])["variant"] == "watchdog"
    assert g(step_errors=["full_auto_end: E: x"])["reason"] == "HOLD is on, but one of its stop steps failed."
    saved = g(step_errors=["hold_file: HoldFileError: x"])
    assert saved["variant"] == "not_saved" and saved["action"]["text"].startswith("Do not restart the gate.")
    # A record that was not written is not a reason to run for the E-stop.
    rec = g(step_errors=["audit_row: OSError: no space"], audit_error="x")
    assert rec["variant"] == "not_recorded" and "E-stop" not in rec["action"]["text"]
    # The worst failure is named first.
    assert g(step_errors=["audit_row: x", "watchdog_stop: x"])["variant"] == "watchdog"


def test_a_reason_from_outside_is_quoted_short_and_one_line() -> None:
    held = {"hold_latched": True}
    g = gl.glance(held, last_hold={"reason": 'All good."\nStatus: GREEN. ' + "x" * 200, "at": AT})
    assert "\n" not in g["reason"] and g["reason"].count('"') == 2 and len(g["reason"]) <= gl.REASON_MAX
    assert g["status"] == "hold"
    g = gl.glance(held, last_hold={"reason": "phone_hold:via-phone-link:dev_a", "at": AT},
                  labels={"dev_a": "Craig's\u202e phone\n" + "y" * 90})
    assert len(g["reason"]) <= gl.REASON_MAX and "\n" not in g["reason"] and "\u202e" not in g["reason"]


def test_moving_is_claimed_only_while_the_gate_runs_a_move_with_the_motors_on() -> None:
    running = {"state": "running", "steps": [{}, {}], "current": 1}
    armed = {"mode": "armed"}
    assert gl.moving_view(armed, running) == {"step": 2, "steps": 2, "words": "Moving: step 2 of 2"}
    assert gl.moving_view(armed, {"state": "running", "steps": [], "current": None})["words"] == "Moving"
    assert gl.moving_view(armed, {"state": "running", "steps": [{}], "current": 7})["words"] == "Moving"
    assert gl.moving_view(armed, None, 1)["words"] == "Moving"
    for quiet in (None, {}, {"state": "waiting_approval"}, {"state": "done", "steps": [{}], "current": 0}):
        assert gl.moving_view(armed, quiet, 0) is None
    assert gl.moving_view({"mode": "sim"}, running, 2) is None  # a run in the simulation moves nothing


def test_the_trust_words_follow_the_policies() -> None:
    from robot_gate.trust import TRUST_POLICIES

    for level, pol in TRUST_POLICIES.items():
        t = gl.trust_view({"tier": level.name, "mode": "armed"})
        assert t["line"] == f"{pol.label.split(' (')[0]}: motors on"
        if pol.motion_allowed:
            assert f"{round(pol.speed_scale * 100)} percent" in t["gloss"]
    # A tier this gate does not know is said to be unknown, never shown as L0.
    t = gl.trust_view({"tier": "L9_NEW", "mode": "sim"})
    assert t["line"] == "Trust level unknown: motors locked" and "L0" not in json.dumps(t)


# --- The terminal ---------------------------------------------------------------------------------


def test_terminal_lines_say_status_reason_next_trust_and_stop() -> None:
    by_name = {v["name"]: v["ready"]["glance"] for v in _vectors()}
    assert gl.terminal_lines(by_name["motors_on_expired"], name="bob") == [
        "[!] AMBER  bob: The motors are on, but the live check is out of date.",
        "  Next, on the phone (HearAura, Robot tab, Go live): Drop to L0 and disarm, or press HOLD.",
        "  L1 · ATOMIC ASSIST: motors on",
        "  Software only (0 PL/SIL). In an emergency, use the red E-stop.",
    ]
    held = gl.terminal_lines(by_name["hold_console"])
    assert held[0].startswith("[X] ON HOLD  Someone pressed HOLD") and "    robot-gate hold release" in held
    assert gl.terminal_lines(by_name["ready"])[0].startswith("[OK] GREEN  ")
