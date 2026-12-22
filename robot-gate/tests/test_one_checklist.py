"""The one bring-up checklist (robot_gate.bringup), its plain sentences, go-live's closing line,
the Cell Console's Next step card and `robot-gate hold release`.

Made-up keys and tokens only, in temporary folders. Nothing here reaches a real gate, a phone or
a servo bus: the gates are an in-process app on a temporary cell and a small fake loopback gate.
"""

from __future__ import annotations

import itertools
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from test_golive import FakeGate, ScriptTerm, args, go, ready_doc  # noqa: E402,F401
from test_golive import _safe_process, fake_cell, link_on  # noqa: E402,F401  (fixtures)
from test_hitl_authorize import make_cell  # noqa: E402

from robot_gate import bringup, golive  # noqa: E402
from robot_gate import phone_cli as pc  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402

ALL = ["pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement", "evidence", "arm"]


def doc_with(done: set[str], **over: Any) -> dict[str, Any]:
    return ready_doc(done=set(done), **over)


# --- The list ---------------------------------------------------------------------------------


def test_every_state_has_exactly_one_now_and_a_fixed_order() -> None:
    order = ["pair", "enroll", "estop_declare", "baseline", "live_check", "estop_wire", "estop_statement",
             "evidence", "arm", "ready"]
    for n in range(len(ALL) + 1):
        for done in itertools.combinations(ALL, n):
            for hold in (False, True):
                doc = doc_with(set(done), hold_latched=hold)
                steps = bringup.checklist(doc)
                nows = [s for s in steps if s["status"] == "now"]
                assert len(nows) == 1, (done, hold)
                ids = [s["id"] for s in steps]
                assert [i for i in ids if i in order] == order
                for s in steps:
                    assert s["place"] in bringup.PLACES
                    assert s["status"] in bringup.STATUSES
                    assert s["instruction"].startswith(bringup.PLACE_WORDS[s["place"]] + ": ")
                    assert "\u2014" not in s["instruction"]
                    if s["place"] == "terminal":
                        assert s["command"], s
                if hold:
                    assert nows[0]["id"] == "hold_release" and ids[0] == "hold_release"
                    assert all(s["status"] in ("done", "blocked") for s in steps[1:])
                else:
                    # The first step not done is the one to do now.
                    first = next(s for s in steps if s["status"] != "done")
                    assert first is nows[0]


def test_estop_wiring_is_its_own_step_before_the_statement() -> None:
    steps = bringup.checklist(doc_with({"pair", "enroll", "estop_declare", "baseline", "live_check"}))
    ids = [s["id"] for s in steps]
    wire = steps[ids.index("estop_wire")]
    stmt = steps[ids.index("estop_statement")]
    assert ids.index("estop_wire") < ids.index("estop_statement")
    assert wire["place"] == "robot" and wire["status"] == "now"
    assert wire["instruction"] == "At the arm: wire the red E-stop so it cuts servo power, then test it."
    assert stmt["place"] == "phone" and stmt["status"] == "later"
    assert "only for an E-stop that is wired and tested" in stmt["instruction"]
    # Signed statement: both count as done.
    steps = bringup.checklist(doc_with({"pair", "enroll", "estop_declare", "baseline", "live_check",
                                        "estop_statement"}))
    assert {s["id"]: s["status"] for s in steps}["estop_wire"] == "done"


def test_after_a_hold_the_stop_is_tested_again_not_wired_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A HOLD ends the E-stop statement. The E-stop is still wired, so the list says to test it."""
    cell = make_cell(tmp_path, monkeypatch)

    def wire() -> str:
        doc = cell.client.get("/v1/ready").json()
        return next(st["instruction"] for st in doc["checklist"] if st["id"] == "estop_wire")

    never = "At the arm: wire the red E-stop so it cuts servo power, then test it."
    assert wire() == never
    cell.cockpit.ensure_attested()
    assert cell.client.post("/v1/hold", json={"reason": "test"}).status_code == 200
    cell.runtime.estop_latched = False  # as after a release at the robot
    again = "At the arm: test the red E-stop again. Press it, check that it cuts servo power, then release it."
    assert wire() == again
    # A gate that starts again holds no statement. At L1 a person signed one to get there.
    cell.runtime.hitl._attestation.clear()
    assert wire() == never
    cell.runtime.trust_ladder.get(cell.runtime._active_robot_id()).level = TrustLevel.L1_ATOMIC_ASSIST
    assert wire() == again


@pytest.mark.parametrize("valid, status, why", [
    (True, "ok", "The motors are on, but no rest pose is recorded."),
    (False, "expired", "The motors are on, but the live check is out of date."),
    (False, "new_word", "The motors are on, but the live check does not count now."),
])
def test_motors_on_says_which_of_the_two_is_wrong(valid: bool, status: str, why: str) -> None:
    done = set(ALL) - ({"baseline"} if valid else {"live_check"})
    doc = doc_with(done, mode="armed", tier="L1_ATOMIC_ASSIST")
    doc["live_check"].update(valid=valid, status=status)
    now = bringup.now_step(bringup.checklist(doc))
    assert now["id"] == "motors_on"
    assert now["instruction"] == ("On the phone: HearAura, Robot tab, Go live, then Drop to L0 and disarm, or press "
                                  f"HOLD. {why}")


def test_a_latched_hold_comes_first_with_the_command() -> None:
    doc = doc_with({"pair", "enroll", "estop_declare"}, hold_latched=True, next="hold_latched")
    steps = bringup.checklist(doc, cell="/home/x/bob")
    assert steps[0]["id"] == "hold_release" and steps[0]["status"] == "now"
    assert steps[0]["command"] == "robot-gate hold release --dir /home/x/bob"
    assert steps[0]["instruction"].startswith("On the Pi: release the HOLD with the red E-stop within reach.")


def test_handover_lines_name_the_place_first() -> None:
    steps = bringup.checklist(doc_with(set(ALL) - {"arm"}))
    assert bringup.handover_line(bringup.now_step(steps)).startswith(
        "Now pick up the phone: HearAura, Robot tab, Go live, then turn on the motors")
    steps = bringup.checklist(doc_with({"pair", "enroll", "estop_declare", "baseline"}))
    assert bringup.handover_line(bringup.now_step(steps)) == (
        "Now, on the Pi: run the live check with the arm at rest and servo power on. Run: robot-gate go-live")


# --- Plain sentences --------------------------------------------------------------------------


def test_plain_sentence_for_each_jargon_state(monkeypatch: pytest.MonkeyPatch) -> None:
    assert bringup.latch_plain("expired") == (
        "The live check is out of date. Put the arm at rest with servo power on and run it again.")
    assert "did not read the servos" in bringup.latch_plain("not_measured")
    assert bringup.stage2_plain("NOT_MEASURED") == "The last check did not read the servos, so the arm was not checked."
    st = bringup.status_plain({
        "estop_latched": False, "latch_valid": False, "mode": "sim",
        "latch_status": "Stage 2 hardware_drift is NOT_MEASURED - run 'robot-gate check --live' before arming",
        "stage2_status": "NOT_MEASURED",
        "watchdog": {"configured": False, "state": "TRIPPED", "software_hold_latched": True},
        "last_hold": None,
    })
    assert st["latch"] == bringup.LATCH_PLAIN["not_measured"]
    assert st["watchdog"] == "No separate watchdog is set up. TRIPPED here only means the gate's own HOLD is on."
    assert st["hold"] == "No HOLD is on."
    expired = bringup.status_plain({"latch_valid": False, "latch_status": "gate receipt expired (205459s old > TTL "
                                    "3600s); re-run `robot-gate check`"})
    assert expired["latch"] == bringup.LATCH_PLAIN["expired"]
    for word in ("ok", "missing", "expired", "workspace_changed", "failed", "not_measured"):
        text = bringup.latch_plain(word)
        assert text.endswith(".") and "_" not in text.replace("robot-gate", "")
    monkeypatch.setenv("TZ", "America/Los_Angeles")
    time.tzset()
    try:
        said = bringup.hold_reason_plain("phone_hold:via-phone-link:unpaired@192.168.68.60", "2026-12-14T03:01:00Z")
        assert said == "A phone that did not give its name (192.168.68.60) pressed HOLD on Dec 13 at 7:01 pm."
        named = bringup.hold_reason_plain("phone_hold:via-phone-link:dev_abc", "2026-12-14T03:01:00Z",
                                          labels={"dev_abc": "Craig's iPhone"})
        assert named == "The paired phone Craig's iPhone (dev_abc) pressed HOLD on Dec 13 at 7:01 pm."
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()
    held = bringup.hold_plain(True, {"reason": "console_operator_hold", "at": None})
    assert held.startswith("HOLD is on. Someone pressed HOLD on the gate's console page.")
    assert "robot-gate hold release" in held


# --- The gate serves the list -----------------------------------------------------------------


def test_ready_and_status_carry_the_new_fields_and_keep_the_old(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from test_hitl_authorize import make_cell

    cell = make_cell(tmp_path, monkeypatch)
    doc = cell.client.get("/v1/ready").json()
    for key in ("schema", "steps", "next", "live_check", "hold_latched", "estop", "blocked_by"):
        assert key in doc
    assert [s["id"] for s in doc["steps"]] == ALL  # unchanged
    assert set(doc["steps"][0]) == {"id", "done", "where"}
    nows = [s for s in doc["checklist"] if s["status"] == "now"]
    assert len(nows) == 1 and doc["now"] == nows[0]["id"]
    assert doc["plain"]["hold"] == "No HOLD is on."
    assert doc["plain"]["now"] == nows[0]["instruction"]
    st = cell.client.get("/v1/status").json()
    assert "latch_valid" in st and "latch_status" in st and "watchdog" in st
    assert st["plain"]["latch"] and st["plain"]["hold"] == "No HOLD is on."
    assert cell.client.post("/v1/hold", json={"reason": "console_operator_hold"}).status_code == 200
    doc = cell.client.get("/v1/ready").json()
    assert doc["now"] == "hold_release" and doc["checklist"][0]["command"] == "robot-gate hold release"
    assert doc["plain"]["hold"].startswith("HOLD is on. Someone pressed HOLD on the gate's console page on ")
    st = cell.client.get("/v1/status").json()
    assert st["estop_latched"] is True and st["plain"]["hold"].startswith("HOLD is on.")


def test_console_has_the_next_step_card_and_the_hold_command() -> None:
    from robot_gate.ui import MISSION_CONTROL_HTML as html

    card = html.index('id="nextStepCard"')
    assert html.index('id="ggBody"') < card < html.index('id="details"')  # under the status block, above Details
    for kept in ('id="ggBar"', 'id="pairingCard"', 'id="holdPart"', 'id="dryRunCard"'):
        assert kept in html
    assert "api('/v1/ready')" in html and "robot-gate hold release" in html
    assert "<details" in html[card:card + 1200]  # the full list, collapsed


# --- go-live prints the same list -------------------------------------------------------------


def bob_today() -> dict[str, Any]:
    """HOLD clear, the live check did not read the servos, no E-stop statement yet."""
    doc = ready_doc(done={"pair", "enroll", "estop_declare", "baseline"}, serial_port="/dev/null")
    doc["live_check"]["status"] = "not_measured"
    return doc


def test_go_live_check_prints_the_list_and_ends_with_where(fake_cell: Path, link_on: None) -> None:
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, bob_today())})
    try:
        rc, term = go(gate, check=True)
    finally:
        gate.close()
    out = term.text()
    assert rc == 1
    lines = out.rstrip().splitlines()
    assert "Bring-up steps (the same list the phone and the console page show):" in lines
    now = [ln for ln in lines if ln.startswith("→ NOW")]
    assert len(now) == 1 and "On the Pi: run the live check" in now[0]
    assert any("At the arm: wire the red E-stop so it cuts servo power, then test it." in ln for ln in lines)
    assert lines[-1].startswith("Now, on the Pi: run the live check")
    assert "\u2014" not in out


def test_go_live_hands_over_to_the_phone(fake_cell: Path, link_on: None) -> None:
    doc = ready_doc(done={"pair", "enroll", "estop_declare", "baseline", "live_check", "evidence"},
                    serial_port="/dev/null")
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, doc)})
    try:
        rc, term = go(gate, check=True)
    finally:
        gate.close()
    last = term.text().rstrip().splitlines()[-1]
    assert last.startswith("Now go to the arm: wire the red E-stop so it cuts servo power, then test it. "
                           "Then pick up the phone: HearAura, Robot tab, Go live, then test the red E-stop and sign "
                           "the E-stop statement.")


def test_go_live_with_a_hold_says_release_it_first(fake_cell: Path, link_on: None) -> None:
    doc = ready_doc(done={"pair", "enroll", "estop_declare"}, serial_port="/dev/null", hold_latched=True)
    doc["next"] = "hold_latched"
    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): lambda b, h: (200, doc)})
    try:
        rc, term = go(gate)  # acting: a person at a terminal
    finally:
        gate.close()
    out = term.text()
    assert rc == 1 and "robot-gate hold release" in out
    assert out.rstrip().splitlines()[-1].startswith("Now, on the Pi: release the HOLD with the red E-stop within "
                                                    "reach. Run: robot-gate hold release --dir ")
    assert [r for r in gate.requests if r[0] == "POST"] == []


# --- robot-gate hold release ------------------------------------------------------------------

TOKEN = "made-up-clear-token-Zq7xW3"


def hold_args(port: int, **kw: Any) -> Any:
    base = dict(gate_port=port, dir=None, by=None)
    base.update(kw)
    return type("A", (), base)()


@pytest.fixture()
def token_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    p = tmp_path / "tok" / "graft-clear.token"
    p.parent.mkdir()
    p.write_text(TOKEN)
    os.chmod(p, 0o600)
    monkeypatch.setattr(pc, "_token_paths", lambda: [p])
    return p


def held_gate(cell: Path) -> FakeGate:
    state = {"held": True}

    def ready_reply(b: Any, h: Any) -> tuple[int, Any]:
        doc = ready_doc(done={"pair", "enroll", "estop_declare"}, serial_port="/dev/null", hold_latched=state["held"])
        if state["held"]:
            doc["next"] = "hold_latched"
            doc["plain"] = {"hold": bringup.hold_plain(True, {"reason": "phone_hold:via-phone-link:unpaired@10.0.0.9",
                                                               "at": "2026-12-14T03:01:00Z"})}
        return 200, doc

    def tls(b: Any, h: Any) -> tuple[int, Any]:
        return (200, {}) if h.get("X-Graft-Clear-Token") == TOKEN else (401, {"detail": "no"})

    def release(b: Any, h: Any) -> tuple[int, Any]:
        if h.get("X-Graft-Clear-Token") != TOKEN:
            return 401, {"detail": "no"}
        state["held"] = False
        return 200, {"hold_latched": False, "mode": "sim", "message": "released"}

    return FakeGate(cell, {("GET", "/v1/ready"): ready_reply, ("GET", "/v1/console/tls"): tls,
                           ("POST", "/v1/release"): release})


def test_hold_release_refuses_in_an_agent_session(fake_cell: Path, token_file: Path) -> None:
    gate = held_gate(fake_cell)
    try:
        term = ScriptTerm(["Craig", "yes"])
        rc = golive.cmd_hold_release(hold_args(gate.port), term=term, env={"CLAUDECODE": "1"})
    finally:
        gate.close()
    assert rc == 2 and "AI agent session (CLAUDECODE is set)" in term.text()
    assert gate.requests == [] and TOKEN not in term.text()


def test_hold_release_refuses_without_a_terminal(fake_cell: Path, token_file: Path) -> None:
    gate = held_gate(fake_cell)
    try:
        term = ScriptTerm(["Craig", "yes"], tty=False)
        rc = golive.cmd_hold_release(hold_args(gate.port), term=term, env={})
    finally:
        gate.close()
    assert rc == 2 and "needs a terminal" in term.text()
    assert gate.requests == [] and TOKEN not in term.text()


def test_hold_release_asks_about_the_estop_and_never_prints_the_token(fake_cell: Path, token_file: Path) -> None:
    gate = held_gate(fake_cell)
    try:
        term = ScriptTerm(["Craig", "yes"])
        rc = golive.cmd_hold_release(hold_args(gate.port), term=term, env={})
    finally:
        gate.close()
    out = term.text()
    assert rc == 0, out
    assert TOKEN not in out
    assert any("red E-stop within your reach" in p for p in term.prompts)
    assert "A phone that did not give its name (10.0.0.9) pressed HOLD" in out
    assert golive.RELEASED_LINE in out
    posts = [r for r in gate.requests if r[0] == "POST"]
    assert len(posts) == 1 and posts[0][1] == "/v1/release"
    assert posts[0][3] == {"tier": "commission", "operator": "Craig", "physical_estop_verified": True}
    assert out.rstrip().splitlines()[-1].startswith("Now")


def test_hold_release_sends_nothing_without_a_yes(fake_cell: Path, token_file: Path) -> None:
    gate = held_gate(fake_cell)
    try:
        term = ScriptTerm(["Craig", "no"])
        rc = golive.cmd_hold_release(hold_args(gate.port), term=term, env={})
    finally:
        gate.close()
    assert rc == 1 and "The HOLD stays on" in term.text()
    assert [r for r in gate.requests if r[0] == "POST"] == []
    assert not any(r[1] == "/v1/console/tls" for r in gate.requests)  # the token is not even read
