"""go-live never tells a person to handle an arm whose motors are on (FIXLIST-gate-3 B1).

Against robot-gate's real app (``phone_link_support.RealGateRig``: a temporary cell, throwaway
keys, the mock servo bus) with a real phone link in front of it. The person at the terminal is
the scripted stand-in of test_golive. ``rig.requests`` is the gate's own record of every request
it received, so "read only" is checked at the gate, not only in go-live.

Software only (0 PL/SIL). A software HOLD is not an emergency stop.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import gate_clean_dry_run  # noqa: E402
from test_golive import (  # noqa: E402,F401 - the fixtures are used by name
    _md,
    closing,
    own,
    _safe_process,
    baseline_recorded,
    go,
    live_check_valid,
    paired,
    posts,
    ready,
    rig,
    sent,
)

from robot_gate import golive  # noqa: E402
from robot_gate import phone_cli as pc  # noqa: E402

#: Words that tell a person to put their hands on the arm.
HANDS_ON = ("Put the arm", "Record the arm's rest pose", "rest pose with servo power on")


def _armed_l1(rig: Any) -> None:
    """A phone paired, the rest pose and a live check recorded, the statement signed, the L0 check
    run recorded, then promoted to L1 with the motors armed (the phone's signed card)."""
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    rig.cell.cockpit.attest()
    gate_clean_dry_run(rig.cell.client)
    prom = rig.cell.cockpit.promote(arm=True)
    assert prom.status_code == 200 and prom.json().get("armed") is True, prom.json()


def _let_the_live_check_run_out(rig: Any) -> None:
    """The receipt's lifetime shortened to 1 s, the gate's cached answer dropped, then waited out.
    The gate keeps the motors armed: no timer disarms them."""
    object.__setattr__(rig.runtime.config, "receipt_ttl_s", 1)
    rig.runtime._ready_cache.drop("latch")
    time.sleep(1.3)


def _servo_offline_in_profile(rig: Any) -> None:
    """hardware_profile.json as a baseline recorded while one servo did not answer."""
    path = Path(rig.runtime.root) / rig.runtime.config.hardware_profile_path
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["actuators"][0]["online"] = False
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def _gate_methods(rig: Any) -> set[str]:
    return {m for m, _p in rig.requests}


@pytest.fixture()
def disarm_after(rig: Any):
    yield
    rig.runtime.mode = "sim"


LOCK_CLOSING = "Now pick up the phone: HearAura, Robot tab, Go live, then Drop to L0 and disarm, or press HOLD. "


def test_armed_with_a_live_check_that_ran_out(rig, sent, disarm_after) -> None:
    """FV4-01: armed at L1, then the live check runs out. --check, --json and acting go-live
    name the phone's Drop to L0 and disarm (or HOLD), never the rest pose, and send only GETs."""
    _armed_l1(rig)
    _let_the_live_check_run_out(rig)
    doc = ready(rig)
    assert doc["mode"] == "armed" and doc["live_check"]["valid"] is False and doc["live_check"]["status"] == "expired"
    assert doc["next"] == "live_check"
    row = golive.MOTORS_ON_ROW.format(why="it ran out")
    sentence = golive.MOTORS_ON_SENTENCE.format(why="it ran out")

    rig.requests.clear()
    rc, term = go(rig, check=True)
    out = term.text()
    assert rc == 1, out
    assert f"[!!] {row}." in out.splitlines()
    assert closing(out) == LOCK_CLOSING + "The motors are on, but the live check is out of date."
    assert not any(w in out for w in HANDS_ON), out
    assert own(out).count("while the motors are on") == 1
    assert rig.requests and _gate_methods(rig) == {"GET"}, rig.requests

    rig.requests.clear()
    rc, term = go(rig, json=True)
    j = json.loads(term.text())
    assert rc == 1 and j["next_step"] == golive.MOTORS_ON_NEXT
    rows = [r for r in j["rows"] if r["id"] == "motors_on"]
    assert rows == [{"id": "motors_on", "state": "problem", "text": row, "where": None}]
    assert not any(w in r["text"] for r in j["rows"] for w in HANDS_ON), j["rows"]
    assert {r["id"] for r in j["rows"]}.isdisjoint({"live_check"})
    assert rig.requests and _gate_methods(rig) == {"GET"}, rig.requests

    rig.requests.clear()
    rc, term = go(rig, ["", "", ""])
    out = term.text()
    assert rc == 1, out
    assert term.prompts == [] and posts(sent) == []
    assert f"[!!] {sentence}" in out.splitlines()
    assert not any(w in out for w in HANDS_ON), out
    assert _gate_methods(rig) == {"GET"}, rig.requests
    assert ready(rig)["mode"] == "armed"  # go-live never disarms or holds by itself


def test_armed_with_a_rest_pose_that_no_longer_counts(rig, sent, disarm_after) -> None:
    """FV4-02: armed, then the rest pose stops counting (hardware_profile.json changed behind the
    gate). Acting go-live stops before the rest-pose prompt with the same words."""
    _armed_l1(rig)
    _servo_offline_in_profile(rig)
    doc = ready(rig)
    assert doc["mode"] == "armed" and doc["baseline"] == {"recorded": False, "source": "live"}
    assert doc["live_check"]["valid"] is False and doc["live_check"]["status"] == "workspace_changed"
    sentence = golive.MOTORS_ON_SENTENCE.format(why=golive.CHECK_STATUS_WORDS["workspace_changed"])

    rig.requests.clear()
    rc, term = go(rig, ["", "", ""])
    out = term.text()
    assert rc == 1, out
    assert term.prompts == [] and posts(sent) == []
    assert f"[!!] {sentence}" in out.splitlines()
    assert not any(w in out for w in HANDS_ON), out
    assert "recorded while a servo was offline" not in out
    assert _gate_methods(rig) == {"GET"}, rig.requests

    rc, term = go(rig, check=True)
    out = term.text()
    assert rc == 1
    assert closing(out) == LOCK_CLOSING + "The motors are on, but a file of the cell changed after the live check."
    assert own(out).count("while the motors are on") == 1 and not any(w in out for w in HANDS_ON), out


def _ready_doc(**kw: Any) -> dict[str, Any]:
    steps = [{"id": s, "done": s in kw.get("done", ()), "where": w} for s, w in (
        ("pair", "robot"), ("enroll", "robot"), ("estop_declare", "robot"), ("baseline", "robot"),
        ("live_check", "either"), ("estop_statement", "phone"), ("evidence", "either"), ("arm", "phone"))]
    doc = {"schema": golive.READY_SCHEMA, "ts_ms": 1, "gate": {"approvals_available": True},
           "mode": "sim", "tier": "L1_ATOMIC_ASSIST", "hold_latched": False, "full_auto": False,
           "approvers": {"count": 1, "list": []}, "estop": {"device_ids": ["estop-1"]},
           "baseline": {"recorded": True, "source": "live"},
           "live_check": {"valid": False, "status": "expired", "serial_port": "/dev/null",
                          "serial_port_source": "env"},
           "evidence": {"ok": True}, "card": {"waiting": False}, "steps": steps, "next": "live_check"}
    doc.update({k: v for k, v in kw.items() if k != "done"})
    return doc


@pytest.mark.parametrize("status,words", sorted(golive.CHECK_STATUS_WORDS.items()))
@pytest.mark.parametrize("motion", ["armed", "full_auto"])
def test_every_status_with_the_motors_on(status: str, words: str, motion: str) -> None:
    """Any status the gate gives for a live check that does not count, armed or in full auto:
    one row, one Next line, no rest-pose words."""
    done = ("pair", "enroll", "estop_declare", "baseline", "estop_statement", "evidence", "arm")
    doc = _ready_doc(done=done, live_check={"valid": False, "status": status, "serial_port": "/dev/null",
                                            "serial_port_source": "env"},
                     **({"mode": "armed"} if motion == "armed" else {"full_auto": True}))
    serial = golive.SerialCheck("/dev/null", "env", 1, None)
    rows = golive.checklist(doc, link=None, loose=[], serial=serial)
    hit = [r for r in rows if r.id == "motors_on"]
    assert [r.text for r in hit] == [golive.MOTORS_ON_ROW.format(why=words)]
    assert not any(w in r.text for r in rows for w in HANDS_ON)
    assert golive.next_line(doc, link=None, loose=[], serial=serial) == golive.MOTORS_ON_NEXT
    # A latched HOLD is still said first.
    held = dict(doc, hold_latched=True, next="hold_latched")
    assert golive.next_line(held, link=None, loose=[], serial=serial).startswith("robot-gate hold release")
    # With the motors off the rest-pose row is the step, as before.
    off = dict(doc, mode="sim", full_auto=False)
    assert not [r for r in golive.checklist(off, link=None, loose=[], serial=serial) if r.id == "motors_on"]
    assert golive.next_line(off, link=None, loose=[], serial=serial).startswith("robot-gate go-live")


def test_armed_with_both_the_rest_pose_and_the_check_gone_is_one_row() -> None:
    doc = _ready_doc(mode="armed", done=("pair", "enroll", "estop_declare", "estop_statement", "evidence", "arm"),
                     baseline={"recorded": False, "source": "synthetic"}, next="baseline")
    serial = golive.SerialCheck("/dev/null", "env", 1, None)
    rows = golive.checklist(doc, link=None, loose=[], serial=serial)
    assert [r.id for r in rows].count("motors_on") == 1
    assert not [r for r in rows if r.id in ("baseline", "live_check")]
    assert not any(w in r.text for r in rows for w in HANDS_ON)


@pytest.mark.parametrize("which", ["baseline", "check"])
def test_a_manifest_edit_during_a_prompt_stops_go_live(rig, sent, which: str) -> None:
    """FV4-03: ROBOT.md changed while the person read a prompt: go-live stops with the
    start-of-run sentence and sends nothing after the prompt."""
    paired(rig)
    if which == "check":
        baseline_recorded(rig)
    prompt = golive.BASELINE_PROMPT if which == "baseline" else golive.CHECK_PROMPT
    seen: dict[str, Any] = {}

    def on_prompt(p: str) -> None:
        if p.startswith(prompt) and not seen:
            md = _md(rig)
            md.write_text(md.read_text().replace("organization:", "organization: Changed888  #", 1))
            seen["next"] = ready(rig)["next"]

    rc, term = go(rig, ["", "", ""], on_prompt=on_prompt)
    out = term.text()
    assert seen == {"next": "manifest_invalid"}
    assert rc == 1, out
    assert posts(sent) == [], posts(sent)
    sentence = pc.MANIFEST_INVALID_SENTENCE.format(dir=str(rig.root.resolve()))
    assert any(ln.startswith(f"[!!] {sentence}") for ln in out.splitlines()), out


@pytest.mark.parametrize("which", ["baseline", "check"])
def test_the_link_stopping_during_a_prompt_is_said_at_the_end(rig, sent, monkeypatch: pytest.MonkeyPatch,
                                                              which: str) -> None:
    """FV4-04: the phone link stops while the person reads a prompt. go-live never turns it on
    again by itself; before its closing lines it says phones cannot reach the robot, exit 1."""
    paired(rig)
    if which == "check":
        baseline_recorded(rig)
    prompt = golive.BASELINE_PROMPT if which == "baseline" else golive.CHECK_PROMPT
    monkeypatch.setattr(pc, "cmd_on", lambda *a, **kw: pytest.fail("phone on was run"))

    def on_prompt(p: str) -> None:
        if p.startswith(prompt):
            rig.link.stop()

    rc, term = go(rig, ["", "", ""], on_prompt=on_prompt)
    out = term.text()
    assert rc == 1, out
    lines = own(out).rstrip().splitlines()
    assert lines[-1] == "   Turn it on again: robot-gate phone on"
    assert closing(out).startswith("Now, on the Pi: turn the phone link on, so the phone can reach this robot. ")
    assert f"[!!] {golive.LINK_GONE_SENTENCE}" in lines
    assert "Next: on the phone (HearAura: Robot, Go live)" not in out
    assert "/v1/check" in [p for p, _b in posts(sent)]


def test_a_rest_pose_recorded_while_a_servo_was_offline_says_so(rig, sent) -> None:
    """FV2-11: a baseline that reads recorded false with source live was recorded while a servo
    was offline. The row says so (no new member in the gate's reply)."""
    paired(rig)
    baseline_recorded(rig)
    _servo_offline_in_profile(rig)
    assert ready(rig)["baseline"] == {"recorded": False, "source": "live"}
    rc, term = go(rig, check=True)
    out = term.text()
    assert rc == 1
    assert f"[  ] {golive.BASELINE_OFFLINE_ROW} (at the robot)." in out.splitlines(), out
    rc, term = go(rig, json=True)
    rows = [r for r in json.loads(term.text())["rows"] if r["id"] == "baseline"]
    assert rows and rows[0]["text"] == golive.BASELINE_OFFLINE_ROW
