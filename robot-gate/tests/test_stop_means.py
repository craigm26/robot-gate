"""The robot's stop means (ROBOT.md ``safety.stop_means``) and ``robot-gate stop-means set``.

A robot may have no hardwired E-stop on purpose (EU 2023/1230 Annex III 1.2.4.3: not required
where it would not lessen the risk; the manufacturer or integrator decides). The gate records
the kind a person declared and the statement a person signs for it. What the gate allows or
refuses for moves is unchanged, and a software HOLD is never a stop means.

Made-up keys and tokens only, in temporary folders. Nothing here reaches a real gate, a phone
or a servo bus.
"""

from __future__ import annotations

import itertools
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone  # noqa: E402
from hold_support import build_cell  # noqa: E402
from test_golive import (  # noqa: E402,F401  (fixtures)
    FakeGate,
    ScriptTerm,
    _safe_process,
    args,
    baseline_recorded,
    fake_cell,
    live_check_valid,
    paired,
    posts,
    ready,
    ready_doc,
    rig,
    sent,
)
from test_one_checklist import TOKEN, hold_args, token_file  # noqa: E402,F401

from robot_gate import bringup, golive  # noqa: E402
from robot_gate import pairing as pg  # noqa: E402
from robot_gate import stop_means as sm  # noqa: E402
from robot_gate.hitl import CODE_ESTOP_ATTESTATION_REQUIRED  # noqa: E402
from robot_gate.manifest import load_manifest, sign_manifest, verify_manifest_signature  # noqa: E402

REASON = "Small desk arm; the servos stall under 1 N at the gripper"
KINDS = list(sm.KINDS)
ALL = ["pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement", "evidence", "arm"]


def set_kind(cell: Any, kind: str | None, reason: str | None = REASON, by: str = "Craig") -> None:
    """Write safety.stop_means into the cell's ROBOT.md and re-sign it (``None`` removes it)."""
    md = cell.root / "ROBOT.md"

    def edit(safety: Any) -> None:
        if kind is None:
            safety.pop("stop_means", None)
            return
        entry: dict[str, Any] = {"kind": kind, "decided_by": by, "decided_at": "2026-12-17"}
        if reason is not None:
            entry["reason"] = reason
        safety["stop_means"] = entry

    md.write_text(pg.edit_manifest_safety_text(md.read_text(), edit))
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)


def stop_doc(kind: str, reason: str | None = REASON, **extra: Any) -> dict[str, Any]:
    return {"kind": kind, "reason": reason, "decided_by": "Craig", "decided_at": "2026-12-17",
            "declared_in_robot_md": True, "usable": True, "problem": None, **extra}


# --- Parsing ----------------------------------------------------------------------------------


def test_missing_stop_means_is_the_hardwired_estop() -> None:
    for safety in (None, {}, {"estop": {"devices": []}}, {"stop_means": None}):
        got = sm.parse(safety)
        assert got.kind == sm.HARDWIRED and got.hardwired and got.usable and not got.present


@pytest.mark.parametrize("kind", KINDS)
def test_each_kind_parses(kind: str) -> None:
    got = sm.parse({"stop_means": {"kind": kind, "reason": REASON, "decided_by": "Craig"}})
    assert got.kind == kind and got.usable and got.present
    assert got.hardwired is (kind == sm.HARDWIRED)
    assert got.reason == REASON and got.decided_by == "Craig"


@pytest.mark.parametrize("reason", [None, "", "   "])
def test_none_without_a_reason_is_refused(reason: Any) -> None:
    raw: dict[str, Any] = {"kind": "none"}
    if reason is not None:
        raw["reason"] = reason
    got = sm.parse({"stop_means": raw})
    assert not got.usable and not got.hardwired and "needs a reason" in str(got.problem)


@pytest.mark.parametrize("reason", ["TODO", "todo: decide", "  TODO write the decision"])
def test_a_todo_reason_is_refused(reason: str) -> None:
    got = sm.parse({"stop_means": {"kind": "none", "reason": reason}})
    assert not got.usable and "TODO" in str(got.problem)
    # Also for the other kinds, where a reason is optional.
    assert not sm.parse({"stop_means": {"kind": "power_switch", "reason": reason}}).usable


@pytest.mark.parametrize("raw", [{"kind": "software_hold"}, {"kind": "HOLD"}, {"kind": 3}, {}, "none", ["none"]])
def test_an_unknown_kind_is_refused_and_never_becomes_hardwired(raw: Any) -> None:
    got = sm.parse({"stop_means": raw})
    assert not got.usable and not got.hardwired


def test_the_record_sentence_states_kind_reason_and_who_decided() -> None:
    none = sm.parse({"stop_means": {"kind": "none", "reason": REASON + ".", "decided_by": "Craig",
                                    "decided_at": "2026-12-17"}})
    assert sm.record_sentence(none) == f"No stop device. Owner's decision: {REASON} (Craig, 2026-12-17)."
    assert sm.record_sentence(sm.StopMeans(), ["estop-1"]) == "Stop means: hardwired E-stop (estop-1)."
    assert "power switch" in sm.record_sentence(sm.parse({"stop_means": {"kind": "power_switch"}}))
    for kind in KINDS:
        text = sm.record_sentence(sm.parse({"stop_means": {"kind": kind, "reason": REASON}}))
        assert " safe" not in text.lower() and "—" not in text


# --- The checklist ----------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
def test_checklist_has_exactly_one_now_for_every_kind(kind: str) -> None:
    for n in range(len(ALL) + 1):
        for done in itertools.combinations(ALL, n):
            for hold in (False, True):
                doc = ready_doc(done=set(done), hold_latched=hold, stop_means=stop_doc(kind))
                steps = bringup.checklist(doc)
                assert len([s for s in steps if s["status"] == "now"]) == 1, (kind, done, hold)
                ids = [s["id"] for s in steps]
                # The statement step is never dropped; the wiring step exists only where there is
                # something to wire or test.
                assert "estop_statement" in ids
                assert ("estop_wire" in ids) is (kind != sm.NONE)
                for s in steps:
                    assert s["instruction"].startswith(bringup.PLACE_WORDS[s["place"]] + ": ")
                    assert "—" not in s["instruction"]
                    if kind != sm.HARDWIRED:
                        assert "red E-stop" not in s["instruction"], s


def _step(kind: str, sid: str, done: set[str]) -> dict[str, Any]:
    steps = bringup.checklist(ready_doc(done=done, stop_means=stop_doc(kind)))
    return next(s for s in steps if s["id"] == sid)


def test_checklist_words_per_kind() -> None:
    before = {"pair", "enroll", "estop_declare", "baseline", "live_check"}
    # Hardwired (and a gate that sends no stop_means): today's words, unchanged.
    hw = bringup.checklist(ready_doc(done=before))
    assert next(s for s in hw if s["id"] == "estop_wire")["instruction"] == (
        "At the arm: wire the red E-stop so it cuts servo power, then test it.")
    assert _step(sm.HARDWIRED, "estop_wire", before)["instruction"] == (
        "At the arm: wire the red E-stop so it cuts servo power, then test it.")
    for kind in (sm.POWER_SWITCH, sm.BATTERY_OR_UNPLUG):
        wire = _step(kind, "estop_wire", before)
        assert wire["status"] == "now" and wire["place"] == "robot"
        assert wire["instruction"] == ("At the arm: switch off / unplug the robot's power while it holds still and "
                                       "check the servos go limp, then restore it.")
        stmt = _step(kind, "estop_statement", before)
        assert stmt["place"] == "phone" and "tested" in stmt["instruction"]
    stmt = _step(sm.NONE, "estop_statement", before)
    assert stmt["status"] == "now"
    assert stmt["instruction"] == (f"On the phone: {bringup.PHONE_SCREEN}, then confirm the recorded decision: no "
                                   f"stop device (reason: {REASON}). Sign it.")
    declare = _step(sm.NONE, "estop_declare", {"pair", "enroll"})
    assert declare["status"] == "now" and declare["command"] == "robot-gate stop-means set"


def test_a_hold_names_the_declared_stop_means() -> None:
    for kind, words in ((sm.HARDWIRED, "with the red E-stop within reach"),
                        (sm.POWER_SWITCH, "with the power switch within reach"),
                        (sm.NONE, "at the robot")):
        steps = bringup.checklist(ready_doc(done={"pair"}, hold_latched=True, next="hold_latched",
                                            stop_means=stop_doc(kind)))
        assert steps[0]["id"] == "hold_release"
        assert steps[0]["instruction"].startswith(f"On the Pi: release the HOLD {words}. Run:")
    held = bringup.hold_plain(True, {"reason": "console_operator_hold"}, stop_means=sm.parse(
        {"stop_means": {"kind": "none", "reason": REASON}}))
    assert "red E-stop" not in held and "stand at the robot and run robot-gate hold release" in held


# --- hold release -----------------------------------------------------------------------------


@pytest.mark.parametrize("kind,question,body", [
    (sm.HARDWIRED, "Is the red E-stop within your reach, and is the arm clear of people and things?",
     {"physical_estop_verified": True}),
    (sm.POWER_SWITCH, "Is the power switch within your reach, and is the arm clear of people and things?",
     {"stop_means_confirmed": "power_switch"}),
    (sm.BATTERY_OR_UNPLUG, "Is the plug or battery within your reach, and is the arm clear of people and things?",
     {"stop_means_confirmed": "battery_or_unplug"}),
    (sm.NONE, "Are you at the robot, and is the arm clear of people and things?",
     {"stop_means_confirmed": "none"}),
])
def test_hold_release_asks_about_the_declared_stop_means(fake_cell: Path, token_file: Path, kind: str,
                                                          question: str, body: dict[str, Any]) -> None:
    state = {"held": True}

    def ready_reply(b: Any, h: Any) -> tuple[int, Any]:
        doc = ready_doc(done={"pair", "enroll", "estop_declare"}, serial_port="/dev/null",
                        hold_latched=state["held"], stop_means=stop_doc(kind))
        if state["held"]:
            doc["next"] = "hold_latched"
        return 200, doc

    def tls(b: Any, h: Any) -> tuple[int, Any]:
        return (200, {}) if h.get("X-Graft-Clear-Token") == TOKEN else (401, {"detail": "no"})

    def release(b: Any, h: Any) -> tuple[int, Any]:
        state["held"] = False
        return 200, {"hold_latched": False, "mode": "sim", "message": "released"}

    gate = FakeGate(fake_cell, {("GET", "/v1/ready"): ready_reply, ("GET", "/v1/console/tls"): tls,
                                ("POST", "/v1/release"): release})
    try:
        term = ScriptTerm(["Craig", "yes"])
        rc = golive.cmd_hold_release(hold_args(gate.port), term=term, env={})
    finally:
        gate.close()
    out = term.text()
    assert rc == 0, out
    assert term.prompts[-1] == f"{question} Type yes to release the HOLD: "
    sent_posts = [r for r in gate.requests if r[0] == "POST"]
    assert sent_posts[0][3] == {"tier": "commission", "operator": "Craig", **body}
    if kind != sm.HARDWIRED:
        assert "physical_estop_verified" not in sent_posts[0][3]
        assert "red E-stop" not in out


# --- The gate: release, statement, arming -----------------------------------------------------


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    return build_cell(tmp_path, monkeypatch)


def _release(cell: Any, body: dict[str, Any]) -> Any:
    return cell.console.post("/v1/release", json={"tier": "commission", "operator": "test operator", **body},
                             headers=cell.clear_headers)


@pytest.mark.parametrize("kind", KINDS)
def test_the_gates_release_check_follows_the_kind(cell: Any, kind: str) -> None:
    set_kind(cell, kind)
    assert cell.client.post("/v1/hold", json={}).status_code == 200
    if kind == sm.HARDWIRED:
        assert _release(cell, {}).status_code == 400
        assert _release(cell, {"stop_means_confirmed": "hardwired_estop"}).status_code == 400
        r = _release(cell, {"physical_estop_verified": True})
        assert r.status_code == 200, r.json()
    else:
        # A claim of a hardwired E-stop the robot does not have is refused, and so is another kind.
        r = _release(cell, {"physical_estop_verified": True})
        assert r.status_code == 400 and "STOP_MEANS_MISMATCH" in r.json()["detail"]
        other = next(k for k in KINDS if k not in (kind, sm.HARDWIRED))
        assert _release(cell, {"stop_means_confirmed": other}).status_code == 400
        assert cell.runtime.estop_latched is True
        r = _release(cell, {"stop_means_confirmed": kind})
        assert r.status_code == 200, r.json()
    assert cell.runtime.estop_latched is False and cell.runtime.mode == "sim"
    rows = [json.loads(ln) for ln in (cell.root / cell.cfg.audit_path).read_text().splitlines() if ln.strip()]
    clear = [r for r in rows if r.get("event") == "harness.estop_clear"][-1]
    if kind == sm.HARDWIRED:
        assert clear["details"]["physical_estop_verified"] is True
    else:
        assert clear["details"]["physical_estop_verified"] is False
        assert clear["details"]["stop_means_confirmed"] == kind


def test_a_cell_without_stop_means_releases_exactly_as_before(cell: Any) -> None:
    assert cell.client.post("/v1/hold", json={}).status_code == 200
    assert _release(cell, {"stop_means_confirmed": "none"}).status_code == 400
    assert _release(cell, {"physical_estop_verified": True}).status_code == 200


def test_an_unusable_stop_means_keeps_the_hold(cell: Any) -> None:
    set_kind(cell, "none", reason=None)
    assert cell.client.post("/v1/hold", json={}).status_code == 200
    for body in ({"physical_estop_verified": True}, {"stop_means_confirmed": "none"}):
        r = _release(cell, body)
        assert r.status_code == 400 and "STOP_MEANS_UNUSABLE" in r.json()["detail"]
    assert cell.runtime.estop_latched is True


def _request(cell: Any) -> Any:
    return cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1"})


def _submit(cell: Any, view: dict[str, Any]) -> Any:
    return cell.client.post("/v1/hitl/estop-attest", json={"authorization": cell.phone.sign(view)})


@pytest.mark.parametrize("kind", [sm.POWER_SWITCH, sm.BATTERY_OR_UNPLUG, sm.NONE])
def test_the_statement_is_for_the_declared_kind(cell: Any, kind: str) -> None:
    set_kind(cell, kind)
    doc = cell.client.get("/v1/ready").json()
    assert doc["stop_means"]["kind"] == kind and doc["stop_means"]["statement_version"] == sm.STATEMENT_VERSION
    assert doc["steps"][2] == {"id": "estop_declare", "done": True, "where": "robot"}
    # The phone may still send an E-stop id: it cannot choose the kind.
    req = cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1",
                                                                  "stop_device_id": "estop-1"})
    assert req.status_code == 200, req.json()
    view = req.json()
    params = view["pending_auth"]["original_command"]["parameters"]
    args_ = params["tool_args"]
    assert args_["statement_version"] == sm.STATEMENT_VERSION and args_["stop_means_kind"] == kind
    assert args_["stop_device_id"] == f"stop-means:{kind}"
    # What is shown is what is bound: the SHA-256 of the exact words is in the signed tool_args.
    assert params["statement"] == doc["stop_means"]["statement_text"]
    assert args_["statement_sha256"] == sm.statement_sha256(params["statement"])
    assert params["statement"].endswith(sm.SOFTWARE_HOLD_WORDS)
    if kind == sm.NONE:
        assert REASON in params["statement"] and "Craig" in params["statement"]
    res = _submit(cell, view)
    assert res.status_code == 200, res.json()
    assert res.json()["stop_means_kind"] == kind and res.json()["is_hardware_estop"] is False
    doc = cell.client.get("/v1/ready").json()
    assert doc["estop"]["statement"]["current"] is True
    att = cell.client.get("/v1/pending").json()["estop_attestation"]
    assert att["stop_means_kind"] == kind and att["stop_means"] == doc["stop_means"]["sentence"]
    rows = [json.loads(ln) for ln in (cell.root / cell.cfg.audit_path).read_text().splitlines() if ln.strip()]
    signed = [r for r in rows if r.get("event") == "hitl.estop_attest"][-1]["details"]
    assert signed["stop_means_kind"] == kind and signed["statement"] == params["statement"]
    if kind == sm.NONE:
        assert signed["stop_means"] == f"No stop device. Owner's decision: {REASON} (Craig, 2026-12-17)."


def test_a_statement_for_one_kind_never_counts_for_another(cell: Any) -> None:
    # Signed for the hardwired E-stop, then the kind changes: the statement is void.
    cell.cockpit.attest()
    assert cell.client.get("/v1/ready").json()["estop"]["statement"]["current"] is True
    set_kind(cell, sm.NONE)
    assert cell.client.get("/v1/ready").json()["estop"]["statement"]["current"] is False
    # Asked for as power_switch, the kind changes before the phone signs: refused.
    set_kind(cell, sm.POWER_SWITCH)
    view = _request(cell).json()
    set_kind(cell, sm.BATTERY_OR_UNPLUG)
    res = _submit(cell, view)
    assert res.status_code == 403 and "changed after the statement was asked for" in res.json()["reason"]
    # Asked for as none, the reason changes before the phone signs: refused (the words differ).
    set_kind(cell, sm.NONE)
    view = _request(cell).json()
    set_kind(cell, sm.NONE, reason="A different decision")
    assert _submit(cell, view).status_code == 403
    # Asked for the hardwired E-stop, then the kind changes: refused.
    set_kind(cell, None)
    view = _request(cell).json()
    set_kind(cell, sm.NONE)
    assert _submit(cell, view).status_code == 403
    assert cell.client.get("/v1/ready").json()["estop"]["statement"]["current"] is False


def test_no_statement_can_be_asked_for_an_unusable_stop_means(cell: Any) -> None:
    set_kind(cell, sm.NONE, reason="TODO")
    doc = cell.client.get("/v1/ready").json()
    assert doc["stop_means"]["usable"] is False
    assert doc["steps"][2] == {"id": "estop_declare", "done": False, "where": "robot"}
    r = _request(cell)
    assert r.status_code == 412 and "robot-gate stop-means set" in r.json()["reason"]


@pytest.mark.parametrize("kind", KINDS)
def test_arming_and_promotion_are_refused_without_the_statement(cell: Any, kind: str) -> None:
    from hitl_support import gate_clean_dry_run

    set_kind(cell, kind)
    gate_clean_dry_run(cell.client)
    chk = cell.client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    for arm in (True, False):
        r = cell.client.post("/v1/trust/request-promotion", json={"arm": arm, "auth_qr_session_id": "qr-test-1"})
        assert r.status_code == 412 and r.json()["code"] == CODE_ESTOP_ATTESTATION_REQUIRED, r.json()
    assert cell.client.post("/v1/arm").status_code != 200
    assert cell.runtime.mode == "sim"
    # With the statement for the declared kind, the card can be asked for (still a person's AUTHORIZE).
    cell.cockpit.attest()
    r = cell.client.post("/v1/trust/request-promotion", json={"arm": False, "auth_qr_session_id": "qr-test-1"})
    assert r.status_code == 200, r.json()


def test_status_and_ready_state_the_stop_means(cell: Any) -> None:
    st = cell.client.get("/v1/status").json()
    assert st["stop_means"]["kind"] == sm.HARDWIRED and st["stop_means"]["declared_in_robot_md"] is False
    assert st["stop_means"]["software_hold_is_a_stop_means"] is False
    set_kind(cell, sm.NONE)
    st = cell.client.get("/v1/status").json()
    want = f"No stop device. Owner's decision: {REASON} (Craig, 2026-12-17)."
    assert st["stop_means"]["sentence"] == want and st["plain"]["stop_means"] == want
    doc = cell.client.get("/v1/ready").json()
    assert doc["stop_means"]["release_question"] == "Are you at the robot, and is the arm clear of people and things?"
    assert doc["plain"]["stop_means"] == want


def test_no_route_or_mcp_tool_can_set_the_stop_means(cell: Any) -> None:
    from robot_gate import mcp_server

    for route in cell.app.routes:
        path = str(getattr(route, "path", ""))
        assert "stop-means" not in path and "stop_means" not in path, path
    src = Path(mcp_server.__file__).read_text()
    assert "stop_means" not in src and "stop-means set" not in src


# --- Exported records -------------------------------------------------------------------------


def test_digital_instructions_state_the_kind_and_never_send_people_to_an_estop(cell: Any) -> None:
    from robot_gate.digital_instructions import generate_digital_instructions

    set_kind(cell, sm.NONE)
    for lang in ("en", "de", "fr"):
        res = generate_digital_instructions(cell.root, cell.root / "di", lang=lang)
        md = res.md_path.read_text()
        html_text = res.html_path.read_text()
        assert res.metadata["stop_means"]["kind"] == "none"
        assert REASON in md and REASON in html_text
        for text in (md, html_text):
            assert "E-stop button" not in text and "Release the latched ISO 13850 E-stop" not in text
            assert "Not-Halt am Pilztaster" not in text and "Deverrouiller le bouton" not in text
            assert "—" not in text
    md = generate_digital_instructions(cell.root, cell.root / "di", lang="en").md_path.read_text()
    assert f"No stop device. Owner's decision: {REASON} (Craig, 2026-12-17)." in md
    # Hardwired: the E-stop steps as before.
    set_kind(cell, None)
    md = generate_digital_instructions(cell.root, cell.root / "di", lang="en").md_path.read_text()
    assert "Release the latched ISO 13850 E-stop button" in md


def test_compliance_bundle_states_the_kind_reason_and_who_decided(cell: Any, tmp_path: Path) -> None:
    from robot_gate.compliance_pack import generate_compliance_pack

    set_kind(cell, sm.NONE)
    res = generate_compliance_pack(cell.root, tmp_path / "out")
    manifest = json.loads(Path(res.manifest_path).read_text())
    want = f"No stop device. Owner's decision: {REASON} (Craig, 2026-12-17)."
    assert manifest["stop_means"]["kind"] == "none" and manifest["stop_means"]["sentence"] == want
    clause = manifest["clauses"]["iso_13850_13849_hardware_boundary"]
    assert clause["declared_stop_means"] == want and clause["pl_sil_credit_claimed"] == 0
    assert want in clause["checklist_for_integrator"][0]
    dossier = Path(res.dossier_html_path).read_text()
    assert "Stop Means Declared in ROBOT.md" in dossier and REASON in dossier
    with zipfile.ZipFile(res.zip_path) as z:
        packed = json.loads(z.read(next(n for n in z.namelist() if n.endswith(Path(res.manifest_path).name))))
    assert packed["stop_means"]["sentence"] == want
    # The EU profile's digital instructions in the bundle say the same, and no E-stop steps.
    eu = generate_compliance_pack(cell.root, tmp_path / "out-eu", profile="eu-2023-1230")
    with zipfile.ZipFile(eu.zip_path) as z:
        di = next(n for n in z.namelist() if n.endswith("DIGITAL_INSTRUCTIONS_EN.md"))
        text = z.read(di).decode()
    assert want in text and "Release the latched ISO 13850 E-stop" not in text


# --- robot-gate stop-means set ----------------------------------------------------------------


def stop_means_set(rig: Any, answers: list[str] | None = None, *, env: dict[str, str] | None = None,
                   tty: bool = True, **kw: Any) -> tuple[int, ScriptTerm]:
    term = ScriptTerm(answers, tty=tty)
    base = dict(kind=None, reason=None, by=None)
    base.update(kw)
    rc = golive.cmd_stop_means_set(args(gate_port=rig.gate_port, **base), term=term, env=env or {})
    return rc, term


def test_stop_means_set_none_records_and_re_signs(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    approvers_before = load_manifest(md).data["safety"]["hitl_approvers"]
    rc, term = stop_means_set(rig, ["4", REASON, "Craig", "yes"])
    out = term.text()
    assert rc == 0, out
    assert term.prompts == [golive.STOP_MEANS_KIND_QUESTION, golive.STOP_MEANS_REASON_NONE,
                            golive.STOP_MEANS_BY_QUESTION.format(default="operator"), golive.STOP_MEANS_CONFIRM]
    assert "4. none: no stop device" in out and "A software HOLD is not a stop means" in out
    assert verify_manifest_signature(md, rig.root / rig.cell.cfg.public_key_path,
                                     expected_kid=rig.cell.cfg.signing_kid).valid
    data = load_manifest(md).data
    entry = data["safety"]["stop_means"]
    assert entry["kind"] == "none" and entry["reason"] == REASON and entry["decided_by"] == "Craig"
    assert len(entry["decided_at"]) == 10
    assert data["safety"]["hitl_approvers"] == approvers_before
    assert data["safety"]["estop"]["devices"]  # kept, not used while the kind is none
    assert "[ok] Recorded in ROBOT.md: No stop device. Owner's decision: " + REASON in out
    assert "[ok] ROBOT.md was re-signed with the cell key, and its signature verifies." in out
    assert golive.STOP_MEANS_VOIDS in out
    doc = ready(rig)
    assert doc["stop_means"]["kind"] == "none" and doc["steps"][2]["done"] is True
    assert "estop_wire" not in [s["id"] for s in doc["checklist"]]
    assert posts(sent) == []  # it writes the file; it sends the gate nothing


def test_stop_means_set_voids_the_statement_and_the_live_check(rig, sent) -> None:
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    rig.cell.cockpit.attest()
    doc = ready(rig)
    assert doc["live_check"]["valid"] is True and doc["estop"]["statement"]["current"] is True
    rc, term = stop_means_set(rig, ["yes"], kind="power_switch", reason="", by="Craig")
    assert rc == 0, term.text()
    doc = ready(rig)
    assert doc["live_check"]["valid"] is False
    assert doc["estop"]["statement"]["current"] is False
    assert doc["stop_means"]["kind"] == "power_switch"


def test_stop_means_set_asks_again_for_a_missing_or_todo_reason(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    rc, term = stop_means_set(rig, ["none", "", "TODO later", "  "], by="Craig")
    assert rc == 2 and term.text().count("Type it again.") == 3
    assert "No usable reason was typed. Nothing was changed." in term.text()
    assert md.read_bytes() == before
    rc, term = stop_means_set(rig, [], kind="none", reason="TODO", by="Craig")
    assert rc == 2 and md.read_bytes() == before


def test_stop_means_set_needs_a_yes(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    rc, term = stop_means_set(rig, ["no"], kind="none", reason=REASON, by="Craig")
    assert rc == 1 and "Not confirmed. Nothing was changed." in term.text()
    assert md.read_bytes() == before


def test_stop_means_set_refused_without_a_terminal_or_in_an_agent_session(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    rc, term = stop_means_set(rig, ["yes"], kind="none", reason=REASON, by="Craig", tty=False)
    assert rc == 2 and "robot-gate stop-means set is a step for a person at the robot and needs a terminal" \
        in term.text()
    for marker in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"):
        rc, term = stop_means_set(rig, ["yes"], kind="none", reason=REASON, by="Craig", env={marker: "1"})
        if "AI agent session" not in term.text():
            continue  # a marker this release does not list
        assert rc == 2
    rc, term = stop_means_set(rig, ["yes"], kind="none", reason=REASON, by="Craig", env={"CLAUDECODE": "1"})
    assert rc == 2 and "this looks like an AI agent session (CLAUDECODE is set)" in term.text()
    assert md.read_bytes() == before and sent == []


@pytest.mark.parametrize("what", ["armed", "full_auto"])
def test_stop_means_set_refused_while_armed_or_in_full_auto(rig, sent, what: str) -> None:
    md = rig.root / "ROBOT.md"
    before = md.read_bytes()
    if what == "armed":
        rig.runtime.mode = "armed"
    else:
        rig.runtime.full_auto.session = object()
    try:
        rc, term = stop_means_set(rig, ["yes"], kind="none", reason=REASON, by="Craig")
    finally:
        rig.runtime.mode = "sim"
        rig.runtime.full_auto.session = None
    assert rc == 1 and f"[!!] {golive.ARMED_SENTENCE}" in term.text()
    assert "Next: robot-gate stop-means set (once the robot is disarmed)" in term.text()
    assert md.read_bytes() == before


def test_stop_means_set_refuses_a_manifest_that_no_longer_verifies(rig, sent) -> None:
    md = rig.root / "ROBOT.md"
    md.write_text(md.read_text().replace("organization:", "organization: Changed  #", 1))
    before = md.read_bytes()
    rc, term = stop_means_set(rig, ["yes"], kind="none", reason=REASON, by="Craig")
    assert rc == 1 and "so stop-means set did not re-sign it" in term.text()
    assert md.read_bytes() == before


def test_stop_means_set_from_the_cli_without_a_terminal(rig, monkeypatch: pytest.MonkeyPatch,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    import io
    import sys

    from robot_gate import cli

    monkeypatch.setattr(sys, "stdin", io.StringIO())
    before = (rig.root / "ROBOT.md").read_bytes()
    rc = cli.main(["stop-means", "set", "--gate-port", str(rig.gate_port), "--kind", "none", "--reason", REASON,
                   "--by", "Craig"])
    assert rc == 2 and "needs a terminal" in capsys.readouterr().out
    assert (rig.root / "ROBOT.md").read_bytes() == before


def test_go_live_for_a_none_cell(rig, sent) -> None:
    """The go-live list for a robot with no stop device: no wiring step, the statement step asks
    to confirm the recorded decision."""
    rc, _term = stop_means_set(rig, ["yes"], kind="none", reason=REASON, by="Craig")
    assert rc == 0
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    rc, term = golive_check(rig)
    out = term.text()
    assert "wire the red E-stop" not in out and "test the red E-stop" not in out
    assert "No stop device. Owner's decision: " + REASON in out
    assert f"confirm the recorded decision: no stop device (reason: {REASON})" in out


def golive_check(rig: Any) -> tuple[int, ScriptTerm]:
    from test_golive import go

    return go(rig, check=True)


def test_cli_help_lists_stop_means(capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    with pytest.raises(SystemExit):
        cli.main(["stop-means", "set", "--help"])
    out = capsys.readouterr().out
    assert "--kind" in out and "--reason" in out and "--by" in out
