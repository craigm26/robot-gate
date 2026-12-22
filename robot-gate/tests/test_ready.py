"""GET /v1/ready, request-time refusals, the device live check and the baseline capture
(SPEC-PAIRING v2 section 4; review-spec-pairing-gate B3, B4; security review S2, S6, S18, S26).

Every gate here is in-process (``create_app`` on a temporary cell with throwaway keys and a
mock servo bus). Nothing here opens a serial device or reaches a real gate.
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

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Cockpit, Phone, gate_clean_dry_run  # noqa: E402
from robot_gate import gate as gate_mod  # noqa: E402
from robot_gate import pairing  # noqa: E402
from robot_gate import server as server_mod  # noqa: E402
from robot_gate.gate import CheckBusy, GateReceipt, atomic_write_text, check_single_flight, run_gate_check  # noqa: E402
from robot_gate.manifest import sign_manifest  # noqa: E402
from robot_gate.server import READY_STEPS, FeetechSTS3215Bus, baseline_state  # noqa: E402
from test_hitl_authorize import _healthy_servos, make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK, _begin, _clear, _enroll  # noqa: E402

STEP_IDS = [sid for sid, _ in READY_STEPS]
EVIDENCE_PLAN = {
    "goal": "Readiness check (nothing moves)",
    "steps": [{"name": "readiness_check", "target_xyz_m": [0.10, 0.0, 0.12], "velocity_mps": 0.05, "force_n": 0.0}],
    "proposer_id": "robot-gate:go-live",
    "model_id": "none",
    "confidence": 1.0,
}


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


# --- helpers shared with test_ready_fixtures.py ------------------------------------------------


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def console(cell: SimpleNamespace) -> TestClient:
    """A caller on this machine without a bearer: what robot-gate go-live is."""
    return TestClient(cell.app, client=LOOPBACK)


def pair_phone(cell: SimpleNamespace, phone: Phone, *, confirm: bool = True, send_client: bool = True) -> dict[str, Any]:
    """Pair ``phone`` through a pairing link (HearAura 1.8.1), and with ``confirm`` type its
    match code at the robot. Returns the phone's side (bearer, device_id, pairing_id)."""
    begun = _begin(cell, require=send_client)
    got = phone.pair_with_link(cell.client, begun["link"], send_client=send_client)
    assert got["status"] == 200, got
    if confirm and send_client:
        r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
        assert r.status_code == 200 and r.json()["enrolled"] is True, r.json()
    return got


def ready(cell: SimpleNamespace, token: str | None = None) -> dict[str, Any]:
    r = cell.client.get("/v1/ready", headers=bearer(token) if token else {})
    assert r.status_code == 200, r.text
    return r.json()


def steps_done(doc: dict[str, Any]) -> dict[str, bool]:
    return {s["id"]: s["done"] for s in doc["steps"]}


def set_estop_location(cell: SimpleNamespace, location: str) -> None:
    md = cell.root / cell.cfg.manifest_path

    def edit(safety: dict[str, Any]) -> None:
        for dev in safety["estop"]["devices"]:
            dev["location"] = location

    md.write_text(pairing.edit_manifest_safety_text(md.read_text(encoding="utf-8"), edit), encoding="utf-8")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)


def drifted_servos(**_kw: Any) -> dict[str, Any]:
    res = _healthy_servos()
    res["servos"] = [dict(s) for s in res["servos"]]
    res["servos"][0]["position_rad"] = 1.0
    return res


class BlockingProvider:
    """A live telemetry source that waits until released (a check that takes a while)."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()

    def read_snapshot(self, embodiment: Any) -> Any:
        from robot_gate.telemetry import HardwareSnapshot

        self.started.set()
        assert self.release.wait(20), "the test never released the check"
        prof = HardwareSnapshot.load(Path(self.root) / "hardware_profile.json")
        return HardwareSnapshot(
            embodiment=prof.embodiment, source="test-blocking", captured_at=prof.captured_at,
            actuators=prof.actuators, tcp_mm=prof.tcp_mm,
        )


def run_in_thread(fn: Any) -> tuple[threading.Thread, dict[str, Any]]:
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["result"] = fn()
        except BaseException as exc:  # noqa: BLE001 - reported by the test
            box["error"] = exc

    t = threading.Thread(target=target, daemon=True)
    t.start()
    return t, box


# --- 1. the reply ------------------------------------------------------------------------------


def test_ready_shape_and_members_without_a_bearer(cell: SimpleNamespace) -> None:
    doc = ready(cell)
    assert doc["schema"] == "robot-gate.ready/0.1"
    assert isinstance(doc["ts_ms"], int)
    assert doc["robot"]["cell_id"] == "so_arm101" and doc["robot"]["ruri"].startswith("rcan://")
    assert doc["gate"] == {"version": server_mod.__version__, "approvals_available": True, "approvals_problem": None}
    assert doc["mode"] == "sim" and doc["tier"] == "L0_OBSERVE"
    assert doc["hold_latched"] is False and doc["full_auto"] is False
    assert doc["phone"] is None
    # Two throwaway approvers are pinned in this cell: public facts only.
    assert doc["approvers"]["count"] == 2 and doc["approvers"]["problem"] is None
    for a in doc["approvers"]["list"]:
        assert set(a) == {"principal_id", "device_label", "fingerprint_short"}
        assert len(a["fingerprint_short"]) == 9 and a["fingerprint_short"][4] == " "
    assert doc["estop"] == {"declared": True, "device_ids": ["estop-1"], "statement": {"current": False, "expires_at_ms": None}}
    # make_cell writes the synthetic baseline robot-gate init writes.
    assert doc["baseline"] == {"recorded": False, "source": "synthetic"}
    lc = doc["live_check"]
    assert lc["valid"] is False and lc["status"] == "missing" and lc["valid_until_ms"] is None
    assert lc["serial_port"] == cell.runtime.servo_port_choice.port
    assert lc["serial_port_source"] == "env" and isinstance(lc["serial_candidates"], int)
    assert doc["evidence"] == {"needed": 1, "have": 0, "ok": False}
    assert doc["card"] == {"waiting": False, "kind": None, "proposer_id": None}
    assert [s["id"] for s in doc["steps"]] == STEP_IDS
    assert [s["where"] for s in doc["steps"]] == ["robot", "robot", "robot", "robot", "either", "phone", "robot", "phone"]
    # No device is paired: for a caller without a bearer that is the first step.
    assert doc["next"] == "pair" and doc["blocked_by"] is None
    assert steps_done(doc)["enroll"] is True  # an approver is pinned
    assert "no-store" in cell.client.get("/v1/ready").headers.get("cache-control", "")


def test_status_words_are_fixed_and_carry_no_paths(cell: SimpleNamespace) -> None:
    words = {"ok", "missing", "expired", "failed", "workspace_changed", "not_measured"}
    seen = [ready(cell)["live_check"]["status"]]
    cell.client.post("/v1/check", json={"live": False})  # a simulated check: NOT_MEASURED
    seen.append(ready(cell)["live_check"]["status"])
    (cell.root / cell.cfg.receipt_path).write_text("{not json", encoding="utf-8")
    seen.append(ready(cell)["live_check"]["status"])
    assert seen == ["missing", "not_measured", "failed"] and set(seen) <= words
    doc = ready(cell)
    assert str(cell.root) not in json.dumps(doc["live_check"]) and str(cell.root) not in json.dumps(doc["gate"])


def test_phone_member_from_a_verified_bearer_only(cell: SimpleNamespace) -> None:
    # Provisional: paired, match code not typed yet.
    got = pair_phone(cell, Phone("approver-new-1"), confirm=False)
    doc = ready(cell, got["bearer"])
    assert doc["phone"] == {"device_id": got["device_id"], "provisional": True, "approver": False}
    assert doc["next"] == "enroll" and steps_done(doc)["pair"] is True and steps_done(doc)["enroll"] is False
    # Unknown bearer: 401, never the no-bearer reply (RS1-06).
    unknown = cell.client.get("/v1/ready", headers=bearer("rgd_" + "x" * 43))
    assert unknown.status_code == 401 and unknown.json()["code"] == "DEVICE_BEARER_INVALID"
    # Revoked: 401.
    console(cell).post("/v1/pair/revoke", json={"device_id": got["device_id"]}, headers=_clear(cell.app))
    revoked = cell.client.get("/v1/ready", headers=bearer(got["bearer"]))
    assert revoked.status_code == 401 and revoked.json()["code"] == "DEVICE_BEARER_INVALID"


def test_phone_approver_comes_from_the_confirmed_principal(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, cell.phone)  # the key is already pinned; the match code still typed
    doc = ready(cell, got["bearer"])
    assert doc["phone"] == {"device_id": got["device_id"], "provisional": False, "approver": True}
    assert steps_done(doc)["pair"] and steps_done(doc)["enroll"]
    # An older phone (no match code) whose key is not pinned: a full bearer, no approver.
    legacy = pair_phone(cell, Phone("approver-legacy-9"), send_client=False)
    doc = ready(cell, legacy["bearer"])
    assert doc["phone"]["provisional"] is False and doc["phone"]["approver"] is False
    assert doc["next"] == "enroll"


def test_an_expired_enrollment_is_revoked_before_ready_answers(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, Phone("approver-new-2"), confirm=False)
    clock = cell.runtime.pairing.clock
    cell.runtime.pairing.clock = lambda: clock() + 601
    # The poll that expires its own enrollment is refused (RS2-12).
    r = cell.client.get("/v1/ready", headers=bearer(got["bearer"]))
    assert r.status_code == 401 and r.json()["code"] == "DEVICE_BEARER_INVALID"
    dev = next(d for d in cell.runtime.device_bearers.devices() if d["device_id"] == got["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "enrollment_expired"


def test_every_step_state_and_transition_in_order(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    phone_side = pair_phone(cell, cell.phone)
    tok = phone_side["bearer"]
    cockpit = Cockpit(cell.client, cell.phone)

    # E-stop with a TODO location does not count, and its statement request is refused.
    set_estop_location(cell, "TODO: where it is mounted, within reach of the operator")
    doc = ready(cell, tok)
    assert doc["estop"]["declared"] is False and doc["estop"]["device_ids"] == []
    assert doc["next"] == "estop_declare"
    r = cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1"})
    assert r.status_code == 412 and r.json()["code"] == "HITL_ESTOP_ATTESTATION_REQUIRED"
    assert "robot-gate go-live" in r.json()["reason"]
    r = cell.client.post("/v1/hitl/estop-attest/request", json={"stop_device_id": "estop-1"})
    assert r.status_code == 412 and "robot-gate go-live" in r.json()["reason"]

    set_estop_location(cell, "bench edge")
    doc = ready(cell, tok)
    assert doc["estop"]["declared"] is True and doc["next"] == "baseline"

    snap = console(cell).post("/v1/snapshot", json={"live": True})
    assert snap.status_code == 200, snap.text
    assert snap.json()["baseline"] == {"recorded": True, "source": "live"}
    doc = ready(cell, tok)
    assert doc["baseline"] == {"recorded": True, "source": "live"} and doc["next"] == "live_check"

    chk = console(cell).post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True
    doc = ready(cell, tok)
    receipt = GateReceipt.load(cell.root / cell.cfg.receipt_path)
    assert doc["live_check"]["valid"] is True and doc["live_check"]["status"] == "ok"
    assert doc["live_check"]["valid_until_ms"] == int(round((receipt.epoch_s + cell.cfg.receipt_ttl_s) * 1000))
    assert doc["next"] == "estop_statement"

    # The statement request is a card; ready names it.
    req = cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "qr-test-1"})
    card = ready(cell, tok)["card"]
    # Added after 0.14.0: what kind of plan it is (null for a statement) and when the card ends.
    assert card.pop("plan_kind") is None and card.pop("expires_at_ms") > ready(cell, tok)["ts_ms"]
    assert card == {"waiting": True, "kind": "safety.estop_attest", "proposer_id": "gate:robot-gate"}
    att = cell.client.post("/v1/hitl/estop-attest", json={"authorization": cell.phone.sign(req.json())})
    assert att.status_code == 200
    doc = ready(cell, tok)
    assert doc["estop"]["statement"]["current"] is True and doc["estop"]["statement"]["expires_at_ms"] > doc["ts_ms"]
    assert doc["next"] == "evidence" and doc["card"]["waiting"] is False

    ev = console(cell).post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False})
    assert ev.status_code == 200 and ev.json()["approved"] is True and ev.json()["card_drawn"] is False, ev.text
    doc = ready(cell, tok)
    assert doc["evidence"] == {"needed": 1, "have": 1, "ok": True} and doc["card"]["waiting"] is False
    assert doc["next"] == "arm"

    prom = cockpit.promote(arm=True)
    assert prom.status_code == 200 and prom.json()["armed"] is True, prom.json()
    doc = ready(cell, tok)
    assert doc["mode"] == "armed" and doc["tier"] == "L1_ATOMIC_ASSIST"
    assert all(steps_done(doc).values()) and doc["next"] == "ready" and doc["blocked_by"] is None

    rt.watchdog_url = "http://127.0.0.1:9"  # configured and not answering: blocks arming
    rt._ready_cache.clear()
    doc = ready(cell, tok)
    assert doc["next"] == "watchdog" and doc["blocked_by"] == "watchdog"
    rt.watchdog_url = None

    assert cell.client.post("/v1/hold", json={"reason": "test"}).status_code == 200
    doc = ready(cell, tok)
    assert doc["hold_latched"] is True and doc["next"] == "hold_latched" and doc["blocked_by"] == "hold_latched"
    # A HOLD disarms and voids the statement, not the live check.
    assert doc["mode"] == "sim" and doc["estop"]["statement"]["current"] is False and doc["live_check"]["valid"] is True


def test_enrollment_voids_the_live_check_and_the_statement(cell: SimpleNamespace) -> None:
    console(cell).post("/v1/snapshot", json={"live": True})
    console(cell).post("/v1/check", json={"live": True})
    Cockpit(cell.client, cell.phone).attest()
    before = ready(cell)
    assert before["live_check"]["valid"] and before["estop"]["statement"]["current"]
    pair_phone(cell, Phone("approver-third-3"))  # a new key: ROBOT.md re-signed
    after = ready(cell)
    assert after["live_check"]["status"] == "workspace_changed"
    assert after["estop"]["statement"]["current"] is False
    assert after["approvers"]["count"] == 3


def test_no_approver_yet_is_count_zero_and_no_problem(cell: SimpleNamespace) -> None:
    md = cell.root / cell.cfg.manifest_path

    def drop(safety: dict[str, Any]) -> None:
        safety.pop("hitl_approvers", None)

    md.write_text(pairing.edit_manifest_safety_text(md.read_text(encoding="utf-8"), drop), encoding="utf-8")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    doc = ready(cell)
    assert doc["approvers"] == {"count": 0, "problem": None, "list": []}
    md.write_text("# edited after signing\n" + md.read_text(encoding="utf-8"), encoding="utf-8")
    assert ready(cell)["approvers"]["problem"] == "failed"


def test_baseline_state_reads_the_file_itself(tmp_path: Path) -> None:
    p = tmp_path / "hardware_profile.json"
    assert baseline_state(p) == {"recorded": False, "source": "missing"}
    p.write_text("{", encoding="utf-8")
    assert baseline_state(p) == {"recorded": False, "source": "unreadable"}
    p.write_text(json.dumps({"source": "offline_synthetic_baseline", "actuators": []}), encoding="utf-8")
    assert baseline_state(p) == {"recorded": False, "source": "synthetic"}
    p.write_text(json.dumps({"source": "bob_sts3215_readonly:/dev/x", "actuators": []}), encoding="utf-8")
    assert baseline_state(p) == {"recorded": True, "source": "live"}


def test_serial_port_members_report_the_start_time_choice(tmp_path: Path) -> None:
    from robot_gate.serial_port import choose_servo_port

    by_id = tmp_path / "by-id"
    by_id.mkdir()
    for i, name in enumerate(("usb-1a86_a-if00", "usb-1a86_b-if00")):
        (by_id / name).symlink_to(tmp_path / f"ttyACM{i}")
    two = choose_servo_port(None, environ={}, by_id_dir=by_id)
    assert two.source_word == "fallback" and two.candidates == 2
    one = choose_servo_port("/dev/ttyACM0", environ={}, by_id_dir=by_id)
    assert one.source_word == "gate.yaml" and one.candidates == 2
    (by_id / "usb-1a86_b-if00").unlink()
    only = choose_servo_port(None, environ={}, by_id_dir=by_id)
    assert only.source_word == "by-id" and only.candidates == 1 and only.port == str(by_id / "usb-1a86_a-if00")
    assert choose_servo_port(None, environ={"BOB_SERIAL_PORT": "/dev/x"}, by_id_dir=by_id).source_word == "env"


# --- cost rules ---------------------------------------------------------------------------------


def test_ready_takes_no_runtime_lock(cell: SimpleNamespace) -> None:
    holding = threading.Event()
    release = threading.Event()

    def hold_lock() -> None:
        with cell.runtime._lock:
            holding.set()
            release.wait(30)

    holder = threading.Thread(target=hold_lock, daemon=True)
    holder.start()
    assert holding.wait(5)
    try:
        t, box = run_in_thread(lambda: TestClient(cell.app).get("/v1/ready"))
        t.join(20)
        assert not t.is_alive(), "/v1/ready waited for the runtime lock"
        assert box["result"].status_code == 200
        # The request-time refusal is computed without the lock too.
        cell.runtime.latch_hold_flags("test hold")
        t, box = run_in_thread(
            lambda: TestClient(cell.app).post("/v1/trust/request-promotion", json={"arm": True, "to_level": 0})
        )
        t.join(20)
        assert not t.is_alive(), "request-promotion waited for the runtime lock"
        assert box["result"].status_code == 412 and box["result"].json()["code"] == "SOFTWARE_HOLD_LATCHED"
    finally:
        release.set()
        holder.join(5)


def test_ready_never_reads_servos_never_arms_never_checks_the_chain(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    console(cell).post("/v1/snapshot", json={"live": True})
    console(cell).post("/v1/check", json={"live": True})
    calls: list[str] = []

    def refuse(name: str) -> Any:
        def f(*_a: Any, **_k: Any) -> Any:
            calls.append(name)
            raise AssertionError(f"/v1/ready called {name}")

        return f

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", refuse("read_all_servos"))
    monkeypatch.setattr(cell.runtime, "_arm_preconditions", refuse("_arm_preconditions"))
    monkeypatch.setattr(cell.runtime, "_arm_preconditions_coded", refuse("_arm_preconditions_coded"))
    monkeypatch.setattr(server_mod, "check_audit_chain_cached", refuse("check_audit_chain_cached"))
    monkeypatch.setattr(server_mod, "verify_audit_chain", refuse("verify_audit_chain"))
    monkeypatch.setattr(cell.runtime, "_watchdog_status", refuse("_watchdog_status"))
    for _ in range(3):
        ready(cell)
    assert calls == []


def test_cache_reuses_results_and_never_serves_a_changed_file(cell: SimpleNamespace) -> None:
    console(cell).post("/v1/snapshot", json={"live": True})
    console(cell).post("/v1/check", json={"live": True})
    cache = cell.runtime._ready_cache
    assert ready(cell)["live_check"]["status"] == "ok"
    n_latch, n_appr = cache.computed["latch"], cache.computed["approvers"]
    for _ in range(3):
        ready(cell)
    assert cache.computed["latch"] == n_latch and cache.computed["approvers"] == n_appr
    # A watched file changes: the very next read sees it (no stale answer for 2 s).
    gy = cell.root / "gate.yaml"
    gy.write_text(gy.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
    assert ready(cell)["live_check"]["status"] == "workspace_changed"
    assert cache.computed["latch"] == n_latch + 1
    # ROBOT.md changes (unsigned edit): the approvers are read again.
    md = cell.root / cell.cfg.manifest_path
    md.write_text("# edited after signing\n" + md.read_text(encoding="utf-8"), encoding="utf-8")
    assert ready(cell)["approvers"]["problem"] == "failed"
    # A cached result is never older than 2 s.
    cache.max_age_s = 0.0
    before = cache.computed["latch"]
    ready(cell)
    assert cache.computed["latch"] == before + 1


def test_cache_never_serves_a_receipt_past_its_ttl(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    console(cell).post("/v1/check", json={"live": True})
    ok, _msg, word, until = cell.runtime.ready_latch()
    assert ok and word == "ok" and until is not None
    real = time.time
    monkeypatch.setattr(server_mod.time, "time", lambda: real() + cell.cfg.receipt_ttl_s + 5)
    ok, _msg, word, until = cell.runtime.ready_latch()
    assert not ok and word == "expired" and until is None


# --- 2. refusals at request time ------------------------------------------------------------


def test_request_time_refusals_and_no_card_is_drawn(cell: SimpleNamespace) -> None:
    c = cell.client
    Cockpit(c, cell.phone).attest()
    # No live check yet: arming is refused with the latch message.
    r = c.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 0})
    assert r.status_code == 412 and r.json()["code"] == "LIVE_CHECK_INVALID"
    # deny_body's shape: "CODE: <one fixed sentence for the latch word>" (no paths, RS2-13).
    assert r.json()["reason"] == "LIVE_CHECK_INVALID: there is no live check yet. Run the live check."
    r = c.post("/v1/trust/request-promotion", json={"arm": True})
    assert r.status_code == 412 and r.json()["code"] == "LIVE_CHECK_INVALID"
    assert c.get("/v1/pending").json()["pending"] is None
    # Live check good, evidence missing: only a promotion is refused for it.
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    r = c.post("/v1/trust/request-promotion", json={"arm": True})
    assert r.status_code == 412 and r.json()["code"] == "EVIDENCE_INCOMPLETE"
    assert r.json()["reason"] == "EVIDENCE_INCOMPLETE: so_arm101 has 0/1 clean verified runs at L0_OBSERVE."
    r = c.post("/v1/trust/request-promotion", json={"arm": False})
    assert r.status_code == 412 and r.json()["code"] == "EVIDENCE_INCOMPLETE"
    # Arm only, at the current tier: evidence is not asked.
    r = c.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 0})
    assert r.status_code == 200 and r.json()["decision"] == "PENDING"
    # A HOLD comes first.
    c.post("/v1/hold", json={"reason": "test"})
    for body in ({"arm": True}, {"arm": False}, {"arm": True, "to_level": 0}):
        r = c.post("/v1/trust/request-promotion", json=body)
        assert r.status_code == 412 and r.json()["code"] == "SOFTWARE_HOLD_LATCHED", body
    # A malformed request keeps its own refusal.
    cell.runtime.estop_latched = False
    r = c.post("/v1/trust/request-promotion", json={"arm": False, "to_level": 0})
    assert r.status_code == 412 and r.json()["code"] == "HITL_WRONG_ACTION"


def test_request_time_refusals_do_not_replace_approve_time_ones(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    c = cell.client
    cockpit = Cockpit(c, cell.phone)
    console(cell).post("/v1/check", json={"live": True})
    gate_clean_dry_run(c)
    view = cockpit.request(arm=True)
    assert view is not None
    # The card was drawn with everything good; then a HOLD lands before the approval.
    cell.runtime.latch_hold_flags("between request and approval")
    r = c.post("/v1/trust/promote", json={"authorization": cell.phone.sign(view)})
    assert r.status_code == 412 and r.json()["code"] == "SOFTWARE_HOLD_LATCHED"
    cell.runtime.estop_latched = False

    # A card drawn, then the live check voided (a watched file changed): the approval refuses.
    view = cockpit.request(arm=True)
    gy = cell.root / "gate.yaml"
    gy.write_text(gy.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
    r = c.post("/v1/trust/promote", json={"authorization": cell.phone.sign(view)})
    assert r.status_code == 412 and r.json()["code"] == "LIVE_CHECK_INVALID"
    assert "HARD_RECEIPT_LATCH_INVALID" in r.json()["error"]
    console(cell).post("/v1/check", json={"live": True})

    # The request-time check is skipped on purpose: the approval step still refuses missing
    # evidence on its own (the trust ladder decides), with the code.
    monkeypatch.setattr(cell.runtime, "promotion_request_refusal", lambda **_k: None)
    cell.runtime.trust_ladder.get("so_arm101").clean_runs_at_level = 0
    view = cockpit.request(arm=False)
    r = c.post("/v1/trust/promote", json={"authorization": cell.phone.sign(view)})
    assert r.status_code == 412 and r.json()["code"] == "EVIDENCE_INCOMPLETE"

    # /v1/arm: HOLD and live check carry their codes at approval too.
    view = cockpit.request(arm=True, to_level=0)
    cell.runtime.latch_hold_flags("before arm")
    r = c.post("/v1/arm", json={"authorization": cell.phone.sign(view)})
    assert r.status_code == 412 and r.json()["code"] == "SOFTWARE_HOLD_LATCHED"
    cell.runtime.estop_latched = False
    view = cockpit.request(arm=True, to_level=0)
    gy.write_text(gy.read_text(encoding="utf-8") + "# again\n", encoding="utf-8")
    r = c.post("/v1/arm", json={"authorization": cell.phone.sign(view)})
    assert r.status_code == 412 and r.json()["code"] == "LIVE_CHECK_INVALID" and r.json()["armed"] is False
    # A refused approval keeps its HITL_ code and 403.
    console(cell).post("/v1/check", json={"live": True})
    r = c.post("/v1/arm", json={"authorization": {"message_id": "x"}})
    assert r.status_code == 403 and r.json()["code"].startswith("HITL_"), r.json()


# --- 3. the live check asked by a device ------------------------------------------------------


def test_device_check_reads_only_live_and_runs_on_the_configured_port(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, cell.phone)
    seen: list[Any] = []
    orig = FeetechSTS3215Bus.read_all_servos

    def spy(self: Any, **kw: Any) -> Any:
        seen.append(kw.get("port"))
        return orig(self, **kw)

    cell.runtime.servo_bus.read_all_servos = spy.__get__(cell.runtime.servo_bus)  # type: ignore[method-assign]
    r = cell.client.post("/v1/check", json={"live": True, "port": "/dev/ttyUSB9"}, headers=bearer(got["bearer"]))
    assert r.status_code == 200 and r.json()["passed"] is True, r.text
    assert seen == [cell.runtime.servo_bus.default_port]
    r = cell.client.post("/v1/check", json={"live": False}, headers=bearer(got["bearer"]))
    assert r.status_code == 422 and r.json()["code"] == "BODY_INVALID"
    # A provisional device cannot ask.
    prov = pair_phone(cell, Phone("approver-new-4"), confirm=False)
    r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(prov["bearer"]))
    assert r.status_code == 403 and r.json()["code"] == "DEVICE_PROVISIONAL"


@pytest.mark.parametrize("state", ["armed", "full_auto", "runner", "move_in_flight"])
def test_device_check_not_now(cell: SimpleNamespace, state: str) -> None:
    got = pair_phone(cell, cell.phone)
    rt = cell.runtime
    receipt = cell.root / cell.cfg.receipt_path
    console(cell).post("/v1/check", json={"live": True})
    before = receipt.read_bytes()
    if state == "armed":
        rt._mode = "armed"
    elif state == "full_auto":
        rt.full_auto.session = SimpleNamespace(lease_id="lease-test")
    elif state == "runner":
        rt.autonomy_runner.running = True
    else:
        rt.hitl._enter_dispatch()
    try:
        r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(got["bearer"]))
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW", r.text
        assert receipt.read_bytes() == before  # nothing was run or written
        # A caller on this machine without a bearer (go-live) gets the same rule (RS2-11).
        r = console(cell).post("/v1/check", json={"live": True})
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW", r.text
        assert receipt.read_bytes() == before
    finally:
        rt._mode = "sim"
        rt.full_auto.session = None
        rt.autonomy_runner.running = False
        if state == "move_in_flight":
            rt.hitl._leave_dispatch()


def test_one_check_at_a_time_and_a_hold_does_not_wait_for_it(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, cell.phone)
    rt = cell.runtime
    blocker = BlockingProvider()
    blocker.root = str(cell.root)  # type: ignore[attr-defined]
    rt.live_telemetry_provider = lambda: blocker  # type: ignore[method-assign]
    t, box = run_in_thread(lambda: TestClient(cell.app, client=LOOPBACK).post("/v1/check", json={"live": True}))
    try:
        assert blocker.started.wait(20), "the first check never started"
        # A second caller of any kind gets 409 at once, not a queue.
        r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(got["bearer"]))
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW"
        r = console(cell).post("/v1/check", json={"live": True})
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW"
        assert ready(cell)["live_check"]["running"] is True
        # The baseline cannot be rewritten under a running check.
        r = console(cell).post("/v1/snapshot", json={"live": True})
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW"
        # A HOLD is not delayed by the running check.
        t0 = time.monotonic()
        h, hbox = run_in_thread(lambda: TestClient(cell.app).post("/v1/hold", json={"reason": "during check"}))
        h.join(10)
        assert not h.is_alive(), "the HOLD waited for the check"
        assert hbox["result"].status_code == 200 and rt.estop_latched is True
        assert time.monotonic() - t0 < 10 and t.is_alive()
    finally:
        blocker.release.set()
        t.join(20)
    assert box["result"].status_code == 200
    assert ready(cell)["live_check"]["running"] is False


def test_check_lock_covers_other_processes(cell: SimpleNamespace) -> None:
    # robot-gate check (the command line) holds the cell's check lock: the gate answers 409.
    with check_single_flight(cell.root, wait=False):
        r = console(cell).post("/v1/check", json={"live": True})
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW"
        with pytest.raises(CheckBusy):
            run_gate_check(cell.root, cell.cfg, sim_only=True, wait_for_other_check=False)
    assert console(cell).post("/v1/check", json={"live": True}).status_code == 200


def test_a_failed_receipt_stands(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    assert ready(cell)["live_check"]["valid"] is True
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: drifted_servos())
    r = console(cell).post("/v1/check", json={"live": True})
    assert r.status_code == 200 and r.json()["passed"] is False
    doc = ready(cell)
    assert doc["live_check"] == {**doc["live_check"], "valid": False, "status": "failed", "valid_until_ms": None}


def test_check_writes_receipt_and_envelope_atomically(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    written: list[str] = []
    real = gate_mod.atomic_write_text

    def spy(path: Path, text: str) -> None:
        written.append(Path(path).name)
        real(path, text)

    monkeypatch.setattr(gate_mod, "atomic_write_text", spy)
    run_gate_check(cell.root, cell.cfg, sim_only=True)  # the command line's check
    assert "gate_receipt.json" in written and "envelope.json" in written
    leftovers = [p.name for p in (cell.root / ".robot-gate").iterdir() if ".tmp-" in p.name]
    assert leftovers == []


def test_atomic_write_survives_a_reader_mid_write(tmp_path: Path) -> None:
    target = tmp_path / "gate_receipt.json"
    docs = [json.dumps({"n": i, "pad": "x" * 200_000}) for i in range(2)]
    atomic_write_text(target, docs[0])
    target.chmod(0o640)
    stop = threading.Event()
    bad: list[str] = []
    reads = [0]

    def reader() -> None:
        while not stop.is_set():
            try:
                json.loads(target.read_text(encoding="utf-8"))
                reads[0] += 1
            except ValueError as exc:
                bad.append(str(exc)[:80])

    t = threading.Thread(target=reader, daemon=True)
    t.start()
    for i in range(200):
        atomic_write_text(target, docs[i % 2])
    stop.set()
    t.join(10)
    assert bad == [] and reads[0] > 0
    assert (target.stat().st_mode & 0o777) == 0o640  # an existing file keeps its mode
    assert [p.name for p in tmp_path.iterdir()] == ["gate_receipt.json"]


# --- 4. the baseline capture -------------------------------------------------------------------


def test_snapshot_records_a_live_baseline_from_the_configured_port_only(cell: SimpleNamespace) -> None:
    seen: list[Any] = []
    orig = FeetechSTS3215Bus.read_all_servos

    def spy(self: Any, **kw: Any) -> Any:
        seen.append(kw.get("port"))
        return orig(self, **kw)

    cell.runtime.servo_bus.read_all_servos = spy.__get__(cell.runtime.servo_bus)  # type: ignore[method-assign]
    r = console(cell).post("/v1/snapshot", json={"live": True, "port": "/dev/ttyUSB9"})
    assert r.status_code == 400 and r.json()["code"] == "PORT_NOT_CONFIGURED" and seen == []
    r = console(cell).post("/v1/snapshot", json={"live": True})
    assert r.status_code == 200 and seen == [cell.runtime.servo_bus.default_port]
    body = r.json()
    assert body["baseline"] == {"recorded": True, "source": "live"} and len(body["servos"]) == 6
    prof = json.loads((cell.root / cell.cfg.hardware_profile_path).read_text(encoding="utf-8"))
    assert prof["source"] != "offline_synthetic_baseline" and len(prof["actuators"]) == 6
    assert ready(cell)["baseline"] == {"recorded": True, "source": "live"}
    # The offline form writes the synthetic baseline again: not recorded.
    r = console(cell).post("/v1/snapshot", json={})
    assert r.status_code == 200 and r.json()["baseline"] == {"recorded": False, "source": "synthetic"}


@pytest.mark.parametrize("state", ["armed", "full_auto"])
def test_snapshot_refused_while_armed_or_in_full_auto(cell: SimpleNamespace, state: str) -> None:
    rt = cell.runtime
    prof = cell.root / cell.cfg.hardware_profile_path
    before = prof.read_bytes()
    if state == "armed":
        rt._mode = "armed"
    else:
        rt.full_auto.session = SimpleNamespace(lease_id="lease-test")
    try:
        r = console(cell).post("/v1/snapshot", json={"live": True})
        assert r.status_code == 409 and r.json()["code"] == "CHECK_NOT_NOW"
        assert prof.read_bytes() == before
    finally:
        rt._mode = "sim"
        rt.full_auto.session = None


def test_a_device_cannot_record_a_baseline(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, cell.phone)
    r = cell.client.post("/v1/snapshot", json={"live": True}, headers=bearer(got["bearer"]))
    assert r.status_code == 403 and r.json()["code"] == "DEVICE_SCOPE_DENIED"


# --- 5. enrollments carry already_pinned -------------------------------------------------------


def test_enrollments_entries_carry_already_pinned(cell: SimpleNamespace) -> None:
    pair_phone(cell, cell.phone, confirm=False)
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert listed[0]["already_pinned"] is True and "match_nonce" not in listed[0]
    pair_phone(cell, Phone("approver-new-5"), confirm=False)  # a new begin replaces the first
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert [e["already_pinned"] for e in listed] == [False]


# --- the evidence dry run go-live sends --------------------------------------------------------


def test_evidence_dry_run_names_the_state_it_expects(cell: SimpleNamespace) -> None:
    c = console(cell)
    rt = cell.runtime
    # A card is waiting: nothing recorded, the card is kept.
    Cockpit(cell.client, cell.phone).attest()
    console(cell).post("/v1/check", json={"live": True})
    waiting = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 0}).json()
    r = c.post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True})
    assert r.status_code == 409 and r.json()["code"] == "DRY_RUN_STATE_CHANGED"
    assert rt.hitl.current_pending().message["thought_id"] == waiting["pending_auth"]["thought_id"]
    assert ready(cell)["evidence"]["have"] == 0
    rt.hitl._pending.clear()
    # Not at the tier it expected: nothing recorded.
    r = c.post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L1_ATOMIC_ASSIST"})
    assert r.status_code == 409 and r.json()["code"] == "DRY_RUN_STATE_CHANGED"
    assert ready(cell)["evidence"]["have"] == 0 and rt.hitl.current_pending() is None
    # A HOLD: nothing recorded.
    rt.latch_hold_flags("test")
    r = c.post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "draw_card": False})
    assert r.status_code == 409
    rt.estop_latched = False
    # Bad bodies.
    for extra in ({"expect_tier": "L7"}, {"expect_no_card": "yes"}, {"draw_card": False}, {"draw_card": False, "expect_tier": "L1_ATOMIC_ASSIST"}):
        assert c.post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, **extra}).status_code == 422, extra
    # The go-live form: evidence recorded, no card drawn.
    r = c.post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False})
    assert r.status_code == 200 and r.json()["approved"] is True and r.json()["pending_auth"] is None
    assert ready(cell)["evidence"]["ok"] is True and rt.hitl.current_pending() is None
    # The robot's terminal cannot reject a card: a REJECT needs an approver's signature. That
    # is why go-live sends draw_card false instead of rejecting afterwards.
    r = c.post("/v1/pending/reject", json={})
    assert r.status_code == 403
    # With a card: drawn when none waits.
    r = c.post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True})
    assert r.status_code == 200 and r.json()["card_drawn"] is True and r.json()["pending_auth"]
    assert ready(cell)["card"]["proposer_id"] == "robot-gate:go-live"
