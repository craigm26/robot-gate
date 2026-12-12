"""The gate's real GET /v1/ready replies and section 4 refusals, for the phone build
(SPEC-PAIRING v2 sections 4 and 9).

One in-process gate (``create_app`` on a temporary cell with throwaway keys and a mock servo
bus) is walked through every ``next`` value, the way robot-gate go-live and the phone do it.
The test always runs and checks each reply. With ``ROBOT_GATE_READY_FIXTURES_DIR`` set it
also writes one JSON file per reply into that folder::

    ROBOT_GATE_READY_FIXTURES_DIR=<folder> pytest tests/test_ready_fixtures.py

Files: ``ready-<next>.json`` for each ``next`` value, ``ready-provisional.json`` (a phone whose
match code is not typed yet), ``ready-no-bearer.json``, ``refusal-<CODE>.json`` for
``SOFTWARE_HOLD_LATCHED``, ``LIVE_CHECK_INVALID``, ``EVIDENCE_INCOMPLETE`` and
``CHECK_NOT_NOW``, and ``check-ok.json`` (a live check a paired phone asked for). Device ids,
keys, hashes and times come from a temporary gate and mean nothing outside it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Cockpit, Phone  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _clear  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone, set_estop_location  # noqa: E402

SOURCE = (
    "robot-gate 0.9.0 (feat/phone-link), tests/test_ready_fixtures.py: real replies of an in-process "
    "gate (create_app on a temporary cell, throwaway keys, mock servo bus that reads every joint at "
    "its rest pose)."
)


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    c = make_cell(tmp_path, monkeypatch)
    # The fixtures never show this machine's serial devices: the by-id list is read from an
    # empty folder made for the test.
    from robot_gate.serial_port import choose_servo_port

    by_id = tmp_path / "serial-by-id"
    by_id.mkdir()
    c.runtime.servo_port_choice = choose_servo_port(None, by_id_dir=by_id, dev_dir=by_id)
    return c


def test_ready_reply_fixtures(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    out: dict[str, dict[str, Any]] = {}

    def record(name: str, method: str, path: str, body: Any, resp: Any, *, auth: str, status: int, code: str | None = None) -> dict[str, Any]:
        doc = resp.json()
        assert resp.status_code == status, (name, resp.status_code, doc)
        if code is not None:
            assert doc.get("code") == code, (name, doc)
        out[name] = {
            "_source": SOURCE,
            "request": {"method": method, "path": path, "body": body, "auth": auth},
            "status": resp.status_code,
            "body": doc,
        }
        return doc

    def get_ready(name: str, token: str | None, *, expect_next: str, auth: str) -> dict[str, Any]:
        r = cell.client.get("/v1/ready", headers=bearer(token) if token else {})
        doc = record(name, "GET", "/v1/ready", None, r, auth=auth, status=200)
        assert doc["next"] == expect_next, (name, doc["next"])
        return doc

    # 1. Nothing paired yet; a caller without a bearer.
    get_ready("ready-pair", None, expect_next="pair", auth="none")

    # 2. A new phone paired, its match code not typed yet (the state the phone polls in).
    new = pair_phone(cell, Phone("approver-new-phone"), confirm=False)
    doc = get_ready("ready-enroll", new["bearer"], expect_next="enroll", auth="provisional device bearer")
    assert doc["phone"]["provisional"] is True and doc["phone"]["approver"] is False
    console(cell).post("/v1/pair/revoke", json={"device_id": new["device_id"]}, headers=_clear(cell.app))

    # 3. The approver's own phone pairs again: already pinned, match code still required.
    mine = pair_phone(cell, cell.phone, confirm=False)
    doc = get_ready("ready-provisional", mine["bearer"], expect_next="enroll", auth="provisional device bearer")
    assert doc["phone"]["provisional"] is True
    from test_pairing_v2 import _enroll

    assert _enroll(cell.app, mine["pairing_id"], code=mine["match_code"]).status_code == 200
    tok = mine["bearer"]
    dev = "device bearer"

    # 4. The E-stop still has robot-md's TODO location.
    set_estop_location(cell, "TODO: where it is mounted, within reach of the operator")
    get_ready("ready-estop_declare", tok, expect_next="estop_declare", auth=dev)
    set_estop_location(cell, "bench edge")

    # 5. The synthetic baseline init writes.
    get_ready("ready-baseline", tok, expect_next="baseline", auth=dev)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200

    # 6. Baseline recorded, no live check: arming is refused before a card is drawn.
    get_ready("ready-live_check", tok, expect_next="live_check", auth=dev)
    body = {"arm": True, "to_level": 0, "auth_qr_session_id": "qr-test-1"}
    record(
        "refusal-LIVE_CHECK_INVALID", "POST", "/v1/trust/request-promotion", body,
        cell.client.post("/v1/trust/request-promotion", json=body, headers=bearer(tok)),
        auth=dev, status=412, code="LIVE_CHECK_INVALID",
    )

    # 7. The phone asks for the live check (the link sends exactly {"live": true}).
    chk = record(
        "check-ok", "POST", "/v1/check", {"live": True},
        cell.client.post("/v1/check", json={"live": True}, headers=bearer(tok)), auth=dev, status=200,
    )
    assert chk["passed"] is True
    get_ready("ready-estop_statement", tok, expect_next="estop_statement", auth=dev)
    doc = get_ready("ready-no-bearer", None, expect_next="estop_statement", auth="none")
    assert doc["phone"] is None

    # 8. The E-stop statement signed; the L0 check run missing.
    Cockpit(cell.client, cell.phone).attest()
    get_ready("ready-evidence", tok, expect_next="evidence", auth=dev)
    body = {"arm": True, "auth_qr_session_id": "qr-test-1"}
    record(
        "refusal-EVIDENCE_INCOMPLETE", "POST", "/v1/trust/request-promotion", body,
        cell.client.post("/v1/trust/request-promotion", json=body, headers=bearer(tok)),
        auth=dev, status=412, code="EVIDENCE_INCOMPLETE",
    )
    ev = console(cell).post(
        "/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False}
    )
    assert ev.status_code == 200 and ev.json()["approved"] is True

    # 9. Everything but the motors.
    get_ready("ready-arm", tok, expect_next="arm", auth=dev)
    prom = Cockpit(cell.client, cell.phone).promote(arm=True)
    assert prom.status_code == 200 and prom.json()["armed"] is True, prom.json()

    # 10. Armed: ready; the phone's live check is refused while armed.
    get_ready("ready-ready", tok, expect_next="ready", auth=dev)
    record(
        "refusal-CHECK_NOT_NOW", "POST", "/v1/check", {"live": True},
        cell.client.post("/v1/check", json={"live": True}, headers=bearer(tok)),
        auth=dev, status=409, code="CHECK_NOT_NOW",
    )

    # 11. A configured watchdog that does not answer.
    rt.watchdog_url = "http://127.0.0.1:9"
    rt._ready_cache.clear()
    doc = get_ready("ready-watchdog", tok, expect_next="watchdog", auth=dev)
    assert doc["blocked_by"] == "watchdog"
    rt.watchdog_url = None
    rt._ready_cache.clear()

    # 12. A HOLD latched.
    assert cell.client.post("/v1/hold", json={"reason": "fixture"}).status_code == 200
    doc = get_ready("ready-hold_latched", tok, expect_next="hold_latched", auth=dev)
    assert doc["blocked_by"] == "hold_latched"
    body = {"arm": True, "to_level": 1, "auth_qr_session_id": "qr-test-1"}
    record(
        "refusal-SOFTWARE_HOLD_LATCHED", "POST", "/v1/trust/request-promotion", body,
        cell.client.post("/v1/trust/request-promotion", json=body, headers=bearer(tok)),
        auth=dev, status=412, code="SOFTWARE_HOLD_LATCHED",
    )

    nexts = {d["body"]["next"] for k, d in out.items() if k.startswith("ready-")}
    assert nexts == {
        "pair", "enroll", "estop_declare", "baseline", "live_check", "estop_statement",
        "evidence", "arm", "ready", "hold_latched", "watchdog",
    }
    # No reply carries a bearer, a clear token or a path of this machine.
    blob = json.dumps(out)
    assert "rgd_" not in blob and str(cell.root) not in blob

    folder = os.environ.get("ROBOT_GATE_READY_FIXTURES_DIR")
    if folder:
        dest = Path(folder)
        dest.mkdir(parents=True, exist_ok=True)
        for name, doc in out.items():
            (dest / f"{name}.json").write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
