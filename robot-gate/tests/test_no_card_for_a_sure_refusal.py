"""No card for what the gate can already refuse (RS2-07, RS2-08, RS2-14).

- An arm request is refused at request time with ``WATCHDOG_BLOCKED`` when a configured
  watchdog blocks arming, before any card is drawn, so no Face ID is spent on it.
- A promotion or arm request, and an E-stop statement request, are refused with
  ``APPROVALS_UNAVAILABLE`` when the gate cannot read its approvers or its spent approvals.
- At L3 and disarmed, ``/v1/ready`` does not point at ``arm`` (the phone is not offered arming
  at L3): ``blocked_by`` is ``l3_not_offered``.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Cockpit  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_ready import EVIDENCE_PLAN, console, pair_phone, ready  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _to_ready(cell: SimpleNamespace) -> tuple[str, Cockpit]:
    tok = pair_phone(cell, cell.phone)["bearer"]
    ck = Cockpit(cell.client, cell.phone)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    ck.attest()
    r = console(cell).post(
        "/v1/plan/dry-run",
        json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False},
    )
    assert r.status_code == 200, r.text
    return tok, ck


def _no_card(cell: SimpleNamespace) -> bool:
    status = cell.client.get("/v1/pending").json()
    return not status.get("pending")


def _watchdog_down(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    rt = cell.runtime
    rt.watchdog_url = "http://127.0.0.1:1"  # configured; the probe below never connects
    monkeypatch.setattr(rt, "_watchdog_blocks_motion", lambda: (True, "WATCHDOG_UNREACHABLE (http://127.0.0.1:1): x", {}))
    rt._ready_cache.clear()


def test_an_arm_request_is_refused_while_the_watchdog_blocks(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    tok, _ck = _to_ready(cell)
    _watchdog_down(cell, monkeypatch)
    doc = ready(cell, tok)
    assert doc["next"] == "watchdog" and doc["blocked_by"] == "watchdog"
    for body in ({"arm": True, "to_level": 1}, {"arm": True, "to_level": 0}):
        r = cell.client.post("/v1/trust/request-promotion", json={**body, "auth_qr_session_id": "q"})
        assert r.status_code == 412, r.text
        assert r.json()["code"] == "WATCHDOG_BLOCKED"
        assert "127.0.0.1" not in r.text and "http" not in r.json()["reason"]
        assert _no_card(cell)
    # A promotion without arming does not need the watchdog: it is not refused for it.
    r = cell.client.post("/v1/trust/request-promotion", json={"arm": False, "to_level": 1, "auth_qr_session_id": "q"})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize("arm,to_level", [(True, 1), (True, 0), (False, 1)])
def test_a_request_is_refused_when_spent_approvals_cannot_be_read(cell: SimpleNamespace, arm: bool, to_level: int) -> None:
    """Reviewer case RS2-08: the spent-approval journal could not be rebuilt."""
    _to_ready(cell)
    rt = cell.runtime
    rt.hitl.spent = None
    rt.hitl.spent_error = "spent approvals could not be rebuilt (simulated)"
    r = cell.client.post("/v1/trust/request-promotion", json={"arm": arm, "to_level": to_level, "auth_qr_session_id": "q"})
    assert r.status_code == 412, r.text
    assert r.json()["code"] == "APPROVALS_UNAVAILABLE"
    assert "simulated" not in r.text and str(cell.root) not in r.text
    assert _no_card(cell)


def test_a_statement_request_is_refused_when_approvals_cannot_be_read(cell: SimpleNamespace) -> None:
    pair_phone(cell, cell.phone)
    cell.runtime.hitl.spent = None
    r = cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "q"})
    assert r.status_code == 412, r.text
    assert r.json()["code"] == "APPROVALS_UNAVAILABLE"
    assert _no_card(cell)


def test_a_request_is_refused_when_approvers_cannot_be_read(cell: SimpleNamespace) -> None:
    _to_ready(cell)
    md = cell.root / cell.cfg.manifest_path
    text = md.read_text(encoding="utf-8")
    md.write_text(text.replace("max_contact_force_n:", "max_contact_force_n:  ", 1), encoding="utf-8")
    cell.runtime._ready_cache.clear()
    r = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 1, "auth_qr_session_id": "q"})
    assert r.status_code == 412, r.text
    assert r.json()["code"] == "APPROVALS_UNAVAILABLE"
    assert _no_card(cell)


def test_at_l3_and_disarmed_ready_does_not_point_at_arm(cell: SimpleNamespace) -> None:
    """Reviewer case RS2-14: at L3 the arm request is refused, so ``next`` was stuck on it."""
    tok, _ck = _to_ready(cell)
    rec = cell.runtime.trust_ladder.get(cell.runtime.hitl.cell_id())
    rec.level = TrustLevel.L3_AUTONOMOUS_FROZEN
    doc = ready(cell, tok)
    assert doc["mode"] == "sim"
    assert doc["next"] != "arm"
    assert doc["blocked_by"] == "l3_not_offered" and doc["next"] == "l3_not_offered"
    r = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 3, "auth_qr_session_id": "q"})
    assert r.status_code == 412 and r.json()["code"] == "HITL_L3_NOT_OFFERED"


def test_below_l3_ready_still_points_at_arm(cell: SimpleNamespace) -> None:
    tok, _ck = _to_ready(cell)
    doc = ready(cell, tok)
    assert doc["next"] == "arm" and doc["blocked_by"] is None
