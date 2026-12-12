"""A demote disarms (RS2-02, RS2-V01).

Any demote sets the mode to sim. ``/v1/ready`` counts the ``arm`` step done only when the
motors are armed and the tier is L1 or higher. A promotion without arm never leaves or makes
the cell armed. The first two tests are the reviewers' cases.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Cockpit  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone, ready, steps_done  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _evidence(cell: SimpleNamespace) -> None:
    r = console(cell).post("/v1/plan/dry-run", json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE",
                                                       "expect_no_card": True, "draw_card": False})
    assert r.status_code == 200, r.text


def _armed_at_l1(cell: SimpleNamespace) -> tuple[str, Cockpit]:
    """Pair, snapshot, live check, statement, evidence, then promote to L1 with arm."""
    tok = pair_phone(cell, cell.phone)["bearer"]
    ck = Cockpit(cell.client, cell.phone)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    ck.attest()
    _evidence(cell)
    assert ready(cell, tok)["next"] == "arm"
    p = ck.promote(arm=True)
    assert p.status_code == 200 and p.json()["armed"] is True, p.json()
    assert cell.runtime.mode == "armed"
    doc = ready(cell, tok)
    assert doc["tier"] == "L1_ATOMIC_ASSIST" and doc["next"] == "ready"
    return tok, ck


def _no_live_move(cell: SimpleNamespace, ck: Cockpit) -> None:
    """A live move is refused and no servo is written."""
    before = len(cell.writes)
    mv = ck.live_move({"pose": "home", "speed_pct": 10})
    body = mv.json()
    assert mv.status_code >= 400 or body.get("decision") == "DENY", body
    assert len(cell.writes) == before


def _demote_to_l0(cell: SimpleNamespace, tok: str) -> None:
    d = cell.client.post("/v1/trust/demote", json={"target_level": 0, "reason": "operator_request"},
                         headers=bearer(tok))
    assert d.status_code == 200, d.text


def test_a_demote_disarms_and_ready_never_says_ready_at_l0(cell: SimpleNamespace) -> None:
    """Reviewer case b8: after a demote to L0 the motors stayed armed and /v1/ready said ready."""
    tok, ck = _armed_at_l1(cell)
    _demote_to_l0(cell, tok)
    assert cell.runtime.mode == "sim"
    doc = ready(cell, tok)
    assert doc["mode"] == "sim" and doc["tier"] == "L0_OBSERVE"
    assert steps_done(doc)["arm"] is False
    assert doc["next"] != "ready"
    # Leaving armed voided the E-stop statement: the person states it again before the next arm.
    assert doc["estop"]["statement"]["current"] is False
    _no_live_move(cell, ck)


def test_a_promotion_without_arm_after_a_demote_leaves_the_cell_disarmed(cell: SimpleNamespace) -> None:
    """Reviewer case V-01: demote, then an approved promotion with arm false."""
    tok, ck = _armed_at_l1(cell)
    _demote_to_l0(cell, tok)
    ck.attest()
    _evidence(cell)
    req = cell.client.post("/v1/trust/request-promotion",
                           json={"arm": False, "to_level": 1, "auth_qr_session_id": "q"})
    assert req.status_code == 200, req.text
    p = cell.client.post("/v1/trust/promote", json={"authorization": cell.phone.sign(req.json())})
    assert p.status_code == 200, p.text
    assert p.json()["to"] == "L1_ATOMIC_ASSIST" and p.json()["armed"] is False
    assert cell.runtime.mode == "sim"
    doc = ready(cell, tok)
    assert doc["tier"] == "L1_ATOMIC_ASSIST" and steps_done(doc)["arm"] is False
    assert doc["next"] == "arm"
    _no_live_move(cell, ck)


def test_a_promotion_without_arm_never_leaves_the_cell_armed(cell: SimpleNamespace) -> None:
    """Armed at L0 by any path (here set directly): an approved promotion without arm disarms."""
    tok = pair_phone(cell, cell.phone)["bearer"]
    ck = Cockpit(cell.client, cell.phone)
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    ck.attest()
    _evidence(cell)
    cell.runtime._mode = "armed"
    p = ck.promote(arm=False)
    assert p.status_code == 200 and p.json()["armed"] is False, p.json()
    assert cell.runtime.mode == "sim"
    assert steps_done(ready(cell, tok))["arm"] is False


def test_ready_counts_arm_only_at_l1_or_higher(cell: SimpleNamespace) -> None:
    cell.runtime._mode = "armed"
    doc = ready(cell)
    assert doc["tier"] == "L0_OBSERVE" and doc["mode"] == "armed"
    assert steps_done(doc)["arm"] is False


@pytest.mark.parametrize("how", ["route", "external_file", "auto_demote"])
def test_every_demote_disarms(cell: SimpleNamespace, how: str) -> None:
    rt = cell.runtime
    rid = rt._active_robot_id()
    rt.trust_ladder.get(rid).level = TrustLevel.L3_AUTONOMOUS_FROZEN
    rt._mode = "armed"
    if how == "route":
        r = console(cell).post("/v1/trust/demote", json={"target_level": 2, "reason": "operator_request"})
        assert r.status_code == 200, r.text
    elif how == "external_file":
        path = cell.root / ".robot-gate" / "trust_ladder.json"
        rt.trust_ladder._save()
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["robots"][rid]["level"] = 1
        doc.pop("level", None)
        path.write_text(json.dumps(doc), encoding="utf-8")
        assert rt.trust_ladder.get(rid).level == TrustLevel.L1_ATOMIC_ASSIST
    else:
        assert rt._autodemote_if_l3(rid, reason="voltage_sag") is not None
    assert rt.mode == "sim"
