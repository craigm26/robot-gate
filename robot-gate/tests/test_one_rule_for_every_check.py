"""One rule for every check, whoever asks (RS2-11, RS2-06).

- A check is refused (409 ``CHECK_NOT_NOW``, nothing written) while the motors are armed, full
  auto or the autonomy runner is on, or a move is in flight, for the console as for a phone.
- While the motors are armed the gate holds the cell's check lock, so a check from another
  process (the command line, the MCP tool) is refused at once instead of replacing the receipt.
- Arming, and a promotion with arm, are refused while a check runs (in this gate or another
  process), before any approval is spent.
- Only a device whose key is pinned as an approver may ask for a live check.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Cockpit, Phone  # noqa: E402
from robot_gate.gate import acquire_serve_lock, check_single_flight  # noqa: E402
from robot_gate.mcp_server import RobotGateMCPServer  # noqa: E402
from robot_gate.server import FeetechSTS3215Bus  # noqa: E402
from test_hitl_authorize import _healthy_servos, make_cell  # noqa: E402
from test_pairing_v2 import _begin, _clear  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone, ready  # noqa: E402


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


def _arm_card(cell: SimpleNamespace) -> dict[str, Any]:
    r = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 1, "auth_qr_session_id": "q"})
    assert r.status_code == 200, r.text
    return r.json()


def _promote_and_arm(cell: SimpleNamespace) -> None:
    card = _arm_card(cell)
    r = cell.client.post("/v1/trust/promote", json={"authorization": cell.phone.sign(card)})
    assert r.status_code == 200 and r.json().get("armed") is True, r.text
    assert cell.runtime.mode == "armed"


def _receipt(cell: SimpleNamespace) -> bytes:
    return (cell.root / cell.cfg.receipt_path).read_bytes()


def _arm_away_from_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    def away(self: Any, **_kw: Any) -> dict[str, Any]:
        res = _healthy_servos()
        res["servos"] = [dict(s, position_rad=0.5) for s in res["servos"]]
        return res

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", away)


@pytest.mark.parametrize("live", [True, False])
def test_a_console_check_while_armed_is_refused(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, live: bool) -> None:
    """Reviewer case RS2-11: a loopback check while armed replaced the receipt mid-task."""
    _to_ready(cell)
    _promote_and_arm(cell)
    before = _receipt(cell)
    _arm_away_from_rest(monkeypatch)
    r = console(cell).post("/v1/check", json={"live": live})
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "CHECK_NOT_NOW" and "armed" in r.json()["reason"]
    assert _receipt(cell) == before
    assert cell.runtime.mode == "armed"


def test_a_check_from_another_process_while_armed_is_refused_at_once(cell: SimpleNamespace) -> None:
    _to_ready(cell)
    _promote_and_arm(cell)
    before = _receipt(cell)
    serve = acquire_serve_lock(cell.root)  # this cell is served (by the in-process gate here)
    try:
        code = (
            "import sys; from pathlib import Path\n"
            "from robot_gate.gate import GateConfig, run_gate_check, CheckBusy\n"
            "root = Path(sys.argv[1])\n"
            "try:\n"
            "    run_gate_check(root, GateConfig.load(root / 'gate.yaml'), sim_only=True)\n"
            "except CheckBusy as exc:\n"
            "    print('busy', exc); sys.exit(7)\n"
            "print('ran'); sys.exit(0)\n"
        )
        p = subprocess.run([sys.executable, "-c", code, str(cell.root)], capture_output=True, text=True, timeout=60)
        assert p.returncode == 7, (p.stdout, p.stderr)
        assert "armed" in p.stdout
    finally:
        serve.release()
    assert _receipt(cell) == before


def test_the_mcp_check_while_armed_is_refused(cell: SimpleNamespace) -> None:
    _to_ready(cell)
    _promote_and_arm(cell)
    before = _receipt(cell)
    serve = acquire_serve_lock(cell.root)
    try:
        srv = RobotGateMCPServer(cell.root, cell.cfg)
        out = srv._call_tool("robot_run_gate_check", {"sim_only": True})
        assert out.get("code") == "CHECK_NOT_NOW", out
        assert out.get("ok") is False
    finally:
        serve.release()
    assert _receipt(cell) == before


def test_after_disarm_and_after_a_hold_checks_work_again(cell: SimpleNamespace) -> None:
    _to_ready(cell)
    _promote_and_arm(cell)
    assert console(cell).post("/v1/disarm", json={}).status_code in (200, 204)
    assert cell.runtime.mode == "sim"
    with check_single_flight(cell.root, wait=False):
        pass  # the gate no longer holds the lock
    assert console(cell).post("/v1/check", json={"live": True}).status_code == 200
    # Arm again, then a HOLD: the lock is let go too.
    Cockpit(cell.client, cell.phone).attest()
    card = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 1, "auth_qr_session_id": "q"})
    assert card.status_code == 200, card.text
    assert cell.client.post("/v1/arm", json={"authorization": cell.phone.sign(card.json())}).status_code == 200
    assert cell.runtime.mode == "armed"
    cell.client.post("/v1/hold", json={"reason": "test"})
    console(cell).post(
        "/v1/release", json={"tier": "commission", "operator": "t", "physical_estop_verified": True}, headers=_clear(cell.app)
    )
    with check_single_flight(cell.root, wait=False):
        pass


def test_arming_is_refused_while_a_check_runs(cell: SimpleNamespace) -> None:
    _to_ready(cell)
    card = _arm_card(cell)  # drawn before the check started
    tier_before = ready(cell)["tier"]
    with check_single_flight(cell.root, wait=False):  # a check of this cell is running
        # No new card while it runs.
        r = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 1, "auth_qr_session_id": "q"})
        assert r.status_code in (409, 412), r.text
        assert r.json()["code"] == "CHECK_NOT_NOW"
        # The card already drawn: promotion with arm is refused, nothing changes.
        r = cell.client.post("/v1/trust/promote", json={"authorization": cell.phone.sign(card)})
        assert r.status_code == 409, r.text
        assert r.json()["code"] == "CHECK_NOT_NOW"
        assert cell.runtime.mode == "sim" and ready(cell)["tier"] == tier_before
    # The same approval works once the check is over (it was not spent).
    r = cell.client.post("/v1/trust/promote", json={"authorization": cell.phone.sign(card)})
    assert r.status_code == 200 and r.json().get("armed") is True, r.text


def test_an_arm_at_the_current_tier_is_refused_while_a_check_runs(cell: SimpleNamespace) -> None:
    _to_ready(cell)
    _promote_and_arm(cell)
    assert console(cell).post("/v1/disarm", json={}).status_code in (200, 204)
    Cockpit(cell.client, cell.phone).attest()
    card = cell.client.post("/v1/trust/request-promotion", json={"arm": True, "to_level": 1, "auth_qr_session_id": "q"})
    assert card.status_code == 200, card.text
    with check_single_flight(cell.root, wait=False):
        r = cell.client.post("/v1/arm", json={"authorization": cell.phone.sign(card.json())})
        assert r.status_code == 409, r.text
        assert r.json()["code"] == "CHECK_NOT_NOW"
        assert cell.runtime.mode == "sim"


def test_only_a_pinned_approver_device_may_ask_for_a_check(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reviewer case RS2-06: a paired phone that is not an approver replaced a good receipt."""
    tok, _ck = _to_ready(cell)
    before = _receipt(cell)
    _arm_away_from_rest(monkeypatch)
    other = Phone("someone-else").pair_with_link(cell.client, _begin(cell, require=False)["link"], send_client=False)
    r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(other["bearer"]))
    assert r.status_code == 403, r.text
    assert r.json()["code"] == "DEVICE_SCOPE_DENIED"
    agent_rec, agent_tok = cell.runtime.device_bearers.issue(label="agent", kind="agent")
    r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(agent_tok))
    assert r.status_code in (403,), r.text
    assert _receipt(cell) == before
    assert ready(cell, tok)["live_check"]["valid"] is True
