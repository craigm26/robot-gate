"""Review fixes on the AUTHORIZE branch: no tier change without an AUTHORIZE, stops are never
refused, a HOLD mid-move stops the write, the full-auto heartbeat key belongs to the phone
that asked, and a lease runs only its frozen skill's own steps.

Everything runs in process with a mock servo writer and throwaway keys.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from robot_gate.full_auto import (  # noqa: E402
    heartbeat_key_fingerprint,
    lease_card_problems,
    lease_motion_problem,
    skill_motion_steps,
)
from robot_gate.server import FeetechSTS3215Bus  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_full_auto_lease import PhoneHeartbeat, _request, _status, _unlock, make_fa  # noqa: E402
from test_hitl_authorize import _go_live, _healthy_servos, make_cell  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


@pytest.fixture()
def fa(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_fa(tmp_path, monkeypatch)

# --- stops are never refused -------------------------------------------------

STOP_VARIANTS: list[dict[str, Any]] = [
    {"json": {"reason": "x"}, "headers": {"Origin": "https://hearaura.app"}},
    {"json": {"reason": "x"}, "headers": {"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}},
    {"json": {"reason": "x"}, "headers": {"Origin": "null"}},
    {"content": b'{"reason":"beacon"}', "headers": {"Content-Type": "text/plain"}},
    {"content": b"reason=x", "headers": {"Content-Type": "application/x-www-form-urlencoded"}},
    {"json": []},
    {"json": "stop"},
    {"content": b"stop", "headers": {"Content-Type": "application/json"}},
    {"content": b""},
    {},
]


@pytest.mark.parametrize("route", ["/v1/hold", "/v1/estop"])
@pytest.mark.parametrize("variant", range(len(STOP_VARIANTS)))
def test_every_malformed_or_cross_origin_stop_latches(cell: SimpleNamespace, route: str, variant: int) -> None:
    assert cell.runtime.estop_latched is False
    r = cell.client.post(route, **STOP_VARIANTS[variant])
    assert r.status_code == 200, r.text
    assert cell.runtime.estop_latched is True


# --- trust promotion needs an AUTHORIZE ------------------------------------------


def test_agent_booleans_never_raise_the_tier(cell: SimpleNamespace) -> None:
    c = cell.client
    for _ in range(3):
        r = c.post(
            "/v1/trust/promote",
            json={"sim_only": True, "confirm_hardware_estop": True, "operator_override_for_bench_test": True},
        )
        assert r.status_code == 200 and r.json()["tier_changed"] is False
        assert r.json()["hitl_authorized"] is False
    assert cell.runtime.trust_ladder.get("so_arm101").level == TrustLevel.L0_OBSERVE


# --- a HOLD during the preflight stops the write ---------------------------------


def test_hold_during_preflight_refuses_the_write_and_spends_the_approval(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    _go_live(cell)
    cell.cockpit.ensure_attested()
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    auth = cell.phone.sign(view)
    rt = cell.runtime

    def read_then_hold(self: Any, **kw: Any) -> dict[str, Any]:
        rt.engage_hold("HOLD from the glasses mid-move")
        return _healthy_servos()

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", read_then_hold)
    r = cell.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": auth}).json()
    assert r["decision"] == "DENY" and r.get("executed_on_hardware") is False
    assert rt.estop_latched is True
    assert cell.writes == []
    # The approval was used up by the stop: it cannot run the move after a release.
    assert any(r2.get("event") == "hitl.dispatch" for r2 in rt.get_audit_receipts(limit=50)["receipts"])


def test_bus_guard_refuses_a_dispatched_write_once_latched(cell: SimpleNamespace) -> None:
    _go_live(cell)
    rt = cell.runtime
    rt.hitl._tls.ticket = "test-ticket"  # as if an approval were being dispatched
    try:
        rt.latch_estop("stop")
        with pytest.raises(Exception) as exc:
            rt.servo_bus.write_arm_goal_positions(joints_deg={"shoulder_pan": 0.0})
        assert "HITL_BUS_GUARD" in str(exc.value)
    finally:
        rt.hitl._tls.ticket = None
    assert cell.writes == []


# --- the full-auto heartbeat key belongs to the phone that asked ------------------


def test_full_auto_request_needs_a_paired_phone(fa: SimpleNamespace) -> None:
    c = fa.client
    body = {
        "lease_minutes": 240,
        "frozen_skill_hashes": [fa.pick],
        "heartbeat_ed25519_pub": PhoneHeartbeat().pub_b64,
        "approver_principal_id": fa.phone.principal_id,
        "device_id": fa.hb.device_id,
    }
    r = c.post("/v1/autonomy/full-auto/request", json=body)
    assert r.status_code == 403 and r.json()["code"] == "FULL_AUTO_DEVICE_REQUIRED"
    _dev, agent_bearer = fa.runtime.device_bearers.issue(label="agent", kind="agent")
    r = c.post("/v1/autonomy/full-auto/request", json=body, headers={"Authorization": f"Bearer {agent_bearer}"})
    assert r.status_code == 403
    assert c.get("/v1/pending").json()["pending"] is None


def test_body_device_id_is_ignored_and_the_card_shows_the_key(fa: SimpleNamespace) -> None:
    r = _request(fa, device_id="someone-elses-phone")
    assert r.status_code == 200
    view = r.json()
    params = view["pending_auth"]["original_command"]["parameters"]
    assert params["tool_args"]["heartbeat_device_id"] == fa.hb.device_id
    fp = heartbeat_key_fingerprint(fa.hb.pub_b64)
    assert fp in params["summary"] and params["heartbeat_key_fingerprint"] == fp


def test_another_device_cannot_replace_a_waiting_request(fa: SimpleNamespace) -> None:
    assert _request(fa).status_code == 200
    _dev, other = fa.runtime.device_bearers.issue(label="second phone", kind="phone")
    r = _request(fa, bearer=other, heartbeat_ed25519_pub=PhoneHeartbeat().pub_b64)
    assert r.status_code == 409 and r.json()["code"] == "FULL_AUTO_REQUEST_HELD_BY_ANOTHER_DEVICE"


def test_phone_refuses_a_card_with_someone_elses_heartbeat_key(fa: SimpleNamespace) -> None:
    """Client vector: a card whose heartbeat key is not the phone's own must not be signed."""
    intruder = PhoneHeartbeat(device_id=fa.hb.device_id)
    view = _request(fa, heartbeat_ed25519_pub=intruder.pub_b64).json()
    problems = lease_card_problems(view, heartbeat_pub_b64=fa.hb.pub_b64, device_id=fa.hb.device_id)
    assert problems == ["the heartbeat key on the card is not this phone's key for this lease"]
    assert lease_card_problems(view, heartbeat_pub_b64=intruder.pub_b64, device_id="other") == [
        "the card names another device"
    ]


# --- a lease runs only its frozen skill's own steps -------------------------------


def test_lease_refuses_motion_that_is_not_a_step_of_the_skill(fa: SimpleNamespace) -> None:
    _unlock(fa)
    c = fa.client
    r = c.post(
        "/v1/bob/move",
        json={
            "joints_deg": {"shoulder_pan": 25.0, "shoulder_lift": -10.0, "elbow_flex": 20.0},
            "live_hardware": True,
            "skill_hash": fa.pick,
        },
    ).json()
    assert r["decision"] == "DENY" and r["code"] == "FULL_AUTO_OUTSIDE_LEASE"
    r = c.post("/v1/bob/move", json={"pose": "home", "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "DENY" and r["code"] == "FULL_AUTO_OUTSIDE_LEASE"
    g = c.post(
        "/v1/gripper/command",
        json={"action": "set", "position_pct": 50, "live_hardware": True, "skill_hash": fa.pick},
    ).json()
    assert g["decision"] == "DENY"
    assert fa.writes == []
    assert _status(fa)["full_auto_on"] is True
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "ALLOW" and len(fa.writes) == 1


def test_lease_motion_rules() -> None:
    steps = skill_motion_steps(
        {
            "steps": [
                {"pose": "ready"},
                {"joints_deg": {"shoulder_pan": 10.0, "elbow_flex": 5.0}},
                {"name": "s1", "target_xyz_m": [0.1, 0.0, 0.12]},
                {"gripper": "close"},
                {"gripper_pct": 40},
            ],
            "waypoints": [[0.2, 0.0, 0.1]],
        }
    )
    ok = lambda kind, args: lease_motion_problem(steps, kind, args) is None  # noqa: E731
    assert ok("bob.move", {"pose": "Ready"})
    assert ok("bob.move", {"joints_deg": {"shoulder_pan": 10.3, "elbow_flex": 5.0}})
    assert not ok("bob.move", {"joints_deg": {"shoulder_pan": 11.0, "elbow_flex": 5.0}})
    assert not ok("bob.move", {"joints_deg": {"shoulder_pan": 10.0}})
    assert ok("bob.move", {"xyz_m": [0.1, 0.0005, 0.12]})
    assert ok("bob.move", {"xyz_m": [0.2, 0.0, 0.1]})
    assert not ok("bob.move", {"xyz_m": [0.1, 0.01, 0.12]})
    assert not ok("bob.move", {"pose": "ready", "xyz_m": [0.1, 0.0, 0.12]})
    assert not ok("bob.move", {"pose": "ready", "gripper_pct": 50})
    assert ok("gripper.command", {"action": "close", "position_pct": 0.0})
    assert ok("gripper.command", {"action": "set", "position_pct": 40.5})
    assert not ok("gripper.command", {"action": "open", "position_pct": 100.0})
    assert lease_motion_problem([], "bob.move", {"pose": "ready"}) is not None
    assert skill_motion_steps("not a mapping") == []
