"""Full auto (L3) unlocked from the phone with a fresh signed AUTHORIZE.

The lease is robot-gate's existing graft.autonomy_lease/0.1. Everything runs in
process with a mock servo writer and throwaway keys; nothing touches a real gate,
phone or serial port.
"""

from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

rh = pytest.importorskip("rcan.hitl")

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import record_gate_run  # noqa: E402
from robot_gate.autonomy_runner import AUTONOMY_LEASE_REL, FULL_AUTO_AUTH_FACTOR  # noqa: E402
from robot_gate.full_auto import heartbeat_signing_bytes, lease_card_problems  # noqa: E402
from robot_gate.server import create_app  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import _go_live, make_cell  # noqa: E402

SKILL_YAML = "name: pick_red_block\nsteps:\n  - pose: ready\n  - gripper: close\n"
OTHER_SKILL_YAML = "name: wave\nsteps:\n  - pose: home\n"


class PhoneHeartbeat:
    """The phone's per-lease heartbeat key (not the Face ID approver key) and its message shape."""

    def __init__(self, device_id: str = "phone-1") -> None:
        self.key = Ed25519PrivateKey.generate()
        self.device_id = device_id
        self.seq = 0

    @property
    def pub_b64(self) -> str:
        from cryptography.hazmat.primitives import serialization

        raw = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def beat(self, lease_id: str, now_s: float, **overrides: Any) -> dict[str, Any]:
        self.seq += 1
        msg = {
            "type": "PENDANT_HEARTBEAT",
            "schema_version": "1.0",
            "pendant_id": self.device_id,
            "timestamp_ms": int(now_s * 1000),
            "operator_present": True,
            "approve_pressed": False,
            "estop_wire_state": "normal",
            "battery_pct": 80,
            "lease_id": lease_id,
            "seq": self.seq,
        }
        msg.update(overrides)
        msg["sig"] = base64.b64encode(self.key.sign(heartbeat_signing_bytes(msg))).decode()
        return msg


def _skill_hash(cell: SimpleNamespace, name: str) -> str:
    return next(s["sha256"] for s in cell.runtime._discover_frozen_skills() if s["name"] == name)


def _to_l2_armed(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    c = cell.client
    _go_live(cell)
    for _ in range(3):
        record_gate_run(c, "execute_receipt")
    prom = cell.cockpit.promote()
    assert prom.status_code == 200, prom.json()
    assert rt.trust_ladder.get("so_arm101").level == TrustLevel.L2_SUPERVISED_CHAIN
    if rt.mode != "armed":
        assert c.post("/v1/check", json={"live": True}).json()["passed"] is True
        arm = cell.cockpit.arm()
        assert arm.status_code == 200, arm.json()
    for _ in range(5):
        record_gate_run(c, "execute_receipt")
    cell.cockpit.ensure_attested()


@pytest.fixture()
def fa(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_fa(tmp_path, monkeypatch)


def make_fa(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """An L2 armed, attested cell with two frozen skills and a paired phone (no lease yet)."""
    skills = tmp_path / "skills"
    skills.mkdir()
    (skills / "pick_red_block.yaml").write_text(SKILL_YAML, encoding="utf-8")
    (skills / "wave.yaml").write_text(OTHER_SKILL_YAML, encoding="utf-8")
    cell = make_cell(tmp_path, monkeypatch)
    clock = [time.time()]
    cell.runtime.autonomy_runner._clock = lambda: clock[0]
    cell.clock = clock
    dev, cell.phone_bearer = cell.runtime.device_bearers.issue(label="test phone", kind="phone")
    cell.hb = PhoneHeartbeat(device_id=dev.device_id)
    _to_l2_armed(cell)
    cell.pick = _skill_hash(cell, "pick_red_block")
    cell.wave = _skill_hash(cell, "wave")
    return cell


def _request(cell: SimpleNamespace, *, bearer: str | None = None, **extra: Any) -> Any:
    body = {
        "lease_minutes": 60,
        "frozen_skill_hashes": [cell.pick],
        "heartbeat_ed25519_pub": cell.hb.pub_b64,
        "approver_principal_id": cell.phone.principal_id,
        **extra,
    }
    headers = {"Authorization": f"Bearer {bearer or cell.phone_bearer}"}
    return cell.client.post("/v1/autonomy/full-auto/request", json=body, headers=headers)


def _unlock(cell: SimpleNamespace) -> dict[str, Any]:
    r = _request(cell)
    assert r.status_code == 200, r.json()
    view = r.json()
    assert view["tool_name"] == "autonomy.lease"
    assert view["pending_auth"]["original_command"]["scope"] == "admin"
    # The phone checks the card binds its own heartbeat key and device before Face ID.
    assert lease_card_problems(view, heartbeat_pub_b64=cell.hb.pub_b64, device_id=cell.hb.device_id) == []
    act = cell.client.post("/v1/autonomy/full-auto/activate", json={"authorization": cell.phone.sign(view)})
    assert act.status_code == 200, act.json()
    assert act.json()["full_auto_on"] is True
    return act.json()


def _status(cell: SimpleNamespace) -> dict[str, Any]:
    return cell.client.get("/v1/autonomy/full-auto").json()


def _tier(cell: SimpleNamespace) -> TrustLevel:
    return cell.runtime.trust_ladder.get("so_arm101").level


def _lease_doc(cell: SimpleNamespace) -> dict[str, Any]:
    return json.loads((cell.root / AUTONOMY_LEASE_REL).read_text())


# ---------------------------------------------------------------------------


def test_offered_only_when_the_ladder_has_earned_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "pick_red_block.yaml").write_text(SKILL_YAML, encoding="utf-8")
    cell = make_cell(tmp_path, monkeypatch)
    st = cell.client.get("/v1/autonomy/full-auto").json()
    assert st["full_auto_on"] is False and st["offered"] is False
    assert any("L0_OBSERVE" in b for b in st["offer_blockers"])
    _dev, bearer = cell.runtime.device_bearers.issue(label="test phone", kind="phone")
    hb = PhoneHeartbeat()
    r = cell.client.post(
        "/v1/autonomy/full-auto/request",
        json={"heartbeat_ed25519_pub": hb.pub_b64, "approver_principal_id": cell.phone.principal_id},
        headers={"Authorization": f"Bearer {bearer}"},
    )
    assert r.status_code == 412 and r.json()["code"] == "FULL_AUTO_NOT_EARNED"
    assert cell.client.get("/v1/pending").json()["pending"] is None


def test_l2_without_enough_evidence_is_not_offered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "pick_red_block.yaml").write_text(SKILL_YAML, encoding="utf-8")
    cell = make_cell(tmp_path, monkeypatch)
    _go_live(cell)
    for _ in range(3):
        record_gate_run(cell.client, "execute_receipt")
    assert cell.cockpit.promote().status_code == 200
    st = cell.client.get("/v1/autonomy/full-auto").json()
    assert st["offered"] is False
    assert any("L2 evidence: 0/5" in b for b in st["offer_blockers"])


def test_unlock_with_a_fresh_authorize_issues_the_existing_lease(fa: SimpleNamespace) -> None:
    body = _unlock(fa)
    assert _tier(fa) == TrustLevel.L3_AUTONOMOUS_FROZEN
    doc = _lease_doc(fa)
    assert doc["schema"] == "graft.autonomy_lease/0.1"
    assert doc["authFactor"] == FULL_AUTO_AUTH_FACTOR
    assert doc["leaseMinutes"] == 60 and doc["heartbeatTimeoutS"] == 30
    assert doc["frozenSkillHashes"] == [rh_norm(fa.pick)]
    assert doc["principal"] == fa.phone.principal_id
    assert doc["authority"] == body["authority"]
    assert doc["heartbeatKey"]["pub"] == fa.hb.pub_b64
    lease = fa.runtime.autonomy_runner._verify_lease(now_s=fa.clock[0])
    assert lease["valid"] is True, lease
    st = _status(fa)
    assert st["full_auto_on"] is True and st["time_left_s"] == 3600
    assert st["heartbeat_timeout_s"] == 30 and st["display_line"].startswith("FULL AUTO ON")
    # The activation is a gate-decision allow with a person and a non-null authority.
    rows = fa.runtime.hitl.decisions.read()
    allow = [r for r in rows if r["decision"] == "allow" and (r.get("cmd") or {}).get("tool_name") == "autonomy.lease"]
    assert allow and allow[-1]["authority"] == body["authority"]


def rh_norm(h: str) -> str:
    h = h.lower()
    return h[7:] if h.startswith("sha256:") else h


def test_no_lease_without_a_fresh_authorize(fa: SimpleNamespace) -> None:
    c = fa.client
    view = _request(fa).json()
    # None, forged (unpinned key), a REJECT, a stale one, and the wrong approver: all refused.
    assert c.post("/v1/autonomy/full-auto/activate", json={}).json()["code"] == "HITL_AUTHORIZATION_REQUIRED"
    from hitl_support import Phone

    stranger = Phone(fa.phone.principal_id)
    assert c.post("/v1/autonomy/full-auto/activate", json={"authorization": stranger.sign(view)}).json()["decision"] == "DENY"
    rej = fa.phone.sign(view, approve=False)
    assert c.post("/v1/autonomy/full-auto/activate", json={"authorization": rej}).json()["decision"] == "DENY"
    stale = fa.phone.sign(view, timestamp_ms=int((time.time() - 31) * 1000))
    r = c.post("/v1/autonomy/full-auto/activate", json={"authorization": stale})
    assert r.json()["decision"] == "DENY", r.json()
    fa.backup.pin_cell(c.get("/v1/pending").json()["cell_key"])
    r = c.post("/v1/autonomy/full-auto/activate", json={"authorization": fa.backup.sign(view)})
    assert r.json()["code"] == "FULL_AUTO_WRONG_APPROVER"
    assert _status(fa)["full_auto_on"] is False
    assert _tier(fa) == TrustLevel.L2_SUPERVISED_CHAIN
    assert not (fa.root / AUTONOMY_LEASE_REL).exists()


def test_a_move_approval_cannot_activate_a_lease(fa: SimpleNamespace) -> None:
    c = fa.client
    move_view = fa.cockpit.dry_run("bob.move", {"pose": "ready"})
    move_auth = fa.phone.sign(move_view)
    # Directly: the pending item is a move, not a lease.
    r = c.post("/v1/autonomy/full-auto/activate", json={"authorization": move_auth})
    assert r.json()["decision"] == "DENY"
    # After a lease request replaces the pending item, the move approval still names the move.
    assert _request(fa).status_code == 200
    r = c.post("/v1/autonomy/full-auto/activate", json={"authorization": move_auth})
    assert r.json()["decision"] == "DENY"
    assert _status(fa)["full_auto_on"] is False
    assert _tier(fa) == TrustLevel.L2_SUPERVISED_CHAIN


def test_the_unlock_is_single_use(fa: SimpleNamespace) -> None:
    view = _request(fa).json()
    auth = fa.phone.sign(view)
    assert fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": auth}).status_code == 200
    fa.client.post("/v1/autonomy/full-auto/end", json={})
    r = fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": auth})
    assert r.json()["decision"] == "DENY"


def test_lease_refuses_moves_outside_the_frozen_skills_or_envelope(fa: SimpleNamespace) -> None:
    _unlock(fa)
    c = fa.client
    # No skill, another skill on disk but not in the lease: refused, no write.
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True}).json()
    assert r["decision"] == "DENY" and r["code"] == "FULL_AUTO_OUTSIDE_LEASE"
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "skill_hash": fa.wave}).json()
    assert r["decision"] == "DENY" and r["code"] == "FULL_AUTO_OUTSIDE_LEASE"
    assert fa.writes == []
    # Inside the lease: no per-move signature.
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "ALLOW", r["reason"]
    assert len(fa.writes) == 1
    g = c.post(
        "/v1/gripper/command", json={"action": "close", "live_hardware": True, "skill_hash": fa.pick}
    ).json()
    assert g["decision"] == "ALLOW", g.get("reason")
    assert len(fa.writes) == 2
    # Each lease move is recorded with the person and the AUTHORIZE that issued the lease.
    authority = _status(fa)["authority"]
    lease_rows = [
        r for r in fa.runtime.hitl.decisions.read() if (r.get("cmd") or {}).get("tool_name") == "autonomy.lease.move"
    ]
    assert len(lease_rows) == 2
    assert all(r["authority"] == authority and r["principal"] == fa.phone.principal_id for r in lease_rows)
    # Outside the signed envelope, with the leased skill: refused by the gate's own bounds (never
    # widened), and at L3 that fault demotes the cell, which ends full auto fail closed.
    r = c.post("/v1/bob/move", json={"xyz_m": [2.0, 0.0, 0.1], "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "DENY" and "ENVELOPE" in r["reason"]
    assert len(fa.writes) == 2
    st = _status(fa)
    assert st["full_auto_on"] is False
    assert _tier(fa) == TrustLevel.L0_OBSERVE
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "DENY" and len(fa.writes) == 2


def test_heartbeat_keeps_it_alive_and_a_missed_one_ends_it(fa: SimpleNamespace) -> None:
    lease_id = _unlock(fa)["lease_id"]
    c = fa.client
    for _ in range(3):
        fa.clock[0] += 20
        r = c.post("/v1/autonomy/full-auto/heartbeat", json={"heartbeat": fa.hb.beat(lease_id, fa.clock[0])})
        assert r.status_code == 200, r.json()
        assert r.json()["full_auto_on"] is True and r.json()["heartbeat_age_s"] == 0.0
    # The runner's own heartbeat does not refresh a full-auto lease (only the phone can).
    fa.clock[0] += 20
    c.post("/v1/autonomy/runner", json={"action": "heartbeat"})
    fa.clock[0] += 11
    st = _status(fa)
    assert st["full_auto_on"] is False
    assert st["last_end"]["code"] == "L3_HEARTBEAT_EXPIRED"
    assert _tier(fa) == TrustLevel.L0_OBSERVE
    assert fa.runtime.autonomy_runner.stage == "HOLD_WATCHDOG"
    assert fa.runtime.mode != "armed"
    assert _lease_doc(fa)["revoked"] is True
    r = c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "DENY"
    assert fa.writes == []


def test_bad_heartbeats_are_refused(fa: SimpleNamespace) -> None:
    lease_id = _unlock(fa)["lease_id"]
    c = fa.client
    other = PhoneHeartbeat(fa.hb.device_id)
    bad = [
        other.beat(lease_id, fa.clock[0]),  # not the key bound in the unlock
        fa.hb.beat("lease-other", fa.clock[0]),  # another lease
        fa.hb.beat(lease_id, fa.clock[0] - 60),  # stale timestamp
    ]
    tampered = fa.hb.beat(lease_id, fa.clock[0])
    tampered["battery_pct"] = 5
    bad.append(tampered)
    for msg in bad:
        r = c.post("/v1/autonomy/full-auto/heartbeat", json={"heartbeat": msg})
        assert r.status_code == 403 and r.json()["code"] == "FULL_AUTO_HEARTBEAT_INVALID", r.json()
    good = fa.hb.beat(lease_id, fa.clock[0])
    assert c.post("/v1/autonomy/full-auto/heartbeat", json={"heartbeat": good}).status_code == 200
    # A replayed heartbeat (same seq) is refused.
    assert c.post("/v1/autonomy/full-auto/heartbeat", json={"heartbeat": good}).status_code == 403
    assert _status(fa)["full_auto_on"] is True


def test_operator_absent_ends_it_at_once(fa: SimpleNamespace) -> None:
    lease_id = _unlock(fa)["lease_id"]
    r = fa.client.post(
        "/v1/autonomy/full-auto/heartbeat", json={"heartbeat": fa.hb.beat(lease_id, fa.clock[0], operator_present=False)}
    )
    assert r.json()["full_auto_on"] is False and r.json()["code"] == "L3_OPERATOR_ABSENT"
    assert _tier(fa) == TrustLevel.L0_OBSERVE


def test_hold_ends_it_and_needs_no_auth(fa: SimpleNamespace) -> None:
    _unlock(fa)
    r = fa.client.post("/v1/hold", json={"reason": "glasses_head_shake"})
    assert r.status_code == 200 and r.json()["hold_latched"] is True
    st = _status(fa)
    assert st["full_auto_on"] is False and st["last_end"]["code"] == "SOFTWARE_HOLD"
    assert _tier(fa) == TrustLevel.L0_OBSERVE
    assert _lease_doc(fa)["revoked"] is True


def test_turning_it_off_returns_to_l2(fa: SimpleNamespace) -> None:
    _unlock(fa)
    r = fa.client.post("/v1/autonomy/full-auto/end", json={"reason": "done"})
    assert r.json()["full_auto_on"] is False
    assert _tier(fa) == TrustLevel.L2_SUPERVISED_CHAIN
    assert _lease_doc(fa)["revoked"] is True


def test_reentry_needs_a_new_authorize(fa: SimpleNamespace) -> None:
    view = _request(fa).json()
    first = fa.phone.sign(view)
    assert fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": first}).status_code == 200
    fa.client.post("/v1/hold", json={"reason": "watch_hold"})
    # Earn the way back (the test restores L2 + arming directly; the ladder path is covered above).
    rt = fa.runtime
    rt.estop_latched = False
    rt.estop_reason = None
    rec = rt.trust_ladder.get("so_arm101")
    rec.level = TrustLevel.L2_SUPERVISED_CHAIN
    rec.clean_runs_at_level = 5
    assert fa.client.post("/v1/check", json={"live": True}).json()["passed"] is True
    rt._mode = "armed"
    fa.cockpit.ensure_attested()
    # The old approval never comes back.
    assert fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": first}).json()["decision"] == "DENY"
    view2 = _request(fa).json()
    assert fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": first}).json()["decision"] == "DENY"
    r = fa.client.post("/v1/autonomy/full-auto/activate", json={"authorization": fa.phone.sign(view2)})
    assert r.status_code == 200 and r.json()["full_auto_on"] is True


def test_a_gate_restart_never_resumes_full_auto(fa: SimpleNamespace) -> None:
    _unlock(fa)
    app2 = create_app(fa.root, fa.cfg)
    c2 = TestClient(app2)
    st = c2.get("/v1/autonomy/full-auto").json()
    assert st["full_auto_on"] is False
    assert _lease_doc(fa)["revoked"] is True
    assert app2.state.runtime.trust_ladder.get("so_arm101").level == TrustLevel.L0_OBSERVE


def test_lease_ceiling_and_bad_requests(fa: SimpleNamespace) -> None:
    assert _request(fa, lease_minutes=241).json()["code"] == "FULL_AUTO_BAD_REQUEST"
    assert _request(fa, frozen_skill_hashes=["ab" * 32]).json()["code"] == "FULL_AUTO_BAD_REQUEST"
    assert _request(fa, heartbeat_ed25519_pub="nope").json()["code"] == "FULL_AUTO_BAD_REQUEST"
    assert _request(fa, approver_principal_id="someone-else").json()["code"] == "FULL_AUTO_WRONG_APPROVER"


def test_the_autonomy_runner_dispatches_inside_the_lease_only(fa: SimpleNamespace) -> None:
    runner = fa.runtime.autonomy_runner
    ok, executed, body, _ = runner._dispatch_live_stage_motion(stage="ALIGN_HOVER", pose="ready", skill_hash=fa.pick)
    assert ok is False and executed is False and fa.writes == []  # no lease yet: per-move AUTHORIZE needed
    _unlock(fa)
    ok, executed, body, reason = runner._dispatch_live_stage_motion(stage="ALIGN_HOVER", pose="ready", skill_hash=fa.pick)
    assert ok is True and executed is True, reason
    ok, _, _, _ = runner._dispatch_live_stage_motion(stage="CLAMP_VERIFY", skill_hash=fa.pick)
    assert ok is True
    ok, _, body, _ = runner._dispatch_live_stage_motion(stage="ALIGN_HOVER", pose="ready", skill_hash=fa.wave)
    assert ok is False and body["code"] == "FULL_AUTO_OUTSIDE_LEASE"
    assert len(fa.writes) == 2


# --- review fixes: attestation lapse, envelope, heartbeat profile, scope ---------------


def test_the_lease_ends_when_its_estop_attestation_lapses(fa: SimpleNamespace) -> None:
    out = _unlock(fa)
    assert out["full_auto_on"] is True
    bound = fa.runtime.full_auto.session.estop_attest_id
    assert bound and bound == fa.runtime.hitl.current_attestation_id()
    fa.runtime.hitl.void_attestation("test: 30 minutes passed")
    st = _status(fa)
    assert st["full_auto_on"] is False
    assert st["last_end"]["code"] == "L3_ESTOP_ATTESTATION_LAPSED"
    assert _tier(fa) == TrustLevel.L0_OBSERVE and fa.runtime.mode != "armed"
    r = fa.client.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "skill_hash": fa.pick}).json()
    assert r["decision"] == "DENY"
    assert fa.writes == []


def test_no_lease_is_offered_without_an_envelope(fa: SimpleNamespace) -> None:
    for p in (fa.root / "envelope.json", fa.root / ".robot-gate" / "envelope.json"):
        if p.exists():
            p.unlink()
    assert fa.runtime.hitl.manifest_hashes()[1] == "absent"
    blockers = fa.runtime.full_auto.offer_blockers()
    assert any("envelope" in b for b in blockers), blockers
    r = _request(fa)
    assert r.status_code in (403, 412) and r.json()["code"] == "FULL_AUTO_NOT_EARNED", r.json()


def test_heartbeats_outside_the_p8_profile_are_refused(fa: SimpleNamespace) -> None:
    lease_id = _unlock(fa)["lease_id"]
    c = fa.client

    def post(msg: dict[str, Any]) -> Any:
        return c.post("/v1/autonomy/full-auto/heartbeat", json={"heartbeat": msg})

    fa.hb.seq = -1  # next beat is seq 0: P8 numbers beats from 1
    r = post(fa.hb.beat(lease_id, fa.clock[0]))
    assert r.status_code == 403 and "seq" in r.json()["reason"], r.json()
    fa.hb.seq = 0
    r = post(fa.hb.beat(lease_id, fa.clock[0], note="extra member"))
    assert r.status_code == 403 and "outside the profile" in r.json()["reason"], r.json()
    r = post(fa.hb.beat(lease_id, fa.clock[0], fw_version=7))
    assert r.status_code == 403 and "fw_version" in r.json()["reason"], r.json()
    r = post(fa.hb.beat(lease_id, fa.clock[0], battery_pct=150))
    assert r.status_code == 403, r.json()
    r = post(fa.hb.beat(lease_id, fa.clock[0], fw_version="1.2.0"))
    assert r.status_code == 200, r.json()
    assert _status(fa)["full_auto_on"] is True


def test_the_lease_scope_comes_from_rcan_hitl(fa: SimpleNamespace) -> None:
    import rcan.hitl as rh

    assert rh.action_scope("autonomy.lease") == "admin"
    assert rh.max_age_for("autonomy.lease") == 30.0
    view = _request(fa).json()
    cmd = view["pending_auth"]["original_command"]
    assert cmd["scope"] == "admin"
    env = rh.envelope_from_pending(view["pending_auth"])
    assert view["pending_auth"]["thought_id"] == rh.invoke_thought_id(env)
