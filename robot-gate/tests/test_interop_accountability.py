"""Comprehensive unit tests for Envelope 0.3 Multi-Robot Interoperability,
Leader-Follower Accountability, and Spatial Zone Leases (`robot_gate.interop`).
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from robot_gate.audit import verify_audit_chain
from robot_gate.interop import (
    ERR_INVALID_SIGNATURE,
    ERR_LEADER_DEMOTED,
    ERR_LOCAL_GATE_DENIED,
    ERR_PROPOSAL_EXPIRED,
    ERR_REPLAY_NONCE,
    ERR_SCOPE_DENIED,
    ERR_TARGET_MISMATCH,
    ERR_UNTRUSTED_PEER,
    ERR_ZONE_LEASE_CONFLICT,
    ERR_ZONE_LEASE_EXPIRED,
    ERR_ZONE_LEASE_REVOKED,
    ERR_ZONE_LEASE_UNAUTHORIZED,
    INTENT_PROPOSAL_SCHEMA,
    MAX_ZONE_LEASE_TTL_MS,
    MIN_ZONE_LEASE_TTL_MS,
    OK_ALLOW,
    CausalReceipt,
    DelegationGate,
    IntentProposal,
    TrustedPeer,
    ZoneLeaseManager,
    current_epoch_ms,
    generate_ed25519_keypair_pem,
    sign_proposal,
    verify_causal_chain,
    verify_causal_receipt_signature,
    verify_proposal_signature,
)


class _FakeClock:
    def __init__(self, start_mono_s: float = 1000.0, start_epoch_ms: int | None = None) -> None:
        self.mono_s = start_mono_s
        self.epoch_ms = start_epoch_ms if start_epoch_ms is not None else current_epoch_ms()

    def monotonic_s(self) -> float:
        return self.mono_s

    def monotonic_ms(self) -> int:
        return int(round(self.mono_s * 1000.0))

    def now_epoch_ms(self) -> int:
        return self.epoch_ms

    def advance_ms(self, delta_ms: int) -> None:
        self.mono_s += delta_ms / 1000.0
        self.epoch_ms += delta_ms


def _make_pair_and_gate(
    tmp_path: Path,
    *,
    allowed_actions: tuple[str, ...] = ("arm.move_bounded", "handoff.place"),
    revoked: bool = False,
    local_evaluator=None,
    clock: _FakeClock | None = None,
):
    leader_priv, leader_pub = generate_ed25519_keypair_pem()
    follower_priv, follower_pub = generate_ed25519_keypair_pem()
    clk = clock or _FakeClock()
    audit_path = tmp_path / "interop_audit.jsonl"

    peer = TrustedPeer(
        peer_id="leader_ur5e",
        key_id="leader-ed25519-1",
        public_key_pem=leader_pub,
        allowed_actions=allowed_actions,
        max_trust_level="L2_SUPERVISED_CHAIN",
        revoked=revoked,
    )
    gate = DelegationGate(
        follower_id="follower_so101",
        follower_key_id="follower-ed25519-1",
        follower_private_key_pem=follower_priv,
        trusted_peers={peer.peer_id: peer},
        local_evaluator=local_evaluator,
        audit_chain=audit_path,
        follower_world_model_sha256="b" * 64,
        monotonic_ms_fn=clk.monotonic_ms,
        epoch_ms_fn=clk.now_epoch_ms,
    )
    return {
        "leader_priv": leader_priv,
        "leader_pub": leader_pub,
        "follower_priv": follower_priv,
        "follower_pub": follower_pub,
        "peer": peer,
        "gate": gate,
        "clock": clk,
        "audit_path": audit_path,
    }


def _make_proposal(
    leader_priv: str,
    clock: _FakeClock,
    *,
    proposal_id: str = "prop-001",
    leader_id: str = "leader_ur5e",
    leader_key_id: str = "leader-ed25519-1",
    target_robot_id: str = "follower_so101",
    action: str = "arm.move_bounded",
    payload: dict | None = None,
    nonce: str = "nonce-unique-001",
    ttl_ms: int = 2000,
    expires_at_monotonic_ms: int | None = None,
) -> IntentProposal:
    exp_mono = (
        expires_at_monotonic_ms
        if expires_at_monotonic_ms is not None
        else clock.monotonic_ms() + ttl_ms
    )
    prop = IntentProposal(
        proposal_id=proposal_id,
        leader_id=leader_id,
        leader_key_id=leader_key_id,
        target_robot_id=target_robot_id,
        action=action,
        payload=payload if payload is not None else {"target_xyz_m": [0.22, 0.05, 0.18], "force_n": 6.0},
        leader_world_model_sha256="a" * 64,
        nonce=nonce,
        issued_at_epoch_ms=clock.now_epoch_ms(),
        ttl_ms=ttl_ms,
        expires_at_monotonic_ms=exp_mono,
    )
    return sign_proposal(prop, leader_priv)


# --------------------------------------------------------------------------- 1. Happy Path & Offline Custody Chain
def test_valid_signed_proposal_allow_and_offline_causal_chain_pass(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(
        tmp_path,
        local_evaluator=lambda p: (True, "within follower ROBOT.md bounds"),
    )
    signed_prop = _make_proposal(ctx["leader_priv"], ctx["clock"])

    assert signed_prop.schema == INTENT_PROPOSAL_SCHEMA
    ok_sig, note_sig = verify_proposal_signature(signed_prop, ctx["leader_pub"])
    assert ok_sig, note_sig

    receipt = ctx["gate"].evaluate(signed_prop)
    assert isinstance(receipt, CausalReceipt)
    assert receipt.decision == "ALLOW"
    assert receipt.reason_code == OK_ALLOW
    assert receipt.parent_proposal_sha256 == signed_prop.proposal_sha256()
    assert receipt.parent_robot_id == "leader_ur5e"
    assert receipt.leader_world_model_sha256 == "a" * 64
    assert receipt.follower_world_model_sha256 == "b" * 64
    assert "0 PL/SIL" in receipt.iso_13850_safety_boundary
    assert "ISO 10218-2" in receipt.iso_13850_safety_boundary
    assert "ISO 13850" in receipt.iso_13850_safety_boundary

    # Follower signature independently verifies
    ok_rcpt, note_rcpt = verify_causal_receipt_signature(receipt, ctx["follower_pub"])
    assert ok_rcpt, note_rcpt

    # Offline cross-robot causal chain verifier PASSES
    chain_res = verify_causal_chain(
        leader_proposals=[signed_prop.to_dict()],
        follower_receipts=[receipt.to_dict()],
        peer_public_keys={
            "leader_ur5e": ctx["leader_pub"],
            "follower_so101": ctx["follower_pub"],
        },
    )
    assert chain_res["valid"] is True
    assert chain_res["proposals_checked"] == 1
    assert chain_res["receipts_checked"] == 1
    assert len(chain_res["verified_links"]) == 1
    assert chain_res["errors"] == []
    assert chain_res["verified_links"][0]["parent_proposal_sha256"] == signed_prop.proposal_sha256()

    # Hash-chained audit log recorded `delegation.evaluated` and verifies offline
    audit_res = verify_audit_chain(ctx["audit_path"])
    assert audit_res.valid is True
    assert audit_res.record_count == 1


def test_offline_causal_chain_detects_tampering(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    signed_prop = _make_proposal(ctx["leader_priv"], ctx["clock"])
    receipt = ctx["gate"].evaluate(signed_prop)
    keys = {"leader_ur5e": ctx["leader_pub"], "follower_so101": ctx["follower_pub"]}

    # Tamper 1 field in leader proposal after signing -> fails offline chain check
    tampered_prop = signed_prop.to_dict()
    tampered_prop["payload"] = {"target_xyz_m": [9.99, 0.0, 0.0], "force_n": 999.0}
    res_prop_tamper = verify_causal_chain([tampered_prop], [receipt.to_dict()], keys)
    assert res_prop_tamper["valid"] is False
    assert len(res_prop_tamper["errors"]) >= 1

    # Tamper 1 field in follower receipt after signing -> fails offline chain check
    tampered_rcpt = receipt.to_dict()
    tampered_rcpt["decision"] = "DENY"
    res_rcpt_tamper = verify_causal_chain([signed_prop.to_dict()], [tampered_rcpt], keys)
    assert res_rcpt_tamper["valid"] is False
    assert any("follower signature invalid" in e for e in res_rcpt_tamper["errors"])


# --------------------------------------------------------------------------- 2. Fail-Closed Refusal Matrix
def test_forged_signature_rejected_fail_closed(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    attacker_priv, _ = generate_ed25519_keypair_pem()
    forged_prop = _make_proposal(attacker_priv, ctx["clock"], nonce="nonce-forged-1")

    ok_sig, _ = verify_proposal_signature(forged_prop, ctx["leader_pub"])
    assert ok_sig is False

    receipt = ctx["gate"].evaluate(forged_prop)
    assert receipt.decision == "DENY"
    assert receipt.reason_code == ERR_INVALID_SIGNATURE
    assert receipt.parent_proposal_sha256 == forged_prop.proposal_sha256()

    # Also verify payload-mutated proposal fails signature check
    valid_prop = _make_proposal(ctx["leader_priv"], ctx["clock"], nonce="nonce-mutated-1")
    mutated = replace(valid_prop, payload={"target_xyz_m": [1.5, 0.0, 0.0]})
    receipt_mut = ctx["gate"].evaluate(mutated)
    assert receipt_mut.decision == "DENY"
    assert receipt_mut.reason_code == ERR_INVALID_SIGNATURE


def test_untrusted_and_revoked_peer_rejected(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    rogue_priv, _ = generate_ed25519_keypair_pem()
    rogue_prop = _make_proposal(
        rogue_priv,
        ctx["clock"],
        leader_id="rogue_arm_99",
        nonce="nonce-rogue-1",
    )
    rcpt_unknown = ctx["gate"].evaluate(rogue_prop)
    assert rcpt_unknown.decision == "DENY"
    assert rcpt_unknown.reason_code == ERR_UNTRUSTED_PEER

    # Revoke a previously trusted peer -> immediately denied
    assert ctx["gate"].revoke_peer("leader_ur5e") is True
    revoked_prop = _make_proposal(ctx["leader_priv"], ctx["clock"], nonce="nonce-revoked-1")
    rcpt_revoked = ctx["gate"].evaluate(revoked_prop)
    assert rcpt_revoked.decision == "DENY"
    assert rcpt_revoked.reason_code == ERR_UNTRUSTED_PEER


def test_target_mismatch_rejected(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    wrong_target_prop = _make_proposal(
        ctx["leader_priv"],
        ctx["clock"],
        target_robot_id="some_other_robot",
        nonce="nonce-target-1",
    )
    receipt = ctx["gate"].evaluate(wrong_target_prop)
    assert receipt.decision == "DENY"
    assert receipt.reason_code == ERR_TARGET_MISMATCH


def test_out_of_scope_action_rejected(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path, allowed_actions=("arm.move_bounded",))
    out_of_scope = _make_proposal(
        ctx["leader_priv"],
        ctx["clock"],
        action="spindle.override_interlock",
        nonce="nonce-scope-1",
    )
    receipt = ctx["gate"].evaluate(out_of_scope)
    assert receipt.decision == "DENY"
    assert receipt.reason_code == ERR_SCOPE_DENIED
    assert receipt.parent_proposal_sha256 == out_of_scope.proposal_sha256()


def test_expired_proposal_rejected(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    prop = _make_proposal(ctx["leader_priv"], ctx["clock"], ttl_ms=1000, nonce="nonce-exp-1")

    # Advance monotonic clock past TTL
    ctx["clock"].advance_ms(1500)

    receipt = ctx["gate"].evaluate(prop)
    assert receipt.decision == "DENY"
    assert receipt.reason_code == ERR_PROPOSAL_EXPIRED
    assert receipt.parent_proposal_sha256 == prop.proposal_sha256()


def test_replay_nonce_rejected(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    prop = _make_proposal(ctx["leader_priv"], ctx["clock"], nonce="nonce-replay-42")

    first = ctx["gate"].evaluate(prop)
    assert first.decision == "ALLOW"

    # Replaying the exact same proposal must fail closed with ERR_REPLAY_NONCE
    second = ctx["gate"].evaluate(prop)
    assert second.decision == "DENY"
    assert second.reason_code == ERR_REPLAY_NONCE
    assert second.parent_proposal_sha256 == prop.proposal_sha256()


def test_leader_demoted_rejected(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    ctx["gate"].demote_leader("leader_ur5e", reason="HARDWARE_DRIFT_HOLD")
    assert ctx["gate"].is_leader_demoted("leader_ur5e") is True

    prop = _make_proposal(ctx["leader_priv"], ctx["clock"], nonce="nonce-demoted-1")
    receipt = ctx["gate"].evaluate(prop)
    assert receipt.decision == "DENY"
    assert receipt.reason_code == ERR_LEADER_DEMOTED
    assert "HARDWARE_DRIFT_HOLD" in receipt.detail

    # Clearing demotion restores ability for fresh proposal
    ctx["gate"].clear_leader_demotion("leader_ur5e")
    fresh_prop = _make_proposal(ctx["leader_priv"], ctx["clock"], nonce="nonce-demoted-2")
    receipt2 = ctx["gate"].evaluate(fresh_prop)
    assert receipt2.decision == "ALLOW"


def test_follower_local_gate_reject_preserves_causal_link(tmp_path: Path) -> None:
    def _strict_follower_bounds(prop: IntentProposal):
        xyz = prop.payload.get("target_xyz_m", [0.0, 0.0, 0.0])
        if xyz[0] > 0.34:
            return (False, "ERR_WORKSPACE_BOUNDS", f"x={xyz[0]}m exceeds follower workspace limit 0.34m")
        return (True, "ok")

    ctx = _make_pair_and_gate(tmp_path, local_evaluator=_strict_follower_bounds)
    prop = _make_proposal(
        ctx["leader_priv"],
        ctx["clock"],
        payload={"target_xyz_m": [0.85, 0.0, 0.20]},
        nonce="nonce-local-reject-1",
    )
    receipt = ctx["gate"].evaluate(prop)
    assert receipt.decision == "DENY"
    assert receipt.reason_code == "ERR_WORKSPACE_BOUNDS"
    assert receipt.parent_proposal_sha256 == prop.proposal_sha256()

    # Even a DENIED receipt forms a verifiable dual-signed causal audit chain!
    chain = verify_causal_chain(
        [prop.to_dict()],
        [receipt.to_dict()],
        {"leader_ur5e": ctx["leader_pub"], "follower_so101": ctx["follower_pub"]},
    )
    assert chain["valid"] is True
    assert chain["verified_links"][0]["decision"] == "DENY"
    assert chain["verified_links"][0]["reason_code"] == "ERR_WORKSPACE_BOUNDS"

    # Also verify local_evaluator raising an exception fails closed
    ctx_exc = _make_pair_and_gate(
        tmp_path,
        local_evaluator=lambda _p: (_ for _ in ()).throw(RuntimeError("sensor bus offline")),
    )
    prop_exc = _make_proposal(ctx_exc["leader_priv"], ctx_exc["clock"], nonce="nonce-local-exc-1")
    rcpt_exc = ctx_exc["gate"].evaluate(prop_exc)
    assert rcpt_exc.decision == "DENY"
    assert rcpt_exc.reason_code == ERR_LOCAL_GATE_DENIED
    assert rcpt_exc.parent_proposal_sha256 == prop_exc.proposal_sha256()


# --------------------------------------------------------------------------- 3. ZoneLeaseManager (Monotonic & Fail-Closed)
def test_zone_lease_mutual_exclusion_and_ttl_clamping(tmp_path: Path) -> None:
    clk = _FakeClock(start_mono_s=500.0)
    audit_path = tmp_path / "lease_audit.jsonl"
    mgr = ZoneLeaseManager(
        zones=["handoff_table_A"],
        monotonic_fn=clk.monotonic_s,
        audit_chain=audit_path,
    )

    # Before any lease: zone is hard Keep-Out for everyone (fail-closed!)
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is True
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_B") is True
    assert mgr.is_zone_keepout_for("undeclared_zone", "robot_A") is True

    # TTL clamping: below 500ms clamps up to 500ms; above 5000ms clamps down to 5000ms
    res_a = mgr.acquire("handoff_table_A", "robot_A", ttl_ms=100)
    assert res_a.ok is True
    assert res_a.lease is not None
    assert res_a.lease.ttl_ms == MIN_ZONE_LEASE_TTL_MS

    # robot_A now has clearance; robot_B still sees hard Keep-Out
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is False
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_B") is True

    # Mutual exclusion: robot_B acquisition denied with ERR_ZONE_LEASE_CONFLICT
    res_b_conflict = mgr.acquire("handoff_table_A", "robot_B", ttl_ms=2000)
    assert res_b_conflict.ok is False
    assert res_b_conflict.reason_code == ERR_ZONE_LEASE_CONFLICT
    assert res_b_conflict.lease is None

    # Renew clamps > 5000ms down to 5000ms
    res_renew = mgr.renew("handoff_table_A", res_a.lease.lease_id, "robot_A", ttl_ms=99_000)
    assert res_renew.ok is True
    assert res_renew.lease is not None
    assert res_renew.lease.ttl_ms == MAX_ZONE_LEASE_TTL_MS
    assert res_renew.lease.renew_count == 1

    # Unauthorized renew/release by robot_B fails closed
    res_bad_rel = mgr.release("handoff_table_A", res_a.lease.lease_id, "robot_B")
    assert res_bad_rel.ok is False
    assert res_bad_rel.reason_code == ERR_ZONE_LEASE_UNAUTHORIZED

    # Snapshot reflects active lease cleanly
    snap = mgr.snapshot()
    assert snap["active_lease_count"] == 1
    assert snap["zones"]["handoff_table_A"]["status"] == "HELD"
    assert snap["zones"]["handoff_table_A"]["holder_robot_id"] == "robot_A"
    assert "0 PL/SIL" in snap["iso_13850_safety_boundary"]

    # Audit chain for lease events verifies cleanly
    assert verify_audit_chain(audit_path).valid is True


def test_zone_lease_monotonic_expiry_reverts_to_keepout() -> None:
    clk = _FakeClock(start_mono_s=100.0)
    mgr = ZoneLeaseManager(zones=["handoff_table_A"], monotonic_fn=clk.monotonic_s)

    res_a = mgr.acquire("handoff_table_A", "robot_A", ttl_ms=1500)
    assert res_a.ok is True and res_a.lease is not None
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is False

    # Wall clock jumping wildly backwards/forwards does NOT affect monotonic lease!
    clk.epoch_ms -= 3_600_000  # -1 hour NTP jump
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is False

    # Advance monotonic clock by 1500 ms -> lease expires and reverts to hard Keep-Out!
    clk.advance_ms(1500)
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is True

    # Expired lease cannot be renewed
    res_late_renew = mgr.renew("handoff_table_A", res_a.lease.lease_id, "robot_A", ttl_ms=2000)
    assert res_late_renew.ok is False
    assert res_late_renew.reason_code == ERR_ZONE_LEASE_EXPIRED

    # Now robot_B can cleanly acquire the expired zone
    res_b = mgr.acquire("handoff_table_A", "robot_B", ttl_ms=2000)
    assert res_b.ok is True
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_B") is False
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is True


def test_zone_lease_revoke_holder_on_hold_or_drift() -> None:
    clk = _FakeClock(start_mono_s=200.0)
    mgr = ZoneLeaseManager(
        zones=["handoff_table_A", "cnc_fixture_B"],
        monotonic_fn=clk.monotonic_s,
    )

    l1 = mgr.acquire("handoff_table_A", "robot_A", ttl_ms=3000)
    l2 = mgr.acquire("cnc_fixture_B", "robot_A", ttl_ms=3000)
    assert l1.ok and l2.ok
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is False
    assert mgr.is_zone_keepout_for("cnc_fixture_B", "robot_A") is False

    # HOLD or hardware drift triggers immediate revocation of all leases held by robot_A
    revoked = mgr.revoke_holder("robot_A", reason="HOLD_OR_DRIFT")
    assert len(revoked) == 2
    assert all(r.revoked and r.revocation_reason == "HOLD_OR_DRIFT" for r in revoked)

    # Both zones immediately revert to fail-closed Keep-Out for robot_A
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_A") is True
    assert mgr.is_zone_keepout_for("cnc_fixture_B", "robot_A") is True

    # Renewing revoked lease fails closed with ERR_ZONE_LEASE_REVOKED
    assert l1.lease is not None
    res_rev_renew = mgr.renew("handoff_table_A", l1.lease.lease_id, "robot_A", ttl_ms=2000)
    assert res_rev_renew.ok is False
    assert res_rev_renew.reason_code == ERR_ZONE_LEASE_REVOKED

    # Snapshot shows 0 active leases and records last_revocation_reason
    snap = mgr.snapshot()
    assert snap["active_lease_count"] == 0
    assert snap["zones"]["handoff_table_A"]["status"] == "FREE_KEEPOUT"
    assert snap["zones"]["handoff_table_A"]["last_revocation_reason"] == "HOLD_OR_DRIFT"

    # Another healthy robot can immediately take over the zone
    l_takeover = mgr.acquire("handoff_table_A", "robot_B", ttl_ms=2000)
    assert l_takeover.ok is True
    assert mgr.is_zone_keepout_for("handoff_table_A", "robot_B") is False


def test_json_dict_roundtrip_epoch_ttl_and_forged_nonce_non_poisoning(tmp_path: Path) -> None:
    ctx = _make_pair_and_gate(tmp_path)
    attacker_priv, _ = generate_ed25519_keypair_pem()

    # Attacker sends a forged proposal reusing nonce "nonce-safe-77" -> rejected BEFORE nonce cache
    forged = _make_proposal(attacker_priv, ctx["clock"], nonce="nonce-safe-77")
    rcpt_forged = ctx["gate"].evaluate(forged.to_dict())
    assert rcpt_forged.decision == "DENY"
    assert rcpt_forged.reason_code == ERR_INVALID_SIGNATURE

    # Legitimate cross-robot JSON proposal using epoch+TTL (no monotonic field) still succeeds!
    legit_unsigned = IntentProposal(
        proposal_id="prop-http-1",
        leader_id="leader_ur5e",
        leader_key_id="leader-ed25519-1",
        target_robot_id="follower_so101",
        action="handoff.place",
        payload={"zone_id": "handoff_table_A", "target_xyz_m": [0.2, 0.0, 0.15]},
        leader_world_model_sha256="c" * 64,
        nonce="nonce-safe-77",
        issued_at_epoch_ms=ctx["clock"].now_epoch_ms(),
        ttl_ms=2000,
        expires_at_monotonic_ms=None,
    )
    legit_signed = sign_proposal(legit_unsigned, ctx["leader_priv"])
    rcpt_ok = ctx["gate"].evaluate(legit_signed.to_dict())
    assert rcpt_ok.decision == "ALLOW"
    assert rcpt_ok.parent_proposal_sha256 == legit_signed.proposal_sha256()

    # Explicit release restores Keep-Out immediately and allows takeover
    mgr = ZoneLeaseManager(zones=["handoff_table_A"], monotonic_fn=ctx["clock"].monotonic_s)
    l_a = mgr.acquire("handoff_table_A", "leader_ur5e", ttl_ms=2000)
    assert l_a.ok and l_a.lease is not None
    assert mgr.is_zone_keepout_for("handoff_table_A", "leader_ur5e") is False
    rel = mgr.release("handoff_table_A", l_a.lease.lease_id, "leader_ur5e")
    assert rel.ok is True
    assert mgr.is_zone_keepout_for("handoff_table_A", "leader_ur5e") is True
    # Double release fails closed with ERR_ZONE_LEASE_REVOKED
    rel2 = mgr.release("handoff_table_A", l_a.lease.lease_id, "leader_ur5e")
    assert rel2.ok is False
    assert rel2.reason_code == ERR_ZONE_LEASE_REVOKED
    # Follower can immediately acquire after release
    l_b = mgr.acquire("handoff_table_A", "follower_so101", ttl_ms=2000)
    assert l_b.ok is True
    assert mgr.is_zone_keepout_for("handoff_table_A", "follower_so101") is False

    # DelegationGate.status_snapshot returns clean summary
    status = ctx["gate"].status_snapshot()
    assert status["follower_id"] == "follower_so101"
    assert status["trusted_peers_count"] == 1
    assert len(status["recent_receipts"]) == 2
    assert "0 PL/SIL" in status["iso_13850_safety_boundary"]

