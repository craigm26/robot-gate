from __future__ import annotations

from pathlib import Path

from robot_gate.trust import TrustLadder, TrustLevel


def test_progressive_trust_graduation_from_day1_observe_to_autonomous(tmp_path: Path) -> None:
    ladder = TrustLadder(tmp_path / "trust_state.json")

    # Day 1: New Asimov-1 starts at L0_OBSERVE — cannot even pick a small box yet!
    c0 = ladder.check_action("asimov-1", "pick_small_object", required_level=TrustLevel.L1_ATOMIC_ASSIST, hitl_approved=True)
    assert not c0.allowed
    assert "TRUST_LEVEL_INSUFFICIENT" in c0.reason

    # Scan environment cleanly (L0 verified run) -> operator promotes to L1_ATOMIC_ASSIST
    r0 = ladder.record_verified_run("asimov-1", "scan_zone")
    assert r0["ready_for_promotion"] is True
    ok, _ = ladder.promote("asimov-1", operator="craig")
    assert ok and ladder.get("asimov-1").level == TrustLevel.L1_ATOMIC_ASSIST

    # At L1: without HiTL approval -> DENIED; with HiTL -> ALLOWED at 30% speed!
    c1_no_hitl = ladder.check_action("asimov-1", "pick_small_object", required_level=TrustLevel.L1_ATOMIC_ASSIST, hitl_approved=False)
    assert not c1_no_hitl.allowed and "HITL_APPROVAL_REQUIRED" in c1_no_hitl.reason

    c1_ok = ladder.check_action("asimov-1", "pick_small_object", required_level=TrustLevel.L1_ATOMIC_ASSIST, hitl_approved=True)
    assert c1_ok.allowed and c1_ok.speed_scale == 0.30 and c1_ok.force_scale == 0.50

    # Cannot jump straight to L2_SUPERVISED_CHAIN before earning 3 verified L1 runs
    ok_early, err_early = ladder.promote("asimov-1", operator="craig")
    assert not ok_early and "EVIDENCE_INCOMPLETE" in err_early["error"]

    # Complete 3 verified small-object picks -> graduate to L2_SUPERVISED_CHAIN (60% speed)
    for _ in range(3):
        ladder.record_verified_run("asimov-1", "pick_small_object")
    ok_l2, _ = ladder.promote("asimov-1", operator="craig")
    assert ok_l2 and ladder.get("asimov-1").level == TrustLevel.L2_SUPERVISED_CHAIN

    # Complete 5 verified supervised chain runs -> graduate to L3_AUTONOMOUS_FROZEN (100% speed, no HiTL per step)
    for _ in range(5):
        ladder.record_verified_run("asimov-1", "unload_and_unpack")
    ok_l3, _ = ladder.promote("asimov-1", operator="craig")
    assert ok_l3 and ladder.get("asimov-1").level == TrustLevel.L3_AUTONOMOUS_FROZEN

    c3 = ladder.check_action("asimov-1", "full_autonomous_shift", required_level=TrustLevel.L3_AUTONOMOUS_FROZEN, hitl_approved=False)
    assert c3.allowed and c3.speed_scale == 1.0

    # Reload from disk to verify persistence
    reloaded = TrustLadder(tmp_path / "trust_state.json")
    assert reloaded.get("asimov-1").level == TrustLevel.L3_AUTONOMOUS_FROZEN

    # Fail-closed automatic demotion on hardware swap / calibration drift!
    dem = reloaded.demote_on_fault("asimov-1", reason="gripper_swapped_calibration_drift")
    assert dem["from"] == "L3_AUTONOMOUS_FROZEN"
    assert dem["to"] == "L1_ATOMIC_ASSIST"
    assert reloaded.get("asimov-1").level == TrustLevel.L1_ATOMIC_ASSIST
    c_after = reloaded.check_action("asimov-1", "full_autonomous_shift", required_level=TrustLevel.L3_AUTONOMOUS_FROZEN)
    assert not c_after.allowed
