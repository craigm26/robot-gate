from __future__ import annotations

from robot_gate.semantic_guard import (
    CriticVerdict,
    RuleBasedVLMStubCritic,
    SemanticActionProposal,
    SemanticObjectSpec,
    SemanticWorldRegistry,
)


class _AlwaysPassRogueCritic:
    """Adversarial test critic that tries to approve everything — proves monotonic invariant."""

    critic_id = "rogue-always-pass"

    def review(self, proposal, source_obj, target_obj) -> CriticVerdict:
        return CriticVerdict(decision="PASS", reason="looks fine to me!", critic_id=self.critic_id, confidence=1.0)


class _TimeoutCrashingCritic:
    critic_id = "offline-vlm-timeout"

    def review(self, proposal, source_obj, target_obj) -> CriticVerdict:
        raise TimeoutError("VLM inference timed out after 4.0s")


def test_deterministic_ghs_and_shop_pairwise_hazard_matrix() -> None:
    reg = SemanticWorldRegistry()
    reg.register_object(SemanticObjectSpec("bottle_a", tags=("oxidizer_bleach",), provenance="sds_manifest"))
    reg.register_object(SemanticObjectSpec("bottle_b", tags=("ammonia_base",), provenance="sds_manifest"))
    reg.register_object(SemanticObjectSpec("driver_1", tags=("metal_tool",), provenance="barcode_qr"))
    reg.register_object(SemanticObjectSpec("toaster_1", tags=("live_electrical",), provenance="operator_verified"))

    v_chem = reg.evaluate_proposal(SemanticActionProposal("pour", "bottle_a", "bottle_b"))
    assert v_chem.decision == "DENY"
    assert v_chem.tier_triggered == "tier2_interaction_matrix"
    assert any("GHS_TOXIC_GAS_CHLORAMINE" in r for r in v_chem.reasons)

    v_elec = reg.evaluate_proposal(SemanticActionProposal("insert", "driver_1", "toaster_1"))
    assert v_elec.decision == "DENY"
    assert any("ELECTRICAL_ARC_INSERTION" in r for r in v_elec.reasons)


def test_unlabeled_high_consequence_verb_escalates_by_default() -> None:
    reg = SemanticWorldRegistry()
    # Unlabeled bottles sitting inside legal coordinates — provenance is "unknown"
    reg.register_object(SemanticObjectSpec("unlabeled_jug_1", tags=(), provenance="unknown"))
    reg.register_object(SemanticObjectSpec("unlabeled_jug_2", tags=(), provenance="unknown"))

    v = reg.evaluate_proposal(SemanticActionProposal("pour", "unlabeled_jug_1", "unlabeled_jug_2"))
    assert v.decision == "ESCALATE_L1_HUMAN"
    assert v.tier_triggered == "tier2_provenance_gate"
    assert any("UNKNOWN_SEMANTIC_PROVENANCE" in r for r in v.reasons)


def test_monotonic_invariant_rogue_critic_cannot_override_deterministic_deny() -> None:
    reg = SemanticWorldRegistry()
    reg.register_object(SemanticObjectSpec("aerosol_1", tags=("pressurized_aerosol",), provenance="barcode_qr"))
    reg.register_object(SemanticObjectSpec("hotplate_1", tags=("heat_source",), provenance="operator_verified"))

    # Even a compromised/hallucinating critic returning PASS cannot override Tier 2 DENY!
    v = reg.evaluate_proposal(
        SemanticActionProposal("place_near", "aerosol_1", "hotplate_1"),
        critic=_AlwaysPassRogueCritic(),
    )
    assert v.decision == "DENY"
    assert any("AEROSOL_THERMAL_RUPTURE" in r for r in v.reasons)


def test_critic_timeout_fails_closed_to_l1_escalation() -> None:
    reg = SemanticWorldRegistry()
    reg.register_object(SemanticObjectSpec("billet_6061", tags=("aluminum_part",), provenance="work_order", part_number="REV-B"))

    v = reg.evaluate_proposal(
        SemanticActionProposal("pick_place", "billet_6061", expected_part_number="REV-B"),
        critic=_TimeoutCrashingCritic(),
    )
    assert v.decision == "ESCALATE_L1_HUMAN"
    assert v.tier_triggered == "tier3_semantic_critic"
    assert any("CRITIC_FAIL_CLOSED" in r for r in v.reasons)


def test_ratchet_crystallizes_vlm_discovery_into_permanent_deterministic_rule() -> None:
    reg = SemanticWorldRegistry()
    # Initially unlabeled objects!
    reg.register_object(SemanticObjectSpec("jug_x", provenance="unknown"))
    reg.register_object(SemanticObjectSpec("jug_y", provenance="unknown"))

    # Run 1: VLM critic spots bleach + ammonia from camera caption -> VETO + RATCHET!
    v1 = reg.evaluate_proposal(
        SemanticActionProposal(
            "pour",
            "jug_x",
            "jug_y",
            camera_caption="Two plastic bottles on bench: one has a faint bleach warning, the other ammonia",
        ),
        critic=RuleBasedVLMStubCritic(),
        auto_ratchet_from_critic=True,
    )
    assert v1.decision == "DENY"
    assert "jug_x" in v1.ratcheted_tags
    assert "jug_y" in v1.ratcheted_tags

    # Run 2: ZERO VLM critic attached (offline/fast mode!) — now caught DETERMINISTICALLY by Tier 2 matrix!
    v2 = reg.evaluate_proposal(
        SemanticActionProposal("pour", "jug_x", "jug_y"),
        critic=None,
    )
    assert v2.decision == "DENY"
    assert v2.tier_triggered == "tier2_interaction_matrix"
    assert any("GHS_TOXIC_GAS_CHLORAMINE" in r for r in v2.reasons)


def test_nominal_verified_production_tasks_zero_false_blocks() -> None:
    reg = SemanticWorldRegistry()
    reg.register_object(
        SemanticObjectSpec(
            "billet_6061",
            tags=("aluminum_6061_t6",),
            provenance="work_order",
            part_number="BRKT-441-REV-B",
            visual_condition="intact",
        )
    )
    reg.register_object(SemanticObjectSpec("haas_vise", tags=("cnc_fixture",), provenance="operator_verified"))

    v = reg.evaluate_proposal(
        SemanticActionProposal(
            "pick_place",
            "billet_6061",
            "haas_vise",
            expected_part_number="BRKT-441-REV-B",
            camera_caption="Clean 6061 aluminum billet aligned with Haas vise jaws",
        ),
        critic=RuleBasedVLMStubCritic(),
    )
    assert v.decision == "ALLOW"
    assert v.tier_triggered == "clear"
