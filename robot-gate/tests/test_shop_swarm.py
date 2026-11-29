"""Comprehensive test suite for Multi-Robot Shop Swarm Board & Equipment Profitability Optimizer."""

from __future__ import annotations

import copy
import math

import pytest

from robot_gate.bounded_bridge import rust_kernel_active
from robot_gate.mechanics import EndEffectorConfig, GraspIntent
from robot_gate.semantic_guard import (
    SemanticActionProposal,
    SemanticObjectSpec,
    SemanticWorldRegistry,
)
from robot_gate.shop_swarm import (
    GENESIS_HASH,
    SHOP_CATALOG,
    SHOP_CATALOG_CATEGORIES,
    KeepOutZone,
    ShopParams,
    ShopProfitabilityPlanner,
    ShopSwarmBoard,
    create_default_shop_swarm,
    verify_transcript_chain,
)


def _deterministic_clock() -> list[int]:
    tick = [0]

    def _now() -> str:
        tick[0] += 1
        return f"2026-11-26T12:00:{tick[0]:02d}Z"

    return _now  # type: ignore[return-value]


# ==============================================================================
# 1. MULTI-ROBOT SHIFT HANDOFF & RFC 8785 SHA-256 CHAIN INTEGRITY
# ==============================================================================
def test_multi_robot_shift_handoff_and_sha256_chain() -> None:
    """Verify material-handler -> cnc-tender -> qc-inspector shift handoff with Rust graft-core & SHA-256 chain."""
    board = create_default_shop_swarm(board_id="haas-cell-alpha", clock=_deterministic_clock())

    # Step 1: material-handler stages raw 6061 aluminum billet to cnc-tender staging datum
    billet_intent = GraspIntent(
        part_id="billet-6061-001",
        material="aluminum_6061_t6",
        mass_kg=1.2,
        grasp_width_mm=50.0,
        commanded_force_n=65.0,
        coolant_wet=False,
    )
    out1 = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(0.35, 0.0, 0.40),
        grasp_intent=billet_intent,
        note="Stage raw 6061 billet on fixture datum A",
    )
    assert out1.allowed is True
    assert out1.status == "CLEARED"
    assert out1.swept_path is not None and out1.swept_path.allowed is True
    assert out1.recipient_zone_check is not None and out1.recipient_zone_check.allowed is True
    assert out1.grasp_verdict is not None and out1.grasp_verdict.allowed is True
    if rust_kernel_active():
        assert out1.swept_path.engine.startswith("rust:graft_core:")
    assert board.agents["material-handler"].current_xyz == (0.35, 0.0, 0.40)

    # Step 2: cnc-tender delivers finished part to qc-inspector handoff tray (avoiding spindle keep-out)
    finished_intent = GraspIntent(
        part_id="bracket-6061-001",
        material="aluminum_6061_t6",
        mass_kg=0.85,
        grasp_width_mm=45.0,
        commanded_force_n=125.0,
        coolant_wet=True,  # coolant-wet mu=0.14 -> adequate grip force clears safely!
    )
    out2 = board.propose_handoff(
        sender="cnc-tender",
        recipient="qc-inspector",
        start_xyz=(0.45, -0.30, 0.35),
        waypoints=[(0.85, -0.35, 0.35)],
        target_xyz=(1.15, -0.25, 0.35),
        grasp_intent=finished_intent,
        note="Transfer machined bracket to QC inspection tray",
    )
    assert out2.allowed is True
    assert out2.status == "CLEARED"
    assert board.agents["cnc-tender"].current_xyz == (1.15, -0.25, 0.35)

    # Export full shift transcript and verify SHA-256 chain & ISO 13850 boundary metadata
    transcript = board.export_shift_transcript()
    assert transcript["schema_version"] == "graft.shop_swarm_transcript.v1"
    assert transcript["chain_integrity"]["valid"] is True
    assert transcript["chain_integrity"]["checked_entries"] == len(transcript["entries"])
    assert transcript["entries"][0]["prev_hash"] == GENESIS_HASH
    assert transcript["summary"]["cleared_handoffs"] == 2
    assert transcript["summary"]["denied_handoffs"] == 0
    assert transcript["safety_boundary"]["replaces_iso_13850_estop"] is False
    assert transcript["safety_boundary"]["replaces_iso_13849_safety_relays"] is False
    assert "ISO 13850" in transcript["safety_boundary"]["disclosure"]
    assert transcript["transcript_sha256"].startswith("sha256:")

    # Verify independent chain verification passes, and detects single-byte tampering!
    assert verify_transcript_chain(transcript["entries"]).valid is True
    tampered = copy.deepcopy(transcript["entries"])
    tampered[-1]["summary"] = "CLEARED (TAMPERED)"
    tampered_check = verify_transcript_chain(tampered)
    assert tampered_check.valid is False
    assert any("entry_hash_tampered" in err for err in tampered_check.errors)


# ==============================================================================
# 2. DISRUPTION SAFETY BLOCKS (KEEP-OUT, COOLANT-WET SLIP, CRUSH, ATC SPINDLE, LIDAR)
# ==============================================================================
def test_spindle_keep_out_zone_denied_endpoint_and_swept_segment() -> None:
    """Spindle keep-out intrusion (direct or mid-segment swept path) MUST post automatic DENY."""
    board = create_default_shop_swarm(clock=_deterministic_clock())
    safe_grasp = GraspIntent(
        part_id="billet-002",
        material="aluminum_6061_t6",
        mass_kg=1.0,
        grasp_width_mm=50.0,
        commanded_force_n=70.0,
    )

    # Direct endpoint inside `cnc_spindle_head` ([0.75..1.10, -0.18..0.18, 0.62..1.15])
    out_direct = board.propose_handoff(
        sender="cnc-tender",
        recipient="qc-inspector",
        start_xyz=(0.45, 0.0, 0.40),
        target_xyz=(0.95, 0.0, 0.85),
        grasp_intent=safe_grasp,
    )
    assert out_direct.allowed is False
    assert out_direct.status == "DENY"
    assert out_direct.verdict_entry.sender == "safety-gate"
    assert out_direct.verdict_entry.kind == "SAFETY_DENY"
    assert any("KEEP_OUT_VIOLATION" in r and "cnc_spindle_head" in r for r in out_direct.reasons)
    # Agent position must NOT advance on DENY!
    assert board.agents["cnc-tender"].current_xyz == (0.45, 0.0, 0.40)

    # Mid-segment swept path cutting straight through spindle head (both endpoints safe!)
    out_swept = board.propose_handoff(
        sender="cnc-tender",
        recipient="qc-inspector",
        start_xyz=(0.55, 0.0, 0.80),
        target_xyz=(1.25, 0.0, 0.80),
        grasp_intent=safe_grasp,
    )
    assert out_swept.allowed is False
    assert out_swept.status == "DENY"
    assert out_swept.swept_path is not None and out_swept.swept_path.violator == "cnc_spindle_head"

    # Out-of-workspace escape -> WORKSPACE_ENVELOPE_VIOLATION DENY
    out_oob = board.propose_handoff(
        sender="cnc-tender",
        recipient="qc-inspector",
        start_xyz=(0.45, 0.0, 0.40),
        target_xyz=(2.50, 0.0, 0.40),
        grasp_intent=safe_grasp,
    )
    assert out_oob.allowed is False
    assert out_oob.status == "DENY"
    assert any("WORKSPACE_ENVELOPE_VIOLATION" in r for r in out_oob.reasons)
    assert board.verify_chain().valid is True


def test_coolant_wet_slip_and_crush_overload_denied() -> None:
    """Coolant-wet low-friction slip AND thin-wall/fragile crush overload MUST post DENY."""
    board = create_default_shop_swarm(clock=_deterministic_clock())

    # Coolant-wet aluminum_6061_t6 (mu=0.14): 40N is fine dry, but slips wet!
    wet_slip_intent = GraspIntent(
        part_id="wet-housing-01",
        material="aluminum_6061_t6",
        mass_kg=1.5,
        grasp_width_mm=50.0,
        commanded_force_n=40.0,
        coolant_wet=True,
    )
    out_slip = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(0.35, 0.0, 0.40),
        grasp_intent=wet_slip_intent,
    )
    assert out_slip.allowed is False
    assert out_slip.status == "DENY"
    assert out_slip.grasp_verdict is not None and out_slip.grasp_verdict.allowed is False
    assert any("SLIP_RISK" in r for r in out_slip.reasons)

    # Fragile crush overload on thin aluminum bracket (max_grip_crush_n=140N, commanded=200N)
    crush_intent = GraspIntent(
        part_id="thin-bracket-09",
        material="aluminum_thin_bracket",
        mass_kg=0.4,
        grasp_width_mm=40.0,
        commanded_force_n=200.0,
    )
    out_crush = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(0.35, 0.0, 0.40),
        grasp_intent=crush_intent,
    )
    assert out_crush.allowed is False
    assert out_crush.status == "DENY"
    assert any("CRUSH_LIMIT_EXCEEDED" in r for r in out_crush.reasons)
    assert board.verify_chain().valid is True


def test_atc_spindle_running_conflict_denied() -> None:
    """Magnetic ATC handoff while CNC spindle is rotating or lock-pin is open MUST post DENY."""
    board = ShopSwarmBoard(board_id="atc-cell-01", clock=_deterministic_clock())
    atc_ee = EndEffectorConfig(
        family="magnetic_atc",
        name="schunk_egm_atc",
        max_payload_kg=8.0,
        max_holding_force_n=480.0,
        ferromagnetic_only=True,
        require_lock_pin_verified=True,
        require_spindle_zero_rpm=True,
        max_spindle_rpm_for_entry=0.0,
    )
    board.register_agent(
        "cnc-tender",
        role="cnc-tender",
        workspace_min=(0.0, -0.6, 0.05),
        workspace_max=(1.2, 0.6, 1.0),
        end_effector=atc_ee,
        current_xyz=(0.3, 0.0, 0.4),
    )
    board.register_agent(
        "qc-inspector",
        role="qc-inspector",
        workspace_min=(0.5, -0.6, 0.05),
        workspace_max=(1.5, 0.6, 1.0),
        end_effector=EndEffectorConfig(family="parallel_2f", name="qc_jaw"),
        current_xyz=(1.0, 0.0, 0.4),
    )

    # Spindle running at 4500 RPM -> HARD DENY
    spindle_hot_intent = GraspIntent(
        part_id="steel-gear-blank",
        material="steel_1018",
        mass_kg=2.0,
        commanded_force_n=250.0,
        atc_lock_pin_verified=True,
        spindle_rpm=4500.0,
        spindle_enabled=True,
        airgap_mm=0.1,
    )
    out_hot = board.propose_handoff(
        sender="cnc-tender",
        recipient="qc-inspector",
        target_xyz=(0.75, 0.0, 0.4),
        grasp_intent=spindle_hot_intent,
    )
    assert out_hot.allowed is False
    assert out_hot.status == "DENY"
    assert any("SPINDLE_ROTATING_INTERLOCK" in r for r in out_hot.reasons)
    assert any("SPINDLE_ENABLED_INTERLOCK" in r for r in out_hot.reasons)

    # Spindle stopped (0 RPM) + lock pin locked -> CLEARED
    spindle_safe_intent = GraspIntent(
        part_id="steel-gear-blank",
        material="steel_1018",
        mass_kg=2.0,
        commanded_force_n=250.0,
        atc_lock_pin_verified=True,
        spindle_rpm=0.0,
        spindle_enabled=False,
        airgap_mm=0.1,
    )
    out_safe = board.propose_handoff(
        sender="cnc-tender",
        recipient="qc-inspector",
        target_xyz=(0.75, 0.0, 0.4),
        grasp_intent=spindle_safe_intent,
    )
    assert out_safe.allowed is True
    assert out_safe.status == "CLEARED"
    assert board.verify_chain().valid is True


def test_dynamic_lidar_obstacle_hold_and_semantic_guard_integration() -> None:
    """Dynamic LAN LiDAR cart triggers HOLD; clearing it restores CLEARED; semantic hazard triggers DENY."""
    board = create_default_shop_swarm(clock=_deterministic_clock())
    board.add_dynamic_keep_out(
        "stray_cart_aisle",
        bmin=(0.20, -0.25, 0.05),
        bmax=(0.50, 0.25, 0.90),
        source="lan_lidar_303hz",
    )

    intent = GraspIntent(
        part_id="billet-003",
        material="aluminum_6061_t6",
        mass_kg=1.0,
        grasp_width_mm=50.0,
        commanded_force_n=65.0,
    )
    out_hold = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(0.35, 0.0, 0.40),
        grasp_intent=intent,
    )
    assert out_hold.allowed is False
    assert out_hold.status == "HOLD"
    assert any("DYNAMIC_OBSTACLE_HOLD" in r for r in out_hold.reasons)

    # Clear cart -> geometric & mechanics clear, unless semantic hazard blocks it!
    board.clear_dynamic_keep_out("stray_cart_aisle", source="operator_verified")
    reg = SemanticWorldRegistry()
    reg.register_object(SemanticObjectSpec("bleach_jug", tags=("oxidizer_bleach",), provenance="sds_manifest"))
    reg.register_object(SemanticObjectSpec("ammonia_vat", tags=("ammonia_base",), provenance="sds_manifest"))
    out_sem = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(0.35, 0.0, 0.40),
        grasp_intent=intent,
        semantic_proposal=SemanticActionProposal(
            verb="pour", source_object_id="bleach_jug", target_object_id="ammonia_vat"
        ),
        semantic_registry=reg,
    )
    assert out_sem.allowed is False
    assert out_sem.status == "DENY"
    assert any("GHS_TOXIC_GAS_CHLORAMINE" in r for r in out_sem.reasons)
    assert board.verify_chain().valid is True


# ==============================================================================
# 3. SHOP PROFITABILITY PLANNER, BOTTLENECKS & PREREQUISITE UNLOCK RANKING
# ==============================================================================
def test_catalog_categories_and_bottleneck_prerequisite_unlock_ranking() -> None:
    """Verify 4-category catalog, bottleneck detection, prerequisite lights-out unlock, and board post."""
    # All 4 categories represented with real hardware
    present_categories = {item.category for item in SHOP_CATALOG.values()}
    assert present_categories == set(SHOP_CATALOG_CATEGORIES)
    assert len(SHOP_CATALOG) >= 20

    board = create_default_shop_swarm(clock=_deterministic_clock())
    planner = ShopProfitabilityPlanner(board=board)
    params = ShopParams(
        billing_rate_usd_hr=115.0,
        cycle_time_min=10.0,
        operator_wage_usd_hr=35.0,
        base_shifts_per_day=1.0,
        target_shifts_per_day=2.0,
        base_spindle_utilization=0.42,
    )

    # Shop has Fairino FR5 + 2F gripper + Auto-Door, missing ONLY `auto_vise`!
    acquired_missing_vise = ["fairino_fr5", "gripper_2f", "auto_door"]
    eval_before = planner.evaluate_shop(acquired_missing_vise, params)
    assert eval_before.lights_out_unlocked is False
    assert any("MISSING_AUTO_VISE" in b for b in eval_before.active_bottlenecks)
    before_dict = eval_before.to_dict()
    for key in (
        "SpindleUtilization",
        "PartsPerWeek",
        "MonthlyRevenueLift",
        "MonthlyNetProfitLift",
        "TotalCapEx",
        "PaybackMonths",
        "ActiveBottlenecks",
    ):
        assert key in before_dict

    # Recommend next acquisition -> MUST pick `auto_vise` #1 (unlocks lights-out!) & post to board
    report = planner.recommend_next_acquisition(acquired_missing_vise, params)
    assert report.top_recommendation is not None
    assert report.top_recommendation.item_id == "auto_vise"
    assert report.top_recommendation.unlocks_lights_out_now is True
    assert report.top_recommendation.delta_monthly_net_profit_usd > 3000.0
    assert report.top_recommendation.incremental_payback_months is not None
    assert report.top_recommendation.incremental_payback_months < 2.0
    assert any("MISSING_AUTO_VISE" in b for b in report.top_recommendation.resolves_bottlenecks)

    # Verify recommendation was posted cleanly to `ShopSwarmBoard` as `@profit-optimizer`
    assert report.board_entry is not None
    assert report.board_entry.sender == "profit-optimizer"
    assert report.board_entry.kind == "PROFIT_RECOMMENDATION"
    assert "auto_vise" in report.board_entry.summary
    assert board.verify_chain().valid is True

    # Adding `auto_vise` flips lights-out ON and boosts utilization, parts/wk, and monthly net profit
    eval_after = planner.evaluate_shop([*acquired_missing_vise, "auto_vise"], params)
    assert eval_after.lights_out_unlocked is True
    assert not any("MISSING_AUTO_VISE" in b for b in eval_after.active_bottlenecks)
    assert eval_after.spindle_utilization > eval_before.spindle_utilization + 0.25
    assert eval_after.parts_per_week > eval_before.parts_per_week * 1.5
    assert eval_after.monthly_net_profit_lift > eval_before.monthly_net_profit_lift + 3000.0
    assert eval_after.payback_months is not None and eval_after.payback_months < 6.0


def test_recommend_next_acquisition_respects_budget_cap() -> None:
    """Verify `max_budget_usd` strictly filters out over-budget equipment."""
    planner = ShopProfitabilityPlanner()
    params = ShopParams()

    # Budget $1,000 excludes `auto_vise` ($2,800) and cobots ($18,500+)
    report_1k = planner.recommend_next_acquisition(
        ["fairino_fr5", "gripper_2f", "auto_door"],
        params,
        max_budget_usd=1000.0,
    )
    assert report_1k.ranked_candidates
    assert all(c.capex_usd <= 1000.0 for c in report_1k.ranked_candidates)
    assert all(c.item_id != "auto_vise" for c in report_1k.ranked_candidates)

    # Budget $50 is below cheapest catalog item ($120 pi5_edge_box) -> empty shortlist
    report_50 = planner.recommend_next_acquisition([], params, max_budget_usd=50.0)
    assert report_50.top_recommendation is None
    assert report_50.ranked_candidates == ()


# ==============================================================================
# 4. STRICT IEEE-754 NaN / Inf / NEGATIVE / BOOL FAIL-CLOSED VALIDATION
# ==============================================================================
@pytest.mark.parametrize("bad_val", [math.nan, math.inf, -math.inf, True])
def test_swarm_handoff_non_finite_fail_closed(bad_val: object) -> None:
    """NaN, +Inf, -Inf, and bool coordinates or grasp forces MUST fail-closed with DENY."""
    board = create_default_shop_swarm(clock=_deterministic_clock())
    good_intent = GraspIntent(
        part_id="billet-nan",
        material="aluminum_6061_t6",
        mass_kg=1.0,
        commanded_force_n=65.0,
    )
    out_xyz = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(bad_val, 0.0, 0.40),  # type: ignore[arg-type]
        grasp_intent=good_intent,
    )
    assert out_xyz.allowed is False
    assert out_xyz.status == "DENY"
    assert any("NON_FINITE_INPUT" in r for r in out_xyz.reasons)

    bad_grasp = GraspIntent(
        part_id="billet-nan-force",
        material="aluminum_6061_t6",
        mass_kg=1.0,
        commanded_force_n=bad_val,  # type: ignore[arg-type]
    )
    out_force = board.propose_handoff(
        sender="material-handler",
        recipient="cnc-tender",
        target_xyz=(0.35, 0.0, 0.40),
        grasp_intent=bad_grasp,
    )
    assert out_force.allowed is False
    assert out_force.status == "DENY"
    assert any("NON_FINITE_INPUT" in r for r in out_force.reasons)
    assert board.verify_chain().valid is True


def test_agent_registration_rejects_non_finite_and_inverted_boxes() -> None:
    board = ShopSwarmBoard(clock=_deterministic_clock())
    with pytest.raises(ValueError, match="NON_FINITE_INPUT"):
        board.register_agent(
            "bad-nan",
            workspace_min=(0.0, math.nan, 0.0),
            workspace_max=(1.0, 1.0, 1.0),
        )
    with pytest.raises(ValueError, match="INVERTED_BOX"):
        board.register_agent(
            "bad-inv",
            workspace_min=(1.5, 0.0, 0.0),
            workspace_max=(1.0, 1.0, 1.0),
        )
    with pytest.raises(ValueError, match="INVERTED_BOX"):
        board.register_agent(
            "bad-ko",
            workspace_min=(0.0, 0.0, 0.0),
            workspace_max=(1.0, 1.0, 1.0),
            keep_out_zones=[KeepOutZone("ko", (0.5, 0.5, 0.5), (0.2, 0.6, 0.6))],
        )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"billing_rate_usd_hr": math.nan},
        {"billing_rate_usd_hr": math.inf},
        {"billing_rate_usd_hr": -100.0},
        {"cycle_time_min": 0.0},
        {"cycle_time_min": -5.0},
        {"operator_wage_usd_hr": -1.0},
        {"operator_wage_usd_hr": math.inf},
        {"base_spindle_utilization": math.nan},
        {"base_spindle_utilization": 1.2},
        {"base_spindle_utilization": -0.1},
        {"target_shifts_per_day": 0.5, "base_shifts_per_day": 1.0},
        {"material_cost_pct": -0.05},
        {"graft_software_monthly_usd": -49.0},
        {"cnc_machine_count": 0},
        {"cnc_machine_count": True},
    ],
)
def test_profitability_planner_strict_fail_closed_params(kwargs: dict[str, object]) -> None:
    """Any NaN, Inf, negative, bool, or out-of-bounds parameter MUST raise ValueError."""
    planner = ShopProfitabilityPlanner()
    with pytest.raises(ValueError):
        planner.evaluate_shop(["auto_vise"], kwargs)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad_budget", [math.nan, math.inf, -math.inf, -100.0, True])
def test_recommend_budget_strict_fail_closed(bad_budget: object) -> None:
    planner = ShopProfitabilityPlanner()
    with pytest.raises(ValueError):
        planner.recommend_next_acquisition([], ShopParams(), max_budget_usd=bad_budget)  # type: ignore[arg-type]


def test_evaluate_shop_rejects_unknown_item_id() -> None:
    planner = ShopProfitabilityPlanner()
    with pytest.raises(ValueError, match="UNKNOWN_CATALOG_ITEM"):
        planner.evaluate_shop(["mystery_laser_cannon"], ShopParams())
