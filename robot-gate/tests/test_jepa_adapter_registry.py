"""Tests for SHA-256 pinned JEPA world-model & 360-JEPA encoder adapters in Cell Swap Memory."""

from __future__ import annotations

from pathlib import Path
import pytest

from robot_gate.cell_memory import (
    SAFETY_CREDIT_VALUE,
    VALID_ADAPTER_BACKENDS,
    VALID_ADAPTER_KINDS,
    activate_adapter,
    init_cell_memory,
    recall_entry,
    register_adapter,
    remember_entry,
    verify_cell_memory,
)


def test_jepa_adapter_kinds_and_backend_registered() -> None:
    assert "jepa_world_model" in VALID_ADAPTER_KINDS
    assert "jepa_360_encoder" in VALID_ADAPTER_KINDS
    assert "jepa_sidecar" in VALID_ADAPTER_BACKENDS


def test_pin_sign_verify_and_tamper_reject_jepa_adapters(tmp_path: Path) -> None:
    init_cell_memory(tmp_path, pack_id="microduck_jepa", cell_id="rack_a12", preset_id="microduck")

    fast_jepa_ckpt = tmp_path / ".robot-gate" / "memory" / "adapters" / "fast_jepa_v1.onnx"
    fast_jepa_ckpt.write_bytes(b"FAST_JEPA_WEIGHTS_V1_CANONICAL_BYTES")

    enc_360_ckpt = tmp_path / ".robot-gate" / "memory" / "adapters" / "jepa_360_aisle.onnx"
    enc_360_ckpt.write_bytes(b"360_JEPA_ENCODER_WEIGHTS_V1_CANONICAL")

    r1 = register_adapter(
        tmp_path,
        adapter_id="fast-jepa-planner-v1",
        kind="jepa_world_model",
        base_model="deepcybo/fast-jepa",
        backend="jepa_sidecar",
        path_or_ref=str(fast_jepa_ckpt),
        active=True,
        eval_metrics={"avg_latency_ms": 10.88, "success_rate": 0.965},
    )
    assert r1["ok"] is True
    assert r1["safety_credit"] == SAFETY_CREDIT_VALUE
    assert len(r1["adapter"]["sha256"]) == 64

    r2 = register_adapter(
        tmp_path,
        adapter_id="jepa-360-aisle-v1",
        kind="jepa_360_encoder",
        base_model="deepcybo/360-jepa",
        backend="onnxruntime",
        path_or_ref=str(enc_360_ckpt),
        active=True,
        eval_metrics={"yaw_invariance_cos": 0.99},
    )
    assert r2["ok"] is True
    assert r2["adapter_count"] == 2

    ver_ok = verify_cell_memory(tmp_path, check_adapters=True)
    assert ver_ok["valid"] is True
    assert ver_ok["adapters_ok"] is True
    assert ver_ok["safety_credit"] == SAFETY_CREDIT_VALUE

    # Tamper with local JEPA checkpoint -> fail-closed verify & activate refusal!
    fast_jepa_ckpt.write_bytes(b"TAMPERED_MALICIOUS_WEIGHTS")
    ver_bad = verify_cell_memory(tmp_path, check_adapters=True)
    assert ver_bad["valid"] is False
    assert ver_bad["adapters_ok"] is False

    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        activate_adapter(tmp_path, "fast-jepa-planner-v1", active=True)


def test_jepa_32d_embedding_query_and_monotonic_hazard_veto(tmp_path: Path) -> None:
    init_cell_memory(tmp_path, pack_id="microduck_jepa_bay", cell_id="rack_a12", preset_id="microduck")

    healthy_vec = [0.0] * 32
    healthy_vec[0] = 1.0
    faulty_vec = [0.0] * 32
    faulty_vec[1] = 1.0

    remember_entry(
        tmp_path,
        entry_id="bay_6_healthy",
        label="bay-6 healthy green cool",
        role="inspection_target",
        policy="allow",
        visual_embedding=healthy_vec,
        source_tier="T2",
    )
    remember_entry(
        tmp_path,
        entry_id="bay_6_faulty_hot",
        label="bay-6 faulty red hot rear uqd",
        role="inspection_target",
        policy="veto_hazard",
        hazard_tags=["thermal_hotspot", "rear_uqd_proud"],
        visual_embedding=faulty_vec,
        source_tier="T2",
    )

    hit = recall_entry(tmp_path, query_embedding=faulty_vec, query_label="bay-6 faulty red hot rear uqd")
    assert hit["hit"] is True
    assert hit["tier_used"] == "T1_MEMORY"
    assert hit["policy"] == "veto_hazard"
    assert "thermal_hotspot" in hit["hazard_tags"]
    assert hit["safety_credit"] == SAFETY_CREDIT_VALUE
