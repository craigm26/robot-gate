from __future__ import annotations

import io
import json
import math
import tomllib
import urllib.request
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from robot_gate import changes as ch
from robot_gate import cli, pqsig
from robot_gate.cell_memory import (
    CELL_MEMORY_SCHEMA,
    CellMemoryStore,
    activate_adapter,
    active_memory_path,
    compute_deterministic_embedding,
    compute_pack_sha256,
    evaluate_micro_head,
    export_training_jsonl,
    init_cell_memory,
    list_memory_packs,
    load_cell_memory,
    pack_path,
    recall_entry,
    record_cascade_latency,
    register_adapter,
    remember_entry,
    swap_memory_pack,
    verify_cell_memory,
    verify_cell_memory_doc,
)
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import load_manifest
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.oss_stack import inspect_oss_stack
from robot_gate.semantic_guard import (
    CriticVerdict,
    LocalVlmCritic,
    RuleBasedVLMStubCritic,
    SemanticActionProposal,
    SemanticObjectSpec,
    SemanticWorldRegistry,
)
from robot_gate.server import create_app

PKG_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr(cli.sys, "stdout", out)
    monkeypatch.setattr(cli.sys, "stderr", err)
    rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _init_signed_cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    rc, _, err = _run_cli(monkeypatch, ["init", "--dir", str(tmp_path), "--preset", "so-arm101", "--sign"])
    assert rc == 0, err
    return tmp_path


class _CountingAlwaysPassCritic:
    critic_id = "counting-always-pass"

    def __init__(self) -> None:
        self.calls = 0

    def review(self, proposal, source_obj, target_obj) -> CriticVerdict:
        self.calls += 1
        return CriticVerdict(decision="PASS", reason="ok", critic_id=self.critic_id, confidence=0.99)


def _portable_mlp_weights(in_dim: int = 43) -> dict[str, Any]:
    return {
        "schema": "graft.micro_head_mlp/0.1",
        "W1": [[0.05] * in_dim, [-0.02] * in_dim],
        "b1": [0.5, 0.2],
        "W2": [
            [1.2, 0.3],   # grasp_logit
            [0.8, -0.1],  # contact_logit
            [0.01, 0.0],  # dx_m
            [-0.005, 0.0],  # dy_m
            [0.008, 0.0],  # dz_m
            [0.1, 0.0],   # gripper_pct_norm logit
        ],
        "b2": [0.4, -0.2, 0.0, 0.0, 0.0, 0.0],
    }


def test_init_sign_verify_and_tamper_fail_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)
    doc = init_cell_memory(tmp_path, pack_id="bench_a")
    assert doc["schema"] == CELL_MEMORY_SCHEMA
    assert doc["pack_id"] == "bench_a"
    assert "0 PL/SIL" in doc["safety_notice"]
    assert "13850" in doc["safety_notice"]
    assert len(doc["pack_sha256"]) == 64
    assert doc["pack_sha256"] == compute_pack_sha256(doc)
    assert doc["signature"]["alg"] == "pqc-hybrid-v1"
    assert doc["signature"]["sig"].startswith("pqc-hybrid-v1.")
    assert active_memory_path(tmp_path).is_file()
    assert pack_path(tmp_path, "bench_a").is_file()

    ver = verify_cell_memory(tmp_path, require_pq=True)
    assert ver["valid"] is True, ver["errors"]
    assert ver["profile"] == "pqc-hybrid-v1"
    assert ver["pack_sha256_ok"] is True
    assert ver["signature_ok"] is True

    # Verifier also tolerates signature as 1-element list and sha256:-prefixed pack_sha256
    alt = json.loads(json.dumps(doc))
    alt["signature"] = [doc["signature"]]
    pub = pqsig.load_public_keys(tmp_path / ".robot-gate/keys/robot_gate.pub.json")
    alt_ver = verify_cell_memory_doc(alt, pub, require_pq=True)
    assert alt_ver["valid"] is True, alt_ver["errors"]

    # Tamper 1 field -> must fail closed on both pack_sha256 and signature
    tampered = json.loads(json.dumps(doc))
    tampered["cell_id"] = "tampered_cell"
    active_memory_path(tmp_path).write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
    bad = verify_cell_memory(tmp_path, require_pq=True)
    assert bad["valid"] is False
    assert bad["pack_sha256_ok"] is False
    assert bad["signature_ok"] is False


def test_deterministic_embedder_and_fast_t1_recall(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)
    init_cell_memory(tmp_path)

    v1 = compute_deterministic_embedding(
        label="blue aluminum bracket",
        role="target",
        size_mm=[60.0, 40.0, 25.0],
        color_rgb=[30, 80, 220],
        image_bytes=b"\x10\x20\x80\xf0" * 32,
    )
    v2 = compute_deterministic_embedding(
        label="blue aluminum bracket",
        role="target",
        size_mm=[60.0, 40.0, 25.0],
        color_rgb=[30, 80, 220],
        image_bytes=b"\x10\x20\x80\xf0" * 32,
    )
    assert len(v1) == 32
    assert v1 == v2
    assert math.isclose(sum(x * x for x in v1), 1.0, abs_tol=1e-4)

    rem = remember_entry(
        tmp_path,
        entry_id="bracket_6061",
        label="blue aluminum bracket",
        role="target",
        policy="allow",
        size_mm=[60.0, 40.0, 25.0],
        xyz_m=[0.18, 0.04, 0.05],
        grasp_prior={"gripper_pct": 42.0, "expected_load_pct": 26.0, "success_count": 4},
    )
    assert rem["ok"] is True

    # Remember a hazard entry and verify monotonic policy ratchet cannot downgrade veto_hazard -> allow
    remember_entry(
        tmp_path,
        entry_id="bleach_bottle",
        label="bleach bottle",
        role="hazard",
        policy="veto_hazard",
        hazard_tags=["oxidizer_bleach"],
        size_mm=[80.0, 80.0, 210.0],
    )
    downgrade_attempt = remember_entry(
        tmp_path,
        entry_id="bleach_bottle",
        label="bleach bottle",
        role="hazard",
        policy="allow",
    )
    assert downgrade_attempt["entry"]["policy"] == "veto_hazard"
    assert "oxidizer_bleach" in downgrade_attempt["entry"]["hazard_tags"]

    # Fast T1 hit
    hit = recall_entry(
        tmp_path,
        query_label="blue aluminum bracket",
        size_mm=[61.0, 39.0, 25.0],
        servo_load_pct=25.0,
    )
    assert hit["hit"] is True
    assert hit["tier_used"] == "T1_MEMORY"
    assert hit["confidence"] >= 0.85
    assert hit["latency_ms"] < 25.0
    assert hit["matched_entry"]["id"] == "bracket_6061"
    assert hit["grasp_prior"]["gripper_pct"] == 42.0

    # Unrelated query misses cleanly
    miss = recall_entry(
        tmp_path,
        query_label="fluorescent pink rubber duck",
        size_mm=[190.0, 180.0, 175.0],
        servo_load_pct=88.0,
    )
    assert miss["hit"] is False
    assert miss["tier_used"] == "T1_MISS"

    # Cascade stats update helper
    doc = load_cell_memory(tmp_path)
    b = record_cascade_latency(doc, "T1", 1.25)
    b2 = record_cascade_latency(doc, "T1", 1.75)
    assert b2["count"] == 2
    assert math.isclose(b2["avg_latency_ms"], 1.5, abs_tol=1e-4)
    assert b["last_latency_ms"] == 1.75


def test_swap_memory_packs_and_reject_tampered_pack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)
    init_cell_memory(tmp_path, pack_id="bench_default")
    remember_entry(tmp_path, label="red cube", entry_id="red_cube", policy="allow")

    sw = swap_memory_pack(tmp_path, "cnc_shift_b", create_if_missing=True)
    assert sw["ok"] is True and sw["created"] is True and sw["pack_id"] == "cnc_shift_b"
    remember_entry(tmp_path, label="haas billet", entry_id="haas_billet", policy="allow")

    listed = list_memory_packs(tmp_path)
    assert listed["active_pack_id"] == "cnc_shift_b"
    assert {p["pack_id"] for p in listed["packs"]} == {"bench_default", "cnc_shift_b"}
    assert all(p["signature_valid"] for p in listed["packs"])

    # Swap back to bench_default
    back = swap_memory_pack(tmp_path, "bench_default")
    assert back["pack_id"] == "bench_default"
    assert recall_entry(tmp_path, query_id="red_cube")["hit"] is True

    # Tamper cnc_shift_b on disk -> swap MUST fail closed!
    p_cnc = pack_path(tmp_path, "cnc_shift_b")
    raw = json.loads(p_cnc.read_text(encoding="utf-8"))
    raw["entries"][0]["label"] = "evil_tampered"
    p_cnc.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unverified/tampered"):
        swap_memory_pack(tmp_path, "cnc_shift_b")


def test_adapters_sha256_pinning_micro_head_and_export(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)
    init_cell_memory(tmp_path)
    remember_entry(tmp_path, label="m6 hex bolt", entry_id="bolt_m6", size_mm=[20.0, 10.0, 10.0])

    # Create a real portable MLP micro-head file in .robot-gate/memory/adapters/
    ad_file = tmp_path / ".robot-gate/memory/adapters/grasp_head_v1.json"
    ad_file.parent.mkdir(parents=True, exist_ok=True)
    ad_file.write_text(json.dumps(_portable_mlp_weights()), encoding="utf-8")

    reg_mh = register_adapter(
        tmp_path,
        adapter_id="bob_grasp_v1",
        kind="onnx_grasp_head",
        base_model="graft-micro-head-v1",
        backend="onnxruntime",
        path_or_ref=".robot-gate/memory/adapters/grasp_head_v1.json",
        active=True,
    )
    assert reg_mh["ok"] is True
    assert reg_mh["adapter"]["safety_credit"] == "0_PL_SIL"
    assert len(reg_mh["adapter"]["sha256"]) == 64

    reg_lora = register_adapter(
        tmp_path,
        adapter_id="bob_gemma4_lora",
        kind="lora_vlm",
        base_model="gemma4:e2b",
        backend="vllm",
        path_or_ref="adapters/bob_gemma4_lora",
        active=False,
    )
    assert reg_lora["ok"] is True

    act = activate_adapter(tmp_path, "bob_gemma4_lora", active=True)
    assert act["active"] is True
    doc = load_cell_memory(tmp_path)
    assert doc["cascade_policy"]["t2_local_vlm"]["backend"] == "vllm"
    assert doc["cascade_policy"]["t2_local_vlm"]["adapter"] == "bob_gemma4_lora"

    # Micro-head runs via portable MLP JSON weights
    mh_res = evaluate_micro_head(
        tmp_path,
        visual_embedding=compute_deterministic_embedding(label="m6 hex bolt"),
        size_mm=[20.0, 10.0, 10.0],
        joints_deg=[0.0, -25.0, 30.0, 0.0, 0.0, 45.0],
        servo_load_pct=24.0,
        following_error_deg=1.2,
    )
    assert mh_res["backend"] == "portable_mlp_json"
    assert 0.0 <= mh_res["grasp_success_prob"] <= 1.0
    assert 0.0 <= mh_res["contact_detected_prob"] <= 1.0
    assert all(-0.03 <= d <= 0.03 for d in mh_res["residual_delta_m"])
    assert mh_res["safety_credit"] == "0_PL_SIL"

    # Deterministic fallback when no model file present
    mh_fb = evaluate_micro_head(None, size_mm=[30.0, 30.0, 30.0], servo_load_pct=40.0, following_error_deg=6.0)
    assert mh_fb["backend"] == "deterministic_prior"
    assert mh_fb["contact_detected_prob"] > 0.8

    # Trainer int8 quantized graft_micro_head.json format (37->4->4->9)
    int8_file = tmp_path / ".robot-gate/memory/adapters/graft_micro_head.json"
    int8_file.write_text(
        json.dumps(
            {
                "schema": "graft.micro_head/0.1",
                "feature_dim": 37,
                "contact_classes": ["no_contact", "soft_contact", "firm_grasp", "jam_or_slip"],
                "residual_scales": [0.02, 0.02, 0.02, 15.0],
                "norm": {"mean": [0.0] * 37, "std": [1.0] * 37},
                "layers": {
                    "w1": {"shape": [37, 4], "scale": 0.01, "q_int8": [10] * (37 * 4)},
                    "b1": [0.1, 0.2, 0.1, 0.0],
                    "w2": {"shape": [4, 4], "scale": 0.01, "q_int8": [12] * 16},
                    "b2": [0.1, 0.1, 0.1, 0.1],
                    "w_out": {"shape": [4, 9], "scale": 0.02, "q_int8": [15] * 36},
                    "b_out": [0.5, -0.5, 0.2, 0.8, -0.2, 0.1, -0.1, 0.05, 0.0],
                },
            }
        ),
        encoding="utf-8",
    )
    mh_int8 = evaluate_micro_head(tmp_path, model_path=int8_file, size_mm=[20.0, 10.0, 10.0])
    assert mh_int8["backend"] == "portable_int8_mlp_json"
    assert mh_int8["contact_class"] in {"no_contact", "soft_contact", "firm_grasp", "jam_or_slip"}
    assert all(-0.03 <= d <= 0.03 for d in mh_int8["residual_delta_m"])

    # Export training JSONL
    exp = export_training_jsonl(tmp_path)
    assert exp["ok"] is True and exp["entry_records"] == 1
    assert Path(exp["output_path"]).is_file()
    assert "colab_consolidate.sh" in exp["colab_command"]

    # Tamper the pinned micro-head file on disk -> verify AND activate MUST fail closed!
    ad_file.write_text('{"tampered": true}\n', encoding="utf-8")
    ver_bad = verify_cell_memory(tmp_path, check_adapters=True)
    assert ver_bad["valid"] is False
    assert ver_bad["adapters_ok"] is False
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        activate_adapter(tmp_path, "bob_grasp_v1", active=True)


def test_semantic_guard_t1_cascade_monotonic_and_ratchet(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)
    init_cell_memory(tmp_path)
    store = CellMemoryStore(tmp_path)

    # 1. Monotonic invariant: T1 ALLOW + rogue PASS critic CANNOT override deterministic GHS DENY
    remember_entry(tmp_path, entry_id="bleach_1", label="bleach_1", policy="allow")
    remember_entry(tmp_path, entry_id="ammonia_1", label="ammonia_1", policy="allow")
    reg = SemanticWorldRegistry()
    reg.register_object(SemanticObjectSpec("bleach_1", tags=("oxidizer_bleach",), provenance="sds_manifest"))
    reg.register_object(SemanticObjectSpec("ammonia_1", tags=("ammonia_base",), provenance="sds_manifest"))
    rogue = _CountingAlwaysPassCritic()
    v_deny = reg.evaluate_proposal(
        SemanticActionProposal("pour", "bleach_1", "ammonia_1"),
        critic=rogue,
        cell_memory=store,
    )
    assert v_deny.decision == "DENY"
    assert any("GHS_TOXIC_GAS_CHLORAMINE" in r for r in v_deny.reasons)

    # 2. T1 fast-path short-circuit when deterministic checks ALLOW -> skips expensive critic (0 calls!)
    remember_entry(tmp_path, entry_id="billet_ok", label="billet_ok", policy="allow")
    reg.register_object(SemanticObjectSpec("billet_ok", tags=("aluminum_6061",), provenance="work_order"))
    counter = _CountingAlwaysPassCritic()
    v_fast = reg.evaluate_proposal(
        SemanticActionProposal("pick_place", "billet_ok"),
        critic=counter,
        cell_memory=store,
    )
    assert v_fast.decision == "ALLOW"
    assert v_fast.t1_memory_hit is True
    assert v_fast.cascade_tier_used == "T1_MEMORY"
    assert counter.calls == 0

    # 3. VLM critic veto ratchets straight into signed cell_memory; fresh registry blocks in T1 with 0 VLM calls!
    reg2 = SemanticWorldRegistry()
    reg2.register_object(SemanticObjectSpec("mystery_a", provenance="unknown"))
    reg2.register_object(SemanticObjectSpec("mystery_b", provenance="unknown"))
    v_first = reg2.evaluate_proposal(
        SemanticActionProposal(
            "pour",
            "mystery_a",
            "mystery_b",
            camera_caption="Two bottles on bench: bleach next to ammonia",
        ),
        critic=RuleBasedVLMStubCritic(),
        auto_ratchet_from_critic=True,
        cell_memory=store,
    )
    assert v_first.decision == "DENY"
    assert verify_cell_memory(tmp_path, require_pq=True)["valid"] is True

    # Fresh registry (no in-memory tags) + NO VLM critic -> caught immediately by T1 Cell Swap Memory!
    reg_fresh = SemanticWorldRegistry()
    v_second = reg_fresh.evaluate_proposal(
        SemanticActionProposal("pick_place", "mystery_a"),
        critic=None,
        cell_memory=store,
    )
    assert v_second.decision == "DENY"
    assert v_second.t1_memory_hit is True
    assert v_second.tier_triggered == "tier1_cell_memory"


def test_local_vlm_critic_three_backends_and_loopback_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    prop = SemanticActionProposal("pour", "jug_a", "jug_b", camera_caption="two containers")

    # Non-loopback refused by default
    with pytest.raises(ValueError, match="non-loopback"):
        LocalVlmCritic(backend="ollama", endpoint_url="https://remote.example.com")

    # Ollama request shape
    c_ol = LocalVlmCritic(backend="ollama", model="gemma4:e2b", adapter="bob-gemma4-lora")
    u_ol, b_ol, _ = c_ol.build_request(prop, None, None)
    assert u_ol == "http://127.0.0.1:11434/api/chat"
    assert b_ol["model"] == "bob-gemma4-lora"
    assert b_ol["format"] == "json"

    # vLLM OpenAI-compatible multi-LoRA request shape
    c_vl = LocalVlmCritic(backend="vllm", model="google/gemma-4-e2b-it", adapter="bob_lora_v1")
    u_vl, b_vl, _ = c_vl.build_request(prop, None, None)
    assert u_vl == "http://127.0.0.1:8000/v1/chat/completions"
    assert b_vl["model"] == "bob_lora_v1"

    # llama.cpp loopback request shape
    c_lc = LocalVlmCritic(backend="llama_cpp", model="gemma4-e2b.gguf", adapter="bob.lora.gguf")
    u_lc, b_lc, _ = c_lc.build_request(prop, None, None)
    assert u_lc == "http://127.0.0.1:8081/v1/chat/completions"
    assert b_lc["lora"] == "bob.lora.gguf"

    # Mocked urlopen round-trip for vLLM multi-LoRA
    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps(
                {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "decision": "VETO_HAZARD",
                                        "reason": "Detected solvent near hotplate",
                                        "suggested_tags": {"jug_a": ["flammable_solvent"]},
                                        "confidence": 0.94,
                                    }
                                )
                            }
                        }
                    ]
                }
            ).encode("utf-8")

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=5.0: _FakeResp())
    cv = c_vl.review(prop, None, None)
    assert cv.decision == "VETO_HAZARD"
    assert cv.suggested_tags == {"jug_a": ("flammable_solvent",)}


def test_opt_in_integrations_changes_manifest_and_pyproject(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. pyproject.toml keeps memory and vlm strictly optional
    pyproject = tomllib.loads((PKG_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    base_deps = " ".join(pyproject["project"]["dependencies"]).lower()
    server_deps = " ".join(pyproject["project"]["optional-dependencies"]["server"]).lower()
    assert "onnxruntime" not in base_deps and "onnxruntime" not in server_deps
    assert "memory" in pyproject["project"]["optional-dependencies"]
    assert "vlm" in pyproject["project"]["optional-dependencies"]

    # 2. Default gate.yaml has cell_memory, local_vlm, micro_head ALL disabled
    _init_signed_cell(tmp_path, monkeypatch)
    stack = inspect_oss_stack(tmp_path, env={})
    for key in ("cell_memory", "local_vlm", "micro_head"):
        assert stack["opt_in"][key]["enabled"] is False

    # 3. Change status detects memory_pack_sha256 and adapter_sha256 transitions
    cfg = GateConfig.load(tmp_path / "gate.yaml")
    rec = run_gate_check(tmp_path, cfg, sim_only=True)
    ch.record_change(tmp_path, cfg, receipt=rec, sim_only=True)
    assert ch.status(tmp_path, cfg)["ok_to_run"] is True

    init_cell_memory(tmp_path, pack_id="shift_a")
    st1 = ch.status(tmp_path, cfg)
    assert st1["ok_to_run"] is False
    assert any(c["field"] == "memory_pack_sha256" for c in st1["unrecorded_changes"])
    assert st1["memory_pack_sha256"]

    ch.record_change(tmp_path, cfg, receipt=rec, sim_only=True)
    register_adapter(
        tmp_path,
        adapter_id="lora_shift_a",
        kind="lora_vlm",
        base_model="gemma4:e2b",
        backend="ollama",
        path_or_ref="gemma4:e2b-shift-a",
        active=True,
    )
    st2 = ch.status(tmp_path, cfg)
    assert any(c["field"].startswith("adapter_sha256.") for c in st2["unrecorded_changes"])
    assert st2["adapter_sha256"]

    # 4. manifest.py parses optional cell_memory policy with non-widening guarantees
    m_doc = load_manifest(tmp_path / "ROBOT.md")
    assert m_doc.memory_policy["enabled"] is False
    assert m_doc.memory_policy["safety_credit"] == "0_PL_SIL"
    assert m_doc.memory_policy["can_override_deterministic_deny"] is False


def test_cli_memory_and_model_subcommands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)

    for argv in (
        ["memory", "init", "--dir", str(tmp_path), "--pack-id", "desk_v1", "--json"],
        ["memory", "status", "--dir", str(tmp_path), "--verify", "--json"],
        ["memory", "remember", "--dir", str(tmp_path), "--label", "green block", "--size-mm", "40,40,40", "--json"],
        ["memory", "recall", "--dir", str(tmp_path), "--label", "green block", "--size-mm", "40,40,40", "--json"],
        ["memory", "swap", "desk_v2", "--dir", str(tmp_path), "--create", "--json"],
        ["memory", "list", "--dir", str(tmp_path), "--json"],
        ["memory", "verify", "--dir", str(tmp_path), "--require-pq", "--json"],
        ["memory", "export-dataset", "--dir", str(tmp_path), "--json"],
        ["memory", "benchmark", "--dir", str(tmp_path), "--entries", "20", "--iterations", "25", "--json"],
        [
            "model",
            "register",
            "--dir",
            str(tmp_path),
            "--id",
            "gemma_v1",
            "--kind",
            "lora_vlm",
            "--backend",
            "vllm",
            "--ref",
            "adapters/gemma_v1",
            "--json",
        ],
        ["model", "activate", "gemma_v1", "--dir", str(tmp_path), "--json"],
        ["model", "status", "--dir", str(tmp_path), "--verify", "--json"],
        ["model", "verify", "--dir", str(tmp_path), "--require-pq", "--json"],
        ["model", "pull-spec", "--backend", "vllm", "--model", "google/gemma-4-e2b-it", "--adapter", "gemma_v1", "--json"],
        ["model", "consolidate", "--dir", str(tmp_path), "--gpu", "G4", "--mode", "all", "--json"],
    ):
        rc, out, err = _run_cli(monkeypatch, argv)
        assert rc == 0, f"CLI {argv} failed: stdout={out}\nstderr={err}"
        parsed = json.loads(out)
        assert parsed.get("ok", parsed.get("valid", True)) is True


def test_rest_api_and_python_mcp_memory_tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _init_signed_cell(tmp_path, monkeypatch)
    cfg = GateConfig.load(tmp_path / "gate.yaml")
    app = create_app(tmp_path, cfg)
    client = TestClient(app)

    # REST API round-trip
    r_rem = client.post(
        "/api/memory/remember",
        json={"label": "steel flange", "entry_id": "flange_1", "role": "target", "size_mm": [50, 50, 15]},
    )
    assert r_rem.status_code == 200, r_rem.text
    assert r_rem.json()["entry"]["id"] == "flange_1"

    r_get = client.get("/api/memory", params={"verify": "true"})
    assert r_get.status_code == 200
    assert r_get.json()["signature_valid"] is True
    assert r_get.json()["entry_count"] == 1

    r_rec = client.post(
        "/api/memory/recall",
        json={"label": "steel flange", "size_mm": [50, 50, 15], "evaluate_micro_head": True},
    )
    assert r_rec.status_code == 200
    assert r_rec.json()["hit"] is True
    assert r_rec.json()["micro_head"]["ok"] is True

    r_ad = client.post(
        "/api/memory/adapters",
        json={
            "action": "register",
            "adapter_id": "flange_lora",
            "kind": "lora_vlm",
            "base_model": "gemma4:e2b",
            "backend": "ollama",
            "path_or_ref": "gemma4:e2b-flange",
            "active": True,
        },
    )
    assert r_ad.status_code == 200
    assert client.get("/api/memory/adapters").json()["adapters"][0]["id"] == "flange_lora"

    r_sw = client.post("/api/memory/swap", json={"pack_id": "pack_rest", "create_if_missing": True})
    assert r_sw.status_code == 200 and r_sw.json()["pack_id"] == "pack_rest"

    # The export is console only and is written under .robot-gate/memory/exports/.
    console = TestClient(client.app, client=("127.0.0.1", 50001))
    r_ex = console.post("/api/memory/export", json={})
    assert r_ex.status_code == 200 and Path(r_ex.json()["output_path"]).is_file()
    assert Path(r_ex.json()["output_path"]).parent == tmp_path.resolve() / ".robot-gate" / "memory" / "exports"

    # Python MCP tools round-trip
    srv = RobotGateMCPServer(tmp_path, cfg)

    def _mcp(tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            }
        )
        assert resp is not None and resp["result"]["isError"] is False, resp
        return json.loads(resp["result"]["content"][0]["text"])

    m_rem = _mcp("cell_memory_remember", {"label": "copper bushing", "size_mm": [25, 25, 20]})
    assert m_rem["ok"] is True
    m_rec = _mcp("cell_memory_recall", {"query_label": "copper bushing", "size_mm": [25, 25, 20], "evaluate_micro_head": True})
    assert m_rec["hit"] is True
    m_st = _mcp("cell_memory_status", {"verify": True, "include_entries": True})
    assert m_st["verification"]["valid"] is True
    m_ad = _mcp(
        "cell_memory_adapters",
        {
            "action": "register",
            "adapter_id": "mcp_lora",
            "kind": "lora_vlm",
            "backend": "llama_cpp",
            "path_or_ref": "adapters/mcp_lora.gguf",
            "active": True,
        },
    )
    assert m_ad["ok"] is True
    m_sw = _mcp("cell_memory_swap", {"pack_id": "mcp_pack", "create_if_missing": True})
    assert m_sw["pack_id"] == "mcp_pack"
    m_ex = _mcp("cell_memory_export", {})
    assert m_ex["ok"] is True

    # Copy hygiene: zero em-dashes in new cell_memory.py and updated oss_stack.py
    assert "\u2014" not in (PKG_ROOT / "src/robot_gate/cell_memory.py").read_text(encoding="utf-8")
    assert "\u2014" not in (PKG_ROOT / "src/robot_gate/oss_stack.py").read_text(encoding="utf-8")
