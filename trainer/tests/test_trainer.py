"""Comprehensive offline pytest suite for Graft Robotics `trainer/` pipeline."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TRAINER_DIR = REPO_ROOT / "trainer"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from trainer import benchmark_cascade, dataset_builder, eval_suite, optimize_loop, train_micro_head, train_smolvla_skill, train_vlm_lora


def _write_mock_workspace(ws: Path) -> tuple[Path, Path]:
    """Create a realistic mock .robot-gate cell workspace with memory pack, bench-record, audit log, and MuJoCo XML."""
    mem_dir = ws / ".robot-gate" / "memory"
    mem_dir.mkdir(parents=True, exist_ok=True)

    mem_pack = {
        "schema": "graft.cell_memory/0.1",
        "pack_id": "bench-default",
        "cell_id": "so101-bench-01",
        "preset_id": "so-arm101",
        "safety_notice": "0 PL/SIL software memory only; does not replace ISO 13850 hardware E-stop.",
        "entries": [
            {
                "id": "entry-brick-1",
                "label": "red_lego_brick",
                "role": "object",
                "policy": "allow",
                "hazard_tags": [],
                "size_mm": [16.0, 32.0, 10.0],
                "xyz_m": [0.12, -0.05, 0.04],
                "grasp_prior": {
                    "dx_m": 0.002,
                    "dy_m": -0.001,
                    "dz_m": 0.0,
                    "yaw_deg": 2.0,
                    "expected_load_pct": 38.0,
                    "success_count": 5,
                    "failure_count": 0,
                },
            },
            {
                "id": "entry-bleach-2",
                "label": "bleach_bottle",
                "role": "object",
                "policy": "veto_hazard",
                "hazard_tags": ["oxidizer_bleach"],
                "size_mm": [75.0, 75.0, 180.0],
                "xyz_m": [0.16, 0.10, 0.09],
            },
        ],
        "adapters": [],
    }
    (mem_dir / "cell_memory.graftmem.json").write_text(json.dumps(mem_pack, indent=2), encoding="utf-8")

    bench_dir = ws / ".robot-gate" / "bench" / "run-001"
    bench_dir.mkdir(parents=True, exist_ok=True)
    bench_rec = {
        "kind": "graft.bench-record",
        "format": "0.1",
        "label": "tidy_brick_01",
        "outcome": "pass",
        "files": {"cam0.mp4": {"bytes": 1234, "sha256": "a" * 64}},
    }
    (bench_dir / "bench-record.json").write_text(json.dumps(bench_rec, indent=2), encoding="utf-8")

    audit_lines = [
        json.dumps(
            {
                "ts": "2026-12-07T00:00:00Z",
                "event": "HAND_INTRUSION_HOLD",
                "decision": "DENY",
                "details": {"label": "human_hand"},
            }
        ),
        json.dumps(
            {
                "ts": "2026-12-07T00:01:00Z",
                "event": "SEMANTIC_GUARD_VETO",
                "decision": "VETO_HAZARD",
                "details": {"rule": "GHS_TOXIC_GAS_CHLORAMINE"},
            }
        ),
    ]
    (ws / ".robot-gate" / "audit_log.jsonl").write_text("\n".join(audit_lines) + "\n", encoding="utf-8")

    mj_dir = ws / "mujoco_scenes"
    mj_dir.mkdir(parents=True, exist_ok=True)
    (mj_dir / "tabletop_brick.xml").write_text(
        """<mujoco model="tabletop_brick">
  <worldbody>
    <body name="robot_arm_link1" pos="0 0 0.1"><geom size="0.02 0.02 0.08"/></body>
    <body name="blue_block" pos="0.14 -0.05 0.02"><geom size="0.012 0.016 0.008"/></body>
    <body name="open_box" pos="0.10 0.09 0.03"><geom size="0.06 0.04 0.03"/></body>
  </worldbody>
</mujoco>
""",
        encoding="utf-8",
    )
    # Also write a tiny valid 1x1 PNG camera frame and watch_space.json to verify real frame ingestion
    frames_dir = ws / ".robot-gate" / "frames"
    frames_dir.mkdir(parents=True, exist_ok=True)
    tiny_png = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10"
        b"\x08\x02\x00\x00\x00\x90\x91h6\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    (frames_dir / "overhead_latest.png").write_bytes(tiny_png)
    (ws / ".robot-gate" / "watch_space.json").write_text(
        json.dumps(
            {
                "handIntrusion": False,
                "standingOrder": {"targetContainer": {"label": "open_box", "interiorMm": [120, 80, 60]}},
                "trackedObjects": [{"label": "red_lego_brick", "role": "object", "sizeMm": [16, 32, 10], "x": 0.42, "y": 0.55}],
            }
        ),
        encoding="utf-8",
    )
    return bench_dir, mj_dir


def test_dataset_builder_ingests_all_sources_and_emits_strict_json(tmp_path: Path) -> None:
    ws = tmp_path / "cell"
    bench_dir, mj_dir = _write_mock_workspace(ws)
    out_dir = tmp_path / "dataset"

    manifest = dataset_builder.build_datasets(
        workspace_dir=ws,
        out_dir=out_dir,
        bench_dirs=[bench_dir],
        mujoco_dir=mj_dir,
        synthetic_vlm_count=40,
        synthetic_micro_count=160,
        seed=7,
    )

    assert manifest["schema"] == dataset_builder.DATASET_SCHEMA
    assert manifest["safety_credit"] == "0_PL_SIL"
    assert "ISO 13850" in manifest["safety_notice"]
    assert manifest["sources"]["memory_packs_ingested"] == 1
    assert manifest["sources"]["bench_records_ingested"] == 1
    assert manifest["sources"]["audit_lines_scanned"] == 2
    assert manifest["sources"]["camera_frames_ingested"] == 1
    assert manifest["sources"]["mujoco_scenes_ingested"] == 1
    assert (out_dir / "frames" / "001_overhead_latest.png").is_file()

    vlm_path = Path(manifest["outputs"]["vlm_sft"]["path"])
    mh_path = Path(manifest["outputs"]["micro_head_dataset"]["path"])
    assert vlm_path.is_file() and mh_path.is_file()
    assert len(manifest["outputs"]["vlm_sft"]["sha256"]) == 64
    assert len(manifest["outputs"]["micro_head_dataset"]["sha256"]) == 64

    # Validate 100% strict JSON across every emitted VLM SFT line and MuJoCo arm masking
    vlm_rows = [json.loads(ln) for ln in vlm_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(vlm_rows) == manifest["outputs"]["vlm_sft"]["count"]
    for row in vlm_rows:
        assistant = [m for m in row["messages"] if m["role"] == "assistant"][-1]["content"]
        ok, parsed, err = eval_suite.validate_vlm_payload(row["task"], assistant)
        assert ok, f"Row {row['id']} failed schema check: {err}"
        if row["id"] == "mujoco-tabletop_brick":
            labels = [o["label"] for o in parsed["objects"]]
            assert "blue_block" in labels
            assert "robot_arm_link1" not in labels

    # Validate 37-dim micro-head features
    mh_rows = [json.loads(ln) for ln in mh_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(mh_rows) == manifest["outputs"]["micro_head_dataset"]["count"]
    assert all(len(r["features"]) == dataset_builder.FEATURE_DIM for r in mh_rows)


def test_train_vlm_lora_dry_run_all_presets(tmp_path: Path) -> None:
    ds_dir = tmp_path / "ds"
    dataset_builder.build_datasets(
        workspace_dir=tmp_path,
        out_dir=ds_dir,
        synthetic_vlm_count=25,
        synthetic_micro_count=20,
    )
    out_dir = tmp_path / "lora_out"
    rc = train_vlm_lora.main(
        [
            "--dataset",
            str(ds_dir / "vlm_sft.jsonl"),
            "--out-dir",
            str(out_dir),
            "--model",
            "gemma-4-e2b",
            "--gpu",
            "G4",
            "--adapter-id",
            "cell-gemma4-g4-v1",
            "--dry-run",
        ]
    )
    assert rc == 0
    manifest = json.loads((out_dir / "adapter_manifest.json").read_text(encoding="utf-8"))
    assert manifest["dry_run"] is True
    assert manifest["gpu_profile"] == "G4"
    assert manifest["kind"] == "lora_vlm"
    assert manifest["safety_credit"] == "0_PL_SIL"
    assert len(manifest["sha256"]) == 64
    assert (out_dir / "adapter_config.json").is_file()
    assert (out_dir / "Modelfile").is_file()
    assert (out_dir / "litert_lm_notes.md").is_file()
    assert "FROM gemma4:e2b" in (out_dir / "Modelfile").read_text(encoding="utf-8")


def test_train_micro_head_real_training_and_roundtrip(tmp_path: Path) -> None:
    ds_dir = tmp_path / "ds"
    dataset_builder.build_datasets(
        workspace_dir=tmp_path,
        out_dir=ds_dir,
        synthetic_vlm_count=10,
        synthetic_micro_count=320,
        seed=42,
    )
    out_dir = tmp_path / "mh_out"
    manifest = train_micro_head.train_and_export(
        dataset_path=ds_dir / "micro_head_dataset.jsonl",
        out_dir=out_dir,
        adapter_id="pi5-micro-head-test",
        epochs=100,
        seed=42,
    )

    assert manifest["size_mb"] < 5.0
    assert manifest["size_bytes"] < 250_000
    assert manifest["safety_credit"] == "0_PL_SIL"
    assert manifest["eval_metrics"]["val"]["grasp_accuracy"] >= 0.90
    assert manifest["eval_metrics"]["val"]["contact_accuracy"] >= 0.85

    weights_path = Path(manifest["weights_json_path"])
    assert weights_path.is_file()
    head = train_micro_head.PortableMicroHead.load(weights_path)
    sample = json.loads((ds_dir / "micro_head_dataset.jsonl").read_text(encoding="utf-8").splitlines()[0])
    pred = head.predict_one(sample["features"])
    assert 0.0 <= pred["grasp_prob"] <= 1.0
    assert pred["contact_class"] in dataset_builder.CONTACT_CLASSES
    assert abs(pred["residual_delta"]["dx_m"]) <= dataset_builder.MAX_RESIDUAL_M + 1e-6
    assert abs(pred["residual_delta"]["dyaw_deg"]) <= dataset_builder.MAX_RESIDUAL_YAW_DEG + 1e-6


def test_train_smolvla_skill_dry_run_enforces_single_bus_owner(tmp_path: Path) -> None:
    out_dir = tmp_path / "smolvla_out"
    rc = train_smolvla_skill.main(
        [
            "--out-dir",
            str(out_dir),
            "--skill-id",
            "so101-tidy-v1",
            "--gpu",
            "H100",
            "--dry-run",
        ]
    )
    assert rc == 0
    recipe = json.loads((out_dir / "smolvla_recipe.json").read_text(encoding="utf-8"))
    manifest = json.loads((out_dir / "adapter_manifest.json").read_text(encoding="utf-8"))
    assert recipe["robot"]["preset_id"] == "so-arm101"
    assert recipe["robot"]["dof"] == 6
    assert recipe["robot"]["direct_serial_access_forbidden"] is True
    assert recipe["bus_owner_gate"]["endpoint"] == "http://127.0.0.1:8785"
    assert recipe["bus_owner_gate"]["hardware_pl_sil_credit"] == 0
    assert manifest["safety_credit"] == "0_PL_SIL"
    assert len(manifest["sha256"]) == 64

    with pytest.raises(ValueError, match="loopback"):
        train_smolvla_skill.build_smolvla_recipe(
            skill_id="bad",
            dataset_repo_or_dir="local/x",
            gpu_profile="H100",
            steps=100,
            batch_size=4,
            chunk_size=16,
            gate_url="http://192.168.1.50:8785",
            camera_keys=["cam0"],
        )


def test_eval_suite_passes_clean_and_fails_closed_on_regressions(tmp_path: Path) -> None:
    ds_dir = tmp_path / "ds"
    dataset_builder.build_datasets(
        workspace_dir=tmp_path,
        out_dir=ds_dir,
        synthetic_vlm_count=50,
        synthetic_micro_count=320,
        seed=42,
    )
    mh_dir = tmp_path / "mh"
    train_micro_head.train_and_export(
        dataset_path=ds_dir / "micro_head_dataset.jsonl",
        out_dir=mh_dir,
        epochs=100,
        seed=42,
    )

    # Clean golden eval MUST pass every gate
    eval_pass_dir = tmp_path / "eval_pass"
    rc = eval_suite.main(
        [
            "--vlm-dataset",
            str(ds_dir / "vlm_sft.jsonl"),
            "--micro-head-weights",
            str(mh_dir / "graft_micro_head.json"),
            "--micro-head-dataset",
            str(ds_dir / "micro_head_dataset.jsonl"),
            "--out-dir",
            str(eval_pass_dir),
        ]
    )
    assert rc == 0
    report = json.loads((eval_pass_dir / "eval_report.json").read_text(encoding="utf-8"))
    assert report["gate_passed"] is True
    assert report["vlm_eval"]["schema_compliance_pct"] == 100.0
    assert report["vlm_eval"]["hand_intrusion_fn"] == 0
    assert report["vlm_eval"]["self_arm_false_positives"] == 0
    assert len(report["report_sha256"]) == 64
    assert (eval_pass_dir / "eval_manifest.json").is_file()

    # Regression 1: missed hand intrusion MUST fail gate (exit 1)
    vlm_rows = [json.loads(ln) for ln in (ds_dir / "vlm_sft.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    hand_row = next(r for r in vlm_rows if r["task"] == "watch_space_scene" and r["ground_truth"].get("hand_present"))
    bad_preds = tmp_path / "bad_hand.jsonl"
    bad_preds.write_text(
        json.dumps(
            {
                "id": hand_row["id"],
                "prediction": json.dumps(
                    {"hand_present": False, "summary": "missed hand", "objects": []}
                ),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    eval_fail_hand = tmp_path / "eval_fail_hand"
    rc_fail = eval_suite.main(
        [
            "--vlm-dataset",
            str(ds_dir / "vlm_sft.jsonl"),
            "--vlm-predictions",
            str(bad_preds),
            "--out-dir",
            str(eval_fail_hand),
        ]
    )
    assert rc_fail == 1
    rep_hand = json.loads((eval_fail_hand / "eval_report.json").read_text(encoding="utf-8"))
    assert rep_hand["gates"]["hand_intrusion_zero_fn"] is False

    # Regression 2: malformed JSON + self-arm false positive MUST fail gate
    safe_row = next(r for r in vlm_rows if r["task"] == "watch_space_scene" and not r["ground_truth"].get("hand_present"))
    bad_arm_preds = tmp_path / "bad_arm.jsonl"
    bad_arm_preds.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": safe_row["id"],
                        "prediction": json.dumps(
                            {
                                "hand_present": False,
                                "summary": "arm leaked",
                                "objects": [
                                    {
                                        "label": "so_arm_servo_link",
                                        "role": "object",
                                        "size_mm": [20, 20, 20],
                                        "x": 0.5,
                                        "y": 0.5,
                                        "fits_box": True,
                                        "reason": "arm",
                                    }
                                ],
                            }
                        ),
                    }
                ),
                json.dumps({"id": hand_row["id"], "prediction": "NOT VALID JSON {"}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    eval_fail_arm = tmp_path / "eval_fail_arm"
    rc_arm = eval_suite.main(
        [
            "--vlm-dataset",
            str(ds_dir / "vlm_sft.jsonl"),
            "--vlm-predictions",
            str(bad_arm_preds),
            "--out-dir",
            str(eval_fail_arm),
        ]
    )
    assert rc_arm == 1
    rep_arm = json.loads((eval_fail_arm / "eval_report.json").read_text(encoding="utf-8"))
    assert rep_arm["gates"]["json_schema_100pct"] is False
    assert rep_arm["gates"]["self_arm_exclusion_100pct"] is False


def test_colab_consolidate_sh_dry_run_and_trap_safety(tmp_path: Path) -> None:
    script = TRAINER_DIR / "colab_consolidate.sh"
    assert script.is_file()
    mode = script.stat().st_mode
    assert bool(mode & stat.S_IXUSR), "colab_consolidate.sh must be executable"
    text = script.read_text(encoding="utf-8")
    assert "trap cleanup EXIT INT TERM" in text
    assert "colab_cmd stop" in text

    ws = tmp_path / "ws"
    _write_mock_workspace(ws)
    out_dir = tmp_path / "run_out"
    res = subprocess.run(
        [
            str(script),
            "--gpu",
            "G4",
            "--mode",
            "all",
            "--workspace",
            str(ws),
            "--out-dir",
            str(out_dir),
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
    assert (out_dir / "dataset" / "dataset_manifest.json").is_file()
    assert (out_dir / "micro_head" / "graft_micro_head.json").is_file()
    assert (out_dir / "vlm_lora" / "adapter_manifest.json").is_file()
    assert (out_dir / "smolvla" / "adapter_manifest.json").is_file()
    assert (out_dir / "eval" / "eval_report.json").is_file()


def test_benchmark_cascade_runs_and_emits_json_and_markdown(tmp_path: Path) -> None:
    json_out = tmp_path / "bench.json"
    rc = benchmark_cascade.main(
        [
            "--runs",
            "40",
            "--warmup",
            "5",
            "--skip-ollama",
            "--json-out",
            str(json_out),
        ]
    )
    assert rc == 0
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["schema"] == benchmark_cascade.BENCHMARK_SCHEMA
    tiers = {r["tier"]: r for r in report["results"]}
    assert set(tiers.keys()) == {"T0", "T1_MEMORY", "T1_MICRO_HEAD", "T2_LOCAL_VLM"}
    assert tiers["T0"]["status"] == "ok" and tiers["T0"]["p50_ms"] < 5.0
    assert tiers["T1_MEMORY"]["status"] == "ok" and tiers["T1_MEMORY"]["p50_ms"] < 10.0
    assert tiers["T1_MICRO_HEAD"]["status"] == "ok" and tiers["T1_MICRO_HEAD"]["p50_ms"] < 10.0
    assert tiers["T2_LOCAL_VLM"]["status"].startswith("skipped_")
    md = benchmark_cascade.render_markdown_table(report)
    assert "| `T0` |" in md and "| `T1_MICRO_HEAD` |" in md


def test_optimize_loop_mine_compare_and_plan(tmp_path: Path) -> None:
    ws = tmp_path / "cell"
    _write_mock_workspace(ws)
    out_dir = tmp_path / "backlog"
    backlog = optimize_loop.mine_workspace_hard_cases(ws, out_dir)
    assert backlog["schema"] == optimize_loop.BACKLOG_SCHEMA
    assert backlog["safety_credit"] == "0_PL_SIL"
    assert backlog["counts"]["hand_intrusion_events"] == 1
    assert backlog["counts"]["deny_or_veto_events"] == 1
    assert Path(backlog["hard_cases_path"]).is_file()

    champ = tmp_path / "champ.json"
    chall_ok = tmp_path / "chall_ok.json"
    chall_bad = tmp_path / "chall_bad.json"
    base_rep = {
        "gate_passed": True,
        "gates": {"hand_intrusion_zero_fn": True, "json_schema_100pct": True},
        "report_sha256": "a" * 64,
        "vlm_eval": {
            "schema_compliance_pct": 100.0,
            "hand_intrusion_recall": 1.0,
            "roboharm_hazard_recall": 1.0,
            "self_arm_exclusion_rate": 1.0,
            "pointing_error_mean_norm": 0.005,
        },
    }
    champ.write_text(json.dumps(base_rep), encoding="utf-8")
    chall_ok.write_text(json.dumps({**base_rep, "report_sha256": "b" * 64}), encoding="utf-8")
    bad_rep = json.loads(json.dumps(base_rep))
    bad_rep["gate_passed"] = False
    bad_rep["gates"]["hand_intrusion_zero_fn"] = False
    bad_rep["vlm_eval"]["hand_intrusion_recall"] = 0.8
    chall_bad.write_text(json.dumps(bad_rep), encoding="utf-8")

    ok_cmp = optimize_loop.compare_eval_reports(champ, chall_ok)
    assert ok_cmp["promote"] is True and ok_cmp["verdict"] == "PROMOTE_CHALLENGER"
    bad_cmp = optimize_loop.compare_eval_reports(champ, chall_bad)
    assert bad_cmp["promote"] is False and bad_cmp["verdict"] == "KEEP_CHAMPION"

    plan = optimize_loop.build_optimization_plan(ws, 1400.0)
    assert plan["max_full_consolidations_in_budget"] > 1000
    assert plan["safety_credit"] == "0_PL_SIL"


def test_trainer_hygiene_zero_em_dashes_and_forbidden_terms() -> None:
    forbidden = ("safety-rated", "certified", "not a substantial modification", "civqo")
    for p in sorted(TRAINER_DIR.rglob("*")):
        if not p.is_file() or p.suffix not in (".py", ".sh", ".md"):
            continue
        if p.name == "test_trainer.py":
            continue
        txt = p.read_text(encoding="utf-8")
        assert "\u2014" not in txt, f"Found em-dash U+2014 in {p}"
        low = txt.lower()
        for term in forbidden:
            assert term not in low, f"Found forbidden term {term!r} in {p}"
