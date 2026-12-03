"""Comprehensive tests for Change Check M4, EU 2023/1230 compliance profile, Vault change sync, and wrist_roll parity."""

from __future__ import annotations

import csv
import io
import json
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import changes as ch
from robot_gate import foreseen as fs
from robot_gate import server, sts3215
from robot_gate.audit import sha256_canonical
from robot_gate.cli import main as cli_main
from robot_gate.compliance_pack import generate_compliance_pack, verify_compliance_pack
from robot_gate.eu_compliance import (
    DRAFT_BANNER,
    EU_PROFILE_NAME,
    HARDWARE_BOUNDARY_FILENAME,
    SAFEXPERT_CSV_COLUMNS,
    build_hardware_safety_boundary_template,
    validate_hardware_safety_boundary,
)
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.vault_client import (
    build_vault_change_payload,
    push_change_chain_to_vault,
    push_change_to_vault,
)

EMB = "so_arm101"
GRIPPER = {"name": "gripper", "family": "parallel_2f", "max_payload_kg": 0.3}
SUCTION = {"name": "suction", "family": "vacuum_suction", "max_payload_kg": 0.2}

FORESEEN_DOC: dict[str, Any] = {
    "version": "0.1-draft",
    "declared_by": "Beispiel Integrator GmbH",
    "declared_on": "2026-11-30",
    "risk_assessment_ref": "RA-2027-014 rev B",
    "rules": [
        {"kind": "limits", "direction": "tighter_only"},
        {
            "kind": "tool",
            "allowed_tools": [dict(GRIPPER), dict(SUCTION)],
            "max_payload_kg": 0.5,
            "allow_remove": True,
        },
        {"kind": "hardware", "remeasure": True},
        {"kind": "task", "paths": ["skills/*"]},
        {"kind": "checks", "allow_added": True},
        {"kind": "behaviour", "sources": ["prompt", "model"], "requires": ["envelope_unchanged"]},
        {"kind": "software", "log_only": True, "review_on": "major_version"},
    ],
}


def _manifest_data() -> dict[str, Any]:
    d = yaml.safe_load(render_preset_manifest("so-arm101", organization="Beispiel Integrator GmbH"))
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER)]
    d["rrn"] = "RRN-000000000016"
    return d


def _write_manifest(root: Path, cfg: GateConfig, data: dict[str, Any]) -> None:
    m = root / cfg.manifest_path
    m.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    sign_manifest(m, root / cfg.private_key_path, cfg.signing_kid)  # type: ignore[operator]


def _setup_eu_cell(root: Path) -> tuple[GateConfig, dict[str, Any]]:
    """Bootstrap a signed cell with baseline + confirmed signed foreseen_changes.yaml + behaviour.yaml."""
    cfg = GateConfig(embodiment=EMB, require_signed_manifest=True, signing_kid="eu-cell-1")
    generate_ed25519_keypair(root / cfg.private_key_path, root / cfg.public_key_path)  # type: ignore[operator]
    cfg.save(root / "gate.yaml")
    data = _manifest_data()
    _write_manifest(root, cfg, data)
    emb = load_manifest(root / cfg.manifest_path).get_embodiment(EMB)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    (root / "prompts").mkdir(parents=True, exist_ok=True)
    (root / "prompts" / "system.md").write_text("Pick parts from tray A.\n", encoding="utf-8")
    (root / "behaviour.yaml").write_text(
        yaml.safe_dump(
            {"sources": [{"name": "system", "kind": "prompt", "path": "prompts/system.md"}]},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    # Record #1: baseline
    receipt1 = run_gate_check(root, cfg, sim_only=True)
    res1 = ch.record_change(root, cfg, receipt=receipt1, sim_only=True)
    assert res1.record is not None and res1.record["verdict"] == "baseline"

    # Declare and sign foreseen_changes.yaml -> record #2 (review) -> confirm -> record #3 (confirmed)
    fpath = root / cfg.foreseen_path
    fpath.write_text(yaml.safe_dump(FORESEEN_DOC, sort_keys=False), encoding="utf-8")
    fs.sign(fpath, root / cfg.private_key_path, cfg.signing_kid)  # type: ignore[operator]
    receipt2 = run_gate_check(root, cfg, sim_only=True)
    res2 = ch.record_change(root, cfg, receipt=receipt2, sim_only=True)
    assert res2.record is not None and res2.record["verdict"] == "review"
    ch.decide(root, cfg, seq=2, decision="confirmed", by="role:safety_lead_eu", note="Initial foreseen declaration")
    return cfg, data


# ---------------------------------------------------------------- per-approver Ed25519 signing


def test_per_approver_ed25519_signing_and_pseudonymized_role_token(tmp_path: Path) -> None:
    cfg, data = _setup_eu_cell(tmp_path)
    approver_priv = tmp_path / "approver_shift_a.key.pem"
    approver_pub = tmp_path / "approver_shift_a.pub.pem"
    generate_ed25519_keypair(approver_priv, approver_pub)

    # Make a looser limit change -> review (#4)
    data["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.5
    _write_manifest(tmp_path, cfg, data)
    rec4 = ch.record_change(tmp_path, cfg, receipt=run_gate_check(tmp_path, cfg, sim_only=True), sim_only=True).record
    assert rec4 is not None and rec4["verdict"] == "review"
    assert rec4["foreseen_changes_sha256"] == rec4["foreseen"]["sha256"]

    # Confirm with per-approver Ed25519 key and GDPR/Betriebsrat pseudonymized role token
    rec5, _ = ch.decide(
        tmp_path,
        cfg,
        seq=4,
        decision="confirmed",
        approver_id="role:cell_tech_shift_a",
        approver_key_path=approver_priv,
        note="Verified against RA-2027-014 rev B addendum",
    )
    assert rec5["verdict"] == "confirmed"
    assert rec5["decision"]["by"] == "role:cell_tech_shift_a"
    assert rec5["decision"]["approver_id"] == "role:cell_tech_shift_a"
    assert rec5["decision"]["approver_kid"] == "role:cell_tech_shift_a"
    assert rec5["decision"]["signed_with"] == "cell+approver"
    assert rec5["foreseen_changes_sha256"] is not None
    assert len(rec5["signature"]) == 2
    assert rec5["signature"][0]["alg"] == "pqc-hybrid-v1"
    assert rec5["signature"][1]["alg"] == "pqc-hybrid-v1"
    assert rec5["signature"][1]["role"] == "approver"
    assert rec5["signature"][1]["approver_id"] == "role:cell_tech_shift_a"
    assert rec5["signature"][1]["kid"] == "role:cell_tech_shift_a"

    cell_pub = tmp_path / cfg.public_key_path  # type: ignore[operator]
    # Passes with cell pub + matching approver pub
    ok_res = ch.verify_change_log(
        tmp_path,
        cell_pub,
        approver_public_keys={"role:cell_tech_shift_a": approver_pub},
        require_approver_keys=True,
    )
    assert ok_res.valid and ok_res.count == 5

    # Fails closed when require_approver_keys=True and approver key missing
    missing_res = ch.verify_change_log(tmp_path, cell_pub, require_approver_keys=True)
    assert not missing_res.valid and "approver public key missing" in (missing_res.error or "")

    # Fails closed when verified against a different approver key
    wrong_priv, wrong_pub = tmp_path / "wrong.key.pem", tmp_path / "wrong.pub.pem"
    generate_ed25519_keypair(wrong_priv, wrong_pub)
    bad_res = ch.verify_change_log(
        tmp_path,
        cell_pub,
        approver_public_keys={"role:cell_tech_shift_a": wrong_pub},
        require_approver_keys=True,
    )
    assert not bad_res.valid and "approver signature" in (bad_res.error or "")

    # CLI verify with --approver-pubkey passes
    assert cli_main(["change", "verify", "--dir", str(tmp_path), "--approver-pubkey", str(approver_pub)]) == 0


def test_cli_confirm_with_approver_key_and_role_token(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg, data = _setup_eu_cell(tmp_path)
    ap_priv, ap_pub = tmp_path / "ap.key.pem", tmp_path / "ap.pub.pem"
    generate_ed25519_keypair(ap_priv, ap_pub)

    data["embodiments"][EMB]["max_contact_force_n"] = 45.0
    _write_manifest(tmp_path, cfg, data)
    assert cli_main(["change", "--dir", str(tmp_path)]) == 0
    capsys.readouterr()

    rc = cli_main(
        [
            "change",
            "confirm",
            "4",
            "--dir",
            str(tmp_path),
            "--approver-id",
            "role:shift_supervisor_b",
            "--approver-key",
            str(ap_priv),
            "--note",
            "Approved via CLI",
            "--json",
        ]
    )
    assert rc == 0
    rec = json.loads(capsys.readouterr().out)
    assert rec["decision"]["signed_with"] == "cell+approver"
    assert rec["decision"]["approver_id"] == "role:shift_supervisor_b"
    assert cli_main(["change", "verify", "--dir", str(tmp_path), "--approver-pubkey", str(ap_pub)]) == 0


# ---------------------------------------------------------------- robot-gate check enforcement


def test_robot_gate_check_enforces_change_check_when_foreseen_exists(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg, data = _setup_eu_cell(tmp_path)

    # Clean accepted state -> robot-gate check --sim-only PASSES with change_control stage
    assert cli_main(["check", "--dir", str(tmp_path), "--sim-only", "--json"]) == 0
    receipt_ok = json.loads(capsys.readouterr().out)
    assert receipt_ok["sim_only_passed"] is True
    stage_names = [s["name"] for s in receipt_ok["stages"]]
    assert "change_control" in stage_names

    # Unrecorded edit -> robot-gate check --sim-only MUST REFUSE (exit 1)
    data["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.5
    _write_manifest(tmp_path, cfg, data)
    assert cli_main(["check", "--dir", str(tmp_path), "--sim-only", "--json"]) == 1
    receipt_unrec = json.loads(capsys.readouterr().out)
    assert receipt_unrec["sim_only_passed"] is False
    cc_stage = next(s for s in receipt_unrec["stages"] if s["name"] == "change_control")
    assert cc_stage["status"] == "FAIL"
    assert "not recorded yet" in cc_stage["summary"]

    # Record the looser edit -> verdict is `review`; robot-gate check MUST STILL REFUSE while review is open
    assert cli_main(["change", "--dir", str(tmp_path)]) == 0
    capsys.readouterr()
    assert cli_main(["check", "--dir", str(tmp_path), "--sim-only", "--json"]) == 1
    receipt_rev = json.loads(capsys.readouterr().out)
    cc_rev = next(s for s in receipt_rev["stages"] if s["name"] == "change_control")
    assert cc_rev["status"] == "FAIL"
    assert "waiting for a person" in cc_rev["summary"]

    # Confirm the review -> robot-gate check PASSES again
    assert cli_main(["change", "confirm", "4", "--dir", str(tmp_path), "--by", "role:cell_tech_shift_a"]) == 0
    capsys.readouterr()
    assert cli_main(["check", "--dir", str(tmp_path), "--sim-only"]) == 0


# ---------------------------------------------------------------- fixture cells per change kind (inside vs just past)


def test_fixture_cells_each_change_kind_inside_and_just_past(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # 1. limits: tighter (0.20) inside vs looser (0.36) just past
    r_lim = tmp_path / "kind_limits"
    r_lim.mkdir()
    cfg, d = _setup_eu_cell(r_lim)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.20
    _write_manifest(r_lim, cfg, d)
    rec_in = ch.record_change(r_lim, cfg, receipt=run_gate_check(r_lim, cfg, sim_only=True), sim_only=True).record
    assert rec_in is not None and rec_in["verdict"] == "inside"
    assert "declared on 2026-11-30 by Beispiel Integrator GmbH" in rec_in["verdict_note"]
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.21
    _write_manifest(r_lim, cfg, d)
    rec_out = ch.record_change(r_lim, cfg, receipt=run_gate_check(r_lim, cfg, sim_only=True), sim_only=True).record
    assert rec_out is not None and rec_out["verdict"] == "review"

    # 2. tool: declared suction (0.2 kg) inside vs suction 0.21 kg just past
    r_tool = tmp_path / "kind_tool"
    r_tool.mkdir()
    cfg, d = _setup_eu_cell(r_tool)
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER), dict(SUCTION)]
    _write_manifest(r_tool, cfg, d)
    assert ch.record_change(r_tool, cfg, receipt=run_gate_check(r_tool, cfg, sim_only=True), sim_only=True).record["verdict"] == "inside"  # type: ignore[index]
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER), dict(SUCTION, max_payload_kg=0.21)]
    _write_manifest(r_tool, cfg, d)
    assert ch.record_change(r_tool, cfg, receipt=run_gate_check(r_tool, cfg, sim_only=True), sim_only=True).record["verdict"] == "review"  # type: ignore[index]

    # 3. hardware: same-actuator remeasure inside vs added actuator review
    r_hw = tmp_path / "kind_hw"
    r_hw.mkdir()
    cfg, _ = _setup_eu_cell(r_hw)
    prof = r_hw / cfg.hardware_profile_path
    raw = json.loads(prof.read_text(encoding="utf-8"))
    raw["actuators"][0]["temp_c"] += 1
    prof.write_text(json.dumps(raw), encoding="utf-8")
    assert ch.record_change(r_hw, cfg, receipt=run_gate_check(r_hw, cfg, sim_only=True), sim_only=True).record["verdict"] == "inside"  # type: ignore[index]
    raw["actuators"].append(dict(raw["actuators"][0], name="aux_axis"))
    prof.write_text(json.dumps(raw), encoding="utf-8")
    assert ch.record_change(r_hw, cfg, receipt=run_gate_check(r_hw, cfg, sim_only=True), sim_only=True).record["verdict"] == "review"  # type: ignore[index]

    # 4. task: skills/pick.yaml inside vs policies/custom.yaml just past
    r_task = tmp_path / "kind_task"
    r_task.mkdir()
    cfg, _ = _setup_eu_cell(r_task)
    (r_task / "skills").mkdir()
    (r_task / "skills" / "pick.yaml").write_text("steps: [move]\n", encoding="utf-8")
    assert ch.record_change(r_task, cfg, receipt=run_gate_check(r_task, cfg, sim_only=True), sim_only=True).record["verdict"] == "inside"  # type: ignore[index]
    (r_task / "policies").mkdir()
    (r_task / "policies" / "custom.yaml").write_text("x: 1\n", encoding="utf-8")
    assert ch.record_change(r_task, cfg, receipt=run_gate_check(r_task, cfg, sim_only=True), sim_only=True).record["verdict"] == "review"  # type: ignore[index]

    # 5. behaviour: prompt change with envelope unchanged inside vs prompt + envelope change review
    r_beh = tmp_path / "kind_beh"
    r_beh.mkdir()
    cfg, d = _setup_eu_cell(r_beh)
    (r_beh / "prompts" / "system.md").write_text("Pick parts from tray B.\n", encoding="utf-8")
    assert ch.record_change(r_beh, cfg, receipt=run_gate_check(r_beh, cfg, sim_only=True), sim_only=True).record["verdict"] == "inside"  # type: ignore[index]
    (r_beh / "prompts" / "system.md").write_text("Pick parts from tray C.\n", encoding="utf-8")
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.25
    _write_manifest(r_beh, cfg, d)
    assert ch.record_change(r_beh, cfg, receipt=run_gate_check(r_beh, cfg, sim_only=True), sim_only=True).record["verdict"] == "review"  # type: ignore[index]

    # 6. software: patch bump inside vs major bump review
    r_sw = tmp_path / "kind_sw"
    r_sw.mkdir()
    real_sw = ch._software_versions()
    monkeypatch.setattr(ch, "_software_versions", lambda: {**real_sw, "robot-gate": "1.2.0"})
    cfg, _ = _setup_eu_cell(r_sw)
    monkeypatch.setattr(ch, "_software_versions", lambda: {**real_sw, "robot-gate": "1.2.1"})
    assert ch.record_change(r_sw, cfg, receipt=run_gate_check(r_sw, cfg, sim_only=True), sim_only=True).record["verdict"] == "inside"  # type: ignore[index]
    monkeypatch.setattr(ch, "_software_versions", lambda: {**real_sw, "robot-gate": "2.0.0"})
    assert ch.record_change(r_sw, cfg, receipt=run_gate_check(r_sw, cfg, sim_only=True), sim_only=True).record["verdict"] == "review"  # type: ignore[index]


# ---------------------------------------------------------------- M4 compliance pack + EU 2023/1230 profile


def test_eu_2023_1230_compliance_pack_artifacts_integrity_and_charter_audit(tmp_path: Path) -> None:
    cfg, data = _setup_eu_cell(tmp_path)

    # Add an inside change (#4) and an approver-signed review (#5 -> #6)
    data["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.25
    _write_manifest(tmp_path, cfg, data)
    ch.record_change(tmp_path, cfg, receipt=run_gate_check(tmp_path, cfg, sim_only=True), sim_only=True)

    ap_priv, ap_pub = tmp_path / "approver.key.pem", tmp_path / "approver.pub.pem"
    generate_ed25519_keypair(ap_priv, ap_pub)
    data["embodiments"][EMB]["max_contact_force_n"] = 40.0
    _write_manifest(tmp_path, cfg, data)
    ch.record_change(tmp_path, cfg, receipt=run_gate_check(tmp_path, cfg, sim_only=True), sim_only=True)
    ch.decide(tmp_path, cfg, seq=5, decision="confirmed", approver_id="role:cell_tech_shift_a", approver_key_path=ap_priv)

    # Write a valid hardware_safety_boundary.json
    hb = build_hardware_safety_boundary_template(embodiment=EMB, organization="Beispiel Integrator GmbH", rrn="RRN-000000000016")
    hb["status"] = "declared"
    hb["safety_plc"] = {
        "manufacturer": "Pilz",
        "model": "PNOZmulti 2 PNOZ m B0",
        "firmware_version": "1.12",
        "certificate_ref": "TUV-SUD-Z10-024468",
    }
    hb["estop_circuit"]["circuit_id"] = "ES-CELL-DE-01"
    hb["functional_safety"]["sistema_sha256"] = "a" * 64
    (tmp_path / HARDWARE_BOUNDARY_FILENAME).write_text(json.dumps(hb, indent=2) + "\n", encoding="utf-8")

    # Re-run gate so receipt matches live workspace
    run_gate_check(tmp_path, cfg, sim_only=True, enforce_change_check=True)

    out_dir = tmp_path / "eu_pack"
    pack = generate_compliance_pack(
        tmp_path,
        output_dir=out_dir,
        profile=EU_PROFILE_NAME,
        approver_public_keys={"role:cell_tech_shift_a": ap_pub},
    )

    assert pack.profile == EU_PROFILE_NAME
    expected_eu_files = {
        "hardware_safety_boundary.json",
        "annex_iv/annex_iv_index.json",
        "annex_iv/ANNEX_IV_CHECKLIST.md",
        "annex_v/EU_DoC_PartA_DRAFT.json",
        "annex_v/EU_DoC_PartA_DRAFT.md",
        "annex_v/EU_DoI_PartB_DRAFT.json",
        "annex_v/EU_DoI_PartB_DRAFT.md",
        "risk/iso12100_risk_register.json",
        "risk/iso12100_risk_register.csv",
    }
    assert expected_eu_files <= set(pack.eu_artifacts.keys())
    assert expected_eu_files <= set(pack.manifest["bundle_files"].keys())

    # Offline verification passes on both ZIP and output dir (including bundled change chain!)
    ver_zip = verify_compliance_pack(pack.zip_path)
    assert ver_zip.valid, ver_zip.errors
    assert ver_zip.change_chain_verified is True
    assert ver_zip.change_records_verified == 6

    ver_dir = verify_compliance_pack(pack.output_dir)
    assert ver_dir.valid, ver_dir.errors
    assert ver_dir.change_chain_verified is True

    # Check change records + foreseen_changes.yaml bundled and hashed in compliance_manifest.json
    bundle_keys = set(pack.manifest["bundle_files"].keys())
    assert "evidence/foreseen_changes.yaml" in bundle_keys
    assert "evidence/.robot-gate/changes/1.json" in bundle_keys
    assert "evidence/.robot-gate/changes/6.json" in bundle_keys

    # Inspect annex_iv/annex_iv_index.json
    annex_iv = json.loads((out_dir / "annex_iv" / "annex_iv_index.json").read_text(encoding="utf-8"))
    assert annex_iv["change_history"]["chain_valid"] is True
    assert annex_iv["change_history"]["record_count"] == 6
    assert annex_iv["change_history"]["verdict_counts"]["inside"] == 1
    assert annex_iv["change_history"]["verdict_counts"]["confirmed"] == 2
    rec5_summary = next(r for r in annex_iv["change_history"]["records"] if r["seq"] == 5)
    assert rec5_summary["confirmed_by"] == "role:cell_tech_shift_a"
    assert rec5_summary["foreseen_changes_sha256"] is not None
    assert rec5_summary["prev_record_sha256"] is not None
    assert any(item["status"] == "manufacturer_must_supply" for item in annex_iv["annex_iv_items"])

    # Inspect Annex V drafts
    doc_md = (out_dir / "annex_v" / "EU_DoC_PartA_DRAFT.md").read_text(encoding="utf-8")
    doi_md = (out_dir / "annex_v" / "EU_DoI_PartB_DRAFT.md").read_text(encoding="utf-8")
    assert DRAFT_BANNER in doc_md
    assert DRAFT_BANNER in doi_md
    assert "ES-CELL-DE-01" in doc_md
    assert "PNOZmulti 2 PNOZ m B0" in doc_md
    assert "must not be put into service" in doi_md

    # Inspect Safexpert-importable ISO 12100 CSV
    csv_text = (out_dir / "risk" / "iso12100_risk_register.csv").read_text(encoding="utf-8")
    reader = csv.DictReader(io.StringIO(csv_text))
    assert tuple(reader.fieldnames or ()) == SAFEXPERT_CSV_COLUMNS
    rows = list(reader)
    assert len(rows) >= 5
    for row in rows:
        assert row["software_pl_sil_credit"] == "0 (NO PL/SIL CREDIT)"
        assert row["hardware_safety_function_pl_sil"].strip() != ""

    # Inspect compliance_dossier.html Change History + Hardware Safety Boundary
    html_text = pack.dossier_html_path.read_text(encoding="utf-8")
    assert "Factual Change History (Change Check Chain)" in html_text
    assert "role:cell_tech_shift_a" in html_text
    assert "ES-CELL-DE-01" in html_text
    assert "PNOZmulti 2 PNOZ m B0" in html_text

    # CHARTER.md & zero-private-key audit across EVERY member in the generated ZIP!
    with zipfile.ZipFile(pack.zip_path, "r") as zf:
        for info in zf.infolist():
            raw = zf.read(info.filename)
            assert not info.filename.lower().endswith(".pem"), f"PEM leaked: {info.filename}"
            assert b"-----BEGIN PRIVATE KEY-----" not in raw, f"Private key leaked in {info.filename}"
            if info.filename in expected_eu_files or info.filename == "compliance_dossier.html":
                text = raw.decode("utf-8")
                assert "—" not in text, f"Em-dash found in {info.filename}"
                assert "civqo" not in text.lower(), f"Civqo found in {info.filename}"
                assert "not a substantial modification" not in text.lower(), f"Prohibited claim in {info.filename}"
                assert "the five-year log" not in text.lower(), f"Prohibited claim in {info.filename}"


def test_tampered_change_record_in_compliance_pack_zip_fails_even_if_manifest_rehashed(tmp_path: Path) -> None:
    cfg, data = _setup_eu_cell(tmp_path)
    data["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.25
    _write_manifest(tmp_path, cfg, data)
    ch.record_change(tmp_path, cfg, receipt=run_gate_check(tmp_path, cfg, sim_only=True), sim_only=True)
    run_gate_check(tmp_path, cfg, sim_only=True, enforce_change_check=True)

    pack = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_clean", profile=EU_PROFILE_NAME)
    assert verify_compliance_pack(pack.zip_path).valid

    # Attacker edits evidence/.robot-gate/changes/4.json AND re-hashes bundle_files + manifest_sha256
    tampered_zip = tmp_path / "tampered_change_chain.zip"
    with zipfile.ZipFile(pack.zip_path, "r") as zin:
        members = {info.filename: zin.read(info.filename) for info in zin.infolist()}

    rec4 = json.loads(members["evidence/.robot-gate/changes/4.json"].decode("utf-8"))
    rec4["verdict"] = "baseline"
    new_rec4_bytes = (json.dumps(rec4, indent=2) + "\n").encode("utf-8")
    members["evidence/.robot-gate/changes/4.json"] = new_rec4_bytes

    import hashlib

    man = json.loads(members["compliance_manifest.json"].decode("utf-8"))
    man["bundle_files"]["evidence/.robot-gate/changes/4.json"]["sha256"] = hashlib.sha256(new_rec4_bytes).hexdigest()
    man["bundle_files"]["evidence/.robot-gate/changes/4.json"]["size_bytes"] = len(new_rec4_bytes)
    body = {k: v for k, v in man.items() if k != "manifest_sha256"}
    man["manifest_sha256"] = sha256_canonical(body)
    members["compliance_manifest.json"] = (json.dumps(man, indent=2, sort_keys=True) + "\n").encode("utf-8")

    with zipfile.ZipFile(tampered_zip, "w", zipfile.ZIP_DEFLATED) as zout:
        for name, raw in members.items():
            zout.writestr(name, raw)

    ver = verify_compliance_pack(tampered_zip)
    assert not ver.valid
    assert ver.change_chain_verified is False
    assert any("signature rejected" in e for e in ver.errors)


# ---------------------------------------------------------------- hardware safety boundary schema & CLI


def test_hardware_safety_boundary_validation_and_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["boundary", "init", "--dir", str(tmp_path), "--embodiment", "ur5e"]) == 0
    capsys.readouterr()
    assert cli_main(["boundary", "check", "--dir", str(tmp_path), "--json"]) == 0
    chk = json.loads(capsys.readouterr().out)
    assert chk["valid"] is True

    # Non-zero software PL/SIL credit MUST fail validation
    bad = build_hardware_safety_boundary_template(embodiment="ur5e")
    bad["software_pl_sil_credit"] = 1
    ok, errs = validate_hardware_safety_boundary(bad)
    assert not ok and any("software_pl_sil_credit must be 0" in e for e in errs)

    # Invalid SISTEMA SHA-256 MUST fail validation
    bad_sha = build_hardware_safety_boundary_template(embodiment="ur5e")
    bad_sha["functional_safety"]["sistema_sha256"] = "not-a-sha"
    ok2, errs2 = validate_hardware_safety_boundary(bad_sha)
    assert not ok2 and any("sistema_sha256" in e for e in errs2)


# ---------------------------------------------------------------- Fleet Vault change record push


def test_vault_change_push_zero_phone_home_and_payload_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg, _ = _setup_eu_cell(tmp_path)
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("urlopen MUST NOT be called when GRAFT_VAULT_API_KEY is unset")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)

    # Zero-phone-home offline guarantee
    res_off = push_change_to_vault(tmp_path)
    assert res_off.offline is True and res_off.status == "offline" and res_off.ok is False
    chain_off = push_change_chain_to_vault(tmp_path)
    assert len(chain_off) == 1 and chain_off[0].offline is True
    assert cli_main(["vault", "push-changes", "--dir", str(tmp_path)]) == 0
    assert "OFFLINE" in capsys.readouterr().out

    # Verify exact payload contract agreed with /api/vault/changes
    payload = build_vault_change_payload(tmp_path, seq=3)
    assert payload["seq"] == 3
    assert payload["verdict"] == "confirmed"
    assert payload["confirmed_by"] == "role:safety_lead_eu"
    assert payload["approver_id"] == "role:safety_lead_eu"
    assert payload["rrn"] == "RRN-000000000016"
    assert len(payload["record_sha256"]) == 64
    assert len(payload["prev_record_sha256"]) == 64
    assert payload["foreseen_changes_sha256"] is not None
    assert json.loads(payload["raw_json"])["seq"] == 3

    # Mocked successful POST /api/vault/changes
    captured: dict[str, Any] = {}

    class _FakeResp:
        status = 201

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *a: Any) -> None:
            pass

        def read(self) -> bytes:
            return json.dumps(
                {"ok": True, "id": "chg_001", "deduplicated": False, "retention_until": "2027-03-01T00:00:00Z"}
            ).encode("utf-8")

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 10.0) -> _FakeResp:
        captured["url"] = req.full_url
        captured["auth"] = req.get_header("Authorization")
        captured["body"] = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    res_ok = push_change_to_vault(
        tmp_path,
        seq=3,
        api_key="gv_test_key_123",
        vault_url="https://graftrobotics.ai/api/vault/changes",
    )
    assert res_ok.ok is True
    assert res_ok.status == "pushed"
    assert res_ok.change_id == "chg_001"
    assert captured["url"] == "https://graftrobotics.ai/api/vault/changes"
    assert captured["auth"] == "Bearer gv_test_key_123"
    assert captured["body"]["seq"] == 3
    assert captured["body"]["confirmed_by"] == "role:safety_lead_eu"


# ---------------------------------------------------------------- server.py sts3215 wrist_roll parity


def test_server_sts3215_wrist_roll_limit_parity() -> None:
    assert server.BOB_JOINT_LIMITS_DEG["wrist_roll"] == (-170.0, 90.0)
    assert server.BOB_JOINT_LIMITS_DEG == sts3215.BOB_JOINT_LIMITS_DEG
    assert server.BOB_STEP_GUARD["wrist_roll"] == (256, 3584)
    assert server.BOB_STEP_GUARD == sts3215.BOB_STEP_GUARD

    bus = server.FeetechSTS3215Bus(default_port="/dev/null")
    steps_min, deg_min = bus.joint_deg_to_steps("wrist_roll", -170.0)
    assert deg_min == -170.0
    assert steps_min == 256
    steps_max, deg_max = bus.joint_deg_to_steps("wrist_roll", 90.0)
    assert deg_max == 90.0
    assert steps_max > 3000
