"""Comprehensive tests for Wave 2 EU Compliance features:
  - CRA (EU) 2024/2847 CycloneDX 1.6 + SPDX 2.3 + OpenVEX v0.2.0 + ISO 10218-2 Cl. 5.2.16 hardening check
  - PLD (EU) 2024/2853 Art. 9(4) redacted incident evidence export & offline fail-closed verification
  - ISO 10218-2:2025 Annex M 29-body-region biomechanical limits (0 PL/SIL)
  - Single Point of Control (SPOC) authority lease & fail-closed gate integration
  - GDPR / Betriebsrat privacy scrubber (raw media exclusion, PII scan, role: tokens)
  - ROS 2 report_behaviour_sources() -> behaviour.yaml -> Change Check integration
  - Multilingual (--lang en|de|fr) compliance pack executive summaries & localized headers
"""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import changes as ch
from robot_gate import foreseen as fs
from robot_gate.cli import main as cli_main
from robot_gate.compliance_pack import generate_compliance_pack, verify_compliance_pack
from robot_gate.cra_sbom import (
    generate_cyclonedx_sbom,
    generate_openvex_doc,
    generate_spdx_sbom,
    run_cra_hardening_check,
)
from robot_gate.eu_compliance import EU_PROFILE_NAME
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.mechanics import (
    ISO_10218_2_2025_ANNEX_M_LIMITS,
    check_collaborative_contact_limits,
)
from robot_gate.pld_evidence import export_pld_evidence_bundle, verify_pld_evidence_bundle
from robot_gate.ros2_adapter import report_behaviour_sources
from robot_gate.spoc import check_spoc_authority, claim_spoc_lease, release_spoc_lease
from robot_gate.telemetry import StaticBaselineProvider

EMB = "so_arm101"


def _setup_signed_cell(root: Path) -> GateConfig:
    cfg = GateConfig(embodiment=EMB, require_signed_manifest=True, signing_kid="eu-wave2-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    os.chmod(priv, 0o600)
    cfg.save(root / "gate.yaml")
    m = root / cfg.manifest_path
    m.write_text(render_preset_manifest("so-arm101", organization="Beispiel Robotik GmbH"), encoding="utf-8")
    sign_manifest(m, priv, cfg.signing_kid)
    emb = load_manifest(m).get_embodiment(EMB)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    run_gate_check(root, cfg, sim_only=True)
    return cfg


# ---------------------------------------------------------------- 1. CRA SBOM + OpenVEX + Hardening


def test_cra_sbom_openvex_in_eu_compliance_pack(tmp_path: Path) -> None:
    _setup_signed_cell(tmp_path)
    out_dir = tmp_path / "eu_pack_sbom"
    pack = generate_compliance_pack(tmp_path, output_dir=out_dir, profile=EU_PROFILE_NAME)

    for rel in ("sbom/bom.cdx.json", "sbom/bom.spdx.json", "sbom/vex.openvex.json"):
        assert rel in pack.eu_artifacts
        assert rel in pack.manifest["bundle_files"]
        assert (out_dir / rel).is_file()

    cdx = json.loads((out_dir / "sbom" / "bom.cdx.json").read_text(encoding="utf-8"))
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.6"
    names = {c["name"].lower() for c in cdx["components"]}
    assert "robot-gate" in names
    assert "ROBOT.md".lower() in names

    spdx = json.loads((out_dir / "sbom" / "bom.spdx.json").read_text(encoding="utf-8"))
    assert spdx["spdxVersion"] == "SPDX-2.3"
    assert spdx["SPDXID"] == "SPDXRef-DOCUMENT"
    assert len(spdx["packages"]) >= 1
    assert len(spdx["files"]) >= 1

    vex = json.loads((out_dir / "sbom" / "vex.openvex.json").read_text(encoding="utf-8"))
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert "Craig Merry" in vex["author"]
    assert len(vex["statements"]) == 1

    ver = verify_compliance_pack(pack.zip_path)
    assert ver.valid, ver.errors


def test_cra_hardening_check_pass_and_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)
    monkeypatch.delenv("GRAFT_SIGNING_KEY_PATH", raising=False)
    cfg = _setup_signed_cell(tmp_path)

    # Clean cell passes
    rep_ok = run_cra_hardening_check(tmp_path, cfg)
    assert rep_ok.passed is True
    assert rep_ok.software_pl_sil_credit == 0
    assert cli_main(["cra", "hardening-check", "--dir", str(tmp_path), "--json"]) == 0
    capsys.readouterr()

    # Overly permissive private key mode (0644) MUST FAIL
    priv = tmp_path / cfg.private_key_path  # type: ignore[operator]
    os.chmod(priv, 0o644)
    rep_perm = run_cra_hardening_check(tmp_path, cfg)
    assert rep_perm.passed is False
    assert any(c.id == "private_key_permissions" and c.status == "FAIL" for c in rep_perm.checks)
    os.chmod(priv, 0o600)

    # Leaked private key in workspace root MUST FAIL
    (tmp_path / "leaked.key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n", encoding="utf-8"
    )
    rep_leak = run_cra_hardening_check(tmp_path, cfg)
    assert rep_leak.passed is False
    assert any(c.id == "no_leaked_private_keys" and c.status == "FAIL" for c in rep_leak.checks)
    (tmp_path / "leaked.key.pem").unlink()

    # Non-loopback bind host MUST FAIL
    rep_bind = run_cra_hardening_check(tmp_path, cfg, bind_host="0.0.0.0")
    assert rep_bind.passed is False
    assert any(c.id == "loopback_bind_default" and c.status == "FAIL" for c in rep_bind.checks)

    # CLI cra sbom works standalone
    assert cli_main(["cra", "sbom", "--dir", str(tmp_path), "--json"]) == 0
    sbom_out = json.loads(capsys.readouterr().out)
    assert sbom_out["ok"] is True
    assert Path(sbom_out["files"]["cyclonedx"]).is_file()


# ---------------------------------------------------------------- 2. PLD (EU) 2024/2853 Redacted Evidence


def test_pld_redacted_evidence_export_verify_and_tamper_detection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _setup_signed_cell(tmp_path)
    out_file = tmp_path / "pld_bundle.json"

    bundle = export_pld_evidence_bundle(
        tmp_path,
        cfg,
        redact_secrets=True,
        extra_events=[
            {
                "at": "2026-12-01T10:00:00Z",
                "source": "planner",
                "event": "planner.command",
                "payload": {
                    "action": "arm.move_bounded",
                    "prompt_text": "SECRET_PROPRIETARY_PROMPT_V9",
                    "proprietary_params": {"gain_k": 42.5},
                },
            }
        ],
        output_path=out_file,
    )
    assert bundle["redaction_applied"] is True
    assert bundle["redacted_field_count"] == 2
    assert "SECRET_PROPRIETARY_PROMPT_V9" not in out_file.read_text(encoding="utf-8")
    assert "—" not in out_file.read_text(encoding="utf-8")

    # Offline verification passes
    pub = tmp_path / cfg.public_key_path  # type: ignore[operator]
    ver_ok = verify_pld_evidence_bundle(out_file, public_key_path=pub)
    assert ver_ok.valid, ver_ok.errors
    assert ver_ok.redacted_field_count == 2

    # Selective disclosure of original raw prompt matches committed tombstone hash
    planner_entry = next(e for e in bundle["entries"] if e["event"] == "planner.command")
    seq = planner_entry["seq"]
    ver_disc = verify_pld_evidence_bundle(
        bundle,
        public_key_path=pub,
        disclosed_values={f"{seq}:/payload/prompt_text": "SECRET_PROPRIETARY_PROMPT_V9"},
    )
    assert ver_disc.valid, ver_disc.errors

    # Wrong disclosed value FAILS closed
    ver_bad_disc = verify_pld_evidence_bundle(
        bundle,
        public_key_path=pub,
        disclosed_values={f"{seq}:/payload/prompt_text": "WRONG_PROMPT"},
    )
    assert not ver_bad_disc.valid

    # Tampering an entry breaks content_sha256 / signature
    tampered = json.loads(out_file.read_text(encoding="utf-8"))
    tampered["entries"][-1]["event"] = "tampered.event"
    ver_tamp = verify_pld_evidence_bundle(tampered, public_key_path=pub)
    assert not ver_tamp.valid
    assert any("content_sha256 mismatch" in e for e in ver_tamp.errors)

    # CLI evidence-export & --verify round-trip
    cli_out = tmp_path / "cli_pld.json"
    assert cli_main(["evidence-export", "--dir", str(tmp_path), "--redact-secrets", "--out", str(cli_out)]) == 0
    capsys.readouterr()
    assert cli_main(["evidence-export", "--verify", str(cli_out), "--pubkey", str(pub)]) == 0


# ---------------------------------------------------------------- 3. ISO 10218-2:2025 Annex M & SPOC


def test_iso_10218_2_2025_annex_m_29_body_regions_and_limits() -> None:
    assert len(ISO_10218_2_2025_ANNEX_M_LIMITS) == 29

    # Within quasi-static hand limit -> ALLOWED, 0 PL/SIL credit
    ok = check_collaborative_contact_limits("hand_palm_dominant", force_n=120.0, pressure_n_cm2=200.0)
    assert ok.allowed is True
    assert ok.software_pl_sil_credit == 0

    # Exceeding quasi-static chest force (140 N) -> DENIED
    over = check_collaborative_contact_limits("chest", force_n=155.0, pressure_n_cm2=100.0)
    assert over.allowed is False
    assert any("FORCE_LIMIT_EXCEEDED" in r for r in over.reasons)

    # Transient allowed on back_shoulders (2x = 420 N)
    tr_ok = check_collaborative_contact_limits("back_shoulders", force_n=350.0, pressure_n_cm2=350.0, contact_mode="transient")
    assert tr_ok.allowed is True

    # Transient strictly prohibited on skull_forehead, face, neck_larynx
    for head_region in ("skull_forehead", "face", "neck_larynx"):
        res = check_collaborative_contact_limits(head_region, force_n=20.0, contact_mode="transient")
        assert res.allowed is False
        assert any("TRANSIENT_CONTACT_PROHIBITED" in r for r in res.reasons)

    # Unknown region or NaN fails closed
    assert check_collaborative_contact_limits("unknown_region", force_n=10.0).allowed is False
    assert check_collaborative_contact_limits("chest", force_n=float("nan")).allowed is False


def test_spoc_authority_lease_denies_ai_when_pendant_or_plc_active(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _setup_signed_cell(tmp_path)

    # No SPOC lease -> allowed
    assert check_spoc_authority(tmp_path, requester="ai_planner").allowed is True

    # Claim SPOC for teach_pendant -> ai_planner / mcp_client / ros2_bridge MUST BE DENIED
    claim_spoc_lease(tmp_path, "teach_pendant", actor="role:cell_tech_shift_a", reason="Manual teaching")
    for req in ("ai_planner", "mcp_client", "ros2_bridge"):
        res = check_spoc_authority(tmp_path, requester=req)
        assert res.allowed is False
        assert res.active_holder == "teach_pendant"
        assert "SPOC_EXCLUSIVE_LOCK" in res.reason

    # Gate check fails closed with spoc_authority stage FAIL while teach_pendant holds control
    receipt_blocked = run_gate_check(tmp_path, cfg, sim_only=True)
    assert receipt_blocked.sim_only_passed is False
    spoc_stage = next(s for s in receipt_blocked.stages if s.name == "spoc_authority")
    assert spoc_stage.status == "FAIL"

    # Tampered spoc_lease.json fails closed
    lp = tmp_path / ".robot-gate" / "spoc_lease.json"
    bad = json.loads(lp.read_text(encoding="utf-8"))
    bad["status"] = "released"
    lp.write_text(json.dumps(bad), encoding="utf-8")
    assert check_spoc_authority(tmp_path, requester="ai_planner").allowed is False

    # CLI claim (safety_plc) -> status exit 1 -> release -> status exit 0 -> gate passes
    assert cli_main(["spoc", "claim", "--dir", str(tmp_path), "--holder", "safety_plc", "--by", "role:plc_interlock"]) == 0
    capsys.readouterr()
    assert cli_main(["spoc", "status", "--dir", str(tmp_path), "--requester", "ai_planner"]) == 1
    assert cli_main(["spoc", "release", "--dir", str(tmp_path), "--by", "role:plc_interlock"]) == 0
    assert cli_main(["spoc", "status", "--dir", str(tmp_path), "--requester", "ai_planner"]) == 0
    receipt_ok = run_gate_check(tmp_path, cfg, sim_only=True)
    assert receipt_ok.sim_only_passed is True


# ---------------------------------------------------------------- 4. GDPR Privacy Scrubber + ROS 2 Hook + EN/DE/FR


def test_gdpr_privacy_scrubber_excludes_raw_media_and_flags_pii(tmp_path: Path) -> None:
    cfg = _setup_signed_cell(tmp_path)
    # Drop raw camera images/video and a skill with unmasked email PII
    (tmp_path / "camera_frame.jpg").write_bytes(b"\xff\xd8\xff\xe0FAKEJPEG")
    (tmp_path / "shift_clip.mp4").write_bytes(b"\x00\x00\x00\x18ftypmp42")
    (tmp_path / "skills").mkdir(exist_ok=True)
    (tmp_path / "skills" / "pick.yaml").write_text(
        yaml.safe_dump({"skill": "pick", "email": "operator@example.de", "steps": []}),
        encoding="utf-8",
    )

    pack = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_priv", profile=EU_PROFILE_NAME)
    priv = pack.manifest["privacy_audit"]
    assert priv["raw_media_excluded_from_pack"] is True
    assert priv["media_files_detected_count"] == 2
    assert priv["pii_key_findings_count"] == 1
    assert priv["status"] == "ATTENTION"

    # Confirm zero raw media files entered the ZIP
    with zipfile.ZipFile(pack.zip_path, "r") as zf:
        for name in zf.namelist():
            assert not name.lower().endswith((".jpg", ".png", ".mp4"))


def test_ros2_report_behaviour_sources_integrates_with_change_check(tmp_path: Path) -> None:
    cfg = _setup_signed_cell(tmp_path)
    (tmp_path / "policies").mkdir(exist_ok=True)
    (tmp_path / "policies" / "grasp.onnx").write_bytes(b"ONNX_WEIGHTS_V1")

    rep1 = report_behaviour_sources(
        tmp_path,
        [
            {"name": "grasp_policy", "kind": "policy", "path": "policies/grasp.onnx"},
            {"name": "vla_planner", "kind": "model", "id": "vla-ros2-v1", "text": "prompt-v1"},
        ],
        node_name="ur5e_ros2_gate",
    )
    assert rep1["sources_count"] == 2
    assert (tmp_path / "behaviour.yaml").is_file()

    ch.record_change(tmp_path, cfg, receipt=run_gate_check(tmp_path, cfg, sim_only=True), sim_only=True)

    # Update policy weights and re-report via ROS 2 hook -> Change Check detects `behaviour` change
    (tmp_path / "policies" / "grasp.onnx").write_bytes(b"ONNX_WEIGHTS_V2")
    report_behaviour_sources(
        tmp_path,
        [
            {"name": "grasp_policy", "kind": "policy", "path": "policies/grasp.onnx"},
            {"name": "vla_planner", "kind": "model", "id": "vla-ros2-v1", "text": "prompt-v1"},
        ],
        node_name="ur5e_ros2_gate",
    )
    res2 = ch.record_change(tmp_path, cfg, receipt=run_gate_check(tmp_path, cfg, sim_only=True), sim_only=True)
    assert res2.record is not None
    assert any(c["kind"] == "behaviour" for c in res2.record["changes"])


@pytest.mark.parametrize(
    ("lang", "expected_file", "expected_snippet"),
    [
        ("en", "annex_iv/EXECUTIVE_SUMMARY_EN.md", "EU Machinery Regulation (EU) 2023/1230"),
        ("de", "annex_iv/EXECUTIVE_SUMMARY_DE.md", "Maschinenverordnung (EU) 2023/1230"),
        ("fr", "annex_iv/EXECUTIVE_SUMMARY_FR.md", "Reglement Machines (UE) 2023/1230"),
    ],
)
def test_multilingual_compliance_pack_en_de_fr_charter_clean(
    tmp_path: Path, lang: str, expected_file: str, expected_snippet: str
) -> None:
    _setup_signed_cell(tmp_path)
    out_dir = tmp_path / f"pack_{lang}"
    pack = generate_compliance_pack(tmp_path, output_dir=out_dir, profile=EU_PROFILE_NAME, lang=lang)

    assert expected_file in pack.eu_artifacts
    summary_text = (out_dir / expected_file).read_text(encoding="utf-8")
    assert expected_snippet in summary_text
    assert "0 PL" in summary_text or "0 PL/SIL" in summary_text
    assert "ISO 13850" in summary_text
    assert "—" not in summary_text
    assert "civqo" not in summary_text.lower()
    assert "not a substantial modification" not in summary_text.lower()
    assert "the five-year log" not in summary_text.lower()

    html_text = pack.dossier_html_path.read_text(encoding="utf-8")
    assert f'<html lang="{lang}">' in html_text
    assert "—" not in html_text

    ver = verify_compliance_pack(pack.zip_path)
    assert ver.valid, ver.errors
