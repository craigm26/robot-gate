"""Comprehensive tests for 1-click ISO 10218:2025 & EU 2023/1230 Compliance Pack + Cloudflare CI Gate."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import yaml

from robot_gate.audit import sha256_canonical
from robot_gate.bounded_bridge import build_envelope_doc
from robot_gate.compliance_pack import (
    ISO_13850_HARDWARE_BOUNDARY_ATTESTATION,
    generate_compliance_pack,
    verify_compliance_pack,
)
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.trust import TrustLadder

CI_DIR = Path(__file__).resolve().parent.parent / "ci"
CI_SCRIPT = CI_DIR / "run_ci_gate.py"
CLOUDFLARE_BUILD_SH = CI_DIR / "cloudflare-build.sh"
LEGACY_ACTION_YML = CI_DIR / "action.yml"


def _bootstrap_full_workspace(root: Path, preset: str = "ur5e") -> GateConfig:
    """Create a complete signed robot-gate workspace with skills, envelope, trust ladder, and gate receipt."""
    manifest_path = root / "ROBOT.md"
    manifest_path.write_text(
        render_preset_manifest(preset, organization="Graft Commercial Cell Co."),
        encoding="utf-8",
    )
    emb_key = preset.replace("-", "_")
    cfg = GateConfig(
        embodiment=emb_key,
        require_signed_manifest=True,
        signing_kid="prod-cell-key-1",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(manifest_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    emb = load_manifest(manifest_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)

    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
    )
    (root / "envelope.json").write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")

    # Skills (L1 + frozen L3 YAML)
    skills_dir = root / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / "l1_pick_single_part.yaml").write_text(
        yaml.safe_dump(
            {
                "skill": "l1_pick_single_part",
                "trust_level": "L1_ATOMIC_ASSIST",
                "steps": [{"action": "arm.move_bounded", "speed_scale": 0.3}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (skills_dir / "l3_cnc_tending_shift.yaml").write_text(
        yaml.safe_dump(
            {
                "skill": "l3_cnc_tending_shift",
                "trust_level": "L3_AUTONOMOUS_FROZEN",
                "frozen": True,
                "steps": [
                    {"action": "arm.move_bounded", "datum": "handoff_nest"},
                    {"action": "tool.grip", "max_force_n": 45.0},
                    {"action": "arm.move_bounded", "datum": "vise_seat"},
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    # Trust ladder with verified runs and promotion
    ladder = TrustLadder(root / ".robot-gate" / "trust_ladder.json")
    ladder.record_verified_run(emb_key, "l0_mesh_scan")
    ok_p, _ = ladder.promote(emb_key, operator="ehs-engineer")
    assert ok_p

    # Run 4-stage gate to produce signed gate_receipt.json, signed .robot-gate/envelope.json, and audit_log.jsonl
    receipt = run_gate_check(root, cfg, sim_only=True)
    assert receipt.sim_only_passed, f"Expected bootstrap workspace sim-only gate check to pass: {receipt.stages}"
    assert receipt.passed is False
    assert receipt.stage_status("hardware_drift") == "NOT_MEASURED"
    return cfg


def test_full_dossier_zip_generation_and_offline_verification(tmp_path: Path) -> None:
    _bootstrap_full_workspace(tmp_path)
    out_dir = tmp_path / "dist_compliance"

    res = generate_compliance_pack(tmp_path, output_dir=out_dir)

    assert res.manifest_path.is_file()
    assert res.dossier_html_path.is_file()
    assert res.zip_path.is_file()
    assert res.zip_path.name == "graft-compliance-pack.zip"
    assert res.overall_status == "READY"
    assert res.readiness_score_pct == 100
    assert res.evidence_count >= 7

    # Canonical RFC 8785 JCS digest matches robot_gate.audit.sha256_canonical
    manifest = json.loads(res.manifest_path.read_text(encoding="utf-8"))
    body = {k: v for k, v in manifest.items() if k != "manifest_sha256"}
    assert manifest["manifest_digest_alg"] == "rfc8785-jcs-sha256"
    assert manifest["manifest_sha256"] == sha256_canonical(body)
    assert res.manifest_sha256 == manifest["manifest_sha256"]

    # HTML report is Warm Workshop printable with ZERO external CDN links
    html_text = res.dossier_html_path.read_text(encoding="utf-8")
    assert "ISO 10218-1:2025 Clause 5.1.16" in html_text
    assert "ISO 10218-2:2025 Clause 5.2.16" in html_text
    assert "2023/1230" in html_text
    assert "January 20, 2027" in html_text
    assert "Software Evidence Checks: All Pass" in html_text
    assert "NOT_MEASURED (sim_only)" in html_text
    assert "Cryptographic Threat Model" in html_text
    assert "GRAFT_SIGNING_KEY_PATH" in html_text
    assert "Fleet Vault" in html_text
    assert "#f5f2eb" in html_text  # Warm Workshop paper surface
    assert "@media print" in html_text
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', html_text, re.IGNORECASE)
    assert "cdn." not in html_text.lower()

    # Offline verification passes on both ZIP and extracted/output directory
    ver_zip = verify_compliance_pack(res.zip_path)
    assert ver_zip.valid, f"ZIP verification failed: {ver_zip.errors}"
    assert ver_zip.manifest_sha256 == res.manifest_sha256
    assert ver_zip.files_verified == len(manifest["bundle_files"])

    ver_dir = verify_compliance_pack(res.output_dir)
    assert ver_dir.valid, f"Dir verification failed: {ver_dir.errors}"
    assert ver_dir.files_verified == len(manifest["bundle_files"])


def test_verify_compliance_pack_fails_closed_on_tampering(tmp_path: Path) -> None:
    _bootstrap_full_workspace(tmp_path)
    res = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_out")

    def _rewrite_zip(src_zip: Path, dst_zip: Path, mutator) -> None:
        with zipfile.ZipFile(src_zip, "r") as zin, zipfile.ZipFile(dst_zip, "w", zipfile.ZIP_DEFLATED) as zout:
            members = {info.filename: zin.read(info.filename) for info in zin.infolist()}
            mutator(members)
            for name, data in members.items():
                zout.writestr(name, data)

    # 1. Tamper 1 byte inside evidence/ROBOT.md
    tampered_robot = tmp_path / "tampered_robot.zip"
    _rewrite_zip(
        res.zip_path,
        tampered_robot,
        lambda m: m.__setitem__("evidence/ROBOT.md", m["evidence/ROBOT.md"] + b"\n# tampered\n"),
    )
    ver1 = verify_compliance_pack(tampered_robot)
    assert not ver1.valid
    assert any("evidence/ROBOT.md" in e and "SHA-256 mismatch" in e for e in ver1.errors)

    # 2. Tamper compliance_dossier.html
    tampered_html = tmp_path / "tampered_html.zip"
    _rewrite_zip(
        res.zip_path,
        tampered_html,
        lambda m: m.__setitem__("compliance_dossier.html", m["compliance_dossier.html"].replace(b"READY", b"FAKE!", 1)),
    )
    ver2 = verify_compliance_pack(tampered_html)
    assert not ver2.valid
    assert any("compliance_dossier.html" in e for e in ver2.errors)

    # 3. Tamper compliance_manifest.json without updating canonical digest
    tampered_manifest = tmp_path / "tampered_manifest.zip"

    def _tamper_manifest(members: dict[str, bytes]) -> None:
        doc = json.loads(members["compliance_manifest.json"].decode("utf-8"))
        doc["readiness_score_pct"] = 99
        members["compliance_manifest.json"] = json.dumps(doc, indent=2).encode("utf-8")

    _rewrite_zip(res.zip_path, tampered_manifest, _tamper_manifest)
    ver3 = verify_compliance_pack(tampered_manifest)
    assert not ver3.valid
    assert any("manifest_sha256 mismatch" in e for e in ver3.errors)

    # 4. Delete an evidence file from the ZIP
    missing_file_zip = tmp_path / "missing_file.zip"
    _rewrite_zip(res.zip_path, missing_file_zip, lambda m: m.pop("evidence/envelope.json"))
    ver4 = verify_compliance_pack(missing_file_zip)
    assert not ver4.valid
    assert any("missing bundle file: evidence/envelope.json" in e for e in ver4.errors)

    # 5. Inject an unlisted file into the ZIP
    extra_file_zip = tmp_path / "extra_file.zip"
    _rewrite_zip(res.zip_path, extra_file_zip, lambda m: m.__setitem__("evidence/unlisted.txt", b"surprise"))
    ver5 = verify_compliance_pack(extra_file_zip)
    assert not ver5.valid
    assert any("unexpected unlisted file" in e for e in ver5.errors)


def test_private_key_exclusion_guarantee(tmp_path: Path) -> None:
    _bootstrap_full_workspace(tmp_path)

    # Plant private keys in multiple places: root, .robot-gate/keys/, skills/, and disguised inside a YAML file
    fake_priv_pem = b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFakeSecretKeyBytesDoNotBundle0000\n-----END PRIVATE KEY-----\n"
    (tmp_path / "ed25519_private.pem").write_bytes(fake_priv_pem)
    (tmp_path / ".robot-gate" / "keys" / "ed25519_private.pem").write_bytes(fake_priv_pem)
    (tmp_path / "skills" / "ed25519_private.pem").write_bytes(fake_priv_pem)
    (tmp_path / "skills" / "disguised_key.yaml").write_bytes(fake_priv_pem)

    res = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_keys")
    assert res.manifest["security_exclusions"]["private_keys_excluded"] is True
    assert res.manifest["security_exclusions"]["excluded_count"] >= 4

    with zipfile.ZipFile(res.zip_path, "r") as zf:
        names = zf.namelist()
        assert not any(n.lower().endswith(".pem") for n in names)
        assert not any("private" in n.lower() for n in names)
        assert not any("disguised_key.yaml" in n for n in names)
        for name in names:
            raw = zf.read(name)
            assert b"-----BEGIN PRIVATE KEY-----" not in raw

    # Defense-in-depth: if an attacker manually injects ed25519_private.pem into a ZIP, verifier MUST fail closed
    poisoned_zip = tmp_path / "poisoned.zip"
    with zipfile.ZipFile(res.zip_path, "r") as zin, zipfile.ZipFile(poisoned_zip, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            zout.writestr(info.filename, zin.read(info.filename))
        zout.writestr("evidence/ed25519_private.pem", fake_priv_pem)

    ver = verify_compliance_pack(poisoned_zip)
    assert not ver.valid
    assert any("SECURITY VIOLATION" in e and "ed25519_private.pem" in e for e in ver.errors)


def test_iso_10218_2025_eu_2023_1230_and_iso_13850_clause_mapping(tmp_path: Path) -> None:
    _bootstrap_full_workspace(tmp_path)
    res = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_clauses")
    manifest = res.manifest

    # 1. ISO 10218-1:2025 Clause 5.1.16 & ISO 10218-2:2025 Clause 5.2.16
    iso = manifest["clauses"]["iso_10218_2025_cybersecurity"]
    assert "5.1.16" in iso["standard"]
    assert "5.2.16" in iso["standard"]
    assert iso["status"] == "PASS"
    assert iso["controls"]["ed25519_manifest_signature"]["verified"] is True
    assert iso["controls"]["ed25519_manifest_signature"]["kid"] == "prod-cell-key-1"
    assert iso["controls"]["tamper_evident_audit_chain"]["valid"] is True
    assert iso["controls"]["tamper_evident_audit_chain"]["record_count"] >= 1
    assert iso["controls"]["hard_receipt_latch"]["passed"] is False
    assert iso["controls"]["hard_receipt_latch"]["sim_only_passed"] is True
    assert iso["controls"]["hard_receipt_latch"]["hardware_drift_status"] == "NOT_MEASURED"
    assert iso["controls"]["hard_receipt_latch"]["signature_verified"] is True
    assert iso["controls"]["hard_receipt_latch"]["fingerprint_matches_live_workspace"] is True
    sbom_paths = {i["path"] for i in iso["controls"]["software_sbom_sha256_inventory"]["items"]}
    assert "ROBOT.md" in sbom_paths
    assert "skills/l3_cnc_tending_shift.yaml" in sbom_paths

    # 2. EU Machinery Regulation (EU) 2023/1230 (effective Jan 20, 2027)
    eu = manifest["clauses"]["eu_2023_1230_machinery_regulation"]
    assert "2023/1230" in eu["standard"]
    assert eu["effective_date"] == "2027-01-20"
    assert eu["status"] == "PASS"
    assert eu["controls"]["annex_iii_software_traceability"]["status"] == "PASS"
    ai_ctrl = eu["controls"]["ai_self_evolving_behavior_bounding"]
    assert ai_ctrl["trust_ladder_present"] is True
    assert ai_ctrl["trust_chain_valid"] is True
    assert ai_ctrl["frozen_l3_skills_count"] == 1
    assert "ur5e" in ai_ctrl["robots"]
    mod_ctrl = eu["controls"]["substantial_modification_change_control"]
    assert mod_ctrl["requires_re_verification"] is False
    assert len(mod_ctrl["recent_audit_events"]) >= 1

    # 3. ISO 13850 & ISO 13849-1:2023 Mandatory Hardware Boundary Attestation
    hw = manifest["clauses"]["iso_13850_13849_hardware_boundary"]
    assert hw["status"] == "ATTESTED"
    assert hw["pl_sil_credit_claimed"] == 0
    assert "ISO 13850" in hw["attestation"]
    assert "ISO 13849-1:2023" in hw["attestation"]
    assert "R15.06-2025" in hw["attestation"]
    assert "ISO 12100" in hw["attestation"]
    assert "ZERO Performance Level (PL)" in hw["attestation"]
    assert manifest["safety_boundary_attestation"]["statement"] == ISO_13850_HARDWARE_BOUNDARY_ATTESTATION

    html_text = res.dossier_html_path.read_text(encoding="utf-8")
    assert "ISO 13850" in html_text
    assert "ISO 13849-1:2023" in html_text
    assert "ZERO Performance Level (PL)" in html_text

    # 4. Simulate an unverified post-receipt edit -> substantial modification flags requires_re_verification=True
    (tmp_path / "skills" / "l3_cnc_tending_shift.yaml").write_text("skill: modified\nsteps: []\n", encoding="utf-8")
    res_drifted = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_drifted")
    assert res_drifted.manifest["clauses"]["eu_2023_1230_machinery_regulation"]["controls"]["substantial_modification_change_control"]["requires_re_verification"] is True
    assert res_drifted.manifest["clauses"]["iso_10218_2025_cybersecurity"]["controls"]["hard_receipt_latch"]["fingerprint_matches_live_workspace"] is False
    assert res_drifted.overall_status != "READY"


def test_workspace_without_gate_yaml_and_dot_hardware_profile(tmp_path: Path) -> None:
    """Ensure workspaces with optional gate.yaml omitted and .robot-gate/hardware_profile.json work."""
    manifest_path = tmp_path / "ROBOT.md"
    manifest_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    emb = load_manifest(manifest_path).get_embodiment()
    StaticBaselineProvider().read_snapshot(emb).save(tmp_path / ".robot-gate" / "hardware_profile.json")

    res = generate_compliance_pack(tmp_path)
    assert res.manifest["workspace"]["gate_yaml_present"] is False
    assert res.manifest["clauses"]["eu_2023_1230_machinery_regulation"]["controls"]["annex_iii_software_traceability"]["hardware_profile_present"] is True
    ver = verify_compliance_pack(res.zip_path)
    assert ver.valid, ver.errors


def test_cloudflare_ci_gate_build_script_and_run_ci_gate_pass_and_fail(tmp_path: Path) -> None:
    # 1. Enforce Zero GitHub Actions policy + validate ci/cloudflare-build.sh
    assert not LEGACY_ACTION_YML.exists(), "Zero GitHub Actions policy violated: ci/action.yml must NOT exist"
    assert CLOUDFLARE_BUILD_SH.is_file(), "Missing ci/cloudflare-build.sh"
    assert os.access(CLOUDFLARE_BUILD_SH, os.X_OK), "ci/cloudflare-build.sh must be executable (+x)"

    bash_check = subprocess.run(
        ["bash", "-n", str(CLOUDFLARE_BUILD_SH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bash_check.returncode == 0, f"bash -n failed on cloudflare-build.sh: {bash_check.stderr}"

    # 2. Run ci/run_ci_gate.py on a CLEAN workspace with --summary-out, --json-out, and offline --push-vault
    ws_pass = tmp_path / "ws_pass"
    ws_pass.mkdir()
    _bootstrap_full_workspace(ws_pass, preset="fairino-fr5")
    summary_pass = tmp_path / "summary_pass.md"
    json_out_pass = tmp_path / "ci_report_pass.json"

    env_pass = {
        k: v
        for k, v in os.environ.items()
        if k not in {"GRAFT_VAULT_API_KEY", "SUMMARY_OUT", "JSON_OUT", "WORKSPACE_DIR"}
    }
    env_pass["PYTHONDONTWRITEBYTECODE"] = "1"

    proc_pass = subprocess.run(
        [
            sys.executable,
            str(CI_SCRIPT),
            "--workspace-dir",
            str(ws_pass),
            "--generate-compliance-pack",
            "--verify-compliance-pack",
            "--summary-out",
            str(summary_pass),
            "--json-out",
            str(json_out_pass),
            "--push-vault",
        ],
        env=env_pass,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_pass.returncode == 0, f"Expected PASS (0), got {proc_pass.returncode}:\n{proc_pass.stdout}\n{proc_pass.stderr}"
    summary_text = summary_pass.read_text(encoding="utf-8")
    assert "Cloudflare CI Gate Report: **PASS**" in summary_text
    assert "| `manifest_provenance` | **PASS** |" in summary_text
    assert "| `hardware_drift` | **NOT_MEASURED (sim_only)** |" in summary_text
    assert "| `regression_suite` | **PASS** |" in summary_text
    assert "ISO 10218:2025 & EU (2023/1230) Compliance Dossier" in summary_text
    assert "Cloudflare D1 Hosted Fleet Receipt Vault" in summary_text
    assert "| **Sync Status** | `offline` |" in summary_text
    assert "ISO 13850" in summary_text

    report_doc = json.loads(json_out_pass.read_text(encoding="utf-8"))
    assert report_doc["passed"] is True
    assert report_doc["embodiment"] == "fairino_fr5"
    assert report_doc["compliance_verified"] is True
    assert report_doc["vault_push_requested"] is True
    assert report_doc["vault_push_status"] == "offline"
    assert report_doc["vault_offline"] is True
    assert re.fullmatch(r"(?:sha256:)?[0-9a-f]{64}", report_doc["compliance_manifest_sha256"])
    assert Path(report_doc["compliance_zip"]).is_file()
    assert verify_compliance_pack(report_doc["compliance_zip"]).valid

    # 3. Verify ci/cloudflare-build.sh end-to-end execution on the clean workspace (offline mode)
    sh_summary = tmp_path / "sh_summary.md"
    sh_json = tmp_path / "sh_report.json"
    env_sh = {
        **env_pass,
        "PYTHON_BIN": sys.executable,
        "WORKSPACE_DIR": str(ws_pass),
        "SUMMARY_OUT": str(sh_summary),
        "JSON_OUT": str(sh_json),
    }
    proc_sh = subprocess.run(
        [str(CLOUDFLARE_BUILD_SH)],
        env=env_sh,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_sh.returncode == 0, f"cloudflare-build.sh failed:\n{proc_sh.stdout}\n{proc_sh.stderr}"
    assert sh_summary.is_file() and "Cloudflare CI Gate Report: **PASS**" in sh_summary.read_text(encoding="utf-8")
    sh_doc = json.loads(sh_json.read_text(encoding="utf-8"))
    assert sh_doc["passed"] is True
    assert sh_doc["vault_push_requested"] is False

    # 4. Run ci/run_ci_gate.py on a TAMPERED workspace -> exit 1 + FAIL Markdown summary & JSON report
    ws_fail = tmp_path / "ws_fail"
    ws_fail.mkdir()
    _bootstrap_full_workspace(ws_fail, preset="so-arm101")
    # Tamper ROBOT.md without re-signing so Stage 1 fails closed
    robot_md = ws_fail / "ROBOT.md"
    robot_md.write_text(robot_md.read_text(encoding="utf-8") + "\n# unauthorized workspace change\n", encoding="utf-8")

    summary_fail = tmp_path / "summary_fail.md"
    json_out_fail = tmp_path / "ci_report_fail.json"
    proc_fail = subprocess.run(
        [
            sys.executable,
            str(CI_SCRIPT),
            "--workspace-dir",
            str(ws_fail),
            "--generate-compliance-pack",
            "--summary-out",
            str(summary_fail),
            "--json-out",
            str(json_out_fail),
        ],
        env=env_pass,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 1, f"Expected FAIL (1), got {proc_fail.returncode}"
    fail_summary_text = summary_fail.read_text(encoding="utf-8")
    assert "Cloudflare CI Gate Report: **FAIL**" in fail_summary_text
    assert "| `manifest_provenance` | **FAIL** |" in fail_summary_text
    assert "### Blocking Failures" in fail_summary_text
    assert "ISO 13850" in fail_summary_text

    fail_report_doc = json.loads(json_out_fail.read_text(encoding="utf-8"))
    assert fail_report_doc["passed"] is False
