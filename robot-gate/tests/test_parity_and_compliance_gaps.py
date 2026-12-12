"""Regression tests for cross-system parity and compliance gaps (Dec 4, 2026)."""

from __future__ import annotations

import json
import os
from pathlib import Path

from robot_gate.cli import main as cli_main
from robot_gate.cra_sbom import run_cra_hardening_check
from robot_gate.eu_compliance import (
    build_hardware_safety_boundary_template,
    find_hardware_boundary_placeholders,
    validate_hardware_safety_boundary,
)
from robot_gate.manifest import generate_ed25519_keypair, load_manifest, sign_manifest


def test_init_sign_writes_robot_md_v11_and_trust_ladder(tmp_path: Path) -> None:
    rc = cli_main(["init", "--dir", str(tmp_path), "--preset", "ur5e", "--sign"])
    assert rc == 0
    manifest = load_manifest(tmp_path / "ROBOT.md")
    assert manifest.schema_version == "1.1"
    trust_path = tmp_path / ".robot-gate" / "trust_ladder.json"
    assert trust_path.is_file()
    doc = json.loads(trust_path.read_text(encoding="utf-8"))
    assert "robots" in doc


def test_boundary_draft_template_placeholders_detected_and_strict_fails(tmp_path: Path, capsys) -> None:
    assert cli_main(["boundary", "init", "--dir", str(tmp_path), "--org", "Acme GmbH"]) == 0
    capsys.readouterr()

    doc = json.loads((tmp_path / "hardware_safety_boundary.json").read_text(encoding="utf-8"))
    placeholders = find_hardware_boundary_placeholders(doc)
    assert "status=draft_template" in placeholders
    assert any("estop_circuit.circuit_id" in p for p in placeholders)

    ok_loose, errs_loose = validate_hardware_safety_boundary(doc)
    assert ok_loose and not errs_loose
    ok_strict, errs_strict = validate_hardware_safety_boundary(doc, require_completed=True)
    assert not ok_strict and any("unfilled template placeholders" in e for e in errs_strict)

    # Default check warns as DRAFT TEMPLATE; --strict fails closed
    assert cli_main(["boundary", "check", "--dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "DRAFT TEMPLATE" in out

    assert cli_main(["boundary", "check", "--dir", str(tmp_path), "--strict"]) == 1
    capsys.readouterr()

    # Fill all placeholders and mark declared -> passes --strict cleanly
    completed = build_hardware_safety_boundary_template(embodiment="ur5e", organization="Acme GmbH")
    completed["status"] = "declared"
    completed["safety_plc"] = {
        "manufacturer": "Pilz",
        "model": "PNOZmulti 2",
        "firmware_version": "11.2",
        "certificate_ref": "TUV-01/205/5022",
    }
    completed["estop_circuit"]["circuit_id"] = "ES-UR5E-01"
    completed["functional_safety"]["sistema_report_ref"] = "SISTEMA-UR5E-01.pdf"
    completed["risk_assessment"]["document_ref"] = "RA-2026-UR5E-01"
    completed["risk_assessment"]["assessor"] = "Max Mustermann"
    (tmp_path / "hardware_safety_boundary.json").write_text(json.dumps(completed, indent=2), encoding="utf-8")

    assert find_hardware_boundary_placeholders(completed) == []
    assert cli_main(["boundary", "check", "--dir", str(tmp_path), "--strict"]) == 0


def test_cra_hardening_supports_robot_md_keys_layout(tmp_path: Path) -> None:
    # Mimic Bob's robot-md key layout: keys/manifest-ed25519-{private,public}.pem
    # --no-sign: this cell is signed below with robot-md's own key layout, not init's.
    assert cli_main(["init", "--dir", str(tmp_path), "--preset", "so-arm101", "--no-sign"]) == 0
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    priv = keys_dir / "manifest-ed25519-private.pem"
    pub = keys_dir / "manifest-ed25519-public.pem"
    generate_ed25519_keypair(priv, pub)
    os.chmod(priv, 0o600)
    sign_manifest(tmp_path / "ROBOT.md", priv, "bob-manifest-2026")

    rep = run_cra_hardening_check(tmp_path)
    by_id = {c.id: c for c in rep.checks}
    assert by_id["signed_manifest"].status == "PASS"
    assert by_id["private_key_permissions"].status == "PASS"
    assert by_id["no_leaked_private_keys"].status == "PASS"
    assert rep.passed is True

    # Permissive mode in keys/ MUST still FAIL
    os.chmod(priv, 0o644)
    rep_bad_perm = run_cra_hardening_check(tmp_path)
    assert {c.id: c.status for c in rep_bad_perm.checks}["private_key_permissions"] == "FAIL"
    os.chmod(priv, 0o600)
