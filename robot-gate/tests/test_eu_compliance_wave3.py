"""Comprehensive tests for Wave 3 EU Compliance features:
  - EU AI Act (EU) 2024/1689 + Digital Omnibus Reg (EU) 2026/1744 Governance Card (`ai_act.py`)
  - 48-Hour Zero-Motion L0 OBSERVE Shadow-Trial Reporter (`eu_shadow.py`, EN/DE/FR, BetrSichV)
  - EU MR Art. 10(7) Digital Boundary Instructions (`digital_instructions.py`, EN/DE/FR, zero-CDN HTML)
  - Canonical OSS MCP Server parity (7 new EU tools in `mcp_server.py`, all 15 existing tools preserved)
  - Expanded `--profile eu-2023-1230` pack integrity, CHARTER audit, and zero private keys
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import changes as ch
from robot_gate.audit import append_audit_record
from robot_gate.cli import main as cli_main
from robot_gate.compliance_pack import generate_compliance_pack, verify_compliance_pack
from robot_gate.digital_instructions import generate_digital_instructions
from robot_gate.eu_compliance import DRAFT_BANNER, EU_PROFILE_NAME
from robot_gate.eu_shadow import generate_eu_shadow_report
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.server import RobotGateRuntime
from robot_gate.spoc import claim_spoc_lease
from robot_gate.telemetry import StaticBaselineProvider

EMB = "so_arm101"


def _setup_cell(root: Path) -> GateConfig:
    cfg = GateConfig(embodiment=EMB, require_signed_manifest=True, signing_kid="eu-wave3-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    os.chmod(priv, 0o600)
    cfg.save(root / "gate.yaml")
    m = root / cfg.manifest_path
    m.write_text(render_preset_manifest("so-arm101", organization="Beispiel Automatisierung GmbH"), encoding="utf-8")
    sign_manifest(m, priv, cfg.signing_kid)
    emb = load_manifest(m).get_embodiment(EMB)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    (root / "prompts").mkdir(exist_ok=True)
    (root / "prompts" / "system.md").write_text("Pick part safely inside cell.\n", encoding="utf-8")
    (root / "behaviour.yaml").write_text(
        yaml.safe_dump(
            {"sources": [{"name": "system", "kind": "prompt", "path": "prompts/system.md"}]},
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    receipt = run_gate_check(root, cfg, sim_only=True)
    ch.record_change(root, cfg, receipt=receipt, sim_only=True)
    return cfg


def _assert_charter_clean(text: str, label: str) -> None:
    assert "—" not in text, f"Em-dash found in {label}"
    assert "civqo" not in text.lower(), f"Civqo found in {label}"
    assert "$299" not in text and "$999" not in text, f"Paused SaaS pricing found in {label}"
    assert "not a substantial modification" not in text.lower(), f"Prohibited claim in {label}"
    assert "the five-year log" not in text.lower(), f"Prohibited claim in {label}"
    assert "fonts.googleapis.com" not in text.lower(), f"External Google Fonts in {label}"
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', text, re.IGNORECASE), f"External CDN URL in {label}"


# ---------------------------------------------------------------- 1. AI Act + Reg 2026/1744 & Digital Instructions in EU Pack


@pytest.mark.parametrize("lang", ["en", "de", "fr"])
def test_eu_pack_bundles_ai_act_governance_and_digital_instructions(tmp_path: Path, lang: str) -> None:
    _setup_cell(tmp_path)
    out_dir = tmp_path / f"eu_pack_{lang}"
    pack = generate_compliance_pack(tmp_path, output_dir=out_dir, profile=EU_PROFILE_NAME, lang=lang)

    up = lang.upper()
    ai_card_rel = "ai_governance/ai_system_card.json"
    ai_md_rel = f"ai_governance/AI_OVERSIGHT_SUMMARY_{up}.md"
    di_md_rel = f"annex_iv/DIGITAL_INSTRUCTIONS_{up}.md"
    di_html_rel = f"annex_iv/DIGITAL_INSTRUCTIONS_{up}.html"

    for rel in (ai_card_rel, ai_md_rel, di_md_rel, di_html_rel):
        assert rel in pack.eu_artifacts
        assert rel in pack.manifest["bundle_files"]
        assert (out_dir / rel).is_file()

    # Validate AI System Card primary-law citations (Reg (EU) 2026/1744, OJ L 24.7.2026, 2 Aug 2028)
    card_raw = (out_dir / ai_card_rel).read_text(encoding="utf-8")
    _assert_charter_clean(card_raw, ai_card_rel)
    card = json.loads(card_raw)
    assert card["architecture_demarcation"]["software_pl_sil_credit"] == 0
    assert card["architecture_demarcation"]["zero_pl_sil_credit"] is True
    assert card["architecture_demarcation"]["ai_outside_safety_path"] is True
    assert card["architecture_demarcation"]["is_safety_component"] is False
    assert card["regulatory_framework"]["embedded_machinery_ai_application_date"] == "2028-08-02"
    assert "2026/1744" in json.dumps(card["regulatory_framework"]["primary_law"])
    assert card["behaviour_sources"]["present"] is True
    assert card["behaviour_sources"]["sources_count"] == 1
    assert card["article_12_event_logging"]["audit_chain_valid"] is True

    # Audit AI oversight MD and Digital Instructions MD/HTML for CHARTER + Art. 10(7)
    ai_md = (out_dir / ai_md_rel).read_text(encoding="utf-8")
    assert "2026/1744" in ai_md
    assert "0 PL/SIL" in ai_md
    _assert_charter_clean(ai_md, ai_md_rel)

    di_md = (out_dir / di_md_rel).read_text(encoding="utf-8")
    di_html = (out_dir / di_html_rel).read_text(encoding="utf-8")
    assert DRAFT_BANNER in di_md
    assert "10" in di_md and "ISO 13850" in di_md
    assert f'<html lang="{lang}">' in di_html
    assert "@media print" in di_html
    _assert_charter_clean(di_md, di_md_rel)
    _assert_charter_clean(di_html, di_html_rel)

    # Full offline ZIP + directory verification passes with 0 private keys
    ver = verify_compliance_pack(pack.zip_path)
    assert ver.valid, ver.errors
    with zipfile.ZipFile(pack.zip_path, "r") as zf:
        for info in zf.infolist():
            assert not info.filename.lower().endswith(".pem")
            assert b"-----BEGIN PRIVATE KEY-----" not in zf.read(info.filename)


# ---------------------------------------------------------------- 2. 48h Zero-Motion L0 Shadow-Trial Reporter


@pytest.mark.parametrize("lang", ["en", "de", "fr"])
def test_eu_shadow_report_factual_zero_cdn_and_cli(
    tmp_path: Path, lang: str, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _setup_cell(tmp_path)
    append_audit_record(
        tmp_path / cfg.audit_path,
        event="plan.dry_run",
        decision="DENY",
        details={"deny_code": "KEEPOUT_VIOLATION", "reason": "Entered operator front aisle"},
    )
    out_dir = tmp_path / f"shadow_{lang}"
    res = generate_eu_shadow_report(tmp_path, output_dir=out_dir, lang=lang)

    assert res.json_path.is_file()
    assert res.html_path.is_file()
    assert res.md_path.is_file()
    assert res.report["mode"] == "L0_OBSERVE_ZERO_MOTION"
    assert res.report["software_pl_sil_credit"] == 0
    assert res.report["observations"]["would_deny_breakdown"].get("KEEPOUT_VIOLATION") == 1
    assert len(res.report["betrsichv_ce_pre_audit_table"]) >= 6

    # Strictly factual: no percentage readiness score key in shadow report
    assert "readiness_score_pct" not in res.report

    json_text = res.json_path.read_text(encoding="utf-8")
    md_text = res.md_path.read_text(encoding="utf-8")
    html_text = res.html_path.read_text(encoding="utf-8")
    assert "KEEPOUT_VIOLATION" in md_text
    assert "KEEPOUT_VIOLATION" in html_text
    assert f'<html lang="{lang}">' in html_text
    assert "compliant" not in json_text.lower()
    assert "compliant" not in md_text.lower()
    assert "compliant" not in html_text.lower()
    _assert_charter_clean(json_text, res.json_path.name)
    _assert_charter_clean(md_text, res.md_path.name)
    _assert_charter_clean(html_text, res.html_path.name)

    # CLI test
    rc = cli_main(["eu-shadow-report", "--dir", str(tmp_path), "--lang", lang, "--out", str(tmp_path / f"cli_s_{lang}"), "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True


# ---------------------------------------------------------------- 3. Standalone Digital Instructions CLI


def test_digital_instructions_cli_en_de_fr(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _setup_cell(tmp_path)
    for lang in ("en", "de", "fr"):
        out_d = tmp_path / f"di_{lang}"
        rc = cli_main(["digital-instructions", "--dir", str(tmp_path), "--lang", lang, "--out", str(out_d), "--json"])
        assert rc == 0
        res = json.loads(capsys.readouterr().out)
        assert res["ok"] is True
        assert res["metadata"]["online_retention_years"] == 10
        assert res["metadata"]["free_paper_copy_days"] == 30
        assert res["metadata"]["software_pl_sil_credit"] == 0
        assert Path(res["md_path"]).is_file()
        assert Path(res["html_path"]).is_file()
        _assert_charter_clean(Path(res["html_path"]).read_text(encoding="utf-8"), f"di_{lang}.html")


# ---------------------------------------------------------------- 4. Canonical OSS MCP Server Wave 3 Tools


def test_mcp_server_exposes_all_7_new_eu_tools_preserving_existing_15(tmp_path: Path) -> None:
    cfg = _setup_cell(tmp_path)
    srv = RobotGateMCPServer(tmp_path, cfg)

    def _call(name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        resp = srv.handle_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}
        )
        assert resp is not None and not resp["result"]["isError"], resp
        return json.loads(resp["result"]["content"][0]["text"])

    listed = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed is not None
    names = {t["name"] for t in listed["result"]["tools"]}
    assert len(names) == 23
    expected_new = {
        "change_status",
        "eu_compliance_pack",
        "cra_hardening_check",
        "spoc_status",
        "annex_m_check",
        "pld_evidence_export",
        "eu_shadow_report",
    }
    assert expected_new.issubset(names)

    # 1. change_status
    cs = _call("change_status")
    assert cs["ok"] is True and cs["software_pl_sil_credit"] == 0 and cs["status"]["ok_to_run"] is True

    # 2. cra_hardening_check
    ch_res = _call("cra_hardening_check")
    assert ch_res["ok"] is True and ch_res["passed"] is True

    # 3. spoc_status (free -> denied when teach_pendant claims control)
    assert _call("spoc_status")["allowed"] is True
    claim_spoc_lease(tmp_path, "teach_pendant", actor="role:cell_tech_shift_a")
    sp_locked = _call("spoc_status", {"requester": "ai_planner"})
    assert sp_locked["allowed"] is False and sp_locked["active_holder"] == "teach_pendant"

    # 4. annex_m_check
    am_ok = _call("annex_m_check", {"body_region": "hand_palm_dominant", "force_n": 100.0})
    assert am_ok["allowed"] is True and am_ok["software_pl_sil_credit"] == 0
    am_deny = _call("annex_m_check", {"body_region": "face", "force_n": 10.0, "contact_mode": "transient"})
    assert am_deny["allowed"] is False

    # 5. pld_evidence_export
    pld = _call("pld_evidence_export", {"redact_secrets": True, "output_path": str(tmp_path / "mcp_pld.json")})
    assert pld["ok"] is True and pld["entry_count"] >= 1 and Path(pld["path"]).is_file()

    # 6. eu_shadow_report
    shd = _call("eu_shadow_report", {"lang": "de", "output_dir": str(tmp_path / "mcp_shadow")})
    assert shd["ok"] is True and Path(shd["html_path"]).is_file()

    # 7. eu_compliance_pack
    pack = _call("eu_compliance_pack", {"lang": "fr", "output_dir": str(tmp_path / "mcp_eu_pack")})
    assert pack["ok"] is True and pack["profile"] == EU_PROFILE_NAME
    assert "ai_governance/ai_system_card.json" in pack["eu_artifacts"]
    assert "annex_iv/DIGITAL_INSTRUCTIONS_FR.html" in pack["eu_artifacts"]


# ---------------------------------------------------------------- 5. Per-Approver Change Check + Rust Cross-Verify


def _find_graft_verify_bin() -> Path | None:
    candidates = (
        Path(__file__).resolve().parents[2] / "graft-verify" / "target" / "release" / "graft-verify",
        Path(__file__).resolve().parents[2] / "graft-verify" / "target" / "debug" / "graft-verify",
    )
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def test_ai_card_captures_per_approver_change_check_and_rust_cross_verifies_pack(tmp_path: Path) -> None:
    cfg = _setup_cell(tmp_path)

    # Trigger a behaviour change (review) and confirm it with a per-approver Ed25519 key
    (tmp_path / "prompts" / "system.md").write_text("Pick part carefully inside cell v2.\n", encoding="utf-8")
    receipt2 = run_gate_check(tmp_path, cfg, sim_only=True)
    rec2 = ch.record_change(tmp_path, cfg, receipt=receipt2, sim_only=True)
    assert rec2.record is not None and rec2.record["verdict"] == "review"

    approver_priv = tmp_path / "approver_priv.pem"
    approver_pub = tmp_path / "approver_pub.pem"
    generate_ed25519_keypair(approver_priv, approver_pub)
    os.chmod(approver_priv, 0o600)
    ch.decide(
        tmp_path,
        cfg,
        seq=int(rec2.record["seq"]),
        decision="confirmed",
        by="role:safety_lead_de",
        note="Reviewed updated system prompt during L0 trial",
        approver_key_path=approver_priv,
        approver_kid="approver-de-1",
        approver_id="role:safety_lead_de",
    )

    out_dir = tmp_path / "eu_pack_de"
    pack = generate_compliance_pack(tmp_path, output_dir=out_dir, profile=EU_PROFILE_NAME, lang="de")

    card = json.loads((out_dir / "ai_governance/ai_system_card.json").read_text(encoding="utf-8"))
    chg_ov = card["article_14_human_oversight"]["change_check_human_approval"]
    assert chg_ov["confirmed_decisions"] == 1
    assert chg_ov["open_review_count"] == 0
    assert any(a["approver_id"] == "role:safety_lead_de" for a in chg_ov["approvers"])

    # Rust graft-verify offline cross-verification on extracted ZIP
    gv_bin = _find_graft_verify_bin()
    if gv_bin is None:
        pytest.skip("Rust graft-verify binary not built in workspace")

    extract_dir = tmp_path / "extracted_pack"
    with zipfile.ZipFile(pack.zip_path, "r") as zf:
        zf.extractall(extract_dir)
    proc = subprocess.run(
        [str(gv_bin), "compliance-pack", str(extract_dir), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"graft-verify failed: {proc.stderr or proc.stdout}"
    rust_res = json.loads(proc.stdout)
    assert rust_res["ok"] is True
    assert rust_res["pack_valid"] is True
    assert rust_res["private_key_scan_clean"] is True
    assert rust_res["files_verified"] >= 29
    assert rust_res["change_chain"]["chain_valid"] is True
    assert rust_res["hardware_safety_boundary"]["zero_pl_sil_credit"] is True


# ---------------------------------------------------------------- 6. Python <-> Rust Hot-Path Parity (Annex M + SPOC)


def test_python_rust_parity_annex_m_all_29_regions_and_spoc_states(tmp_path: Path) -> None:
    import graft_core  # type: ignore[import-not-found]
    from robot_gate.mechanics import ISO_10218_2_2025_ANNEX_M_LIMITS, check_collaborative_contact_limits
    from robot_gate.spoc import VALID_SPOC_HOLDERS, check_spoc_authority, release_spoc_lease

    if not hasattr(graft_core, "check_annex_m_contact"):
        pytest.skip("installed graft_core wheel (0.2.0) predates Annex M / SPOC PyO3 bindings; rebuild graft-core >=0.3.0")
    assert hasattr(graft_core, "list_annex_m_regions")
    assert hasattr(graft_core, "check_spoc_authority")

    # 1. Exact 29-region Annex M table parity
    rust_regions = {r["region_id"]: r for r in graft_core.list_annex_m_regions()}
    assert len(rust_regions) == 29
    assert set(rust_regions.keys()) == set(ISO_10218_2_2025_ANNEX_M_LIMITS.keys())

    for rid, spec in ISO_10218_2_2025_ANNEX_M_LIMITS.items():
        rr = rust_regions[rid]
        assert rr["quasi_static_force_n"] == spec.quasi_static_force_n
        assert rr["quasi_static_pressure_n_cm2"] == spec.quasi_static_pressure_n_cm2
        assert rr["transient_force_n"] == spec.transient_force_n
        assert rr["transient_pressure_n_cm2"] == spec.transient_pressure_n_cm2

        cases: list[tuple[float, float | None, str]] = [
            (spec.quasi_static_force_n, spec.quasi_static_pressure_n_cm2, "quasi_static"),
            (spec.quasi_static_force_n + 0.1, spec.quasi_static_pressure_n_cm2, "quasi_static"),
            (spec.quasi_static_force_n, spec.quasi_static_pressure_n_cm2 + 0.1, "quasi_static"),
            (10.0, 10.0, "transient"),
        ]
        if spec.transient_force_n is not None and spec.transient_pressure_n_cm2 is not None:
            cases.append((spec.transient_force_n, spec.transient_pressure_n_cm2, "transient"))
            cases.append((spec.transient_force_n + 0.5, spec.transient_pressure_n_cm2, "transient"))

        for force_n, pressure, mode in cases:
            v_rust = check_collaborative_contact_limits(
                rid, force_n=force_n, pressure_n_cm2=pressure, contact_mode=mode, force_python=False
            )
            v_py = check_collaborative_contact_limits(
                rid, force_n=force_n, pressure_n_cm2=pressure, contact_mode=mode, force_python=True
            )
            assert v_rust.engine.startswith("rust:graft_core:")
            assert v_py.engine == "python:annex_m"
            assert v_rust.allowed == v_py.allowed, f"mismatch for {rid} {mode} F={force_n} P={pressure}"
            assert v_rust.body_region == v_py.body_region
            assert v_rust.max_force_n == v_py.max_force_n
            assert v_rust.max_pressure_n_cm2 == v_py.max_pressure_n_cm2
            assert v_rust.software_pl_sil_credit == 0 and v_py.software_pl_sil_credit == 0

    # Fail-closed edge cases (unknown region, negative force, NaN)
    for bad_region, bad_f, bad_p in (
        ("robot_antenna", 10.0, 10.0),
        ("chest", -1.0, 50.0),
        ("chest", float("nan"), 50.0),
        ("chest", 50.0, float("inf")),
    ):
        vr = check_collaborative_contact_limits(bad_region, force_n=bad_f, pressure_n_cm2=bad_p, force_python=False)
        vp = check_collaborative_contact_limits(bad_region, force_n=bad_f, pressure_n_cm2=bad_p, force_python=True)
        assert vr.allowed is False and vp.allowed is False

    # 2. Exact SPOC parity across all 7 valid actors + unknown requester + released/expired states
    requesters = sorted(VALID_SPOC_HOLDERS) + ["rogue_actor", ""]

    # State A: no lease file
    for req in requesters:
        sr = check_spoc_authority(tmp_path, requester=req, force_python=False)
        sp = check_spoc_authority(tmp_path, requester=req, force_python=True)
        assert sr.engine.startswith("rust:graft_core:")
        assert sp.engine == "python:spoc"
        assert sr.allowed == sp.allowed, f"no-lease SPOC mismatch for {req}"
        assert sr.active_holder == sp.active_holder

    # State B: active lease for every valid holder
    for holder in sorted(VALID_SPOC_HOLDERS):
        claim_spoc_lease(tmp_path, holder, actor="role:test_op", ttl_s=600, now_epoch=1000.0)
        for req in requesters:
            sr = check_spoc_authority(tmp_path, requester=req, now_epoch=1010.0, force_python=False)
            sp = check_spoc_authority(tmp_path, requester=req, now_epoch=1010.0, force_python=True)
            assert sr.engine.startswith("rust:graft_core:")
            assert sp.engine == "python:spoc"
            assert sr.allowed == sp.allowed, f"active-lease SPOC mismatch holder={holder} req={req}"
            assert sr.active_holder == sp.active_holder

    # State C: expired lease
    for req in requesters:
        sr = check_spoc_authority(tmp_path, requester=req, now_epoch=5000.0, force_python=False)
        sp = check_spoc_authority(tmp_path, requester=req, now_epoch=5000.0, force_python=True)
        assert sr.allowed == sp.allowed and sr.expired is True and sp.expired is True

    # State D: released lease
    release_spoc_lease(tmp_path, actor="role:test_op", now_epoch=5010.0)
    for req in requesters:
        sr = check_spoc_authority(tmp_path, requester=req, now_epoch=5020.0, force_python=False)
        sp = check_spoc_authority(tmp_path, requester=req, now_epoch=5020.0, force_python=True)
        assert sr.allowed == sp.allowed and sr.active_holder is None and sp.active_holder is None
