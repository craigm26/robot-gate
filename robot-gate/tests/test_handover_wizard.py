"""Comprehensive offline test suite for `robot-gate handover` (handover_wizard.py)."""

from __future__ import annotations

import json
import re
import time
import urllib.request
import zipfile
from pathlib import Path

import pytest

from robot_gate.cli import main
from robot_gate.compliance_pack import (
    DEFAULT_ZIP_FILENAME,
    _contains_private_key_material,
    _is_private_key_name,
    verify_compliance_pack,
)
from robot_gate.handover_wizard import (
    BUYER_HTML_FILENAME,
    DEFAULT_HANDOVER_DIRNAME,
    VERIFY_WEB_URL,
    HandoverError,
    format_handover_summary,
    run_handover_wizard,
    verify_handover_bundle,
)
from robot_gate.manifest import sign_manifest
from robot_gate.passport import PASSPORT_FILENAME, VERIFY_OFFLINE_FILENAME, verify_cell_passport
from robot_gate.trust import TrustLadder, TrustLevel

FORBIDDEN_CHARTER_PATTERNS: tuple[tuple[str, str], ...] = (
    ("em-dash", "\u2014"),
    ("safety-rated", "safety-rated"),
    ("certified", "certified"),
    ("not a substantial modification", "not a substantial modification"),
    ("the five-year log", "the five-year log"),
    ("google fonts api", "fonts.googleapis.com"),
    ("google fonts static", "fonts.gstatic.com"),
    ("civqo entity", "civqo"),
)


def _assert_charter_clean(text: str, label: str) -> None:
    lower = text.lower()
    for name, needle in FORBIDDEN_CHARTER_PATTERNS:
        assert needle not in lower, f"CHARTER violation ({name}) found in {label}"


def _assert_zero_private_keys_in_dir(root: Path) -> None:
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        raw = p.read_bytes()
        assert not _is_private_key_name(rel), f"Private key filename leaked into handover dir: {rel}"
        assert not _contains_private_key_material(raw), f"Private key bytes leaked into handover dir: {rel}"


def _assert_zero_private_keys_in_zip(zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            raw = zf.read(info.filename)
            assert not _is_private_key_name(info.filename), f"Private key filename leaked into ZIP: {info.filename}"
            assert not _contains_private_key_material(raw), f"Private key bytes leaked into ZIP: {info.filename}"


def test_handover_wizard_fresh_cell_end_to_end_and_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Prove strictly zero outbound network calls during handover generation and self-verification
    def _no_network(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("handover must never make outbound network calls")

    monkeypatch.setattr(urllib.request, "urlopen", _no_network)

    cell_dir = tmp_path / "ur5e-cell"
    out_dir = tmp_path / "acme-handover"

    t0 = time.perf_counter()
    rc = main(
        [
            "handover",
            "--dir",
            str(cell_dir),
            "--preset",
            "ur5e",
            "--integrator",
            "Acme Robotics",
            "--engineer",
            "Jane Doe",
            "--lang",
            "en",
            "--out",
            str(out_dir),
        ]
    )
    elapsed_s = time.perf_counter() - t0
    assert rc == 0
    assert elapsed_s < 15.0

    stdout = capsys.readouterr().out.strip()
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    assert len(lines) == 5, f"Expected crisp 5-line summary, got {len(lines)} lines:\n{stdout}"
    _assert_charter_clean(stdout, "CLI 5-line summary")
    assert "Acme Robotics" in stdout
    assert "Jane Doe" in stdout
    assert "L0_OBSERVE" in stdout
    assert "pqc-hybrid-v1" in stdout
    assert VERIFY_WEB_URL in stdout

    # Workspace initialized in L0_OBSERVE with signed ROBOT.md, envelope.json, foreseen_changes.yaml, changes/1.json
    assert (cell_dir / "ROBOT.md").is_file()
    assert (cell_dir / "gate.yaml").is_file()
    assert (cell_dir / "envelope.json").is_file()
    assert (cell_dir / ".robot-gate" / "envelope.json").is_file()
    assert (cell_dir / "foreseen_changes.yaml").is_file()
    assert (cell_dir / ".robot-gate" / "changes" / "1.json").is_file()
    trust_state = TrustLadder(state_path=cell_dir / ".robot-gate" / "trust_ladder.json").get("ur5e")
    assert trust_state.level == TrustLevel.L0_OBSERVE

    # Handover folder + sibling ZIP exist with all required deliverables
    zip_path = tmp_path / "acme-handover.zip"
    assert out_dir.is_dir()
    assert zip_path.is_file()
    for fname in (
        BUYER_HTML_FILENAME,
        VERIFY_OFFLINE_FILENAME,
        PASSPORT_FILENAME,
        DEFAULT_ZIP_FILENAME,
        "foreseen_changes.yaml",
        "signer.pub.json",
    ):
        assert (out_dir / fname).is_file(), f"Missing {fname} in handover bundle"
    assert (out_dir / "changes" / "1.json").is_file()

    # Strictly zero private keys anywhere in handover dir, handover zip, or compliance pack zip
    _assert_zero_private_keys_in_dir(out_dir)
    _assert_zero_private_keys_in_zip(zip_path)
    _assert_zero_private_keys_in_zip(out_dir / DEFAULT_ZIP_FILENAME)

    # Independent verification via existing compliance-pack, passport verify, and handover --verify
    pack_v = verify_compliance_pack(out_dir / DEFAULT_ZIP_FILENAME, require_pq=True)
    assert pack_v.valid, f"compliance pack failed: {pack_v.errors}"
    assert pack_v.passport_verified is True
    assert pack_v.change_chain_verified is True
    assert pack_v.change_records_verified == 1

    passport_doc = json.loads((out_dir / PASSPORT_FILENAME).read_text(encoding="utf-8"))
    assert passport_doc["integrator"]["partner_org"] == "Acme Robotics"
    assert passport_doc["integrator"]["commissioning_engineer"] == "Jane Doe"
    assert passport_doc["cell"]["trust_level"] == "L0_OBSERVE"
    assert passport_doc["safety_boundary"]["software_pl_sil_credit"] == 0
    assert passport_doc["safety_boundary"]["replaces_iso_13850_estop"] is False

    pp_v = verify_cell_passport(passport_doc, out_dir / "signer.pub.json", require_signature=True, require_pq=True)
    assert pp_v["valid"] is True, f"passport verification failed: {pp_v['errors']}"

    assert main(["handover", "--verify", str(zip_path), "--require-pq"]) == 0
    assert main(["compliance-pack", "--verify", str(out_dir / DEFAULT_ZIP_FILENAME), "--require-pq"]) == 0
    assert main(["passport", "verify", str(out_dir / PASSPORT_FILENAME), "--key", str(out_dir / "signer.pub.json"), "--require-pq"]) == 0

    # Check EU 2023/1230 profile artifacts inside compliance pack ZIP
    with zipfile.ZipFile(out_dir / DEFAULT_ZIP_FILENAME, "r") as zf:
        names = set(zf.namelist())
    assert "annex_iv/annex_iv_index.json" in names
    assert "annex_iv/ANNEX_IV_CHECKLIST.md" in names
    assert "annex_v/EU_DoC_PartA_DRAFT.json" in names
    assert "risk/iso12100_risk_register.csv" in names
    assert "sbom/bom.cdx.json" in names
    assert "ai_governance/ai_system_card.json" in names
    assert "annex_iv/DIGITAL_INSTRUCTIONS_EN.html" in names

    # Check START_HERE_BUYER.html & VERIFY_OFFLINE.md content and CHARTER compliance
    buyer_html = (out_dir / BUYER_HTML_FILENAME).read_text(encoding="utf-8")
    verify_md = (out_dir / VERIFY_OFFLINE_FILENAME).read_text(encoding="utf-8")
    foreseen_txt = (out_dir / "foreseen_changes.yaml").read_text(encoding="utf-8")

    _assert_charter_clean(buyer_html, BUYER_HTML_FILENAME)
    _assert_charter_clean(verify_md, VERIFY_OFFLINE_FILENAME)
    _assert_charter_clean(foreseen_txt, "foreseen_changes.yaml")

    assert "<script" not in buyer_html.lower()
    assert not re.search(r'<link[^>]+href=["\']https?://', buyer_html, re.IGNORECASE)
    assert VERIFY_WEB_URL in buyer_html
    assert "0 PL" in buyer_html or "0 Performance Level (PL)" in buyer_html
    assert "ISO 13850" in buyer_html
    assert "uvx robot-gate compliance-pack --verify graft-compliance-pack.zip" in buyer_html
    assert VERIFY_WEB_URL in verify_md
    assert "ISO 13850" in verify_md
    assert "uvx robot-gate compliance-pack --verify graft-compliance-pack.zip" in verify_md


def test_handover_default_out_and_json_mode(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cell_dir = tmp_path / "cell-default"
    rc = main(
        [
            "handover",
            "--dir",
            str(cell_dir),
            "--preset",
            "so-arm101",
            "--integrator",
            "Valley Cobot",
            "--engineer",
            "Sam Patel",
            "--sim-only",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["embodiment"] == "so_arm101"
    assert payload["trust_level"] == "L0_OBSERVE"
    assert payload["sim_only"] is True
    assert payload["initialized_workspace"] is True
    assert payload["created_foreseen"] is True
    assert payload["private_keys_bundled"] == 0
    assert payload["safety_credit"] == "0_PL_SIL"
    assert payload["signature_profile"] == "pqc-hybrid-v1"
    assert payload["verification"]["valid"] is True
    assert payload["zip_verification"]["valid"] is True
    assert Path(payload["output_dir"]) == (cell_dir / DEFAULT_HANDOVER_DIRNAME).resolve()
    assert Path(payload["zip_path"]) == (cell_dir / f"{DEFAULT_HANDOVER_DIRNAME}.zip").resolve()


def test_handover_multilang_de_and_fr_and_html_escaping(tmp_path: Path) -> None:
    for lang in ("de", "fr"):
        cell_dir = tmp_path / f"cell-{lang}"
        res = run_handover_wizard(
            workspace_dir=cell_dir,
            preset="ur5e",
            integrator='A & B <Robotics> "GmbH"',
            engineer="Dr. O'Connor <Lead>",
            lang=lang,
            out=tmp_path / f"handover-{lang}.zip",
        )
        assert res.lang == lang
        assert res.zip_path == (tmp_path / f"handover-{lang}.zip").resolve()
        assert res.output_dir == (tmp_path / f"handover-{lang}").resolve()

        html_text = res.buyer_html_path.read_text(encoding="utf-8")
        md_text = res.verify_card_path.read_text(encoding="utf-8")
        _assert_charter_clean(html_text, f"{BUYER_HTML_FILENAME} ({lang})")
        _assert_charter_clean(md_text, f"{VERIFY_OFFLINE_FILENAME} ({lang})")
        assert f'<html lang="{lang}">' in html_text
        assert "A &amp; B &lt;Robotics&gt;" in html_text
        assert "<Robotics>" not in html_text
        assert "<Lead>" not in html_text

        with zipfile.ZipFile(res.compliance_pack_zip_path, "r") as zf:
            names = set(zf.namelist())
        assert f"annex_iv/EXECUTIVE_SUMMARY_{lang.upper()}.md" in names
        assert f"annex_iv/DIGITAL_INSTRUCTIONS_{lang.upper()}.html" in names


def test_handover_existing_cell_idempotent_and_foreseen_change_vs_review_block(tmp_path: Path) -> None:
    cell_dir = tmp_path / "existing-cell"
    res1 = run_handover_wizard(
        workspace_dir=cell_dir,
        preset="ur5e",
        integrator="Acme Robotics",
        engineer="Jane Doe",
    )
    assert res1.initialized_workspace is True
    assert res1.created_foreseen is True
    assert res1.change_seq == 1
    assert res1.change_verdict == "baseline"

    # Re-run on same initialized cell (idempotent, bumps passport lineage to revision #2)
    res2 = run_handover_wizard(
        workspace_dir=cell_dir,
        preset="ur5e",
        integrator="Acme Robotics",
        engineer="Jane Doe",
    )
    assert res2.initialized_workspace is False
    assert res2.created_foreseen is False
    assert res2.change_seq == 1
    passport2 = json.loads(res2.passport_path.read_text(encoding="utf-8"))
    assert passport2["lineage"]["sequence_number"] == 2
    assert passport2["lineage"]["supersedes_passport_sha256"] == res1.passport_sha256

    # Tighten max_tcp_velocity_mps (covered by foreseen limits: tighter_only) and re-sign ROBOT.md
    manifest_path = cell_dir / "ROBOT.md"
    raw = manifest_path.read_text(encoding="utf-8")
    assert "max_tcp_velocity_mps: 0.5" in raw
    manifest_path.write_text(raw.replace("max_tcp_velocity_mps: 0.5", "max_tcp_velocity_mps: 0.35"), encoding="utf-8")
    sign_manifest(manifest_path, cell_dir / ".robot-gate" / "keys" / "robot_gate.key.json", "commissioning-1")

    res3 = run_handover_wizard(
        workspace_dir=cell_dir,
        integrator="Acme Robotics",
        engineer="Jane Doe",
    )
    assert res3.change_seq == 2
    assert res3.change_verdict == "inside"
    assert res3.change_record_count == 2
    assert (res3.changes_dir / "2.json").is_file()

    # Loosen max_tcp_velocity_mps (NOT covered by tighter_only) and re-sign -> must FAIL CLOSED (review required)
    raw2 = manifest_path.read_text(encoding="utf-8")
    manifest_path.write_text(raw2.replace("max_tcp_velocity_mps: 0.35", "max_tcp_velocity_mps: 0.90"), encoding="utf-8")
    sign_manifest(manifest_path, cell_dir / ".robot-gate" / "keys" / "robot_gate.key.json", "commissioning-1")

    with pytest.raises(HandoverError, match="review"):
        run_handover_wizard(
            workspace_dir=cell_dir,
            integrator="Acme Robotics",
            engineer="Jane Doe",
            out=tmp_path / "should-not-exist",
        )
    assert not (tmp_path / "should-not-exist").exists()


def test_handover_fails_closed_on_tampered_manifest_and_stray_private_keys_excluded(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cell_dir = tmp_path / "tamper-cell"
    res = run_handover_wizard(
        workspace_dir=cell_dir,
        preset="ur5e",
        integrator="Acme Robotics",
        engineer="Jane Doe",
    )
    assert res.verification.valid is True

    # Drop decoy private keys inside the workspace and verify they NEVER enter handover bundle
    (cell_dir / "stray_private.key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nDECOYSECRET\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (cell_dir / "secret.key").write_text("top-secret-key", encoding="utf-8")
    res_clean = run_handover_wizard(
        workspace_dir=cell_dir,
        integrator="Acme Robotics",
        engineer="Jane Doe",
        out=tmp_path / "clean-out",
    )
    _assert_zero_private_keys_in_dir(res_clean.output_dir)
    _assert_zero_private_keys_in_zip(res_clean.zip_path)
    _assert_zero_private_keys_in_zip(res_clean.compliance_pack_zip_path)

    # Tamper ROBOT.md without re-signing -> CLI must fail closed with exit code 1 and not create output
    manifest_path = cell_dir / "ROBOT.md"
    manifest_path.write_text(
        manifest_path.read_text(encoding="utf-8").replace("max_contact_force_n: 65.0", "max_contact_force_n: 200.0"),
        encoding="utf-8",
    )
    blocked_out = tmp_path / "blocked-handover"
    rc = main(["handover", "--dir", str(cell_dir), "--out", str(blocked_out), "--json"])
    assert rc == 1
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert not blocked_out.exists()


def test_verify_handover_bundle_catches_tampering_and_injected_private_key(tmp_path: Path) -> None:
    cell_dir = tmp_path / "verify-cell"
    out_dir = tmp_path / "handover-v"
    res = run_handover_wizard(
        workspace_dir=cell_dir,
        preset="ur5e",
        integrator="Acme Robotics",
        engineer="Jane Doe",
        out=out_dir,
    )
    assert verify_handover_bundle(out_dir, require_pq=True).valid is True
    assert verify_handover_bundle(res.zip_path, require_pq=True).valid is True

    # 1. Inject a private key file into handover dir -> must fail closed
    injected = out_dir / "leaked.key.pem"
    injected.write_text("-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n", encoding="utf-8")
    v_priv = verify_handover_bundle(out_dir, require_pq=True)
    assert v_priv.valid is False
    assert v_priv.private_keys_found >= 1
    assert any("SECURITY VIOLATION" in e for e in v_priv.errors)
    injected.unlink()

    # 2. Tamper with foreseen_changes.yaml -> must fail closed
    orig_foreseen = res.foreseen_path.read_text(encoding="utf-8")
    res.foreseen_path.write_text(orig_foreseen.replace("tighter_only", "looser_allowed"), encoding="utf-8")
    v_fs = verify_handover_bundle(out_dir, require_pq=True)
    assert v_fs.valid is False
    assert v_fs.foreseen_valid is False
    res.foreseen_path.write_text(orig_foreseen, encoding="utf-8")

    # 3. Tamper with GRAFT_CELL_PASSPORT.json -> must fail closed
    orig_pp = res.passport_path.read_text(encoding="utf-8")
    res.passport_path.write_text(orig_pp.replace("Acme Robotics", "Evil Robotics"), encoding="utf-8")
    v_pp = verify_handover_bundle(out_dir, require_pq=True)
    assert v_pp.valid is False
    res.passport_path.write_text(orig_pp, encoding="utf-8")

    # 4. Tamper with changes/1.json -> must fail closed
    ch1 = res.changes_dir / "1.json"
    orig_ch1 = ch1.read_text(encoding="utf-8")
    ch1.write_text(orig_ch1.replace('"baseline"', '"confirmed"'), encoding="utf-8")
    v_ch = verify_handover_bundle(out_dir, require_pq=True)
    assert v_ch.valid is False
    ch1.write_text(orig_ch1, encoding="utf-8")

    assert verify_handover_bundle(out_dir, require_pq=True).valid is True


def test_handover_output_dir_guardrails_and_source_charter_hygiene(tmp_path: Path) -> None:
    cell_dir = tmp_path / "guard-cell"
    # Refuses --out == --dir
    with pytest.raises(HandoverError, match="workspace root"):
        run_handover_wizard(workspace_dir=cell_dir, out=cell_dir)

    # Refuses non-empty unrelated --out without --force
    unrelated = tmp_path / "unrelated-dir"
    unrelated.mkdir()
    (unrelated / "keep_me.txt").write_text("do not delete", encoding="utf-8")
    with pytest.raises(HandoverError, match="--force"):
        run_handover_wizard(workspace_dir=cell_dir, out=unrelated, force=False)
    assert (unrelated / "keep_me.txt").is_file()

    # Succeeds when --force is passed
    res = run_handover_wizard(workspace_dir=cell_dir, out=unrelated, force=True)
    assert res.verification.valid is True
    assert len(format_handover_summary(res).splitlines()) == 5

    # Verify handover_wizard.py source itself contains zero forbidden CHARTER strings
    module_path = Path(__file__).resolve().parent.parent / "src" / "robot_gate" / "handover_wizard.py"
    _assert_charter_clean(module_path.read_text(encoding="utf-8"), "handover_wizard.py source")


@pytest.mark.parametrize("preset", ["kuka-iiwa14", "fanuc-crx10"])
def test_handover_supports_integrator_funnel_extra_presets(tmp_path: Path, preset: str) -> None:
    cell_dir = tmp_path / f"cell-{preset}"
    rc = main(
        [
            "handover",
            "--dir",
            str(cell_dir),
            "--preset",
            preset,
            "--integrator",
            "EuroCell Integrators",
            "--lang",
            "en",
        ]
    )
    assert rc == 0
    zip_path = cell_dir / f"{DEFAULT_HANDOVER_DIRNAME}.zip"
    assert verify_handover_bundle(zip_path, require_pq=True).valid is True


def test_mcp_robot_handover_tool_generate_and_verify(tmp_path: Path) -> None:
    from robot_gate.gate import GateConfig
    from robot_gate.mcp_server import TOOL_ANNOTATIONS, RobotGateMCPServer

    cell_dir = tmp_path / "mcp-handover-cell"
    out_dir = tmp_path / "mcp-handover-out"
    srv = RobotGateMCPServer(cell_dir, GateConfig())

    listed = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed is not None
    tool_names = {t["name"] for t in listed["result"]["tools"]}
    assert "robot_handover" in tool_names
    assert TOOL_ANNOTATIONS["robot_handover"]["destructiveHint"] is False
    assert TOOL_ANNOTATIONS["robot_handover"]["openWorldHint"] is False

    resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "robot_handover",
                "arguments": {
                    "preset": "ur5e",
                    "integrator": "MCP Integrator GmbH",
                    "engineer": "Alex Rivera",
                    "lang": "en",
                    "out": str(out_dir),
                    "require_pq": True,
                },
            },
        }
    )
    assert resp is not None and resp["result"]["isError"] is False, resp
    raw_text = resp["result"]["content"][0]["text"]
    _assert_charter_clean(raw_text, "MCP robot_handover JSON output")
    payload = json.loads(raw_text)
    assert payload["ok"] is True
    assert payload["trust_level"] == "L0_OBSERVE"
    assert payload["sim_only"] is True
    assert payload["safety_credit"] == "0_PL_SIL"
    assert payload["private_keys_bundled"] == 0
    assert payload["verification"]["valid"] is True
    assert payload["zip_verification"]["valid"] is True
    assert Path(payload["zip_path"]).is_file()
    assert Path(payload["buyer_html_path"]).is_file()
    assert len(payload["summary"].splitlines()) == 5
    _assert_zero_private_keys_in_dir(Path(payload["output_dir"]))
    _assert_zero_private_keys_in_zip(Path(payload["zip_path"]))

    # Verify via MCP verify_path mode
    v_resp = srv.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "robot_handover",
                "arguments": {"verify_path": payload["zip_path"], "require_pq": True},
            },
        }
    )
    assert v_resp is not None and v_resp["result"]["isError"] is False
    v_payload = json.loads(v_resp["result"]["content"][0]["text"])
    assert v_payload["ok"] is True
    assert v_payload["safety_credit"] == "0_PL_SIL"
    assert v_payload["verification"]["valid"] is True
    assert v_payload["verification"]["private_keys_found"] == 0


