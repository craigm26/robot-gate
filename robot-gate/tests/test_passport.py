"""Comprehensive tests for Verifiable Cell Passport, 10-Year Annex IV Lineage & Offline Verification Card."""

from __future__ import annotations

import copy
import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import pqsig
from robot_gate.audit import sha256_canonical
from robot_gate.bounded_bridge import build_envelope_doc, public_pem_to_jwk
from robot_gate.compliance_pack import generate_compliance_pack, verify_compliance_pack
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.passport import (
    CELL_PASSPORT_SCHEMA,
    OFFLINE_WEB_VERIFIER_URL,
    PASSPORT_FILENAME,
    PASSPORT_LINEAGE_REL_PATH,
    PASSPORT_RETENTION_YEARS,
    VERIFY_OFFLINE_FILENAME,
    build_cell_passport,
    compute_passport_sha256,
    load_passport_lineage,
    render_verify_offline_card,
    sign_cell_passport,
    verify_cell_passport,
    verify_passport_lineage,
)
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.trust import TrustLadder


def _make_keypair(tmp_path: Path, name: str = "cell") -> tuple[Path, Path]:
    priv = tmp_path / f"{name}.key.pem"
    pub = tmp_path / f"{name}.pub.pem"
    generate_ed25519_keypair(priv, pub)
    return priv, pub


def _bootstrap_signed_workspace(
    root: Path,
    *,
    preset: str = "ur5e",
    with_integrator: bool = True,
    with_sensor: bool = True,
) -> tuple[GateConfig, Path, Path]:
    doc = yaml.safe_load(render_preset_manifest(preset, organization="Precision Mfg GmbH"))
    if with_integrator:
        doc["integrator"] = {
            "partner_org": "Midwest Motion Integrators LLC",
            "partner_id": "si-mmi-042",
            "commissioning_engineer": "Alex Rivera, PE",
            "commissioning_date": "2026-11-28",
        }
    if with_sensor:
        doc["sensors"] = [
            {
                "sensor_id": "wrist_ft_01",
                "modality": "force_tactile",
                "frame_id": "tool0",
                "freshness_ttl_ms": 200,
                "criticality": "hard_gate",
                "calibration_sha256": "a" * 64,
                "drift_bounds": {"max_force_n": 65.0},
                "transport": "ros2_topic",
            }
        ]

    manifest_path = root / "ROBOT.md"
    manifest_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")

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

    skills_dir = root / "skills"
    skills_dir.mkdir(parents=True, exist_ok=True)
    (skills_dir / "l1_pick_part.yaml").write_text(
        yaml.safe_dump(
            {
                "skill": "l1_pick_part",
                "trust_level": "L1_ATOMIC_ASSIST",
                "steps": [{"action": "arm.move_bounded", "speed_scale": 0.3}],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    ladder = TrustLadder(root / ".robot-gate" / "trust_ladder.json")
    ladder.record_verified_run(emb_key, "l0_scan")
    ok_p, _ = ladder.promote(emb_key, operator="ehs-officer")
    assert ok_p

    receipt = run_gate_check(root, cfg, sim_only=True)
    assert receipt.sim_only_passed
    return cfg, priv, pub


# --------------------------------------------------------------------------- 1. Single Passport + Tamper Tests
def test_single_passport_build_sign_verify_and_1byte_tamper_fails_closed(tmp_path: Path) -> None:
    priv, pub = _make_keypair(tmp_path, "primary")
    _, wrong_pub = _make_keypair(tmp_path, "wrong")

    integrator = {
        "partner_org": "Midwest Motion Integrators LLC",
        "partner_id": "si-mmi-042",
        "commissioning_engineer": "Alex Rivera, PE",
        "commissioning_date": "2026-11-28",
    }

    unsigned = build_cell_passport(
        organization="Precision Mfg GmbH",
        embodiment="ur5e",
        robot_md_sha256="1" * 64,
        trust_level="L1_ATOMIC_ASSIST",
        stage2_measured=True,
        sensor_fabric_manifest_sha256="2" * 64,
        integrator=integrator,
        sequence_number=1,
    )
    assert unsigned["schema"] == CELL_PASSPORT_SCHEMA
    assert unsigned["cell"]["organization"] == "Precision Mfg GmbH"
    assert unsigned["cell"]["embodiment"] == "ur5e"
    assert unsigned["cell"]["robot_md_sha256"] == f"sha256:{'1' * 64}"
    assert unsigned["cell"]["trust_level"] == "L1_ATOMIC_ASSIST"
    assert unsigned["cell"]["stage2_measured"] is True
    assert unsigned["cell"]["sensor_fabric_manifest_sha256"] == f"sha256:{'2' * 64}"
    assert unsigned["integrator"] == integrator
    assert unsigned["lineage"]["retention_years"] == PASSPORT_RETENTION_YEARS == 10
    assert unsigned["lineage"]["sequence_number"] == 1
    assert unsigned["lineage"]["supersedes_passport_sha256"] is None
    assert unsigned["lineage"]["chain_root_sha256"] is None
    assert unsigned["verification"]["offline_cli"] == "uvx robot-gate compliance-pack --verify graft-compliance-pack.zip"
    assert unsigned["verification"]["offline_web_verifier"] == OFFLINE_WEB_VERIFIER_URL
    assert unsigned["verification"]["zero_upload_required"] is True
    assert unsigned["safety_boundary"]["software_pl_sil_credit"] == 0
    assert unsigned["safety_boundary"]["replaces_iso_13850_estop"] is False
    assert unsigned["passport_sha256"] == compute_passport_sha256(unsigned)

    signed = sign_cell_passport(unsigned, priv)
    raw_json = json.dumps(signed)
    assert "BEGIN PRIVATE KEY" not in raw_json
    assert '"d"' not in raw_json
    assert isinstance(signed["signature"], list) and len(signed["signature"]) == 1
    assert signed["signature"][0]["alg"] == "pqc-hybrid-v1"
    kid = signed["signature"][0]["kid"]

    # Verify with Path, {kid: jwk}, {friendly: pem}, and single JWK
    pub_jwk = public_pem_to_jwk(pub)
    for key_input in (pub, {kid: pub_jwk}, {"prod-cell-key-1": pub.read_text(encoding="utf-8")}, pub_jwk):
        res = verify_cell_passport(signed, key_input)
        assert res["valid"] is True, f"Expected valid for {type(key_input)}: {res['errors']}"
        assert res["signature_verified"] is True
        assert res["signer_kids"] == [kid]
        assert res["passport_sha256"] == signed["passport_sha256"]

    # Wrong public key -> fail closed
    wrong_res = verify_cell_passport(signed, wrong_pub)
    assert wrong_res["valid"] is False
    assert any("signature verification failed" in e for e in wrong_res["errors"])

    # 1-byte tamper in organization -> BOTH passport_sha256 and Ed25519 signature fail closed
    tampered_org = copy.deepcopy(signed)
    tampered_org["cell"]["organization"] = "Precision Mfg GmbI"
    res_org = verify_cell_passport(tampered_org, pub)
    assert res_org["valid"] is False
    assert any("passport_sha256 mismatch" in e for e in res_org["errors"])
    assert any("signature verification failed" in e for e in res_org["errors"])

    # Tamper + attacker recomputes passport_sha256 without private key -> Ed25519 fails closed
    tampered_rehash = copy.deepcopy(signed)
    tampered_rehash["cell"]["trust_level"] = "L3_AUTONOMOUS_FROZEN"
    tampered_rehash["passport_sha256"] = compute_passport_sha256(tampered_rehash)
    res_rehash = verify_cell_passport(tampered_rehash, pub)
    assert res_rehash["valid"] is False
    assert any("signature verification failed" in e for e in res_rehash["errors"])

    # 1-byte tamper inside signature string -> fails closed
    tampered_sig = copy.deepcopy(signed)
    orig_sig = tampered_sig["signature"][0]["sig"]
    flipped_char = "A" if orig_sig[0] != "A" else "B"
    tampered_sig["signature"][0]["sig"] = flipped_char + orig_sig[1:]
    res_sig = verify_cell_passport(tampered_sig, pub)
    assert res_sig["valid"] is False
    assert any("signature verification failed" in e for e in res_sig["errors"])

    # Forged safety_boundary (claiming PL/SIL credit or E-stop replacement) -> fails closed
    forged_sb = copy.deepcopy(unsigned)
    forged_sb["safety_boundary"]["software_pl_sil_credit"] = 2
    forged_sb["safety_boundary"]["replaces_iso_13850_estop"] = True
    forged_sb["passport_sha256"] = compute_passport_sha256(forged_sb)
    forged_sb_signed = sign_cell_passport(forged_sb, priv)
    res_sb = verify_cell_passport(forged_sb_signed, pub)
    assert res_sb["valid"] is False
    assert any("software_pl_sil_credit" in e for e in res_sb["errors"])
    assert any("replaces_iso_13850_estop" in e for e in res_sb["errors"])

    # Private key material injection -> rejected fail-closed at build time
    with pytest.raises(ValueError, match="SECURITY VIOLATION"):
        build_cell_passport(
            organization="-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
            embodiment="ur5e",
            robot_md_sha256="1" * 64,
        )


# --------------------------------------------------------------------------- 2. 3-Revision 10-Year Lineage Chain Tests
def test_three_revision_10_year_lineage_chain_and_tamper_detection(tmp_path: Path) -> None:
    priv, pub = _make_keypair(tmp_path, "lineage")
    pub_jwk = public_pem_to_jwk(pub)

    # Revision #1 — Birth Certificate
    p1 = sign_cell_passport(
        build_cell_passport(
            organization="Bavaria Precision Robotics AG",
            embodiment="fairino_fr5",
            robot_md_sha256="a" * 64,
            trust_level="L0_OBSERVE",
            stage2_measured=False,
            integrator={"partner_org": "Alpine Cells GmbH", "partner_id": "si-ac-001"},
            sequence_number=1,
            supersedes_passport_sha256=None,
            issued_at_utc="2027-01-20T08:00:00Z",
        ),
        priv,
    )

    # Revision #2 — Art. 3(16) revision after live hardware commissioning (L1)
    p2 = sign_cell_passport(
        build_cell_passport(
            organization="Bavaria Precision Robotics AG",
            embodiment="fairino_fr5",
            robot_md_sha256="b" * 64,
            trust_level="L1_ATOMIC_ASSIST",
            stage2_measured=True,
            integrator={"partner_org": "Alpine Cells GmbH", "partner_id": "si-ac-001"},
            sequence_number=2,
            supersedes_passport_sha256=p1["passport_sha256"],
            chain_root_sha256=p1["passport_sha256"],
            issued_at_utc="2028-06-15T10:30:00Z",
        ),
        priv,
    )

    # Revision #3 — Art. 3(16) revision adding wrist F/T sensor & L2 supervised batch
    p3 = sign_cell_passport(
        build_cell_passport(
            organization="Bavaria Precision Robotics AG",
            embodiment="fairino_fr5",
            robot_md_sha256="c" * 64,
            trust_level="L2_SUPERVISED_BATCH",
            stage2_measured=True,
            sensor_fabric_manifest_sha256="d" * 64,
            integrator={"partner_org": "Alpine Cells GmbH", "partner_id": "si-ac-001"},
            sequence_number=3,
            supersedes_passport_sha256=p2["passport_sha256"],
            chain_root_sha256=p1["passport_sha256"],
            issued_at_utc="2031-03-04T14:00:00Z",
        ),
        priv,
    )

    kid = p1["signature"][0]["kid"]
    chain_ok = verify_passport_lineage([p1, p2, p3], {kid: pub_jwk})
    assert chain_ok["valid"] is True, chain_ok["errors"]
    assert chain_ok["length"] == 3
    assert chain_ok["verified_passports"] == 3
    assert chain_ok["chain_root_sha256"] == p1["passport_sha256"]
    assert chain_ok["head_passport_sha256"] == p3["passport_sha256"]
    assert chain_ok["head_sequence_number"] == 3
    assert chain_ok["retention_years"] == 10

    # Also verifies cleanly when given public key Path directly
    assert verify_passport_lineage([p1, p2, p3], pub)["valid"] is True

    # Failure 1: Tamper 1 byte in revision #1 -> fails closed
    p1_tampered = copy.deepcopy(p1)
    p1_tampered["cell"]["trust_level"] = "L3_AUTONOMOUS_FROZEN"
    res_t1 = verify_passport_lineage([p1_tampered, p2, p3], pub)
    assert res_t1["valid"] is False
    assert any("revision[0]" in e for e in res_t1["errors"])

    # Failure 2: Adversary rewrites AND re-signs revision #1 with valid key -> breaks rev #2 & rev #3 links!
    p1_rewritten = sign_cell_passport(
        build_cell_passport(
            organization="Bavaria Precision Robotics AG",
            embodiment="fairino_fr5",
            robot_md_sha256="9" * 64,  # altered history
            trust_level="L0_OBSERVE",
            stage2_measured=False,
            integrator={"partner_org": "Alpine Cells GmbH", "partner_id": "si-ac-001"},
            sequence_number=1,
            supersedes_passport_sha256=None,
            issued_at_utc="2027-01-20T08:00:00Z",
        ),
        priv,
    )
    res_rewrite = verify_passport_lineage([p1_rewritten, p2, p3], pub)
    assert res_rewrite["valid"] is False
    assert any("broken lineage link" in e for e in res_rewrite["errors"])
    assert any("chain_root_sha256" in e for e in res_rewrite["errors"])

    # Failure 3: Break supersedes_passport_sha256 on revision #3 (even re-signed!) -> fails closed
    p3_bad_link = sign_cell_passport(
        build_cell_passport(
            organization="Bavaria Precision Robotics AG",
            embodiment="fairino_fr5",
            robot_md_sha256="c" * 64,
            trust_level="L2_SUPERVISED_BATCH",
            stage2_measured=True,
            sequence_number=3,
            supersedes_passport_sha256="f" * 64,  # wrong predecessor
            chain_root_sha256=p1["passport_sha256"],
        ),
        priv,
    )
    res_bad_link = verify_passport_lineage([p1, p2, p3_bad_link], pub)
    assert res_bad_link["valid"] is False
    assert any("broken lineage link" in e for e in res_bad_link["errors"])

    # Failure 4: Skip revision #2 -> non-monotonic sequence_number + broken link
    res_gap = verify_passport_lineage([p1, p3], pub)
    assert res_gap["valid"] is False
    assert any("non-monotonic sequence_number" in e for e in res_gap["errors"])

    # Failure 5: Empty lineage -> fails closed
    res_empty = verify_passport_lineage([], pub)
    assert res_empty["valid"] is False


# --------------------------------------------------------------------------- 3. Offline Verification Card Tests
def test_render_verify_offline_card_content(tmp_path: Path) -> None:
    priv, _ = _make_keypair(tmp_path, "card")
    passport = sign_cell_passport(
        build_cell_passport(
            organization="Apex CNC Automation Inc.",
            embodiment="ur5e",
            robot_md_sha256="a" * 64,
            trust_level="L2_SUPERVISED_BATCH",
            stage2_measured=True,
            sensor_fabric_manifest_sha256="b" * 64,
            integrator={
                "partner_org": "Great Lakes Integrators",
                "partner_id": "si-gli-108",
                "commissioning_engineer": "Jordan Lee, PE",
                "commissioning_date": "2026-11-28",
            },
            sequence_number=1,
            zip_filename="apex-cell-pack.zip",
        ),
        priv,
    )
    card = render_verify_offline_card(passport, zip_filename="apex-cell-pack.zip", key_filename="gli.pub.pem",
                                      log_entry={"log_index": 12, "logged_at": "2026-11-28T00:00:00Z", "entry_hash": "sha256:" + "c" * 64})
    assert "Apex CNC Automation Inc." in card
    assert "Great Lakes Integrators" in card
    assert "si-gli-108" in card
    assert "Jordan Lee, PE" in card
    assert "L2_SUPERVISED_BATCH" in card
    assert passport["passport_sha256"] in card
    assert "10 years" in card
    assert "0 PL/SIL" in card
    assert "ISO 13850" in card
    assert "replaces_iso_13850_estop: false" in card
    assert "uvx robot-gate compliance-pack --verify apex-cell-pack.zip" in card
    assert "uvx robot-gate passport verify GRAFT_CELL_PASSPORT.json --key gli.pub.pem --check-log" in card
    assert OFFLINE_WEB_VERIFIER_URL in card
    assert "entry 12" in card
    assert "EU 2023/1230 Annex IV" in card
    assert "drop in `GRAFT_CELL_PASSPORT.json`" in card  # the browser checker takes the JSON, not the zip
    for hype in ("100%", "Zero-Upload", "Statutory", "Notified Bodies"):
        assert hype not in card


# --------------------------------------------------------------------------- 4. Compliance Pack Integration & Auto-Chaining Tests
def test_compliance_pack_embeds_passport_auto_chains_and_fails_closed_on_tamper(tmp_path: Path) -> None:
    cfg, priv, pub = _bootstrap_signed_workspace(tmp_path, preset="ur5e", with_integrator=True, with_sensor=True)

    # Revision #1 compliance pack
    out1 = tmp_path / "pack_rev1"
    res1 = generate_compliance_pack(tmp_path, output_dir=out1)
    assert res1.passport_path == out1 / PASSPORT_FILENAME
    assert res1.verify_card_path == out1 / VERIFY_OFFLINE_FILENAME
    assert res1.passport_path.is_file()
    assert res1.verify_card_path.is_file()
    assert res1.passport_sha256 is not None

    with zipfile.ZipFile(res1.zip_path, "r") as zf:
        names = set(zf.namelist())
        assert PASSPORT_FILENAME in names
        assert VERIFY_OFFLINE_FILENAME in names
        # Zero private keys anywhere in ZIP
        assert not any(n.lower().endswith(".pem") for n in names)
        for n in names:
            raw = zf.read(n)
            assert b"BEGIN PRIVATE KEY" not in raw
            assert b'"d":' not in raw

        p1 = json.loads(zf.read(PASSPORT_FILENAME).decode("utf-8"))
        card1 = zf.read(VERIFY_OFFLINE_FILENAME).decode("utf-8")
        m1 = json.loads(zf.read("compliance_manifest.json").decode("utf-8"))

    assert PASSPORT_FILENAME in m1["bundle_files"]
    assert VERIFY_OFFLINE_FILENAME in m1["bundle_files"]
    assert p1["schema"] == CELL_PASSPORT_SCHEMA
    assert p1["cell"]["organization"] == "Precision Mfg GmbH"
    assert p1["cell"]["embodiment"] == "ur5e"
    assert p1["cell"]["trust_level"] == "L1_ATOMIC_ASSIST"
    assert p1["cell"]["stage2_measured"] is False
    assert p1["cell"]["sensor_fabric_manifest_sha256"] is not None
    assert p1["integrator"]["partner_org"] == "Midwest Motion Integrators LLC"
    assert p1["integrator"]["partner_id"] == "si-mmi-042"
    assert p1["lineage"]["sequence_number"] == 1
    assert p1["lineage"]["supersedes_passport_sha256"] is None
    assert p1["lineage"]["retention_years"] == 10
    assert "signature" in p1 and len(p1["signature"]) == 1
    assert "Midwest Motion Integrators LLC" in card1
    assert "Asking for these records in a contract" in card1

    ver1_zip = verify_compliance_pack(res1.zip_path)
    assert ver1_zip.valid is True, ver1_zip.errors
    assert ver1_zip.passport_verified is True
    assert ver1_zip.passport_sha256 == p1["passport_sha256"]
    assert ver1_zip.files_verified == len(m1["bundle_files"])

    ver1_dir = verify_compliance_pack(res1.output_dir)
    assert ver1_dir.valid is True, ver1_dir.errors
    assert ver1_dir.passport_verified is True

    # Revision #2 compliance pack -> automatically chains rev #1 -> rev #2 via .robot-gate/passport_lineage.json
    out2 = tmp_path / "pack_rev2"
    res2 = generate_compliance_pack(tmp_path, output_dir=out2)
    with zipfile.ZipFile(res2.zip_path, "r") as zf:
        p2 = json.loads(zf.read(PASSPORT_FILENAME).decode("utf-8"))

    assert p2["lineage"]["sequence_number"] == 2
    assert p2["lineage"]["supersedes_passport_sha256"] == p1["passport_sha256"]
    assert p2["lineage"]["chain_root_sha256"] == p1["passport_sha256"]

    ver2_zip = verify_compliance_pack(res2.zip_path)
    assert ver2_zip.valid is True, ver2_zip.errors
    assert ver2_zip.passport_verified is True

    # Persisted lineage in .robot-gate/passport_lineage.json passes full chain verification & has 0 private keys
    lineage_file = tmp_path / PASSPORT_LINEAGE_REL_PATH
    assert lineage_file.is_file()
    lineage_raw = lineage_file.read_bytes()
    assert b"BEGIN PRIVATE KEY" not in lineage_raw
    assert b'"d":' not in lineage_raw
    chain = load_passport_lineage(lineage_file)
    assert len(chain) == 2
    chain_ver = verify_passport_lineage(chain, pub)
    assert chain_ver["valid"] is True, chain_ver["errors"]
    assert chain_ver["chain_root_sha256"] == p1["passport_sha256"]
    assert chain_ver["head_passport_sha256"] == p2["passport_sha256"]

    # Tamper Test A: 1-byte tamper of GRAFT_CELL_PASSPORT.json inside ZIP -> fails closed
    tampered_zip_a = tmp_path / "tampered_passport_a.zip"
    with zipfile.ZipFile(res2.zip_path, "r") as zin, zipfile.ZipFile(tampered_zip_a, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == PASSPORT_FILENAME:
                doc = json.loads(data.decode("utf-8"))
                doc["cell"]["stage2_measured"] = True
                data = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
            zout.writestr(info.filename, data)

    ver_bad_a = verify_compliance_pack(tampered_zip_a)
    assert ver_bad_a.valid is False
    assert ver_bad_a.passport_verified is False
    assert any(PASSPORT_FILENAME in e for e in ver_bad_a.errors)

    # Tamper Test B: Sophisticated attacker tampers passport, recomputes passport_sha256,
    # updates bundle_files SHA-256, AND recomputes compliance_manifest.json manifest_sha256
    # WITHOUT the Ed25519 private key -> Ed25519 signature verification STILL fails closed!
    tampered_zip_b = tmp_path / "tampered_passport_b.zip"
    with zipfile.ZipFile(res2.zip_path, "r") as zin:
        members = {info.filename: zin.read(info.filename) for info in zin.infolist()}

    forged_p = json.loads(members[PASSPORT_FILENAME].decode("utf-8"))
    forged_p["cell"]["trust_level"] = "L3_AUTONOMOUS_FROZEN"
    forged_p["passport_sha256"] = compute_passport_sha256(forged_p)
    forged_p_bytes = (json.dumps(forged_p, indent=2, sort_keys=True) + "\n").encode("utf-8")
    members[PASSPORT_FILENAME] = forged_p_bytes

    forged_m = json.loads(members["compliance_manifest.json"].decode("utf-8"))
    forged_m["bundle_files"][PASSPORT_FILENAME]["sha256"] = hashlib.sha256(forged_p_bytes).hexdigest()
    forged_m["bundle_files"][PASSPORT_FILENAME]["size_bytes"] = len(forged_p_bytes)
    forged_m["cell_passport"]["passport_sha256"] = forged_p["passport_sha256"]
    m_body = {k: v for k, v in forged_m.items() if k != "manifest_sha256"}
    forged_m["manifest_sha256"] = sha256_canonical(m_body)
    members["compliance_manifest.json"] = (json.dumps(forged_m, indent=2, sort_keys=True) + "\n").encode("utf-8")

    with zipfile.ZipFile(tampered_zip_b, "w", zipfile.ZIP_DEFLATED) as zout:
        for name, data in members.items():
            zout.writestr(name, data)

    ver_bad_b = verify_compliance_pack(tampered_zip_b)
    assert ver_bad_b.valid is False
    assert ver_bad_b.passport_verified is False
    assert any("signature verification failed" in e for e in ver_bad_b.errors)

    # Tamper Test C: Stripping signature from signed passport -> fails closed
    tampered_zip_c = tmp_path / "tampered_passport_c.zip"
    with zipfile.ZipFile(res2.zip_path, "r") as zin:
        members_c = {info.filename: zin.read(info.filename) for info in zin.infolist()}
    stripped_p = json.loads(members_c[PASSPORT_FILENAME].decode("utf-8"))
    stripped_p.pop("signature", None)
    members_c[PASSPORT_FILENAME] = (json.dumps(stripped_p, indent=2, sort_keys=True) + "\n").encode("utf-8")
    with zipfile.ZipFile(tampered_zip_c, "w", zipfile.ZIP_DEFLATED) as zout:
        for name, data in members_c.items():
            zout.writestr(name, data)

    ver_bad_c = verify_compliance_pack(tampered_zip_c)
    assert ver_bad_c.valid is False
    assert ver_bad_c.passport_verified is False
    assert any("unsigned" in e or "SHA-256 mismatch" in e for e in ver_bad_c.errors)


def test_cli_passport_verify_pass_tamper_wrong_key_and_no_key(tmp_path: Path, capsys) -> None:
    from robot_gate.cli import main
    from robot_gate.passport import build_cell_passport, sign_cell_passport

    priv, pub = _make_keypair(tmp_path, "signer")
    _other_priv, other_pub = _make_keypair(tmp_path, "other")
    passport = sign_cell_passport(
        build_cell_passport(
            organization="Test shop",
            embodiment="so_arm101",
            robot_md_sha256="a" * 64,
            integrator={"partner_org": "Test integrator"},
        ),
        priv,
    )
    good = tmp_path / "GRAFT_CELL_PASSPORT.json"
    good.write_text(json.dumps(passport), encoding="utf-8")

    assert main(["passport", "verify", str(good), "--key", str(pub)]) == 0
    assert "PASS" in capsys.readouterr().out

    # Without a key the signature is not checked, so the command must not pass.
    assert main(["passport", "verify", str(good)]) == 1
    assert main(["passport", "verify", str(good), "--key", str(other_pub)]) == 1

    tampered = copy.deepcopy(passport)
    tampered["cell"]["trust_level"] = "L3_FULL"
    bad = tmp_path / "tampered.json"
    bad.write_text(json.dumps(tampered), encoding="utf-8")
    assert main(["passport", "verify", str(bad), "--key", str(pub)]) == 1

    capsys.readouterr()
    assert main(["passport", "verify", str(good), "--key", str(pub), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["valid"] is True and result["signature_verified"] is True


def test_cli_passport_log_and_check_log_against_stub_server(tmp_path: Path, capsys) -> None:
    import http.server
    import threading

    from robot_gate.cli import main
    from robot_gate.passport import build_cell_passport, sign_cell_passport

    seen: dict[str, Any] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:  # quiet
            pass

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            seen["post"] = json.loads(self.rfile.read(int(self.headers["content-length"])))
            sha = seen["post"]["passport"]["passport_sha256"]
            self._send(201, {"ok": True, "already_logged": False, "entry": {"log_index": 7, "logged_at": "2026-11-28T00:00:00Z", "entry_hash": "sha256:" + "e" * 64, "passport_sha256": sha}})

        def do_GET(self) -> None:
            seen["get"] = self.path
            self._send(200, {"ok": True, "found": True, "entry": {"log_index": 7, "logged_at": "2026-11-28T00:00:00Z"}, "replaced_by": None})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    api = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        priv, pub = _make_keypair(tmp_path, "signer")
        passport = sign_cell_passport(
            build_cell_passport(organization="Test shop", embodiment="so_arm101", robot_md_sha256="a" * 64), priv
        )
        f = tmp_path / "GRAFT_CELL_PASSPORT.json"
        f.write_text(json.dumps(passport), encoding="utf-8")

        assert main(["passport", "log", str(f), "--key", str(pub), "--api", api]) == 0
        assert "entry 7" in capsys.readouterr().out
        assert seen["post"]["public_jwk"].keys() == {"kty", "crv", "x", "pq_kid", "pqc_public_key"}
        assert "BEGIN" not in json.dumps(seen["post"])
        saved = json.loads((tmp_path / "GRAFT_CELL_PASSPORT.log-entry.json").read_text())
        assert saved["log_index"] == 7

        assert main(["passport", "verify", str(f), "--key", str(pub), "--check-log", "--api", api]) == 0
        assert "entry 7" in capsys.readouterr().out
        assert seen["get"] == "/passports/" + passport["passport_sha256"].split(":", 1)[1]

        # A passport that fails locally is never sent.
        seen.clear()
        bad = dict(passport, passport_id="changed")
        f.write_text(json.dumps(bad), encoding="utf-8")
        assert main(["passport", "log", str(f), "--key", str(pub), "--api", api]) == 1
        assert "post" not in seen
    finally:
        srv.shutdown()


def test_cli_compliance_pack_integrator_flags_and_handover(tmp_path: Path, capsys) -> None:
    import http.server
    import threading

    from robot_gate.cli import main

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg, priv, pub = _bootstrap_signed_workspace(ws, preset="ur5e", with_integrator=False, with_sensor=False)
    pack = tmp_path / "pack" / "graft-compliance-pack.zip"
    assert main(["compliance-pack", "--dir", str(ws), "--out", str(pack.parent), "--integrator", "Valley Cobot Integration",
                 "--engineer", "Sam Ortiz", "--commissioned", "2026-12-01"]) == 0
    capsys.readouterr()
    with zipfile.ZipFile(pack) as zf:
        passport = json.loads(zf.read(PASSPORT_FILENAME))
    assert passport["integrator"]["partner_org"] == "Valley Cobot Integration"
    assert passport["integrator"]["commissioning_engineer"] == "Sam Ortiz"

    # Refuses a private key as --key
    assert main(["passport", "handover", "--pack", str(pack), "--key", str(priv), "--out", str(tmp_path / "h0")]) == 2
    assert not (tmp_path / "h0").exists()

    posted: dict[str, Any] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_POST(self) -> None:
            posted.update(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            raw = json.dumps({"ok": True, "already_logged": False, "entry": {"log_index": 3, "logged_at": "2026-12-01T00:00:00Z", "entry_hash": "sha256:" + "d" * 64}}).encode()
            self.send_response(201)
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = tmp_path / "handover"
        assert main(["passport", "handover", "--pack", str(pack), "--key", str(pub), "--out", str(out), "--log",
                     "--api", f"http://127.0.0.1:{srv.server_address[1]}"]) == 0
    finally:
        srv.shutdown()
    names = {p.name for p in out.iterdir()}
    assert names == {"graft-compliance-pack.zip", "signer.pub.json", PASSPORT_FILENAME, "GRAFT_CELL_PASSPORT.log-entry.json", VERIFY_OFFLINE_FILENAME}
    note = (out / VERIFY_OFFLINE_FILENAME).read_text()
    assert "Valley Cobot Integration, engineer Sam Ortiz, on 2026-12-01" in note and "entry 3" in note
    assert "PRIVATE KEY" not in "".join((out / n).read_text(errors="ignore") for n in names if not n.endswith(".zip"))
    assert posted["passport"]["passport_sha256"] == passport["passport_sha256"]
    assert (tmp_path / "handover.zip").is_file()
    # The handed-over files check out with the commands the note tells the customer to run.
    assert main(["passport", "verify", str(out / PASSPORT_FILENAME), "--key", str(out / "signer.pub.json")]) == 0
    assert main(["compliance-pack", "--verify", str(out / "graft-compliance-pack.zip")]) == 0


def test_signer_file_register_domain_and_verify_with_directory_key(tmp_path: Path, capsys) -> None:
    import base64
    import http.server
    import threading

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from robot_gate.cli import main
    from robot_gate.passport import build_cell_passport, signer_proof_message, sign_cell_passport

    priv, pub = _make_keypair(tmp_path, "integrator")
    out = tmp_path / "rcan-keys.json"
    assert main(["passport", "signer-file", "--private-key", str(priv), "--domain", "https://Valley-Cobot.example/",
                 "--org", "Valley Cobot Integration", "--out", str(out)]) == 0
    doc = json.loads(out.read_text())
    assert doc["organization"] == "Valley Cobot Integration" and "PRIVATE" not in out.read_text() and '"d"' not in out.read_text()
    k = doc["keys"][0]
    assert k["kty"] == "OKP" and k["use"] == "sig" and k["key_ops"] == ["verify"] and k["revoked_at"] is None
    assert 0 < k["exp"] - k["iat"] <= 365 * 86400
    assert k["domain_proof"].startswith("pqc-hybrid-v1.") and len(k["pq_kid"]) == 8
    proof = pqsig.verify(
        pqsig.load_public_keys(k), signer_proof_message("valley-cobot.example", k["kid"]).encode(), k["domain_proof"]
    )
    assert proof.ok and proof.profile == "pqc-hybrid-v1", proof.reason
    # An Ed25519-only proof from the same (hybrid) key is a downgrade and is refused.
    msg = signer_proof_message("valley-cobot.example", k["kid"]).encode()
    ed_only = base64.b64encode(pqsig.load_signing_key(priv).sign_ed25519_only(msg)).decode()
    assert not pqsig.verify(pqsig.load_public_keys(k), msg, ed_only).ok

    passport = sign_cell_passport(build_cell_passport(organization="Shop", embodiment="ur5e", robot_md_sha256="a" * 64), priv)
    f = tmp_path / "GRAFT_CELL_PASSPORT.json"
    f.write_text(json.dumps(passport), encoding="utf-8")
    calls: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _send(self, code: int, body: dict[str, Any]) -> None:
            raw_b = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("content-length", str(len(raw_b)))
            self.end_headers()
            self.wfile.write(raw_b)

        def do_POST(self) -> None:
            calls.append("POST " + self.path)
            self.rfile.read(int(self.headers["content-length"]))
            self._send(200, {"ok": True, "domain": "valley-cobot.example", "keys": [{"kid": k["kid"], "still_published": True, "first_seen": "2026-11-28T00:00:00Z"}]})

        def do_GET(self) -> None:
            calls.append("GET " + self.path)
            if self.path.startswith("/signers/"):
                self._send(200, {"ok": True, "published_by": [{"domain": "valley-cobot.example", "kid": k["kid"], "public_jwk": {"kty": "OKP", "crv": "Ed25519", "x": k["x"], "pq_kid": k["pq_kid"], "pqc_public_key": k["pqc_public_key"]},
                                                               "still_published": True, "organization_claimed": "Valley Cobot Integration"}]})
            else:
                self._send(200, {"ok": True, "found": False, "head": {"size": 0}})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        capsys.readouterr()
        assert main(["passport", "register-domain", "valley-cobot.example", "--signers-api", base + "/signers"]) == 0
        assert "is in the signer directory" in capsys.readouterr().out
        # No --key: the directory supplies it, and the output says where from.
        assert main(["passport", "verify", str(f), "--check-log", "--api", base, "--signers-api", base + "/signers"]) == 0
        o = capsys.readouterr().out
        assert "PASS" in o and "key from        : valley-cobot.example" in o and "valley-cobot.example publishes it" in o
        assert "lookup failed" not in o
        # A directory key that does not match the signature still fails.
        tampered = dict(passport, passport_id="changed")
        f.write_text(json.dumps(tampered), encoding="utf-8")
        assert main(["passport", "verify", str(f), "--check-log", "--api", base, "--signers-api", base + "/signers"]) == 1
    finally:
        srv.shutdown()
    assert any(c.startswith("POST /signers") for c in calls)



def test_key_valid_at_uses_signing_time() -> None:
    from robot_gate.passport import key_valid_at

    e = {"valid_from": "2026-01-01T00:00:00Z", "valid_until": "2026-12-31T00:00:00Z", "revoked_at": None}
    assert key_valid_at(e, "2026-06-01T00:00:00Z")
    assert not key_valid_at(e, "2027-02-01T00:00:00Z")  # signed after expiry
    assert not key_valid_at(e, "2025-12-01T00:00:00Z")  # signed before the key existed
    r = dict(e, revoked_at="2026-07-01T00:00:00Z")
    assert key_valid_at(r, "2026-06-30T00:00:00Z")  # signed before revocation: still counts
    assert not key_valid_at(r, "2026-07-02T00:00:00Z")


def test_cli_publish_handover_link_and_unpublish(tmp_path: Path, capsys) -> None:
    import base64
    import http.server
    import threading

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from robot_gate.cli import main
    from robot_gate.passport import build_cell_passport, sign_cell_passport

    priv, pub = _make_keypair(tmp_path, "pubkey")
    passport = sign_cell_passport(build_cell_passport(organization="Shop", embodiment="ur5e", robot_md_sha256="a" * 64), priv)
    f = tmp_path / "GRAFT_CELL_PASSPORT.json"
    f.write_text(json.dumps(passport), encoding="utf-8")
    hexd = passport["passport_sha256"].split(":", 1)[1]
    seen: dict[str, Any] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def do_POST(self) -> None:
            body = json.loads(self.rfile.read(int(self.headers["content-length"])))
            seen[self.path] = body
            if self.path.endswith("/unpublish"):
                resp = {"ok": True, "unpublished_at": "2026-11-28T00:00:00Z"}
            else:
                resp = {"ok": True, "already_published": False, "url": f"https://graftrobotics.ai/p/{hexd}",
                        "entry": {"log_index": 4, "logged_at": "2026-11-28T00:00:00Z", "entry_hash": "sha256:" + "f" * 64}}
            raw = json.dumps(resp).encode()
            self.send_response(201 if "unpublish" not in self.path else 200)
            self.send_header("content-length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    api = f"http://127.0.0.1:{srv.server_address[1]}/passports"
    try:
        capsys.readouterr()
        assert main(["passport", "log", str(f), "--key", str(pub), "--publish", "--passports-api", api]) == 0
        out = capsys.readouterr().out
        assert f"https://graftrobotics.ai/p/{hexd}" in out and "public" in out
        assert seen["/passports"]["passport"]["passport_sha256"] == passport["passport_sha256"]
        assert set(seen["/passports"]["public_jwk"]) == {"kty", "crv", "x", "pq_kid", "pqc_public_key"}

        assert main(["passport", "unpublish", str(f), "--private-key", str(priv), "--passports-api", api]) == 0
        unpub = pqsig.verify(
            pqsig.load_public_keys(seen["/passports"]["public_jwk"]),
            f"graft passport unpublish/1 {passport['passport_sha256']}".encode(),
            seen[f"/passports/{hexd}/unpublish"]["signature"],
        )
        assert unpub.ok and unpub.profile == "pqc-hybrid-v1", unpub.reason
    finally:
        srv.shutdown()

    from robot_gate.passport import render_verify_offline_card
    card = render_verify_offline_card(passport, public_url=f"https://graftrobotics.ai/p/{hexd}")
    assert f"It is published at https://graftrobotics.ai/p/{hexd}" in card


def test_passport_carries_rrf_rrn_from_robot_md_or_flag(tmp_path: Path, capsys) -> None:
    from robot_gate.cli import main
    from robot_gate.passport import RRN_RESOLVER, build_cell_passport, render_verify_offline_card

    # Without an RRN the passport has no rrn key, so existing passports hash the same.
    assert "rrn" not in build_cell_passport(organization="S", embodiment="ur5e", robot_md_sha256="a" * 64)["cell"]
    with pytest.raises(ValueError):
        build_cell_passport(organization="S", embodiment="ur5e", robot_md_sha256="a" * 64, rrn="RRN-12")

    ws = tmp_path / "ws"
    ws.mkdir()
    _bootstrap_signed_workspace(ws, preset="ur5e", with_integrator=False, with_sensor=False)
    out = tmp_path / "pack1"
    assert main(["compliance-pack", "--dir", str(ws), "--out", str(out), "--rrn", "RRN-000000000015"]) == 0
    with zipfile.ZipFile(out / "graft-compliance-pack.zip") as zf:
        passport = json.loads(zf.read(PASSPORT_FILENAME))
    assert passport["cell"]["rrn"] == "RRN-000000000015"
    card = render_verify_offline_card(passport)
    assert f"{RRN_RESOLVER}RRN-000000000015" in card
    assert main(["compliance-pack", "--dir", str(ws), "--out", str(tmp_path / "bad"), "--rrn", "robot-7"]) != 0


# --------------------------------------------------------------------------- 5. P1-1 Lineage CLI, --with-lineage & Pack Coupling Tests
def test_cli_passport_verify_chain_valid_tampered_and_check_log(tmp_path: Path, capsys, monkeypatch) -> None:
    import urllib.request

    from robot_gate.cli import main

    ws = tmp_path / "ws"
    ws.mkdir()
    _cfg, _priv, pub = _bootstrap_signed_workspace(ws, preset="ur5e", with_integrator=True, with_sensor=True)

    # Generate 2 chained compliance packs -> .robot-gate/passport_lineage.json has seq 1 & seq 2
    res1 = generate_compliance_pack(ws, output_dir=tmp_path / "pack1")
    res2 = generate_compliance_pack(ws, output_dir=tmp_path / "pack2")
    lineage_file = ws / PASSPORT_LINEAGE_REL_PATH
    assert lineage_file.is_file()
    assert res1.passport_sha256 != res2.passport_sha256

    # Valid multi-revision chain passes via --dir (auto-discovers workspace public key)
    capsys.readouterr()
    assert main(["passport", "verify-chain", "--dir", str(ws), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["valid"] is True
    assert payload["length"] == 2
    assert payload["verified_passports"] == 2
    assert payload["chain_root_sha256"] == res1.passport_sha256
    assert payload["head_passport_sha256"] == res2.passport_sha256
    assert payload["head_sequence_number"] == 2
    assert "ISO 13850" in payload["safety_boundary"]

    # Also verify with explicit --lineage-file + --key + --check-log using mocked HTTP transport
    looked_up: list[str] = []

    class _MockResp:
        def __init__(self, status: int, body: dict[str, Any]) -> None:
            self.status = status
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> _MockResp:
            return self

        def __exit__(self, *a: Any) -> None:
            pass

    def _mock_urlopen(req: urllib.request.Request, timeout: float = 15.0) -> _MockResp:
        looked_up.append(req.full_url)
        return _MockResp(
            200,
            {
                "ok": True,
                "found": True,
                "entry": {"log_index": len(looked_up), "logged_at": "2026-11-28T00:00:00Z"},
                "replaced_by": None,
            },
        )

    monkeypatch.setattr(urllib.request, "urlopen", _mock_urlopen)
    capsys.readouterr()
    assert main([
        "passport", "verify-chain",
        "--lineage-file", str(lineage_file),
        "--key", str(pub),
        "--check-log",
        "--api", "https://log.example.test",
        "--json",
    ]) == 0
    out_log = json.loads(capsys.readouterr().out)
    assert out_log["valid"] is True
    assert out_log["log_all_found"] is True
    assert len(out_log["log_checks"]) == 2
    assert len(looked_up) == 2

    # Tamper revision #1 in lineage file -> exit non-zero (1) fail-closed
    doc = json.loads(lineage_file.read_text(encoding="utf-8"))
    doc["passports"][0]["cell"]["trust_level"] = "L3_AUTONOMOUS_FROZEN"
    tampered_lineage = tmp_path / "tampered_lineage.json"
    tampered_lineage.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    capsys.readouterr()
    assert main(["passport", "verify-chain", "--lineage-file", str(tampered_lineage), "--key", str(pub), "--json"]) == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["valid"] is False
    assert any("revision[0]" in e for e in bad_payload["errors"])


def test_submit_lineage_to_log_and_cli_with_lineage_auto_backfills_seq1_before_seq2(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    import io
    import urllib.error
    import urllib.request

    from robot_gate.cli import main
    from robot_gate.passport import submit_lineage_to_log

    ws = tmp_path / "ws"
    ws.mkdir()
    _cfg, _priv, pub = _bootstrap_signed_workspace(ws, preset="ur5e", with_integrator=True, with_sensor=True)
    res1 = generate_compliance_pack(ws, output_dir=tmp_path / "p1")
    res2 = generate_compliance_pack(ws, output_dir=tmp_path / "p2")
    lineage_file = ws / PASSPORT_LINEAGE_REL_PATH
    chain = load_passport_lineage(lineage_file)
    assert len(chain) == 2

    # Mocked HTTP transport enforcing strict predecessor presence (HTTP 409 if seq >= 2 arrives before seq 1!)
    logged: dict[str, dict[str, Any]] = {}
    post_order: list[int] = []

    class _MockResp:
        def __init__(self, status: int, body: dict[str, Any]) -> None:
            self.status = status
            self._raw = json.dumps(body).encode("utf-8")

        def read(self) -> bytes:
            return self._raw

        def __enter__(self) -> _MockResp:
            return self

        def __exit__(self, *a: Any) -> None:
            pass

    def _mock_urlopen(req: urllib.request.Request, timeout: float = 15.0) -> _MockResp:
        payload = json.loads((req.data or b"{}").decode("utf-8"))
        p = payload["passport"]
        sha = p["passport_sha256"]
        seq = int(p["lineage"]["sequence_number"])
        sup = p["lineage"].get("supersedes_passport_sha256")
        post_order.append(seq)
        if seq > 1 and sup not in logged:
            err_body = json.dumps({"ok": False, "errors": [f"predecessor {sup} is not in the log yet"]}).encode("utf-8")
            raise urllib.error.HTTPError(req.full_url, 409, "Conflict", {}, io.BytesIO(err_body))
        if sha in logged:
            return _MockResp(200, {"ok": True, "already_logged": True, "entry": logged[sha]})
        entry = {
            "log_index": len(logged) + 1,
            "logged_at": "2026-11-28T00:00:00Z",
            "entry_hash": "sha256:" + f"{len(logged) + 1:064x}",
            "passport_sha256": sha,
        }
        logged[sha] = entry
        return _MockResp(201, {"ok": True, "already_logged": False, "entry": entry})

    monkeypatch.setattr(urllib.request, "urlopen", _mock_urlopen)
    api = "https://log.example.test"

    # 1. Without --with-lineage, logging seq 2 alone hits HTTP 409!
    assert main(["passport", "log", str(res2.passport_path), "--key", str(pub), "--api", api]) == 1
    assert post_order == [2]

    # 2. With --with-lineage, seq 1 is auto-backfilled BEFORE seq 2 -> succeeds exit 0!
    post_order.clear()
    capsys.readouterr()
    assert main([
        "passport", "log", str(res2.passport_path),
        "--key", str(pub),
        "--dir", str(ws),
        "--with-lineage",
        "--api", api,
        "--json",
    ]) == 0
    log_out = json.loads(capsys.readouterr().out)
    assert log_out["ok"] is True
    assert log_out["ancestors_logged"] == 1
    assert log_out["submitted_count"] == 2
    assert post_order == [1, 2]
    assert log_out["entry"]["log_index"] == 2

    # 3. Direct helper `submit_lineage_to_log()` handles already-logged ancestors idempotently
    post_order.clear()
    idem = submit_lineage_to_log(chain, pub, api=api)
    assert idem["ok"] is True
    assert idem["already_logged"] is True
    assert post_order == [1, 2]

    # 4. `passport handover --log --with-lineage` succeeds cleanly against strict server (fresh state)
    logged.clear()
    post_order.clear()
    handover_out = tmp_path / "handover_lineage"
    assert main([
        "passport", "handover",
        "--pack", str(res2.zip_path),
        "--key", str(pub),
        "--dir", str(ws),
        "--out", str(handover_out),
        "--log",
        "--with-lineage",
        "--api", api,
    ]) == 0
    assert post_order == [1, 2]
    assert (handover_out / "GRAFT_CELL_PASSPORT.log-entry.json").is_file()
    assert json.loads((handover_out / "GRAFT_CELL_PASSPORT.log-entry.json").read_text())["log_index"] == 2


def test_compliance_pack_bundles_trusted_peers_and_embeds_hazard_registry_fields(tmp_path: Path) -> None:
    from robot_gate.interop import parse_trusted_peer, upsert_trusted_peer_file

    ws = tmp_path / "ws"
    ws.mkdir()
    _cfg, _priv, pub = _bootstrap_signed_workspace(ws, preset="ur5e", with_integrator=True, with_sensor=True)

    # Register a valid Envelope 0.3 trusted peer in .robot-gate/trusted_peers.json
    _, peer_pub = _make_keypair(tmp_path, "peer_ur10e")
    peer = parse_trusted_peer(
        {
            "peer_id": "ur10e_follower",
            "pubkey_pem": peer_pub.read_text(encoding="utf-8"),
            "role": "follower",
            "scopes": ["arm.move_bounded"],
            "max_trust_level": "L2_SUPERVISED_CHAIN",
        }
    )
    peers_file = ws / ".robot-gate" / "trusted_peers.json"
    upsert_trusted_peer_file(peers_file, peer)
    assert peers_file.is_file()

    out_dir = tmp_path / "pack_coupled"
    res = generate_compliance_pack(ws, output_dir=out_dir)

    with zipfile.ZipFile(res.zip_path, "r") as zf:
        names = set(zf.namelist())
        assert "evidence/.robot-gate/trusted_peers.json" in names
        assert not any(n.lower().endswith(".pem") for n in names)
        passport = json.loads(zf.read(PASSPORT_FILENAME).decode("utf-8"))
        card = zf.read(VERIFY_OFFLINE_FILENAME).decode("utf-8")
        manifest = json.loads(zf.read("compliance_manifest.json").decode("utf-8"))

    # trusted_peers.json is SHA-256 anchored in bundle_files
    assert "evidence/.robot-gate/trusted_peers.json" in manifest["bundle_files"]
    assert manifest["bundle_files"]["evidence/.robot-gate/trusted_peers.json"]["category"] == "interop_peers"

    # Hazard registry fields embedded in GRAFT_CELL_PASSPORT.json cell block & VERIFY_OFFLINE.md
    cell = passport["cell"]
    assert isinstance(cell.get("hazard_registry_manifest_sha256"), str)
    assert cell["hazard_registry_manifest_sha256"].startswith("sha256:")
    assert isinstance(cell.get("hazard_coverage_pct"), (int, float))
    assert 0.0 <= float(cell["hazard_coverage_pct"]) <= 100.0
    assert isinstance(cell.get("hazard_critical_exposed"), int)
    assert cell["hazard_critical_exposed"] >= 0
    assert "Hazard registry audit" in card
    assert cell["hazard_registry_manifest_sha256"] in card

    # Full offline compliance pack verification passes fail-closed
    ver = verify_compliance_pack(res.zip_path)
    assert ver.valid is True, ver.errors
    assert ver.passport_verified is True

    # Backwards compatibility: existing passports without optional hazard fields remain 100% valid
    legacy_unsigned = build_cell_passport(
        organization="Legacy Shop",
        embodiment="ur5e",
        robot_md_sha256="a" * 64,
    )
    assert "hazard_registry_manifest_sha256" not in legacy_unsigned["cell"]
    assert "hazard_coverage_pct" not in legacy_unsigned["cell"]
    assert "hazard_critical_exposed" not in legacy_unsigned["cell"]
    legacy_signed = sign_cell_passport(legacy_unsigned, _priv)
    legacy_ver = verify_cell_passport(legacy_signed, pub)
    assert legacy_ver["valid"] is True, legacy_ver["errors"]


def test_cli_help_epilog_and_lazy_registry_flywheel_commands(tmp_path: Path, capsys, monkeypatch) -> None:
    import robot_gate.hazard_registry as hr
    from robot_gate.cli import build_parser, main

    help_text = build_parser().format_help()
    assert "passport" in help_text
    assert "registry" in help_text

    # Test lazy dispatch of `registry sync` and `registry submit-anon`
    calls: dict[str, Any] = {}

    def _fake_sync(url: str, out_path: Path, **kwargs: Any) -> dict[str, Any]:
        calls["sync"] = {"url": url, "out_path": str(out_path), **kwargs}
        return {"ok": True, "count": 8, "registry_manifest_sha256": "a" * 64}

    def _fake_submit(draft: dict[str, Any], url: str) -> tuple[int, dict[str, Any]]:
        calls["submit"] = {"draft": draft, "url": url}
        return 201, {"ok": True, "draft_id": draft.get("draft_id", "draft-1")}

    monkeypatch.setattr(hr, "sync_registry_from_url", _fake_sync, raising=False)
    monkeypatch.setattr(hr, "submit_anonymized_draft", _fake_submit, raising=False)

    capsys.readouterr()
    assert main(["registry", "sync", "--url", "https://example.test/api/hazards", "--dir", str(tmp_path), "--json"]) == 0
    sync_out = json.loads(capsys.readouterr().out)
    assert sync_out["ok"] is True
    assert calls["sync"]["url"] == "https://example.test/api/hazards"

    draft_file = tmp_path / "draft.json"
    draft_file.write_text(json.dumps({"schema": "graft.hazard_advisory_draft/0.1", "draft_id": "d-1"}), encoding="utf-8")
    capsys.readouterr()
    assert main([
        "registry", "submit-anon",
        "--input", str(draft_file),
        "--url", "https://example.test/api/hazards/drafts",
        "--json",
    ]) == 0
    sub_out = json.loads(capsys.readouterr().out)
    assert sub_out["ok"] is True
    assert calls["submit"]["url"] == "https://example.test/api/hazards/drafts"



def _signed_for_cross_check(tmp_path: Path) -> tuple[dict[str, Any], Path]:
    priv, pub = _make_keypair(tmp_path, "xcheck")
    unsigned = build_cell_passport(
        organization="Cross Check Cell",
        embodiment="ur5e",
        robot_md_sha256="3" * 64,
        trust_level="L1_ATOMIC_ASSIST",
        stage2_measured=False,
        sequence_number=1,
    )
    return sign_cell_passport(unsigned, priv), pub


def test_rust_cross_check_agrees_on_a_good_passport(tmp_path: Path) -> None:
    import robot_gate.passport as rp

    if rp._gv_verify_json is None:
        pytest.skip("graft_core without verify_json (graft-verify) is not installed")
    signed, pub = _signed_for_cross_check(tmp_path)
    result = verify_cell_passport(signed, pub)
    assert result["valid"] is True, result["errors"]
    probe = json.loads(rp._gv_verify_json(13, "{}"))
    if "unknown op" in str(probe.get("error", "")):
        assert result["rust_cross_check"] == "agreed (hash only; installed graft-core predates pqc-hybrid-v1)"
    else:
        assert result["rust_cross_check"] == "agreed"


def test_rust_cross_check_disagreement_fails_closed(tmp_path: Path, monkeypatch) -> None:
    import robot_gate.passport as rp

    signed, pub = _signed_for_cross_check(tmp_path)

    def wrong_hash(op: int, request: str) -> str:
        if op == 5:
            return json.dumps({"ok": True, "hash": "sha256:" + "0" * 64})
        return json.dumps({"ok": True})

    monkeypatch.setattr(rp, "_gv_verify_json", wrong_hash)
    result = verify_cell_passport(signed, pub)
    assert result["valid"] is False
    assert result["rust_cross_check"] == "disagreed"
    assert any("verifiers disagree" in e and "passport_sha256" in e for e in result["errors"])

    def bad_signature(op: int, request: str) -> str:
        if op == 5:
            return json.dumps({"ok": True, "hash": signed["passport_sha256"]})
        return json.dumps({"ok": False})

    monkeypatch.setattr(rp, "_gv_verify_json", bad_signature)
    result = verify_cell_passport(signed, pub)
    assert result["valid"] is False
    assert any("verifiers disagree" in e and "signature" in e for e in result["errors"])


def test_rust_cross_check_unavailable_keeps_python_result(tmp_path: Path, monkeypatch) -> None:
    import robot_gate.passport as rp

    signed, pub = _signed_for_cross_check(tmp_path)
    monkeypatch.setattr(rp, "_gv_verify_json", None)
    result = verify_cell_passport(signed, pub)
    assert result["valid"] is True
    assert result["rust_cross_check"] == "unavailable"
