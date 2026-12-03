"""Unit & E2E tests for the Offline Physical-AI Hazard & Boundary Signature Registry."""

from __future__ import annotations

import dataclasses
import io
import json
import urllib.request
from pathlib import Path

import pytest
import yaml

from robot_gate import cli
from robot_gate.gate import GateConfig, GateReceipt, StageReport, run_gate_check
from robot_gate.hazard_registry import (
    BUNDLED_ADVISORIES,
    DEFAULT_OVERLAY_RELPATH,
    HAZARD_ADVISORY_DRAFT_SCHEMA,
    HAZARD_ADVISORY_SCHEMA,
    HAZARD_AUDIT_SCHEMA,
    HAZARD_REGISTRY_MANIFEST_SCHEMA,
    ISO_13850_HAZARD_BOUNDARY,
    HazardAdvisory,
    HazardRegistry,
    anonymize_incident_to_advisory,
    audit_cell_against_registry,
    sign_advisory,
    submit_anonymized_draft,
    sync_registry_from_url,
    verify_advisory_signature,
)
from robot_gate.interop import TrustedPeer, generate_ed25519_keypair_pem, upsert_trusted_peer_file
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.onboard import build_end_effector_dict
from robot_gate.telemetry import StaticBaselineProvider


# --------------------------------------------------------------------------- Helpers
def _make_unhardened_workspace(root: Path, preset: str = "so-arm101") -> GateConfig:
    """Create a fresh unsigned workspace with default preset and NO live receipt or sensors."""
    emb = preset.replace("-", "_")
    (root / "ROBOT.md").write_text(render_preset_manifest(preset), encoding="utf-8")
    cfg = GateConfig(embodiment=emb, require_signed_manifest=False, signing_kid="unhardened-1")
    cfg.save(root / "gate.yaml")
    spec = load_manifest(root / "ROBOT.md").get_embodiment(emb)
    StaticBaselineProvider().read_snapshot(spec).save(root / cfg.hardware_profile_path)
    return cfg


def _make_hardened_workspace(
    root: Path,
    *,
    preset: str = "so-arm101",
    include_multi_robot: bool = True,
) -> GateConfig:
    """Create a fully hardened, Ed25519-signed workspace covering all applicable advisories."""
    emb = preset.replace("-", "_")
    raw_doc = yaml.safe_load(render_preset_manifest(preset))
    emb_cfg = raw_doc["embodiments"][emb]
    emb_cfg["min_bus_voltage_v"] = max(float(emb_cfg.get("min_bus_voltage_v", 10.5)), 11.2)
    emb_cfg["max_temp_c"] = 58.0
    emb_cfg["end_effector"] = build_end_effector_dict("parallel_2f", persona="ros2")
    emb_cfg["end_effector"]["slip_safety_factor"] = 2.0

    raw_doc["runtime_guards"] = {
        "serial_exclusive_lock": True,
        "fail_closed_on_ebusy": True,
    }
    raw_doc["sensors"] = [
        {
            "sensor_id": "bus_power_0",
            "modality": "thermal_power",
            "criticality": "hard_gate",
            "freshness_ttl_ms": 500,
            "frame_id": "base_link",
        },
        {
            "sensor_id": "cnc_spindle_plc",
            "modality": "process_identity",
            "criticality": "hard_gate",
            "freshness_ttl_ms": 500,
            "frame_id": "base_link",
        },
        {
            "sensor_id": "cell_lidar_0",
            "modality": "spatial_3d",
            "criticality": "hard_gate",
            "freshness_ttl_ms": 500,
            "frame_id": "base_link",
        },
        {
            "sensor_id": "wrist_ft_0",
            "modality": "force_tactile",
            "criticality": "hard_gate",
            "freshness_ttl_ms": 250,
            "frame_id": "tool0",
        },
    ]
    if include_multi_robot:
        raw_doc["interop"] = {
            "require_zone_lease": True,
            "zone_lease_ttl_ms": 2000,
            "fail_closed_default": "KEEP_OUT",
        }

    manifest_path = root / "ROBOT.md"
    manifest_path.write_text(yaml.safe_dump(raw_doc, sort_keys=False), encoding="utf-8")

    cfg = GateConfig(embodiment=emb, require_signed_manifest=True, signing_kid="hardened-k1")
    priv = root / str(cfg.private_key_path)
    pub = root / str(cfg.public_key_path)
    generate_ed25519_keypair(priv, pub)
    sign_manifest(manifest_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    spec = load_manifest(manifest_path).get_embodiment(emb)
    StaticBaselineProvider().read_snapshot(spec).save(root / cfg.hardware_profile_path)

    # Run sim-only check to populate stages 1, 3, 4 and audit chain, then simulate measured live Stage 2 receipt
    sim_receipt = run_gate_check(root, cfg, sim_only=True)
    measured_stages = []
    for st in sim_receipt.stages:
        if st.name == "hardware_drift":
            measured_stages.append(
                StageReport(
                    name="hardware_drift",
                    passed=True,
                    status="PASS",
                    summary="Live hardware telemetry within drift bounds (6 actuators)",
                    failures=[],
                    metrics={"measured": True, "source": "live_test_provider"},
                )
            )
        else:
            measured_stages.append(st)
    live_receipt = dataclasses.replace(
        sim_receipt,
        passed=True,
        sim_only_passed=True,
        stages=measured_stages,
    )
    live_receipt.save(root / cfg.receipt_path)

    if include_multi_robot:
        _, peer_pub = generate_ed25519_keypair_pem()
        upsert_trusted_peer_file(
            root / ".robot-gate" / "trusted_peers.json",
            TrustedPeer(
                peer_id="ur5e_leader",
                key_id="leader-k1",
                public_key_pem=peer_pub,
                role="leader",
                allowed_actions=("arm.move_bounded", "handoff.accept"),
                max_trust_level="L2_SUPERVISED_CHAIN",
                revoked=False,
            ),
        )

    return cfg


# --------------------------------------------------------------------------- 1. Schema, Digest & Ed25519 Signing
def test_bundled_advisories_schema_and_canonical_sha256() -> None:
    assert len(BUNDLED_ADVISORIES) >= 8
    expected_ids = {f"GRAFT-ADV-2026-000{i}" for i in range(1, 9)}
    actual_ids = {a.advisory_id for a in BUNDLED_ADVISORIES}
    assert expected_ids.issubset(actual_ids)

    seen_digests: set[str] = set()
    for adv in BUNDLED_ADVISORIES:
        assert adv.schema == HAZARD_ADVISORY_SCHEMA
        assert adv.severity in ("critical", "high", "medium", "low")
        assert "0 PL/SIL" in adv.iso_13850_boundary
        assert "ISO 13850" in adv.iso_13850_boundary
        assert len(adv.canonical_sha256) == 64
        ok, msg = adv.verify_digest()
        assert ok is True, msg
        assert adv.canonical_sha256 not in seen_digests
        seen_digests.add(adv.canonical_sha256)

        # Round-trip serialization preserves exact canonical_sha256
        reloaded = HazardAdvisory.from_dict(adv.to_dict())
        assert reloaded.canonical_sha256 == adv.canonical_sha256
        assert reloaded.verify_digest()[0] is True


def test_advisory_ed25519_signing_verification_and_tamper_fail_closed() -> None:
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    _, wrong_pub_pem = generate_ed25519_keypair_pem()

    adv = BUNDLED_ADVISORIES[0]
    signed = sign_advisory(adv, priv_pem, key_id="graft-reg-test-1")
    assert signed.signature is not None
    assert signed.signature["alg"] == "pqc-hybrid-v1"
    assert signed.signature["key_id"] == "graft-reg-test-1"
    assert signed.signature["signed_sha256"] == signed.canonical_sha256

    ok, msg = verify_advisory_signature(signed, pub_pem, expected_key_id="graft-reg-test-1")
    assert ok is True, msg

    # Wrong public key fails closed
    ok_wrong_key, msg_wrong = verify_advisory_signature(signed, wrong_pub_pem)
    assert ok_wrong_key is False
    assert "rejected" in msg_wrong.lower() or "invalid" in msg_wrong.lower()

    # Wrong expected_key_id fails closed
    ok_kid, msg_kid = verify_advisory_signature(signed, pub_pem, expected_key_id="other-kid")
    assert ok_kid is False
    assert "key_id" in msg_kid

    # Tampering any body field fails closed (digest + signature mismatch)
    tampered_dict = signed.to_dict()
    tampered_dict["severity"] = "low"
    ok_tamper, msg_tamper = verify_advisory_signature(tampered_dict, pub_pem)
    assert ok_tamper is False
    assert "mismatch" in msg_tamper.lower() or "invalid" in msg_tamper.lower()

    # Even if attacker recomputes canonical_sha256 and signed_sha256, Ed25519 signature fails closed
    recomputed = HazardAdvisory.from_dict({**tampered_dict, "canonical_sha256": ""})
    forged_sig = dict(signed.signature)
    forged_sig["signed_sha256"] = recomputed.canonical_sha256
    forged = dataclasses.replace(recomputed, signature=forged_sig)
    ok_forged, msg_forged = verify_advisory_signature(forged, pub_pem)
    assert ok_forged is False
    assert "invalid" in msg_forged.lower()

    # Unsigned advisory fails closed under verify_advisory_signature
    ok_unsigned, _ = verify_advisory_signature(adv, pub_pem)
    assert ok_unsigned is False


def test_registry_overlay_loading_and_tamper_rejection(tmp_path: Path) -> None:
    custom = HazardAdvisory(
        advisory_id="FLEET-ADV-2026-0100",
        title="Custom vacuum cup pressure drop during porous cardboard lift",
        severity="high",
        embodiments=("ur5e",),
        modalities=("force_tactile",),
        failure_class="vacuum_cup_loss",
        trigger_condition="Vacuum sensor falls below -45kPa during transit",
        deny_code="ERR_VACUUM_LOSS",
        remediation_summary="Register force_tactile hard_gate vacuum sensor with TTL <= 250ms.",
        recommended_rule={
            "target": "ROBOT.md",
            "sensor_fabric": {"modality": "force_tactile", "criticality": "hard_gate", "freshness_ttl_ms": 250},
        },
        iso_13850_boundary=ISO_13850_HAZARD_BOUNDARY,
    )
    overlay_path = tmp_path / DEFAULT_OVERLAY_RELPATH
    overlay_path.parent.mkdir(parents=True, exist_ok=True)
    overlay_path.write_text(json.dumps({"advisories": [custom.to_dict()]}, indent=2), encoding="utf-8")

    reg = HazardRegistry.load(tmp_path)
    assert reg.overlay_loaded is True
    assert reg.get("FLEET-ADV-2026-0100") is not None
    assert len(reg.list_advisories()) == len(BUNDLED_ADVISORIES) + 1
    assert len(reg.manifest_sha256()) == 64

    # Embodiment filtering separates SO-ARM101 vs UR5e advisories
    so_ids = {a.advisory_id for a in reg.list_advisories(embodiment="so_arm101")}
    ur_ids = {a.advisory_id for a in reg.list_advisories(embodiment="ur5e")}
    assert "GRAFT-ADV-2026-0001" in so_ids
    assert "GRAFT-ADV-2026-0001" not in ur_ids
    assert "GRAFT-ADV-2026-0005" in ur_ids
    assert "GRAFT-ADV-2026-0005" not in so_ids
    assert "FLEET-ADV-2026-0100" in ur_ids
    assert "FLEET-ADV-2026-0100" not in so_ids

    # Tampered canonical_sha256 in overlay fails closed
    bad_dict = custom.to_dict()
    bad_dict["title"] = "Tampered title"
    overlay_path.write_text(json.dumps({"advisories": [bad_dict]}), encoding="utf-8")
    with pytest.raises(ValueError, match="integrity check"):
        HazardRegistry.load(tmp_path)


# --------------------------------------------------------------------------- 2. Zero-IP / Zero-PII Anonymizer
def test_anonymize_incident_strips_all_pii_ip_paths_skus_and_coords() -> None:
    raw_incident = {
        "organization": "Acme Precision Aerospace LLC",
        "customer_name": "Acme Defense Plant 7",
        "operator_email": "jane.doe@acme-aerospace.com",
        "operator_name": "Jane Doe",
        "host_ip": "10.42.19.88",
        "hostname": "cnc-cell-04.acme.internal",
        "serial_port": "/dev/ttyACM0",
        "workspace_dir": "/home/robotops/cells/bay4/secret_cell",
        "file_path": "/var/lib/robot-gate/acme_cell/ROBOT.md",
        "part_sku": "TITANIUM-BLADE-77X",
        "workpiece": "F35-Turbine-Shroud",
        "coordinates": [0.412, -0.188, 0.725],
        "target_xyz_m": [0.412, -0.188, 0.725],
        "embodiment": "ur5e_bay4",
        "deny_code": "ERR_SPINDLE_INTERLOCK",
        "reason": (
            "Acme Precision Aerospace LLC operator jane.doe@acme-aerospace.com on "
            "10.42.19.88 (cnc-cell-04.acme.internal) attempted entry with TITANIUM-BLADE-77X "
            "via /dev/ttyACM0 from /home/robotops/cells/bay4/prog.py at [0.412, -0.188, 0.725] "
            "while spindle active."
        ),
        "remediation": (
            "Contact jane.doe@acme-aerospace.com or inspect https://intranet.acme.internal/logs "
            "at x=0.412, y=-0.188, z=0.725 before restarting /dev/ttyUSB1."
        ),
    }

    draft = anonymize_incident_to_advisory(raw_incident)
    assert draft["schema"] == HAZARD_ADVISORY_DRAFT_SCHEMA
    assert draft["draft_id"].startswith("GRAFT-DRAFT-")
    assert draft["embodiment_family"] == "ur5e"
    assert draft["deny_code"] == "ERR_SPINDLE_INTERLOCK"
    assert draft["modality"] == "process_identity"
    assert draft["severity"] == "critical"
    assert draft["zero_pii_verified"] is True
    assert len(draft["canonical_sha256"]) == 64
    assert "0 PL/SIL" in draft["iso_13850_boundary"]
    assert "ISO 13850" in draft["iso_13850_boundary"]

    # Audit list records stripped customer fields & scrubbed text tokens
    stripped = set(draft["pii_fields_stripped"])
    for expected_key in (
        "organization",
        "operator_email",
        "host_ip",
        "hostname",
        "serial_port",
        "workspace_dir",
        "part_sku",
        "coordinates",
    ):
        assert expected_key in stripped

    # Serialized JSON must contain ZERO leakage of ANY sensitive string
    dumped = json.dumps(draft)
    forbidden_tokens = [
        "Acme",
        "acme-aerospace",
        "jane.doe",
        "Jane Doe",
        "10.42.19.88",
        "cnc-cell-04",
        "acme.internal",
        "/dev/ttyACM0",
        "/dev/ttyUSB1",
        "/home/robotops",
        "/var/lib/robot-gate",
        "TITANIUM-BLADE-77X",
        "F35-Turbine-Shroud",
        "0.412",
        "-0.188",
        "0.725",
        "bay4",
        "https://",
    ]
    for secret in forbidden_tokens:
        assert secret.lower() not in dumped.lower(), f"Leaked forbidden token: {secret!r}"


# --------------------------------------------------------------------------- 3. Cell Coverage Audit
def test_audit_cell_unhardened_vs_hardened_so_arm101(tmp_path: Path) -> None:
    unhardened_dir = tmp_path / "unhardened"
    unhardened_dir.mkdir()
    _make_unhardened_workspace(unhardened_dir, preset="so-arm101")

    res_bad = audit_cell_against_registry(unhardened_dir)
    assert res_bad.schema == HAZARD_AUDIT_SCHEMA
    assert res_bad.embodiment == "so_arm101"
    assert res_bad.applicable_count == 7  # 0001..0004, 0006..0008 (0005 is CNC-specific)
    assert res_bad.exposed_count >= 5
    assert res_bad.critical_exposed_count >= 3  # 0001 (<10.8V), 0003 (unmeasured), 0004 (unsigned)
    assert res_bad.coverage_pct < 50.0
    assert len(res_bad.registry_manifest_sha256) == 64

    by_id_bad = {f.advisory_id: f for f in res_bad.findings}
    assert by_id_bad["GRAFT-ADV-2026-0001"].status == "EXPOSED"
    assert by_id_bad["GRAFT-ADV-2026-0002"].status == "EXPOSED"
    assert by_id_bad["GRAFT-ADV-2026-0003"].status == "EXPOSED"
    assert by_id_bad["GRAFT-ADV-2026-0004"].status == "EXPOSED"
    assert by_id_bad["GRAFT-ADV-2026-0006"].status == "EXPOSED"
    assert by_id_bad["GRAFT-ADV-2026-0007"].status == "ADVISORY_ONLY"
    assert by_id_bad["GRAFT-ADV-2026-0008"].status == "EXPOSED"

    # Now audit a fully hardened SO-ARM101 cell -> 100% COVERED, 0 EXPOSED
    hardened_dir = tmp_path / "hardened"
    hardened_dir.mkdir()
    _make_hardened_workspace(hardened_dir, preset="so-arm101", include_multi_robot=True)

    res_ok = audit_cell_against_registry(hardened_dir)
    assert res_ok.embodiment == "so_arm101"
    assert res_ok.exposed_count == 0
    assert res_ok.critical_exposed_count == 0
    assert res_ok.covered_count == res_ok.applicable_count
    assert res_ok.coverage_pct == 100.0
    assert all(f.status == "COVERED" for f in res_ok.findings)


def test_audit_cell_cnc_spindle_on_ur5e_and_fairino(tmp_path: Path) -> None:
    unhardened = tmp_path / "fr5_unhardened"
    unhardened.mkdir()
    _make_unhardened_workspace(unhardened, preset="fairino-fr5")

    res_bad = audit_cell_against_registry(unhardened)
    by_id = {f.advisory_id: f for f in res_bad.findings}
    assert "GRAFT-ADV-2026-0005" in by_id
    assert by_id["GRAFT-ADV-2026-0005"].status == "EXPOSED"
    assert by_id["GRAFT-ADV-2026-0005"].severity == "critical"

    hardened = tmp_path / "fr5_hardened"
    hardened.mkdir()
    _make_hardened_workspace(hardened, preset="fairino-fr5", include_multi_robot=True)
    res_ok = audit_cell_against_registry(hardened)
    assert res_ok.exposed_count == 0
    assert res_ok.critical_exposed_count == 0
    assert res_ok.coverage_pct == 100.0


# --------------------------------------------------------------------------- 4. End-to-End CLI Tests
def test_cli_registry_list_check_and_export_anon_e2e(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # 1. `robot-gate registry list --embodiment so_arm101 --json`
    rc_list = cli.main(["registry", "list", "--embodiment", "so_arm101", "--dir", str(tmp_path), "--json"])
    assert rc_list == 0
    list_doc = json.loads(capsys.readouterr().out)
    assert list_doc["schema"] == HAZARD_REGISTRY_MANIFEST_SCHEMA
    assert list_doc["offline_only"] is True
    assert list_doc["network_calls"] == 0
    assert list_doc["count"] >= 7
    assert any(a["advisory_id"] == "GRAFT-ADV-2026-0001" for a in list_doc["advisories"])
    assert all(a["advisory_id"] != "GRAFT-ADV-2026-0005" for a in list_doc["advisories"])

    # 2. `robot-gate registry check --fail-on-critical` on unhardened cell -> exit 1
    unhardened = tmp_path / "cell_unhardened"
    unhardened.mkdir()
    _make_unhardened_workspace(unhardened, preset="ur5e")

    rc_fail = cli.main(["registry", "check", "--dir", str(unhardened), "--fail-on-critical", "--json"])
    assert rc_fail == 1
    chk_fail = json.loads(capsys.readouterr().out)
    assert chk_fail["schema"] == HAZARD_AUDIT_SCHEMA
    assert chk_fail["ci_passed"] is False
    assert chk_fail["critical_exposed_count"] >= 3
    assert chk_fail["exposed_count"] >= 4

    # Without --fail-on-critical, exit 0 (advisory report mode)
    rc_info = cli.main(["registry", "check", "--dir", str(unhardened)])
    assert rc_info == 0
    human_out = capsys.readouterr().out
    assert "EXPOSED" in human_out
    assert "0 PL/SIL" in human_out

    # 3. `robot-gate registry check --fail-on-critical` on hardened cell -> exit 0
    hardened = tmp_path / "cell_hardened"
    hardened.mkdir()
    _make_hardened_workspace(hardened, preset="ur5e", include_multi_robot=True)

    rc_pass = cli.main(["registry", "check", "--dir", str(hardened), "--fail-on-critical", "--json"])
    assert rc_pass == 0
    chk_pass = json.loads(capsys.readouterr().out)
    assert chk_pass["ci_passed"] is True
    assert chk_pass["critical_exposed_count"] == 0
    assert chk_pass["exposed_count"] == 0
    assert chk_pass["coverage_pct"] == 100.0

    # 4. `robot-gate registry export-anon` with --input and --out
    incident_file = tmp_path / "raw_incident.json"
    incident_file.write_text(
        json.dumps(
            {
                "organization": "Secret Robotics Corp",
                "operator_email": "ops@secretrobotics.com",
                "host_ip": "192.168.55.12",
                "serial_port": "/dev/ttyACM2",
                "part_sku": "PROPRIETARY-GEAR-99",
                "coordinates": [0.21, 0.34, 0.15],
                "reason": "Secret Robotics Corp ops@secretrobotics.com saw brownout on 192.168.55.12 at /dev/ttyACM2 [0.21, 0.34, 0.15]",
            }
        ),
        encoding="utf-8",
    )
    out_file = tmp_path / "out" / "anon_draft.json"
    rc_exp = cli.main(
        [
            "registry",
            "export-anon",
            "--deny-code",
            "ERR_BUS_BROWNOUT",
            "--embodiment",
            "so_arm101",
            "--input",
            str(incident_file),
            "--out",
            str(out_file),
            "--json",
        ]
    )
    assert rc_exp == 0
    exp_doc = json.loads(capsys.readouterr().out)
    assert out_file.is_file()
    saved_doc = json.loads(out_file.read_text(encoding="utf-8"))
    assert saved_doc == exp_doc
    assert exp_doc["schema"] == HAZARD_ADVISORY_DRAFT_SCHEMA
    assert exp_doc["deny_code"] == "ERR_BUS_BROWNOUT"
    assert exp_doc["embodiment_family"] == "so_arm101"
    assert exp_doc["zero_pii_verified"] is True

    dumped = json.dumps(exp_doc)
    for leak in ("Secret Robotics", "ops@secretrobotics.com", "192.168.55.12", "/dev/ttyACM2", "PROPRIETARY-GEAR-99", "0.21"):
        assert leak not in dumped

    # 5. `robot-gate registry export-anon` standalone without --input
    rc_standalone = cli.main(
        [
            "registry",
            "export-anon",
            "--deny-code",
            "NON_FINITE_COMMAND",
            "--embodiment",
            "ur5e",
            "--json",
        ]
    )
    assert rc_standalone == 0
    standalone_doc = json.loads(capsys.readouterr().out)
    assert standalone_doc["schema"] == HAZARD_ADVISORY_DRAFT_SCHEMA
    assert standalone_doc["deny_code"] == "NON_FINITE_COMMAND"
    assert standalone_doc["embodiment_family"] == "ur5e"
    assert standalone_doc["zero_pii_verified"] is True


def test_signed_overlay_verification_and_multi_robot_exposure(tmp_path: Path) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    _, wrong_pub = generate_ed25519_keypair_pem()

    signed_custom = sign_advisory(
        HazardAdvisory(
            advisory_id="FLEET-ADV-2026-0200",
            title="Signed fleet overlay advisory for custom force limit",
            severity="critical",
            embodiments=("*",),
            modalities=("force_tactile",),
            failure_class="custom_force_overrun",
            trigger_condition="Force spike detected during press-fit insertion",
            deny_code="FORCE_LIMIT_EXCEEDED",
            remediation_summary="Register force_tactile hard_gate sensor.",
            recommended_rule={
                "target": "ROBOT.md",
                "sensor_fabric": {"modality": "force_tactile", "criticality": "hard_gate", "freshness_ttl_ms": 250},
            },
        ),
        priv_pem,
        key_id="fleet-sec-1",
    )
    overlay = tmp_path / DEFAULT_OVERLAY_RELPATH
    overlay.parent.mkdir(parents=True, exist_ok=True)
    overlay.write_text(json.dumps({"advisories": [signed_custom.to_dict()]}), encoding="utf-8")

    # Verified overlay loads cleanly with right key and fails closed with wrong key
    reg = HazardRegistry.load(tmp_path, public_key_pem=pub_pem)
    assert reg.get("FLEET-ADV-2026-0200") is not None
    with pytest.raises(ValueError, match="signature"):
        HazardRegistry.load(tmp_path, public_key_pem=wrong_pub)

    # Multi-robot handoff zone without trusted_peers.json marks GRAFT-ADV-2026-0007 as EXPOSED
    multi_dir = tmp_path / "multi_unhardened"
    multi_dir.mkdir()
    raw_doc = yaml.safe_load(render_preset_manifest("ur5e"))
    raw_doc["embodiments"]["ur5e"]["exclusion_boxes_m"].append(
        {"name": "shared_handoff_table", "min": [0.2, -0.2, 0.1], "max": [0.5, 0.2, 0.5]}
    )
    (multi_dir / "ROBOT.md").write_text(yaml.safe_dump(raw_doc, sort_keys=False), encoding="utf-8")
    GateConfig(embodiment="ur5e", require_signed_manifest=False).save(multi_dir / "gate.yaml")
    audit = audit_cell_against_registry(multi_dir)
    by_id = {f.advisory_id: f for f in audit.findings}
    assert by_id["GRAFT-ADV-2026-0007"].status == "EXPOSED"


# --------------------------------------------------------------------------- 5. Opt-In Sync & Submit
class _FakeHTTPResponse:
    """Minimal context-manager HTTP response stub for deterministic offline unit tests."""

    def __init__(self, payload: dict[str, object], status: int = 200) -> None:
        self.status = status
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_sync_registry_from_url_writes_overlay_and_fails_closed_on_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv_pem, pub_pem = generate_ed25519_keypair_pem()
    pub_key_file = tmp_path / "registry_pub.pem"
    pub_key_file.write_text(pub_pem, encoding="utf-8")

    custom = sign_advisory(
        HazardAdvisory(
            advisory_id="GRAFT-ADV-2026-0099",
            title="Remote synced servo thermal derating advisory",
            severity="high",
            embodiments=("so_arm101",),
            modalities=("thermal_power",),
            failure_class="servo_thermal_derating",
            trigger_condition="Actuator temperature exceeds 62C under sustained hold torque",
            deny_code="ERR_THERMAL_DERATE",
            remediation_summary="Register thermal_power hard_gate sensor with max_temp_c <= 60C.",
            recommended_rule={
                "target": "ROBOT.md",
                "sensor_fabric": {"modality": "thermal_power", "criticality": "hard_gate", "freshness_ttl_ms": 500},
            },
        ),
        priv_pem,
        key_id="graft-edge-1",
    )
    signed_feed = {
        "schema": HAZARD_REGISTRY_MANIFEST_SCHEMA,
        "count": 1,
        "total_registry_count": 1,
        "embodiment_filter": None,
        "iso_13850_boundary": ISO_13850_HAZARD_BOUNDARY,
        "advisories": [custom.to_dict()],
    }
    tampered_adv = custom.to_dict()
    tampered_adv["title"] = "Tampered remote title"
    tampered_feed = {
        **signed_feed,
        "advisories": [tampered_adv],
    }

    calls: list[str] = []

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 10.0) -> _FakeHTTPResponse:
        calls.append(req.full_url)
        if req.full_url.endswith("/api/hazards"):
            return _FakeHTTPResponse(signed_feed, status=200)
        if req.full_url.endswith("/api/hazards/tampered"):
            return _FakeHTTPResponse(tampered_feed, status=200)
        raise AssertionError(f"Unexpected URL: {req.full_url}")

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    ws = tmp_path / "workspace"
    ws.mkdir()
    overlay_target = ws / DEFAULT_OVERLAY_RELPATH

    res = sync_registry_from_url(
        "https://graftrobotics.ai/api/hazards",
        workspace_dir=ws,
        verify_key_path=pub_key_file,
    )
    assert res["count"] == 1
    assert res["verified_ed25519"] is True
    assert overlay_target.is_file()
    original_content = overlay_target.read_text(encoding="utf-8")

    # Loaded offline overlay contains synced advisory
    loaded = HazardRegistry.load(ws, public_key_pem=None)
    assert loaded.overlay_loaded is True
    assert loaded.get("GRAFT-ADV-2026-0099") is not None

    # Tampered digest fails closed WITHOUT overwriting existing .robot-gate/hazard_registry.json
    with pytest.raises(ValueError, match="canonical SHA-256"):
        sync_registry_from_url(
            "https://graftrobotics.ai/api/hazards/tampered",
            workspace_dir=ws,
        )
    assert overlay_target.read_text(encoding="utf-8") == original_content
    assert len(calls) == 2


def test_submit_anonymized_draft_posts_clean_and_blocks_pii_locally_before_http(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_requests: list[dict[str, object]] = []

    def _fake_urlopen(req: urllib.request.Request, timeout: float = 10.0) -> _FakeHTTPResponse:
        raw_body = req.data.decode("utf-8") if isinstance(req.data, (bytes, bytearray)) else ""
        doc = json.loads(raw_body)
        sent_requests.append({"url": req.full_url, "method": req.get_method(), "body": doc})
        return _FakeHTTPResponse(
            {
                "ok": True,
                "duplicate": False,
                "id": doc.get("draft_id", "GRAFT-DRAFT-TEST"),
                "status": "pending_review",
            },
            status=201,
        )

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)

    clean_draft = anonymize_incident_to_advisory(
        {
            "organization": "Acme Robotics LLC",
            "operator_email": "ops@acme.com",
            "host_ip": "10.0.4.22",
            "embodiment": "so_arm101",
            "deny_code": "ERR_BUS_BROWNOUT",
            "reason": "Bus voltage dropped below 10.8V during bench run.",
        }
    )

    # 1. PII-tainted drafts are refused locally BEFORE any HTTP request is made
    tainted_variants = [
        {**clean_draft, "scrubbed_trigger_summary": "Email ops@acme-corp.com on failure."},
        {**clean_draft, "scrubbed_trigger_summary": "Failure on host 192.168.1.55."},
        {**clean_draft, "scrubbed_remediation": "Edit /home/robotops/cell/ROBOT.md."},
        {**clean_draft, "scrubbed_remediation": r"Edit C:\Users\ops\ROBOT.md."},
        {**clean_draft, "scrubbed_remediation": "-----BEGIN PRIVATE KEY----- abc"},
        {**clean_draft, "customer_id": "CUST-12345"},
    ]
    for tainted in tainted_variants:
        with pytest.raises(ValueError):
            submit_anonymized_draft(tainted, url="https://graftrobotics.ai/api/hazards/drafts")

    assert len(sent_requests) == 0, "Zero HTTP calls may be made when local zero-PII check fails"

    # 2. Clean anonymized draft POSTs cleanly
    resp = submit_anonymized_draft(clean_draft, url="https://graftrobotics.ai/api/hazards/drafts")
    assert resp["ok"] is True
    assert resp["status"] == "pending_review"
    assert resp["http_status"] == 201
    assert len(sent_requests) == 1
    assert sent_requests[0]["method"] == "POST"
    sent_body = sent_requests[0]["body"]
    assert isinstance(sent_body, dict)
    assert sent_body["schema"] == HAZARD_ADVISORY_DRAFT_SCHEMA
    assert sent_body["deny_code"] == "ERR_BUS_BROWNOUT"


