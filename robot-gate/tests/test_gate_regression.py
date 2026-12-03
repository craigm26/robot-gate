from __future__ import annotations

from pathlib import Path

from robot_gate.audit import verify_audit_chain
from robot_gate.gate import GateConfig, GateReceipt, run_gate_check, verify_receipt_signature
from robot_gate.manifest import (
    EmbodimentSpec,
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider, TelemetryProvider


class _MockLiveTelemetryProvider(TelemetryProvider):
    """Test double simulating a live hardware telemetry bus matching the baseline snapshot."""

    def __init__(self, snapshot: HardwareSnapshot) -> None:
        self._snapshot = snapshot

    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot:
        from dataclasses import replace

        return replace(self._snapshot, source="mock_live_bus")


def _bootstrap_signed_workspace(root: Path, preset: str = "so-arm101") -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest(preset), encoding="utf-8")
    cfg = GateConfig(embodiment=preset.replace("-", "_"), require_signed_manifest=True, signing_kid="test-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    return cfg


def test_full_4_stage_gate_pass_and_ed25519_receipt(tmp_path: Path) -> None:
    cfg = _bootstrap_signed_workspace(tmp_path, "fairino-fr5")
    receipt = run_gate_check(tmp_path, cfg, sim_only=True)
    assert receipt.sim_only_passed is True
    assert receipt.passed is False
    assert receipt.signature_alg == "pqc-hybrid-v1"
    assert len(receipt.stages) == 4
    assert receipt.stage_status("manifest_provenance") == "PASS"
    assert receipt.stage_status("hardware_drift") == "NOT_MEASURED"
    assert receipt.is_stage_measured("hardware_drift") is False
    assert receipt.stage_status("regression_suite") == "PASS"
    assert receipt.stage_status("audit_integrity") == "PASS"

    hw_stage = next(s for s in receipt.stages if s.name == "hardware_drift")
    assert hw_stage.passed is False
    assert hw_stage.status == "NOT_MEASURED"
    assert hw_stage.metrics["measured"] is False
    assert "robot-gate check --live" in hw_stage.summary

    ok, msg = verify_receipt_signature(receipt, tmp_path / cfg.public_key_path)  # type: ignore[operator]
    assert ok, msg

    audit = verify_audit_chain(tmp_path / cfg.audit_path)
    assert audit.valid and audit.record_count == 1


def test_stage2_not_measured_vs_live_measured_and_legacy_load(tmp_path: Path) -> None:
    import json

    cfg = _bootstrap_signed_workspace(tmp_path, "ur5e")
    baseline = HardwareSnapshot.load(tmp_path / cfg.hardware_profile_path)

    # 1. sim_only=False with telemetry_provider=None -> NOT_MEASURED
    r_none = run_gate_check(tmp_path, cfg, telemetry_provider=None, sim_only=False)
    assert r_none.passed is False
    assert r_none.sim_only_passed is True
    assert r_none.stage_status("hardware_drift") == "NOT_MEASURED"
    assert r_none.is_stage_measured("hardware_drift") is False

    # 2. StaticBaselineProvider -> NOT_MEASURED
    r_static = run_gate_check(tmp_path, cfg, telemetry_provider=StaticBaselineProvider(snapshot=baseline), sim_only=False)
    assert r_static.passed is False
    assert r_static.sim_only_passed is True
    assert r_static.stage_status("hardware_drift") == "NOT_MEASURED"
    assert r_static.is_stage_measured("hardware_drift") is False

    # 3. Live measured telemetry provider -> Stage 2 PASS and receipt.passed == True
    r_live = run_gate_check(tmp_path, cfg, telemetry_provider=_MockLiveTelemetryProvider(baseline), sim_only=False)
    assert r_live.passed is True
    assert r_live.sim_only_passed is True
    assert r_live.stage_status("hardware_drift") == "PASS"
    assert r_live.is_stage_measured("hardware_drift") is True

    # 4. Backward-compatible load of legacy receipt JSON omitting `status` and `sim_only_passed`
    legacy_path = tmp_path / "legacy_receipt.json"
    legacy_doc = r_live.to_dict()
    legacy_doc.pop("sim_only_passed", None)
    for st in legacy_doc["stages"]:
        st.pop("status", None)
    legacy_path.write_text(json.dumps(legacy_doc), encoding="utf-8")
    loaded = GateReceipt.load(legacy_path)
    assert loaded.passed is True
    assert loaded.sim_only_passed is True
    assert loaded.stage_status("hardware_drift") == "PASS"


def test_stage3_case_source_and_external_signing_key_env(tmp_path: Path, monkeypatch) -> None:
    cfg = _bootstrap_signed_workspace(tmp_path, "ur5e")

    # Default Stage 3 marks synthetic evaluator self-test honestly
    r_default = run_gate_check(tmp_path, cfg, sim_only=True)
    s3_def = next(s for s in r_default.stages if s.name == "regression_suite")
    assert s3_def.metrics["case_source"] == "default_evaluator_self_test"
    assert "Evaluator self-test passed" in s3_def.summary

    # Custom nominal_cases marks user_task_plan
    custom_cfg = GateConfig(
        embodiment=cfg.embodiment,
        require_signed_manifest=cfg.require_signed_manifest,
        signing_kid=cfg.signing_kid,
        nominal_cases=[
            {
                "name": "custom_safe_pose",
                "tool": "arm.move_bounded",
                "target_xyz_m": [0.10, 0.0, 0.35],
                "force_n": 10.0,
                "velocity_mps": 0.15,
            }
        ],
    )
    r_custom = run_gate_check(tmp_path, custom_cfg, sim_only=True)
    s3_custom = next(s for s in r_custom.stages if s.name == "regression_suite")
    assert s3_custom.metrics["case_source"] == "user_task_plan"

    # External signing key custody via GRAFT_SIGNING_KEY_PATH (private key moved outside .robot-gate/)
    external_dir = tmp_path / "etc_keys"
    external_dir.mkdir()
    ws_priv = tmp_path / str(cfg.private_key_path)
    ext_priv = external_dir / "robot_gate.key.pem"
    ext_priv.write_bytes(ws_priv.read_bytes())
    ws_priv.unlink()

    monkeypatch.setenv("GRAFT_SIGNING_KEY_PATH", str(ext_priv))
    r_ext = run_gate_check(tmp_path, cfg, sim_only=True)
    assert r_ext.signature_alg == "pqc-hybrid-v1"
    s1_ext = next(s for s in r_ext.stages if s.name == "manifest_provenance")
    assert s1_ext.metrics["signing_key_source"] == "env:GRAFT_SIGNING_KEY_PATH"
    ok_sig, sig_msg = verify_receipt_signature(r_ext, tmp_path / str(cfg.public_key_path))
    assert ok_sig, sig_msg


def test_gate_fails_closed_on_tampered_manifest_and_tampered_audit(tmp_path: Path) -> None:
    cfg = _bootstrap_signed_workspace(tmp_path, "so-arm101")
    r1 = run_gate_check(tmp_path, cfg, sim_only=True)
    assert r1.sim_only_passed is True
    assert r1.passed is False

    # Tamper ROBOT.md without re-signing -> Stage 1 must FAIL and fingerprint must change
    m_path = tmp_path / "ROBOT.md"
    m_path.write_text(m_path.read_text(encoding="utf-8") + "\n# unsigned edit\n", encoding="utf-8")
    r2 = run_gate_check(tmp_path, cfg, sim_only=True)
    assert not r2.passed
    assert not r2.sim_only_passed
    assert r2.fingerprint != r1.fingerprint
    assert "ROBOT.md" in r2.fingerprint_diff["changed"]
    assert not r2.stages[0].passed
    assert r2.stages[0].status == "FAIL"

    # Tamper 1 byte in audit_log.jsonl -> Stage 4 must detect tampering
    audit_path = tmp_path / cfg.audit_path
    audit_path.write_text(audit_path.read_text(encoding="utf-8").replace("SIM_OK", "SXX_OK", 1), encoding="utf-8")
    r3 = run_gate_check(tmp_path, cfg, sim_only=True)
    assert not r3.passed
    assert not r3.sim_only_passed
    assert not r3.stages[3].passed
    assert r3.stages[3].status == "FAIL"


def test_receipt_signature_downgrade_and_malformed_b64_rejected(tmp_path: Path) -> None:
    import base64
    import hashlib
    from dataclasses import replace

    from robot_gate.gate import _canonical_receipt_bytes

    cfg = _bootstrap_signed_workspace(tmp_path, "so-arm101")
    receipt = run_gate_check(tmp_path, cfg, sim_only=True)
    pub_key = tmp_path / cfg.public_key_path  # type: ignore[operator]
    assert receipt.signature_alg == "pqc-hybrid-v1"
    ok, _ = verify_receipt_signature(receipt, pub_key)
    assert ok

    # P0-3 attack: attacker rewrites signature_alg="sha256" with a valid SHA-256 digest of tampered body
    downgraded = replace(receipt, passed=True, fingerprint="0" * 64, signature_alg="sha256")
    forged_digest = base64.b64encode(
        hashlib.sha256(_canonical_receipt_bytes(downgraded.body_dict())).digest()
    ).decode("ascii")
    forged = replace(downgraded, signature_b64=forged_digest)

    # Must be REJECTED whenever public_key_path is provided (even if forged SHA-256 matches body!)
    ok_down, msg_down = verify_receipt_signature(forged, pub_key)
    assert not ok_down
    assert "downgrade rejected" in msg_down

    # Malformed base64 signature must fail closed (never raise uncaught binascii.Error)
    malformed = replace(receipt, signature_b64="!!!not-valid-base64!!!")
    ok_bad, msg_bad = verify_receipt_signature(malformed, pub_key)
    assert not ok_bad
    assert "malformed base64" in msg_bad or "not a pqc-hybrid-v1 string" in msg_bad

    # Explicit unsigned mode (public_key_path=None) still verifies valid sha256 and rejects malformed b64
    ok_unsigned, _ = verify_receipt_signature(forged, None)
    assert ok_unsigned
    ok_unsigned_bad, msg_unsigned_bad = verify_receipt_signature(replace(forged, signature_b64="***bad***"), None)
    assert not ok_unsigned_bad
    assert "malformed base64" in msg_unsigned_bad
