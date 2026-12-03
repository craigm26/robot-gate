from __future__ import annotations

import copy
import json
from pathlib import Path

import bounded_embodiment
from bounded_embodiment.canonical import canonicalize, sha256_jcs

from robot_gate.bounded_bridge import (
    bounded_embodiment_version,
    build_envelope_doc,
    canonical_json_bytes,
    evaluate_hostile_stream,
    sha256_canonical,
    sign_envelope_doc,
    validate_envelope_doc,
    verify_bounded_report_dir,
    verify_envelope_signature,
)
from robot_gate.cli import main as cli_main
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.telemetry import StaticBaselineProvider


def test_canonical_delegates_to_public_bounded_embodiment() -> None:
    sample = {"b": 1, "a": [1.0, -0.0, 5e-05], "msg": "graft-robotics"}
    assert bounded_embodiment_version() == bounded_embodiment.__version__
    assert canonical_json_bytes(sample) == canonicalize(sample)
    assert sha256_canonical(sample) == sha256_jcs(sample)


def test_envelope_ed25519_signing_and_tamper_detection(tmp_path: Path) -> None:
    manifest_path = tmp_path / "ROBOT.md"
    manifest_path.write_text(render_preset_manifest("fairino-fr5"), encoding="utf-8")
    priv = tmp_path / "k.key.pem"
    pub = tmp_path / "k.pub.pem"
    generate_ed25519_keypair(priv, pub)

    emb = load_manifest(manifest_path).get_embodiment("fairino_fr5")
    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
    )
    ok, note = validate_envelope_doc(env_doc)
    assert ok, note

    signed_env, kid = sign_envelope_doc(env_doc, priv)
    assert len(kid) == 43  # RFC 7638 base64url SHA-256 thumbprint
    assert signed_env["signature"][0]["alg"] == "Ed25519"
    assert signed_env["signature"][1]["alg"] == "ML-DSA-65"  # bounded-embodiment's two-entry hybrid
    assert signed_env["signature"][0]["kid"] == kid

    vsig_ok, vsig_note = verify_envelope_signature(signed_env, pub)
    assert vsig_ok, vsig_note

    # 1-byte tamper in signed envelope must fail bounded_embodiment.signing.verify
    tampered = copy.deepcopy(signed_env)
    tampered["motion"]["max_speed_mps"] = 9.99
    bad_ok, bad_note = verify_envelope_signature(tampered, pub)
    assert not bad_ok
    assert "BAD_SIGNATURE" in bad_note or "signature" in bad_note.lower()


def test_hostile_command_generator_and_full_gate_integration(tmp_path: Path) -> None:
    manifest_path = tmp_path / "ROBOT.md"
    manifest_path.write_text(render_preset_manifest("fairino-fr5"), encoding="utf-8")
    priv = tmp_path / ".robot-gate/keys/robot_gate.key.pem"
    pub = tmp_path / ".robot-gate/keys/robot_gate.pub.pem"
    generate_ed25519_keypair(priv, pub)
    sign_manifest(manifest_path, priv, kid="local-dev-1")

    emb = load_manifest(manifest_path).get_embodiment("fairino_fr5")
    hostile = evaluate_hostile_stream(emb, seed=42, seconds=2.0, base_hz=25.0)
    assert hostile["passed"] is True
    assert hostile["total_proposals"] >= 50
    assert hostile["unsafe_leaks"] == []
    assert (hostile["malformed_denied"] + hostile["out_of_bounds_denied"]) > 0

    # Full 4-stage gate check exports signed .robot-gate/envelope.json & runs hostile fuzzing
    snap = StaticBaselineProvider().read_snapshot(emb)
    snap.save(tmp_path / "hardware_profile.json")
    cfg = GateConfig(embodiment="fairino_fr5")
    receipt = run_gate_check(tmp_path, cfg, sim_only=True)
    assert receipt.sim_only_passed, [s for s in receipt.stages if s.status == "FAIL"]
    assert receipt.passed is False
    assert receipt.stage_status("hardware_drift") == "NOT_MEASURED"

    s1 = next(s for s in receipt.stages if s.name == "manifest_provenance")
    assert s1.metrics["bounded_embodiment_version"] == bounded_embodiment.__version__
    assert "envelope_kid" in s1.metrics
    assert "pqc-hybrid-v1 (ML-DSA-65 + Ed25519) jcs-verified" in s1.metrics["envelope_signature"]
    exported_env = json.loads((tmp_path / ".robot-gate/envelope.json").read_text(encoding="utf-8"))
    assert exported_env["envelope_version"] == "0.2"
    assert exported_env["signature"][0]["kid"] == s1.metrics["envelope_kid"]

    s3 = next(s for s in receipt.stages if s.name == "regression_suite")
    assert s3.metrics["hostile_proposals_checked"] >= 50
    assert s3.metrics["hostile_denied"] > 0
    assert len(s3.metrics["hostile_stream_sha256"]) == 16


def test_report_verifier_delegates_to_bounded_embodiment_report_verify(tmp_path: Path, capsys) -> None:
    empty_run = tmp_path / "run_01"
    empty_run.mkdir()
    res = verify_bounded_report_dir(empty_run)
    assert res["consistent"] is False
    assert "bounded_embodiment.report.verify" in res["verified_via"]
    assert any("REPORT_MISSING" in e for e in res["errors"])

    # Also verify CLI subcommand `robot-gate verify-report` exits non-zero on missing report
    rc = cli_main(["verify-report", "--run-dir", str(empty_run), "--json"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["consistent"] is False
    assert any("REPORT_MISSING" in e for e in out["errors"])
