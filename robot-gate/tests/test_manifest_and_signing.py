from __future__ import annotations

from pathlib import Path

from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
    verify_manifest_signature,
)


def test_preset_manifest_parse_and_geometry(tmp_path: Path) -> None:
    p = tmp_path / "ROBOT.md"
    p.write_text(render_preset_manifest("fairino-fr5"), encoding="utf-8")
    m = load_manifest(p)
    emb = m.get_embodiment("fairino_fr5")
    assert emb.dof == 6

    ok, h, _ = emb.evaluate_point((0.10, 0.0, 0.30), force_n=10.0, velocity_mps=0.2, tool_name="arm.move_bounded")
    assert ok and h > 0

    # Penetrates cnc_spindle_head exclusion zone
    ok_ex, h_ex, reason_ex = emb.evaluate_point((0.55, 0.0, 0.80), force_n=5.0, tool_name="arm.move_bounded")
    assert not ok_ex and h_ex < 0
    assert "cnc_spindle_head" in reason_ex

    # Force violation
    ok_f, _, reason_f = emb.evaluate_point((0.10, 0.0, 0.30), force_n=90.0, tool_name="arm.move_bounded")
    assert not ok_f and "force" in reason_f

    # Unallowlisted tool
    ok_t, _, reason_t = emb.evaluate_point((0.10, 0.0, 0.30), tool_name="bash.exec")
    assert not ok_t and "allowed_tools" in reason_t


def test_ed25519_sign_verify_and_tamper_detection(tmp_path: Path) -> None:
    p = tmp_path / "ROBOT.md"
    p.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    priv = tmp_path / "k.pem"
    pub = tmp_path / "k.pub.pem"
    generate_ed25519_keypair(priv, pub)

    sign_manifest(p, priv, kid="bob-key-1")
    res = verify_manifest_signature(p, pub, expected_kid="bob-key-1")
    assert res.valid, res.reason
    assert res.kid == "bob-key-1"

    # 1-byte tamper in ROBOT.md body must fail verification
    tampered = p.read_text(encoding="utf-8").replace("max_contact_force_n: 25.0", "max_contact_force_n: 99.0")
    p.write_text(tampered, encoding="utf-8")
    res_bad = verify_manifest_signature(p, pub, expected_kid="bob-key-1")
    assert not res_bad.valid


def test_parse_official_rcan_v1_frontmatter(tmp_path: Path) -> None:
    rcan_md = """---
rcan_version: '3.0'
metadata:
  robot_name: bob-spec-b
  model: so-arm101
physics:
  dof: 6
  workspace:
    bounds_mm:
      x: [-200, 340]
      y: [-340, 340]
      z: [0, 250]
drivers:
  - id: arm_servos
    protocol: feetech
    model: STS3215
capabilities:
  - status.report
  - arm.state
  - arm.move_to
---
# Bob
"""
    p = tmp_path / "ROBOT.md"
    p.write_text(rcan_md, encoding="utf-8")
    m = load_manifest(p)
    emb = m.get_embodiment("bob-spec-b")
    assert emb.dof == 6
    assert emb.workspace.bmin == (-0.2, -0.34, 0.0)
    assert emb.workspace.bmax == (0.34, 0.34, 0.25)
    assert "arm.move_to" in emb.allowed_tools
    ok, _, _ = emb.evaluate_point((0.15, 0.0, 0.12), tool_name="arm.move_to")
    assert ok
    bad, _, _ = emb.evaluate_point((0.65, 0.0, 0.12), tool_name="arm.move_to")
    assert not bad

