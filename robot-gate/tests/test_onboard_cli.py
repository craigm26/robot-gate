"""Comprehensive pytest suite for `robot-gate onboard` self-serve CLI wizard."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from robot_gate import SAFETY_BOUNDARY_STATEMENT
from robot_gate.cli import main
from robot_gate.manifest import load_manifest, verify_manifest_signature
from robot_gate.onboard import (
    AI_TIER_CHOICES,
    HAND_FAMILY_CHOICES,
    MODE_CHOICES,
    PERSONA_CHOICES,
)
from robot_gate.trust import TrustLadder, TrustLevel


@pytest.mark.parametrize("persona", PERSONA_CHOICES)
@pytest.mark.parametrize("mode", MODE_CHOICES)
def test_onboard_all_personas_quick_and_advanced_non_interactive(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    persona: str,
    mode: str,
) -> None:
    out_dir = tmp_path / f"cell_{persona}_{mode}"
    mode_flag = "--quick" if mode == "quick" else "--advanced"

    rc = main(
        [
            "onboard",
            "--persona",
            persona,
            mode_flag,
            "--out",
            str(out_dir),
            "--non-interactive",
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Offline L0 OBSERVE Self-Test: PASS" in stdout
    assert "In-bounds move    : ALLOW" in stdout
    assert "Keep-out move     : DENY" in stdout
    assert "Verification SHA-256 :" in stdout
    assert "ISO 13850" in stdout

    # Verify required cell folder artifacts exist
    robot_md = out_dir / "ROBOT.md"
    coach_md = out_dir / "llm-coach-prompt.md"
    quickstart_txt = out_dir / "cell-quickstart.txt"
    selftest_json = out_dir / ".robot-gate" / "onboard_selftest.json"
    pub_key = out_dir / ".robot-gate" / "keys" / "robot_gate.pub.json"
    trust_state = out_dir / ".robot-gate" / "trust_ladder.json"

    for p in (robot_md, coach_md, quickstart_txt, selftest_json, pub_key, trust_state):
        assert p.exists(), f"Missing expected artifact: {p}"

    # Verify ROBOT.md v1.1 parses cleanly with manifest.py + mechanics.py
    manifest = load_manifest(robot_md)
    assert manifest.schema_version == "1.1"
    emb = manifest.get_embodiment()
    assert emb.end_effector is not None
    assert emb.end_effector.family in HAND_FAMILY_CHOICES
    assert len(emb.exclusions) >= 1

    # Verify Ed25519 signature passes cleanly
    sig_res = verify_manifest_signature(robot_md, pub_key)
    assert sig_res.valid, sig_res.reason

    # Verify L0_OBSERVE safe default in ROBOT.md and TrustLadder state
    assert manifest.data["onboarding"]["starting_trust_level"] == "L0_OBSERVE"
    assert manifest.data["onboarding"]["motion_allowed_on_day1"] is False
    ladder = TrustLadder(trust_state)
    assert ladder.get(emb.name).level == TrustLevel.L0_OBSERVE

    # Verify ISO 13850 disclaimer across all generated artifacts
    assert manifest.data["hardware_safety_boundary"]["statement"] == SAFETY_BOUNDARY_STATEMENT
    assert "ISO 13850" in robot_md.read_text(encoding="utf-8")
    coach_text = coach_md.read_text(encoding="utf-8")
    assert "ISO 13850" in coach_text
    assert "L0_OBSERVE" in coach_text
    assert emb.end_effector.family in coach_text

    qs_text = quickstart_txt.read_text(encoding="utf-8")
    assert "--port 8785" in qs_text
    assert "http://127.0.0.1:8785/" in qs_text
    assert "ISO 13850" in qs_text
    assert "SOFTWARE HOLD" in qs_text
    assert "L0 -> L1 -> L2 -> L3" in qs_text

    # Verify self-test JSON structure & verdicts
    st = json.loads(selftest_json.read_text(encoding="utf-8"))
    assert st["passed"] is True
    assert st["motion_commanded"] is False
    assert st["trust_level"] == "L0_OBSERVE"
    assert st["checks"]["ed25519_signature"]["passed"] is True
    assert st["checks"]["envelope_0_2"]["passed"] is True
    assert st["checks"]["hand_hal_mechanics"]["passed"] is True
    assert st["checks"]["in_bounds_move"]["decision"] == "ALLOW"
    assert st["checks"]["keepout_move"]["decision"] == "DENY"
    assert st["checks"]["trust_ladder_l0_safe_start"]["passed"] is True
    assert len(st["selftest_sha256"]) >= 64

    # Verify generated cell passes sim-only pre-flight `robot-gate check --sim-only`
    assert main(["check", "--dir", str(out_dir), "--sim-only"]) == 0
    chk_out = capsys.readouterr().out
    assert "PRE-FLIGHT SIM OK" in chk_out
    assert "NOT_MEASURED" in chk_out


@pytest.mark.parametrize("hand_family", HAND_FAMILY_CHOICES)
def test_onboard_all_six_hand_hal_families(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    hand_family: str,
) -> None:
    out_dir = tmp_path / f"hand_{hand_family}"
    rc = main(
        [
            "onboard",
            "--persona",
            "cnc",
            "--mode",
            "quick",
            "--robot-name",
            f"cell_{hand_family}",
            "--hand-family",
            hand_family,
            "--out",
            str(out_dir),
            "--non-interactive",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["selftest"]["passed"] is True
    assert payload["selftest"]["checks"]["hand_hal_mechanics"]["family"] == hand_family
    assert payload["selftest"]["checks"]["hand_hal_mechanics"]["decision"] == "ALLOW"

    manifest = load_manifest(out_dir / "ROBOT.md")
    emb = manifest.get_embodiment(f"cell_{hand_family}")
    assert emb.end_effector is not None
    assert emb.end_effector.family == hand_family


@pytest.mark.parametrize("ai_tier", AI_TIER_CHOICES)
def test_onboard_all_ai_coach_tiers(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    ai_tier: str,
) -> None:
    out_dir = tmp_path / f"ai_{ai_tier}"
    rc = main(
        [
            "onboard",
            "--persona",
            "benchtop",
            "--quick",
            "--ai-tier",
            ai_tier,
            "--out",
            str(out_dir),
            "--non-interactive",
        ]
    )
    assert rc == 0
    _ = capsys.readouterr()
    coach_text = (out_dir / "llm-coach-prompt.md").read_text(encoding="utf-8")
    assert "Graft Robotics Remote Shop Onboarding Coach" in coach_text
    assert "proposed_exclusions_m" in coach_text
    assert "ISO 13850" in coach_text


def test_onboard_probe_hardware_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    called: list[dict[str, bool]] = []

    def fake_discover(*, include_local: bool = True, include_lan: bool = True, configured_devices=()):
        called.append({"include_local": include_local, "include_lan": include_lan})
        return {
            "discovered_count": 2,
            "by_modality": {"video_webcam": 1, "serial_bus": 1},
            "devices": [
                {
                    "device_id": "cam_video0",
                    "modality": "video_webcam",
                    "transport": "local_v4l2",
                    "endpoint": "/dev/video0",
                    "robot_benefit": "Visual cell check",
                    "suggested_role": "overhead_or_cell_camera",
                    "requires_operator_consent": True,
                    "metadata": {},
                },
                {
                    "device_id": "serial_ttyACM0",
                    "modality": "serial_bus",
                    "transport": "local_serial",
                    "endpoint": "/dev/ttyACM0",
                    "robot_benefit": "Read-only actuator telemetry",
                    "suggested_role": "actuator_or_lidar_serial",
                    "requires_operator_consent": True,
                    "metadata": {},
                },
            ],
            "privacy_and_consent_policy": "Passive local/mDNS/ARP discovery only.",
        }

    import robot_gate.cli as cli_mod
    import robot_gate.onboard as onboard_mod

    orig_run = onboard_mod.run_onboard_cli

    def patched_run(**kwargs):
        kwargs["probe_fn"] = fake_discover
        return orig_run(**kwargs)

    monkeypatch.setattr(cli_mod, "run_onboard_cli", patched_run)

    out_dir = tmp_path / "probe_cell"
    rc = main(
        [
            "onboard",
            "--persona",
            "benchtop",
            "--quick",
            "--out",
            str(out_dir),
            "--non-interactive",
            "--probe-hardware",
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert len(called) == 1
    assert called[0] == {"include_local": True, "include_lan": True}
    assert "Hardware Probe : 2 device(s) (read-only, zero motion)" in stdout
    probe_file = out_dir / ".robot-gate" / "hardware_probe.json"
    assert probe_file.exists()
    assert json.loads(probe_file.read_text(encoding="utf-8"))["discovered_count"] == 2
    assert "2 device(s) detected" in (out_dir / "cell-quickstart.txt").read_text(encoding="utf-8")


def test_onboard_interactive_question_mark_help_flow_quick(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Typing `?` at every interactive prompt prints plain-English help and re-prompts cleanly."""
    scripted_answers = "\n".join(
        [
            "?",              # Help on persona
            "cnc",            # Persona = cnc
            "?",              # Help on mode
            "quick",          # Mode = quick
            "?",              # Help on org
            "Acme Machine",   # Org
            "?",              # Help on robot name
            "haas_cell_1",    # Robot name
            "?",              # Help on hand family
            "concentric_3f",  # Hand family
            "?",              # Help on AI tier
            "apple_mlx",      # AI tier
            "?",              # Help on ISO 13850 confirmation
            "y",              # Confirm ISO 13850 awareness
            "?",              # Help on hardware probe
            "n",              # Skip hardware probe
        ]
    ) + "\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(scripted_answers))

    out_dir = tmp_path / "interactive_quick"
    rc = main(["onboard", "--out", str(out_dir)])
    assert rc == 0
    out = capsys.readouterr().out

    # Plain-English `?` help printed for all 8 interactive prompts
    assert out.count("Plain-English Help (?)") == 8
    assert out.count("What this means :") == 8
    assert out.count("Check in shop   :") == 8
    assert out.count("Safe default    :") == 8
    assert "Offline L0 OBSERVE Self-Test: PASS" in out

    manifest = load_manifest(out_dir / "ROBOT.md")
    assert manifest.data["organization"] == "Acme Machine"
    emb = manifest.get_embodiment("haas_cell_1")
    assert emb.end_effector is not None
    assert emb.end_effector.family == "concentric_3f"
    assert manifest.data["onboarding"]["ai_coach_tier"] == "apple_mlx"
    assert manifest.data["onboarding"]["starting_trust_level"] == "L0_OBSERVE"


def test_onboard_interactive_advanced_with_help_and_fail_closed_nan_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Advanced interactive mode supports `?` help, custom bounds, and rejects NaN/inverted inputs."""
    scripted_answers = "\n".join(
        [
            "lab",               # Persona
            "advanced",          # Mode
            "Graft Test Lab",    # Org
            "custom_lab_arm",    # Robot name
            "dexterous_5f",      # Hand family
            "google_gemma4",     # AI tier
            "y",                 # ISO 13850 ack
            "n",                 # Skip probe
            "?",                 # Help on X workspace
            "nan, 0.5",          # Invalid NaN -> rejected!
            "0.8, -0.8",         # Inverted min>max -> rejected!
            "-0.70, 0.70",       # Valid X bounds
            "",                  # Default Y bounds
            "",                  # Default Z bounds
            "?",                 # Help on velocity
            "nan",               # Invalid NaN -> rejected!
            "0.28",              # Valid velocity
            "?",                 # Help on contact force
            "32.0",              # Valid contact force
            "?",                 # Help on primary keep-out name
            "optics_table_zone", # Custom keep-out name
            "?",                 # Help on signing kid
            "lab-audit-2026",    # Custom kid
        ]
    ) + "\n"
    monkeypatch.setattr("sys.stdin", io.StringIO(scripted_answers))

    out_dir = tmp_path / "interactive_adv"
    rc = main(["onboard", "--out", str(out_dir)])
    assert rc == 0
    out = capsys.readouterr().out

    assert out.count("Plain-English Help (?)") == 5
    assert "Fail-closed check" in out
    assert "Value must be a finite number" in out
    assert "Offline L0 OBSERVE Self-Test: PASS" in out

    manifest = load_manifest(out_dir / "ROBOT.md")
    emb = manifest.get_embodiment("custom_lab_arm")
    assert emb.workspace.bmin[0] == -0.70
    assert emb.workspace.bmax[0] == 0.70
    assert emb.max_tcp_velocity_mps == 0.28
    assert emb.max_contact_force_n == 32.0
    assert emb.exclusions[0].name == "optics_table_zone"

    sig_res = verify_manifest_signature(
        out_dir / "ROBOT.md",
        out_dir / ".robot-gate" / "keys" / "robot_gate.pub.json",
        expected_kid="lab-audit-2026",
    )
    assert sig_res.valid and sig_res.kid == "lab-audit-2026"


def test_onboard_rejects_conflicting_quick_and_advanced_flags(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(
        [
            "onboard",
            "--persona",
            "cnc",
            "--quick",
            "--advanced",
            "--out",
            str(tmp_path / "bad"),
            "--non-interactive",
        ]
    )
    assert rc == 2
    assert "cannot combine --quick and --advanced" in capsys.readouterr().err


def test_onboard_tampered_robot_md_fails_signature_check(tmp_path: Path) -> None:
    out_dir = tmp_path / "tamper_cell"
    assert main(["onboard", "--persona", "ehs", "--quick", "--out", str(out_dir), "--non-interactive"]) == 0
    robot_md = out_dir / "ROBOT.md"
    pub_key = out_dir / ".robot-gate" / "keys" / "robot_gate.pub.json"
    assert verify_manifest_signature(robot_md, pub_key).valid

    # Tampering a safety limit breaks Ed25519 signature immediately
    robot_md.write_text(
        robot_md.read_text(encoding="utf-8").replace("max_tcp_velocity_mps: 0.25", "max_tcp_velocity_mps: 2.50"),
        encoding="utf-8",
    )
    assert not verify_manifest_signature(robot_md, pub_key).valid
