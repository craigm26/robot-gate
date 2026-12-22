from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from fastapi.testclient import TestClient

from robot_gate import cli as cli_mod
from robot_gate.cli import build_parser, main
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.server import create_app
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider, TelemetryProvider
from robot_gate.ui import MISSION_CONTROL_HTML
from robot_gate.vault_client import VaultPushResult


class _LiveMockTelemetry(TelemetryProvider):
    def __init__(self, snap: HardwareSnapshot) -> None:
        self._snap = snap

    def read_snapshot(self, embodiment) -> HardwareSnapshot:
        from dataclasses import replace

        return replace(self._snap, source="mock_live_bus")


def _make_workspace(root: Path, preset: str = "ur5e") -> GateConfig:
    m_path = root / "ROBOT.md"
    m_path.write_text(
        render_preset_manifest(preset, organization="Precision CNC Cell"),
        encoding="utf-8",
    )
    emb_name = preset.replace("-", "_")
    cfg = GateConfig(
        embodiment=emb_name,
        require_signed_manifest=True,
        signing_kid="ux-test-1",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    return cfg


def test_ui_html_warm_workshop_cohesion_adaptive_and_live_polling() -> None:
    html = MISSION_CONTROL_HTML

    # Zero hardcoded personal name / operator default
    assert "Hi Craig" not in html
    assert 'value="craig"' not in html
    assert "|| 'craig'" not in html
    assert 'value="Operator"' in html

    # Unified dark rounded-square open-G + moss arc + vermilion dot mark
    assert 'fill="#181715"' in html
    assert 'stroke="#3FB27F"' in html
    assert 'fill="#E85D2A"' in html

    # Night-Shift theme persistence via localStorage["graft_theme"] ("night" / "daylight")
    assert "localStorage.getItem('graft_theme')" in html
    assert "localStorage.setItem('graft_theme'" in html
    assert "'night'" in html and "'daylight'" in html

    # ISO 13850 is named, and the vault is said to be on or off. Nothing claims ITAR or "safe".
    assert "ISO 13850" in html
    assert "ITAR" not in html and "PHONE-HOME" not in html
    assert "Vault sync is off." in html and "Vault sync is on." in html

    # One status block instead of a strip of four, and the progress at this trust level
    assert "GraftGlance.mount(" in html
    for gone in ("Latch Status", "Trust Level + Progress", "Sensors Freshness", "Vault Posture"):
        assert gone not in html
    assert 'id="trustGradBox"' in html
    assert "ready_for_promotion" in html
    assert "demotions" in html

    # One read every 2 seconds, fewer while hidden. The page shows the age of the answer, not "LIVE"
    assert "LIVE ·" not in html
    assert "document.hidden ? 10000 : 2000" in html
    assert "document.hidden" in html
    assert "2000" in html

    # 1-Click Compliance Pack ZIP, Opt-In Vault Push, Open Fleet Vault & Dry-Run Before Arming
    assert "/v1/compliance-pack" in html
    assert "Download Compliance Pack ZIP" in html
    assert "vault_status" in html
    assert "/v1/vault/push" in html
    assert "Sync Receipt to Vault" in html
    assert "https://graftrobotics.ai/vault/?demo=1" in html
    assert "/v1/plan/dry-run" in html
    assert "Dry run before the motors are on" in html
    assert "frozen_skills" in html

    # Embodiment-adaptive Bob controls drawer
    assert '<details id="bobControlsDrawer"' in html
    assert "function isBobEmbodiment" in html
    assert "so_arm101" in html and "so-arm101" in html


def test_console_state_and_vault_push_fail_closed_and_csrf(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")

    def _forbid_network(*args, **kwargs):
        raise AssertionError("Offline console/vault endpoints MUST NOT make network calls")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    cfg = _make_workspace(tmp_path, preset="ur5e")
    run_gate_check(tmp_path, cfg, sim_only=True)
    client = TestClient(create_app(tmp_path, cfg))

    # 1. /v1/console/state exposes organization and offline vault_status without network
    st = client.get("/v1/console/state").json()
    assert st["organization"] == "Precision CNC Cell"
    assert st["vault_status"]["configured"] is False
    assert st["vault_status"]["mode"] == "offline_itar_safe"

    # 2. /v1/vault/status reports offline & configured=False with zero network
    vs = client.get("/v1/vault/status").json()
    assert vs["offline"] is True
    assert vs["configured"] is False

    # 3. POST /v1/vault/push fails closed with HTTP 400 when GRAFT_VAULT_API_KEY is unset
    r_offline = client.post("/v1/vault/push", json={})
    assert r_offline.status_code == 400
    assert r_offline.json()["detail"] == "Offline mode: GRAFT_VAULT_API_KEY not configured"

    # 4. POST /v1/vault/push rejects cross-site/non-loopback Origin with HTTP 403 CSRF_BLOCKED
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "grft_live_test_key_123")
    r_csrf = client.post(
        "/v1/vault/push",
        json={},
        headers={
            "Origin": "https://evil.example.com",
            "Content-Type": "application/json",
        },
    )
    assert r_csrf.status_code == 403
    assert "CSRF_BLOCKED" in r_csrf.json()["detail"]

    r_null_origin = client.post(
        "/v1/vault/push",
        json={},
        headers={
            "Origin": "null",
            "Content-Type": "application/json",
        },
    )
    assert r_null_origin.status_code == 403
    assert "CSRF_BLOCKED" in r_null_origin.json()["detail"]

    # 5. When GRAFT_VAULT_API_KEY is set and origin is loopback, push routes cleanly & audits
    import robot_gate.vault_client as vc_mod

    def _fake_push(*args, **kwargs):
        return VaultPushResult(
            ok=True,
            status="pushed",
            offline=False,
            http_status=200,
            receipt_id="rcpt_ux_001",
            receipt_sha256="a" * 64,
            retention_until="2031-11-27",
            alerts=(),
        )

    monkeypatch.setattr(vc_mod, "push_receipt_to_vault", _fake_push)
    client_with_key = TestClient(create_app(tmp_path, cfg))
    st_conn = client_with_key.get("/v1/console/state").json()
    assert st_conn["vault_status"]["configured"] is True
    assert st_conn["vault_status"]["mode"] == "opt_in_connected"

    r_ok = client_with_key.post(
        "/v1/vault/push",
        json={},
        headers={
            "Origin": "http://127.0.0.1:8785",
            "Content-Type": "application/json",
        },
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["ok"] is True
    assert r_ok.json()["receipt_id"] == "rcpt_ux_001"

    audit = client_with_key.get("/v1/audit/verify").json()
    assert audit["valid"] is True


def test_cli_demo_ros2_human_workspace_map_footer_and_clean_json(
    tmp_path: Path, capsys
) -> None:
    # 1. Human mode: includes compact 7-line Unicode workspace map + 3-step next-actions footer
    ws_human = tmp_path / "demo_human"
    assert main(["demo", "--ros2", "--dir", str(ws_human)]) == 0
    out = capsys.readouterr().out

    # Compact 7-line Unicode map markers
    assert "Top-Down UR5e Workspace" in out
    assert "┌" in out and "└" in out
    assert "░░" in out and "operator_front_aisle" in out
    assert "██" in out and "cnc_spindle_head" in out
    assert "✓" in out and "nominal ALLOW" in out
    assert "✗" in out and "spindle DENY" in out

    # Guided 3-step Next Actions footer
    assert "Next steps:" in out
    assert f'uvx --from "robot-gate[server]" robot-gate serve --dir "{ws_human.resolve()}" --open' in out
    assert "https://graftrobotics.ai/login/?signup=1" in out
    assert "robot-gate connect --client claude --robot ur5e --env industrial" in out
    assert "https://graftrobotics.ai/vault/?demo=1" in out
    assert "https://graftrobotics.ai/compliance/#verify" in out
    assert "Nothing leaves this computer unless you set GRAFT_VAULT_API_KEY." in out
    assert "ISO 13850" in out

    # 2. JSON mode: strictly clean valid JSON (no Unicode map, no footer)
    ws_json = tmp_path / "demo_json"
    assert main(["demo", "--ros2", "--dir", str(ws_json), "--json"]) == 0
    raw_json = capsys.readouterr().out
    payload = json.loads(raw_json)
    assert payload["demo"] == "ros2_zero_install"
    assert payload["passed"] is True
    assert "Next steps:" not in raw_json
    assert "Top-Down UR5e Workspace" not in raw_json


def test_cli_init_compliance_vault_footers_and_help_flags(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    # 1. `init --no-sign` says what an unsigned cell cannot do; the last line is the one next step
    ws_unsigned = tmp_path / "cell_unsigned"
    assert main(["init", "--dir", str(ws_unsigned), "--preset", "ur5e", "--no-sign"]) == 0
    init_out = capsys.readouterr().out
    assert "--no-sign" in init_out and "(unsigned)" in init_out
    assert init_out.rstrip().splitlines()[-1] == (
        f"Next: robot-gate install-systemd --user-unit --dir {ws_unsigned.resolve()} --now"
    )

    # 2. `compliance-pack` human output emits footer; `--json` stays pure JSON
    ws_signed = tmp_path / "cell_signed"
    assert main(["init", "--dir", str(ws_signed), "--preset", "ur5e", "--sign"]) == 0
    assert main(["check", "--dir", str(ws_signed), "--sim-only"]) == 0
    capsys.readouterr()

    assert main(["compliance-pack", "--dir", str(ws_signed)]) == 0
    cp_out = capsys.readouterr().out
    assert "Next steps:" in cp_out
    assert "https://graftrobotics.ai/compliance/#verify" in cp_out

    assert main(["compliance-pack", "--dir", str(ws_signed), "--json"]) == 0
    cp_json = json.loads(capsys.readouterr().out)
    assert cp_json["zip_path"]

    # 3. `vault status` offline human output emits footer; `--json` stays pure JSON
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)
    assert main(["vault", "status"]) == 0
    vs_out = capsys.readouterr().out
    assert "OFFLINE" in vs_out
    assert "Next steps:" in vs_out
    assert "Nothing leaves this computer unless you set GRAFT_VAULT_API_KEY." in vs_out

    assert main(["vault", "status", "--json"]) == 0
    vs_json = json.loads(capsys.readouterr().out)
    assert vs_json["offline"] is True

    # 4. Parser `--help` exposes `--open`, `--serve`, and 3-track workflow epilog
    parser = build_parser()
    top_help = parser.format_help()
    assert "Workflow Tracks" in top_help
    assert "1. Quickstart & Local Cell Console" in top_help
    assert "2. AI / MCP & ROS 2 Runtime Integration" in top_help
    assert "3. Audit, Compliance & Opt-In Fleet Vault" in top_help

    # Inspect subparser help strings directly
    sub_actions = [a for a in parser._actions if getattr(a, "choices", None)]
    assert sub_actions
    choices = sub_actions[0].choices
    serve_help = choices["serve"].format_help()
    demo_help = choices["demo"].format_help()
    assert "--open" in serve_help
    assert "--open" in demo_help
    assert "--serve" in demo_help

    # 5. `demo --ros2 --serve --open` hands off cleanly to `_cmd_serve` with open=True
    captured_serve_args: list[object] = []

    def _fake_serve(ns):
        captured_serve_args.append(ns)
        return 0

    monkeypatch.setattr(cli_mod, "_cmd_serve", _fake_serve)
    ws_serve = tmp_path / "demo_serve"
    assert main(["demo", "--ros2", "--dir", str(ws_serve), "--serve", "--open", "--port", "8791"]) == 0
    capsys.readouterr()
    assert len(captured_serve_args) == 1
    ns = captured_serve_args[0]
    assert Path(ns.dir) == ws_serve.resolve()
    assert ns.port == 8791
    assert ns.open is True


def test_ui_wave2b_flight_recorder_policy_diff_and_hand_hal_strip(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")

    html = MISSION_CONTROL_HTML

    # Zero personal-name regressions & preserved ISO 13850 (0 PL/SIL) boundary
    assert "Hi Craig" not in html
    assert 'value="craig"' not in html
    assert "|| 'craig'" not in html
    assert "ISO 13850" in html
    assert "0 PL/SIL" in html

    # 1. Local 6-Stage Black-Box Flight Recorder Drawer & clickable Replay hooks
    assert 'id="flightRecorderDrawer"' in html
    assert 'id="flightRecorderBackdrop"' in html
    assert 'id="frStagePills"' in html
    assert 'id="frPrevBtn"' in html
    assert 'id="frPlayBtn"' in html
    assert 'id="frNextBtn"' in html
    assert 'id="frFooterCopyBtn"' in html
    assert "Copy this record" in html
    assert "openFlightRecorder(" in html
    assert "buildFlightRecorderSweptSvg(" in html
    assert 'id="frSweptSvg"' in html
    assert 'class="replay-btn"' in html
    for stage_label in (
        "1. What was asked",
        "2. Sensors",
        "3. Position",
        "4. Margin and limits",
        "5. Answer",
        "6. Hash",
    ):
        assert stage_label in html

    # 2. Local Visual Policy Diff & EU 2023/1230 Art. 3(16) Banner
    assert 'id="policyDiffCard"' in html
    assert "EU 2023/1230 Art. 3(16)" in html
    assert "Files changed since the last check" in html
    assert "now && then && now !== then" in html  # only when the files really differ
    assert "function renderPolicyDiffCard" in html
    assert "fingerprint_diff" in html
    for tracked_file in ("ROBOT.md", "envelope.json", "gate.yaml", "skills/*.yaml"):
        assert tracked_file in html

    # 3. Hand and tool, six families
    assert 'id="handHalStrip"' in html
    assert "function renderHandHalStrip" in html
    # Shown only when ROBOT.md names the tool, with its own numbers: no made-up payload or slip values.
    assert "configured_in_manifest" in html
    assert "defaultPayloadKg" not in html
    for family in (
        "parallel_2f",
        "concentric_3f",
        "dexterous_5f",
        "vacuum_suction",
        "magnetic_atc",
        "bimanual_coordinated",
    ):
        assert family in html

    # 4. End-to-end local Cell Console check: UI served + policy drift toggles latch_valid cleanly
    cfg = _make_workspace(tmp_path, preset="ur5e")
    snap = HardwareSnapshot.load(tmp_path / cfg.hardware_profile_path)
    run_gate_check(tmp_path, cfg, telemetry_provider=_LiveMockTelemetry(snap), sim_only=False)
    client = TestClient(create_app(tmp_path, cfg))

    page = client.get("/")
    assert page.status_code == 200
    assert 'id="flightRecorderDrawer"' in page.text
    assert 'id="policyDiffCard"' in page.text
    assert 'id="handHalStrip"' in page.text

    st_clean = client.get("/v1/console/state").json()
    assert st_clean["latch_valid"] is True
    assert isinstance(st_clean["end_effectors"], list) and len(st_clean["end_effectors"]) >= 1

    # Simulate an unverified policy edit -> latch_valid flips False to trigger #policyDiffCard
    manifest_path = tmp_path / "ROBOT.md"
    manifest_path.write_text(
        "# art3_16_policy_edit\n" + manifest_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    st_drift = client.get("/v1/console/state").json()
    assert st_drift["latch_valid"] is False


def test_cli_envelope03_interop_verify_chain_and_status(
    tmp_path: Path, capsys
) -> None:
    from robot_gate.interop import (
        DelegationGate,
        IntentProposal,
        TrustedPeer,
        generate_ed25519_keypair_pem,
        sign_proposal,
    )

    leader_priv, leader_pub = generate_ed25519_keypair_pem()
    follower_priv, follower_pub = generate_ed25519_keypair_pem()

    gate = DelegationGate(
        follower_id="ur5e_follower_1",
        follower_key_id="follower-k1",
        follower_private_key_pem=follower_priv,
        trusted_peers={
            "planner_leader_1": TrustedPeer(
                peer_id="planner_leader_1",
                key_id="leader-k1",
                public_key_pem=leader_pub,
                allowed_actions=("pick_part",),
            )
        },
        follower_world_model_sha256="b" * 64,
    )

    proposal = sign_proposal(
        IntentProposal(
            proposal_id="prop-001",
            leader_id="planner_leader_1",
            leader_key_id="leader-k1",
            target_robot_id="ur5e_follower_1",
            action="pick_part",
            payload={"slot": "A1"},
            leader_world_model_sha256="a" * 64,
            ttl_ms=5000,
        ),
        leader_priv,
    )
    receipt = gate.evaluate(proposal)
    assert receipt.decision == "ALLOW"

    proposals_file = tmp_path / "proposals.json"
    receipts_file = tmp_path / "receipts.json"
    keys_file = tmp_path / "keys.json"

    proposals_file.write_text(json.dumps([proposal.to_dict()], indent=2), encoding="utf-8")
    receipts_file.write_text(json.dumps([receipt.to_dict()], indent=2), encoding="utf-8")
    keys_file.write_text(
        json.dumps(
            {
                "planner_leader_1:leader-k1": leader_pub,
                "ur5e_follower_1:follower-k1": follower_pub,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # 1. Valid causal chain -> exit 0 (human & --json)
    rc_ok = main(
        [
            "interop",
            "verify-chain",
            "--proposals",
            str(proposals_file),
            "--receipts",
            str(receipts_file),
            "--keys",
            str(keys_file),
        ]
    )
    assert rc_ok == 0
    ok_out = capsys.readouterr().out
    assert "VALID:" in ok_out
    assert "planner_leader_1 -> ur5e_follower_1" in ok_out
    assert "0 PL/SIL" in ok_out

    rc_ok_json = main(
        [
            "interop",
            "verify-chain",
            "--proposals",
            str(proposals_file),
            "--receipts",
            str(receipts_file),
            "--keys",
            str(keys_file),
            "--json",
        ]
    )
    assert rc_ok_json == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["valid"] is True
    assert len(ok_payload["verified_links"]) == 1

    # 2. Tampered proposal payload -> fail-closed exit 1 (human & --json)
    tampered_prop = proposal.to_dict()
    tampered_prop["payload"] = {"slot": "Z9_TAMPERED"}
    tampered_file = tmp_path / "proposals_tampered.json"
    tampered_file.write_text(json.dumps([tampered_prop], indent=2), encoding="utf-8")

    rc_bad = main(
        [
            "interop",
            "verify-chain",
            "--proposals",
            str(tampered_file),
            "--receipts",
            str(receipts_file),
            "--keys",
            str(keys_file),
        ]
    )
    assert rc_bad == 1
    bad_err = capsys.readouterr().err
    assert "INVALID/TAMPERED" in bad_err

    rc_bad_json = main(
        [
            "interop",
            "verify-chain",
            "--proposals",
            str(tampered_file),
            "--receipts",
            str(receipts_file),
            "--keys",
            str(keys_file),
            "--json",
        ]
    )
    assert rc_bad_json == 1
    bad_payload = json.loads(capsys.readouterr().out)
    assert bad_payload["valid"] is False
    assert len(bad_payload["errors"]) >= 1

    # 3. `interop status` offline graceful local summary (unreachable port)
    rc_st = main(["interop", "status", "--dir", str(tmp_path), "--url", "http://127.0.0.1:1"])
    assert rc_st == 0
    st_out = capsys.readouterr().out
    assert "OFFLINE" in st_out
    assert "KEEP-OUT (FAIL-CLOSED)" in st_out
    assert "0 PL/SIL" in st_out

    rc_st_json = main(
        ["interop", "status", "--dir", str(tmp_path), "--url", "http://127.0.0.1:1", "--json"]
    )
    assert rc_st_json == 0
    st_payload = json.loads(capsys.readouterr().out)
    assert st_payload["online"] is False
    assert st_payload["zone_leases"]["fail_closed_default"] == "KEEP_OUT"


def test_cli_envelope03_sensors_propose_status_and_help_grouping(
    tmp_path: Path, capsys
) -> None:
    import yaml

    # 1. `sensors propose` outputs valid ROBOT.md YAML stanza + EU 2023/1230 Art. 3(16) Ed25519 reminder
    rc_prop = main(
        [
            "sensors",
            "propose",
            "--id",
            "front_lidar_0",
            "--modality",
            "spatial_3d",
            "--criticality",
            "hard_gate",
            "--ttl-ms",
            "300",
            "--frame",
            "base_link",
        ]
    )
    assert rc_prop == 0
    stanza_out = capsys.readouterr().out
    assert "(EU) 2023/1230 Art. 3(16)" in stanza_out
    assert "Ed25519" in stanza_out
    assert "sensors:" in stanza_out
    parsed = yaml.safe_load(stanza_out)
    assert parsed["sensors"][0]["sensor_id"] == "front_lidar_0"
    assert parsed["sensors"][0]["modality"] == "spatial_3d"
    assert parsed["sensors"][0]["criticality"] == "hard_gate"
    assert parsed["sensors"][0]["freshness_ttl_ms"] == 300
    assert parsed["sensors"][0]["frame_id"] == "base_link"

    # 2. `sensors propose` for vision_audio defaults to advisory + supports --json
    rc_adv = main(
        [
            "sensors",
            "propose",
            "--id",
            "cell_rgb_cam",
            "--modality",
            "vision_audio",
            "--json",
        ]
    )
    assert rc_adv == 0
    adv_payload = json.loads(capsys.readouterr().out)
    assert adv_payload["ok"] is True
    assert adv_payload["sensor"]["criticality"] == "advisory"
    assert "Art. 3(16)" in adv_payload["art_3_16_resign_reminder"]

    # 3. `sensors status` offline graceful fallback reports hard_gate evaluation & bounded AI context bytes
    rc_ss = main(["sensors", "status", "--dir", str(tmp_path), "--url", "http://127.0.0.1:1"])
    assert rc_ss == 0
    ss_out = capsys.readouterr().out
    assert "Hard Gate:" in ss_out
    assert "graft://sensors/context" in ss_out
    assert "manifest_sha256" in ss_out
    assert "0 PL/SIL" in ss_out

    rc_ss_json = main(
        ["sensors", "status", "--dir", str(tmp_path), "--url", "http://127.0.0.1:1", "--json"]
    )
    assert rc_ss_json == 0
    ss_payload = json.loads(capsys.readouterr().out)
    assert ss_payload["online"] is False
    assert ss_payload["ai_context_bytes"] <= 4096
    assert "manifest_sha256" in ss_payload

    # 4. Top-level `--help` groups `interop` and `sensors` cleanly under Integrations
    parser = build_parser()
    top_help = parser.format_help()
    assert "Integrations         : connect, mcp, mcp-config, ros2-bridge, devices, interop, sensors" in top_help
    sub_actions = [a for a in parser._actions if getattr(a, "choices", None)]
    choices = sub_actions[0].choices
    assert "interop" in choices
    assert "sensors" in choices


def test_ui_envelope03_interop_and_sensor_fabric_cards(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")

    html = MISSION_CONTROL_HTML

    # 1. Interop card (#interopCard) markup, live poll wiring, fail-closed keep-out, ISO 10218-2 / 13850 boundary
    assert 'id="interopCard"' in html
    assert "Multi-Robot Interop &amp; Spatial Zone Leases" in html
    assert "/v1/interop/status" in html
    assert "KEEP-OUT (FAIL-CLOSED)" in html
    assert "ISO 10218-2" in html
    assert "0 PL/SIL" in html
    assert "function renderInteropCard" in html
    assert "parent_robot_id" in html

    # 2. Sensor Fabric card (#sensorFabricCard) markup, bounded AI context, Art. 3(16) manifest_sha256
    assert 'id="sensorFabricCard"' in html
    assert "Universal Dual-Projection Sensor Fabric" in html
    assert "/v1/sensors/fabric" in html
    assert "graft://sensors/context" in html
    assert "4,096 B" in html
    assert "manifest_sha256" in html
    assert "Art. 3(16)" in html
    assert "function renderSensorFabricCard" in html
    assert "refreshEnvelope03Panels()" in html

    # 3. End-to-end FastAPI TestClient serves both cards + live API endpoints
    cfg = _make_workspace(tmp_path, preset="ur5e")
    run_gate_check(tmp_path, cfg, sim_only=True)
    client = TestClient(create_app(tmp_path, cfg))

    page = client.get("/")
    assert page.status_code == 200
    assert 'id="interopCard"' in page.text
    assert 'id="sensorFabricCard"' in page.text

    interop_resp = client.get("/v1/interop/status")
    assert interop_resp.status_code == 200
    interop_json = interop_resp.json()
    assert "zone_leases" in interop_json
    assert "recent_receipts" in interop_json

    fabric_resp = client.get("/v1/sensors/fabric")
    assert fabric_resp.status_code == 200
    fabric_json = fabric_resp.json()
    assert "hard_gates" in fabric_json
    assert "ai_context" in fabric_json
    assert "manifest_sha256" in fabric_json




def test_plain_demo_without_server_extra_runs_ros2_demo_and_explains(tmp_path: Path, capsys, monkeypatch) -> None:
    """`uvx robot-gate demo` used to crash with ModuleNotFoundError: uvicorn."""
    import robot_gate.cli as cli

    monkeypatch.setattr(cli, "_server_extra_available", lambda: False)
    monkeypatch.chdir(tmp_path)
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert "Zero-Install Demo" in out or "Demo (" in out
    assert 'uvx --from "robot-gate[server]" robot-gate serve' in out
    assert main(["serve", "--dir", str(tmp_path / "graft-demo")]) == 2


def test_live_check_without_driver_explains_the_extra(tmp_path: Path, capsys, monkeypatch) -> None:
    import builtins

    ws = tmp_path / "cell"
    assert main(["init", "--dir", str(ws), "--preset", "so-arm101"]) == 0
    capsys.readouterr()
    real_import = builtins.__import__

    def fake_import(name, *a, **k):
        if name.startswith("so_arm101_actuator"):
            raise ImportError(name)
        return real_import(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    assert main(["check", "--dir", str(ws), "--live"]) == 2
    assert 'robot-gate[so-arm101]' in capsys.readouterr().err
