from __future__ import annotations

import json
from pathlib import Path

from robot_gate.cli import main
from robot_gate.set_kit import load_set_bundle


def test_cli_full_e2e_workflow(tmp_path: Path, capsys) -> None:
    ws = tmp_path / "cell"
    # Init with Ed25519 signing
    assert main(["init", "--dir", str(ws), "--preset", "asimov-1", "--sign"]) == 0
    assert (ws / "ROBOT.md").exists()
    assert (ws / "gate.yaml").exists()
    assert (ws / "hardware_profile.json").exists()

    # Check --sim-only exits 0 and prints honest PRE-FLIGHT SIM OK + Stage 2 NOT_MEASURED
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 0
    out = capsys.readouterr().out
    assert "PRE-FLIGHT SIM OK" in out
    assert "NOT_MEASURED" in out
    assert "--live" in out

    # Default check (without --sim-only and without --live) exits 1 because Stage 2 is NOT_MEASURED
    assert main(["check", "--dir", str(ws)]) == 1
    capsys.readouterr()

    # Audit verification passes
    assert main(["verify-audit", "--dir", str(ws)]) == 0

    # Install local git hook (no cloud CI)
    (ws / ".git").mkdir()
    assert main(["install-hook", "--dir", str(ws)]) == 0
    hook = ws / ".git" / "hooks" / "pre-commit"
    assert hook.exists() and "robot-gate check" in hook.read_text(encoding="utf-8")

    # Tamper ROBOT.md -> check fails -> `why` explains exact failure
    m = ws / "ROBOT.md"
    m.write_text(m.read_text(encoding="utf-8") + "\n# tamper\n", encoding="utf-8")
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 1
    assert main(["why", "--dir", str(ws)]) == 1
    why_out = capsys.readouterr().out
    assert "manifest_provenance" in why_out
    assert "ROBOT.md" in why_out


def test_cli_set_rehearsal_all_tasks_and_bundle_export(tmp_path: Path, capsys) -> None:
    # Safe L0_OBSERVE rehearsal for all 6 SET tasks on SO-ARM101
    assert main(["set", "--arm", "so_arm101_home", "--task", "all", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["mode"] == "L0_OBSERVE_REHEARSAL"
    assert payload["motion_executed"] is False
    assert payload["arm_preset"] == "so_arm101_home"
    assert payload["tasks_checked"] == 6
    assert payload["all_preflight_passed"] is True
    assert set(payload["supported_for_live_execution"]) == {"bottle", "envelope", "padlock", "container"}
    assert set(payload["bimanual_required_tasks"]) == {"backpack", "ziplock"}
    assert "ISO 13850" in payload["safety_boundary_statement"]

    # Export portable RFC 8785 SHA-256 bundle and verify tamper-proof reload
    bundle_file = tmp_path / "bob-set-bundle.json"
    assert (
        main(
            [
                "set",
                "--arm",
                "so_arm101_home",
                "--task",
                "bottle",
                "--export-bundle",
                str(bundle_file),
                "--json",
            ]
        )
        == 0
    )
    single_payload = json.loads(capsys.readouterr().out)
    assert single_payload["tasks_checked"] == 1
    assert bundle_file.exists()
    assert single_payload["exported_bundle"]["bundle_sha256"].startswith("sha256:")
    loaded = load_set_bundle(bundle_file, verify_hash=True)
    assert loaded.arm_setup.preset_id == "so_arm101_home"


def test_cli_plan_shop_roi_recommend_and_fail_closed(capsys) -> None:
    # Deterministic ROI & upgrade recommendation for a Haas VF-2 shop under $25k budget
    assert (
        main(
            [
                "plan",
                "--acquired",
                "haas_vf2",
                "--budget",
                "25000",
                "--hourly-rate",
                "110",
                "--shifts",
                "2.0",
                "--recommend",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)

    assert payload["baseline_machines"] == ["haas_vf2"]
    assert payload["acquired_catalog_items"] == []
    assert payload["budget_usd"] == 25000.0
    assert payload["evaluation"]["lights_out_unlocked"] is False
    assert len(payload["evaluation"]["ActiveBottlenecks"]) >= 1
    assert payload["top_recommendation"] is not None
    assert payload["top_recommendation"]["capex_usd"] <= 25000.0
    assert len(payload["ranked_candidates"]) >= 1
    assert all(c["capex_usd"] <= 25000.0 for c in payload["ranked_candidates"])
    assert payload["safety_boundary"]["replaces_iso_13850_estop"] is False

    # Fail-closed on unknown acquired item and negative budget
    assert main(["plan", "--acquired", "nonexistent_laser_cannon", "--json"]) == 2
    assert "unknown --acquired" in capsys.readouterr().err
    assert main(["plan", "--acquired", "haas_vf2", "--budget", "-500", "--recommend", "--json"]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_ros2_bridge_compliance_pack_and_vault_offline(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    import urllib.request
    import zipfile

    ws = tmp_path / "wedge_cell"
    assert main(["init", "--dir", str(ws), "--preset", "fairino-fr5", "--sign"]) == 0
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 0
    capsys.readouterr()

    # 1. `robot-gate ros2-bridge --generate-bundle`
    bundle_dir = tmp_path / "ros2_bundle"
    assert (
        main(
            [
                "ros2-bridge",
                "--dir",
                str(ws),
                "--generate-bundle",
                str(bundle_dir),
                "--stack",
                "fr5",
                "--frame-id",
                "base_link",
                "--json",
            ]
        )
        == 0
    )
    ros2_out = json.loads(capsys.readouterr().out)
    assert ros2_out["stack"] == "fr5"
    assert Path(ros2_out["files"]["launch_file"]).is_file()
    assert Path(ros2_out["files"]["params_file"]).is_file()
    assert Path(ros2_out["files"]["readme_file"]).is_file()
    assert "ISO 13850" in ros2_out["safety_boundary"]

    # Also verify `/docs/` alias `--emit-launch`
    bundle_dir_2 = tmp_path / "ros2_bundle_alias"
    assert (
        main(
            [
                "ros2-bridge",
                "--dir",
                str(ws),
                "--emit-launch",
                str(bundle_dir_2),
                "--stack",
                "moveit2",
                "--json",
            ]
        )
        == 0
    )
    ros2_alias_out = json.loads(capsys.readouterr().out)
    assert Path(ros2_alias_out["files"]["launch_file"]).is_file()

    # 2. `robot-gate compliance-pack` (generate + offline --verify PASS & tampered FAIL)
    comp_dir = tmp_path / "compliance_out"
    assert (
        main(
            [
                "compliance-pack",
                "--dir",
                str(ws),
                "--out",
                str(comp_dir),
                "--zip-name",
                "audit-pack.zip",
                "--org",
                "Acme Robotics GmbH",
                "--json",
            ]
        )
        == 0
    )
    comp_out = json.loads(capsys.readouterr().out)
    zip_path = Path(comp_out["zip_path"])
    assert zip_path.is_file()
    assert zip_path.name == "audit-pack.zip"
    assert comp_out["manifest_sha256"].startswith("sha256:")
    with zipfile.ZipFile(zip_path, "r") as zf:
        assert not any(name.lower().endswith(".pem") for name in zf.namelist())

    # Offline verify passes cleanly
    assert main(["compliance-pack", "--verify", str(zip_path), "--json"]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["valid"] is True
    assert ver_out["files_verified"] >= 1
    assert ver_out["errors"] == []

    # Tamper ZIP -> verify MUST fail closed with non-zero exit code
    tampered_zip = tmp_path / "tampered-pack.zip"
    with zipfile.ZipFile(zip_path, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "compliance_dossier.html":
                data += b"\n<!-- tampered -->"
            zout.writestr(info, data)
    assert main(["compliance-pack", "--verify", str(tampered_zip), "--json"]) == 1
    bad_ver = json.loads(capsys.readouterr().out)
    assert bad_ver["valid"] is False
    assert len(bad_ver["errors"]) >= 1

    # Also verify `--out path/to/custom.zip` syntax from `/docs/` & `/compliance/`
    direct_zip = tmp_path / "direct_artifacts" / "graft-compliance-pack.zip"
    assert main(["compliance-pack", "--dir", str(ws), "--out", str(direct_zip), "--json"]) == 0
    direct_out = json.loads(capsys.readouterr().out)
    assert Path(direct_out["zip_path"]) == direct_zip
    assert main(["compliance-pack", "--verify", str(direct_zip)]) == 0
    capsys.readouterr()

    # 3. `robot-gate vault push` & `vault status` offline (strictly ZERO network calls)
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)

    def _forbid_network(*args, **kwargs):
        raise AssertionError("vault offline path MUST NOT perform any network calls")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    assert (
        main(
            [
                "vault",
                "push",
                "--dir",
                str(ws),
                "--robot-id",
                "fr5-cell-01",
                "--cell-name",
                "Line-A",
                "--standard",
                "ISO-10218:2025,EU-2023/1230",
                "--json",
            ]
        )
        == 0
    )
    vp_out = json.loads(capsys.readouterr().out)
    assert vp_out["ok"] is False
    assert vp_out["offline"] is True
    assert vp_out["status"] == "offline"

    assert main(["vault", "status", "--limit", "10", "--robot-id", "fr5-cell-01", "--json"]) == 0
    vs_out = json.loads(capsys.readouterr().out)
    assert vs_out["ok"] is False
    assert vs_out["offline"] is True
    assert vs_out["status"] == "offline"


def test_cli_demo_ros2_zero_install_json_and_compliance_verify(
    tmp_path: Path, capsys
) -> None:
    import zipfile

    demo_dir = tmp_path / "ros2_demo_cell"
    assert main(["demo", "--ros2", "--dir", str(demo_dir), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["demo"] == "ros2_zero_install"
    assert payload["passed"] is True
    assert payload["ros2_required"] is False
    assert payload["hardware_required"] is False
    assert payload["elapsed_ms"] < 10_000
    assert payload["embodiment"] == "ur5e"
    assert payload["gate_check"]["passed"] is False
    assert payload["gate_check"]["sim_only_passed"] is True
    hw_stage = next(s for s in payload["gate_check"]["stages"] if s["name"] == "hardware_drift")
    assert hw_stage["status"] == "NOT_MEASURED"
    assert payload["audit_chain"]["valid"] is True
    assert payload["compliance_verify"]["valid"] is True
    assert payload["compliance_pack"]["overall_status"] == "READY"
    assert payload["compliance_pack"]["readiness_score_pct"] == 100
    assert payload["compliance_pack"]["clauses"]["eu_2023_1230_machinery_regulation"]["status"] == "PASS"
    assert (demo_dir / "skills" / "demo_ur5e_vise_pick.yaml").is_file()
    assert "ISO 13850" in payload["safety_boundary"]

    # Verify all 5 required ROS 2 mock stream scenarios matched expectations
    by_scenario = {item["scenario"]: item for item in payload["ros2_stream"]}
    assert set(by_scenario) == {
        "l0_observe_shadow_block",
        "nominal_pose_stamped",
        "spindle_keepout_violation",
        "nan_coordinate_injection",
        "overspeed_twist",
    }
    assert all(item["matched"] is True for item in by_scenario.values())
    assert by_scenario["l0_observe_shadow_block"]["verdict"]["reason_code"] == "L0_OBSERVE_SHADOW_DENY"
    assert by_scenario["l0_observe_shadow_block"]["verdict"]["republish_allowed"] is False
    assert by_scenario["nominal_pose_stamped"]["verdict"]["decision"] == "ALLOW"
    assert by_scenario["spindle_keepout_violation"]["verdict"]["reason_code"] == "KEEPOUT_VIOLATION"
    assert by_scenario["nan_coordinate_injection"]["verdict"]["reason_code"] == "NON_FINITE_COMMAND"
    assert by_scenario["overspeed_twist"]["verdict"]["reason_code"] == "TWIST_LINEAR_VELOCITY_EXCEEDED"

    # Signed artifacts + compliance pack ZIP with zero private keys
    assert (demo_dir / "ROBOT.md").is_file()
    assert (demo_dir / "envelope.json").is_file()
    zip_path = Path(payload["compliance_pack"]["zip_path"])
    assert zip_path.is_file()
    with zipfile.ZipFile(zip_path, "r") as zf:
        assert not any(name.lower().endswith(".pem") for name in zf.namelist())


def test_cli_ros2_bridge_mode_shadow_and_enforce_without_rclpy(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    import robot_gate.cli as cli_mod

    ws = tmp_path / "ros2_shadow_ws"
    assert main(["init", "--dir", str(ws), "--preset", "ur5e", "--sign"]) == 0
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 0
    capsys.readouterr()

    monkeypatch.setattr(cli_mod, "rclpy_available", lambda: False)

    # Human guidance in --mode shadow (exit 0, clear guidance, zero traceback)
    assert main(["ros2-bridge", "--dir", str(ws), "--mode", "shadow"]) == 0
    shadow_out = capsys.readouterr().out
    assert "SHADOW MODE" in shadow_out
    assert "L0_OBSERVE" in shadow_out
    assert "--generate-bundle" in shadow_out
    assert "robot-gate demo --ros2" in shadow_out
    assert "Traceback" not in shadow_out

    # Structured JSON in --mode shadow
    assert main(["ros2-bridge", "--dir", str(ws), "--mode", "shadow", "--json"]) == 0
    shadow_json = json.loads(capsys.readouterr().out)
    assert shadow_json["ok"] is True
    assert shadow_json["mode"] == "shadow"
    assert shadow_json["rclpy_available"] is False
    assert shadow_json["effective_trust_level"] == "L0_OBSERVE"
    assert shadow_json["republish_allowed"] is False
    assert shadow_json["latch_valid"] is True

    # --mode enforce without rclpy fails closed (exit 2) with clear guidance, no traceback
    assert main(["ros2-bridge", "--dir", str(ws), "--mode", "enforce", "--json"]) == 2
    enforce_json = json.loads(capsys.readouterr().out)
    assert enforce_json["ok"] is False
    assert enforce_json["mode"] == "enforce"
    assert "--generate-bundle" in enforce_json["error"]
    assert "robot-gate demo --ros2" in enforce_json["error"]

    # Verify shadow proxy forces L0_OBSERVE / zero republish even if workspace was promoted to L3
    from robot_gate.ros2_adapter import ROS2BoundaryGate
    from robot_gate.trust import TrustLadder, TrustLevel

    tl = TrustLadder(state_path=ws / ".robot-gate" / "trust_ladder.json")
    while tl.get("ur5e").level < TrustLevel.L3_AUTONOMOUS_FROZEN:
        for i in range(5):
            tl.record_verified_run("ur5e", f"skill_{i}")
        ok, _ = tl.promote("ur5e", operator="safety_eng")
        assert ok

    shadow_gate = cli_mod._enforce_shadow_mode_on_gate(
        ROS2BoundaryGate(ws, embodiment="ur5e", allow_sim_only_receipt=True)
    )
    v = shadow_gate.evaluate_pose_stamped({"position": [0.10, 0.0, 0.35]})
    assert v.decision == "DENY"
    assert v.republish_allowed is False
    assert v.reason_code == "L0_OBSERVE_SHADOW_DENY"
    assert v.shadow_would_allow is True
    # Confirm disk trust_ladder.json was NOT mutated
    assert TrustLadder(state_path=ws / ".robot-gate" / "trust_ladder.json").get("ur5e").level == TrustLevel.L3_AUTONOMOUS_FROZEN


def test_cli_onboard_persona_ros2_and_with_ros2_flag(tmp_path: Path, capsys) -> None:
    import ast
    import yaml

    out_ros2 = tmp_path / "ros2_cell"
    assert (
        main(
            [
                "onboard",
                "--persona",
                "ros2",
                "--quick",
                "--out",
                str(out_ros2),
                "--non-interactive",
                "--json",
            ]
        )
        == 0
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["config"]["persona"] == "ros2"
    assert payload["selftest"]["passed"] is True
    assert payload["ros2_bundle"] is not None

    launch_py = out_ros2 / "ros2" / "graft_ros2_gate.launch.py"
    params_yaml = out_ros2 / "ros2" / "graft_ros2_params.yaml"
    assert launch_py.is_file()
    assert params_yaml.is_file()
    ast.parse(launch_py.read_text(encoding="utf-8"))
    parsed_params = yaml.safe_load(params_yaml.read_text(encoding="utf-8"))
    assert "graft_ros2_gate" in parsed_params

    qs_text = (out_ros2 / "cell-quickstart.txt").read_text(encoding="utf-8")
    assert "robot-gate compliance-pack --verify" in qs_text
    assert "robot-gate/ci/cloudflare-build.sh" in qs_text
    assert "robot-gate vault push" in qs_text
    assert "graft_ros2_gate.launch.py" in qs_text

    # Also verify `--with-ros2` works for non-ros2 persona (e.g. `cnc`)
    out_cnc = tmp_path / "cnc_with_ros2"
    assert (
        main(
            [
                "onboard",
                "--persona",
                "cnc",
                "--with-ros2",
                "--quick",
                "--out",
                str(out_cnc),
                "--non-interactive",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (out_cnc / "ros2" / "graft_ros2_gate.launch.py").is_file()
    assert (out_cnc / "ros2" / "graft_ros2_params.yaml").is_file()


def test_cli_install_systemd_parameterized_no_hardcoded_user_paths(
    tmp_path: Path, capsys
) -> None:
    ws = tmp_path / "opt_cell"
    ws.mkdir()
    unit_out = tmp_path / "out" / "robot-gate.service"

    assert (
        main(
            [
                "install-systemd",
                "--dir",
                str(ws),
                "--port",
                "8799",
                "--user",
                "shopbot",
                "--out",
                str(unit_out),
            ]
        )
        == 0
    )
    cli_out = capsys.readouterr().out
    assert "Generated systemd unit" in cli_out
    assert unit_out.is_file()

    unit_text = unit_out.read_text(encoding="utf-8")
    assert f"WorkingDirectory={ws.resolve()}" in unit_text
    assert "User=shopbot" in unit_text
    assert "--port 8799" in unit_text
    # No pre-start check: it replaced a live receipt with a simulated one at every start.
    assert "ExecStartPre" not in unit_text
    assert "ExecStart=/usr/bin/env robot-gate serve" in unit_text
    assert "Environment=GRAFT_SIGNING_KEY_PATH=/etc/robot-gate/keys/robot_gate.key.pem" in unit_text
    assert "/home/craigm26" not in unit_text

    # Stdout mode (without --out) prints raw unit directly
    assert main(["install-systemd", "--dir", str(ws), "--port", "8785"]) == 0
    stdout_unit = capsys.readouterr().out
    assert "[Unit]" in stdout_unit
    assert "[Service]" in stdout_unit
    assert "--port 8785" in stdout_unit
    assert "User=" not in stdout_unit
    assert "/home/craigm26" not in stdout_unit


def test_cli_connect_claude_codex_and_mlx_airgapped(tmp_path: Path, capsys) -> None:
    import os
    import subprocess

    # 1. Claude Code + UR5e + industrial + opt-in Vault
    out_claude = tmp_path / "connect claude ur5e"
    assert (
        main(
            [
                "connect",
                "--client",
                "claude",
                "--robot",
                "ur5e",
                "--env",
                "industrial",
                "--out",
                str(out_claude),
                "--vault",
                "--json",
            ]
        )
        == 0
    )
    c_payload = json.loads(capsys.readouterr().out)
    assert c_payload["ok"] is True
    assert c_payload["client"] == "claude"
    assert c_payload["robot"] == "ur5e"
    assert c_payload["environment"] == "industrial"
    assert c_payload["starting_trust_level"] == "L0_OBSERVE"
    assert c_payload["vault_enabled"] is True
    assert c_payload["airgapped"] is False
    assert "ISO 13850" in c_payload["safety_boundary"]

    c_script = out_claude / "connect-graft.sh"
    c_cfg = out_claude / ".mcp.json"
    c_robot = out_claude / "ROBOT.md"
    c_prompt = out_claude / "FIRST_PROMPT.md"
    assert c_script.is_file() and os.access(c_script, os.X_OK)
    assert c_cfg.is_file()
    assert c_robot.is_file() and "L0_OBSERVE" in c_robot.read_text(encoding="utf-8")
    assert c_prompt.is_file() and "L0_OBSERVE" in c_prompt.read_text(encoding="utf-8")
    assert (out_claude / "ros2" / "graft_ros2_gate.launch.py").is_file()
    assert (out_claude / "ros2" / "graft_ros2_params.yaml").is_file()

    c_cfg_json = json.loads(c_cfg.read_text(encoding="utf-8"))
    assert c_cfg_json["mcpServers"]["graft-robotics"]["command"] == "robot-gate"
    assert c_cfg_json["_graft_meta"]["version"] == "0.5.0"

    c_script_txt = c_script.read_text(encoding="utf-8")
    assert "robot-gate vault push" in c_script_txt
    assert "cloudflare-build.sh" in c_script_txt
    assert "--with-executables-from robot-md" in c_script_txt
    assert subprocess.run(["bash", "-n", str(c_script)], check=False).returncode == 0

    # 2. OpenAI Codex CLI + ROS 2 + warehouse
    out_codex = tmp_path / "connect_codex_ros2"
    assert (
        main(
            [
                "connect",
                "--client",
                "codex",
                "--robot",
                "ros2",
                "--env",
                "warehouse",
                "--out",
                str(out_codex),
                "--json",
            ]
        )
        == 0
    )
    x_payload = json.loads(capsys.readouterr().out)
    assert x_payload["ok"] is True
    assert x_payload["client"] == "codex"
    assert x_payload["vault_enabled"] is False
    x_toml = (out_codex / "codex-config.toml").read_text(encoding="utf-8")
    assert "[mcp_servers.graft_robotics]" in x_toml
    assert 'command = "robot-gate"' in x_toml
    assert (out_codex / "ros2" / "graft_ros2_gate.launch.py").is_file()
    assert subprocess.run(["bash", "-n", str(out_codex / "connect-graft.sh")], check=False).returncode == 0

    # 3. Apple Silicon MLX + SO-ARM101 + lab + --airgapped (even if --vault also passed, MUST disable cloud & vault!)
    out_mlx = tmp_path / "connect_mlx_airgap"
    assert (
        main(
            [
                "connect",
                "--client",
                "mlx",
                "--robot",
                "soarm101",
                "--env",
                "lab",
                "--out",
                str(out_mlx),
                "--vault",
                "--airgapped",
                "--json",
            ]
        )
        == 0
    )
    m_payload = json.loads(capsys.readouterr().out)
    assert m_payload["ok"] is True
    assert m_payload["airgapped"] is True
    assert m_payload["vault_enabled"] is False

    m_script_txt = (out_mlx / "connect-graft.sh").read_text(encoding="utf-8")
    m_cfg_txt = (out_mlx / "mlx-client-config.json").read_text(encoding="utf-8")
    assert subprocess.run(["bash", "-n", str(out_mlx / "connect-graft.sh")], check=False).returncode == 0
    for forbidden in ("robot-gate vault push", "api/vault", "graftrobotics.ai", "cloudflare-build.sh", "uv tool install"):
        assert forbidden not in m_script_txt
    m_cfg_json = json.loads(m_cfg_txt)
    assert m_cfg_json["itar_ear_cloud_disabled"] is True
    assert m_cfg_json["vault_disabled"] is True
    assert "127.0.0.1:11434" in m_cfg_json["llm_backend"]["base_url"]

    # 4. Fail closed if cloud client is combined with --airgapped
    assert (
        main(
            [
                "connect",
                "--client",
                "claude",
                "--robot",
                "ur5e",
                "--env",
                "industrial",
                "--out",
                str(tmp_path / "should_fail"),
                "--airgapped",
                "--json",
            ]
        )
        == 2
    )
    err_payload = json.loads(capsys.readouterr().out)
    assert err_payload["ok"] is False
    assert "airgapped" in err_payload["error"].lower()


def test_cli_demo_ros2_default_graft_demo_dir_and_tmp_flag(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    monkeypatch.chdir(tmp_path)

    # Default (no --dir, no --tmp) scaffolds ./graft-demo
    assert main(["demo", "--ros2", "--json"]) == 0
    default_payload = json.loads(capsys.readouterr().out)
    assert default_payload["passed"] is True
    assert default_payload["temp_workspace"] is False
    assert Path(default_payload["workspace"]) == (tmp_path / "graft-demo").resolve()
    assert (tmp_path / "graft-demo" / "skills" / "demo_ur5e_vise_pick.yaml").is_file()

    # --tmp uses ephemeral temporary directory
    assert main(["demo", "--ros2", "--tmp", "--json"]) == 0
    tmp_payload = json.loads(capsys.readouterr().out)
    assert tmp_payload["passed"] is True
    assert tmp_payload["temp_workspace"] is True
    assert Path(tmp_payload["workspace"]) != (tmp_path / "graft-demo").resolve()


def test_cli_why_docs_urls_incomplete_controls_rust_tip_and_neutral_help(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    import robot_gate.cli as cli_mod
    from robot_gate import constants

    # 1. Verify constants.py shared contract
    assert constants.DEFAULT_CONSOLE_PORT == 8785
    assert constants.DEFAULT_WATCHDOG_PORT == 8786
    assert constants.DEFAULT_OLLAMA_PORT == 11434
    assert constants.DEFAULT_OLLAMA_MODEL == "qwen3.5:4b"
    assert constants.DOCS_DENY_CODE_BASE_URL == "https://graftrobotics.ai/docs/#code-"

    # 2. Neutral help & non-breaking grouped subcommand epilog
    help_text = cli_mod.build_parser().format_help()
    assert "3-click LLM-to-Robot" not in help_text
    assert "Generate MCP/ROS 2 client integration kit" in help_text
    for group_hdr in ("Core Cell", "Evidence & Compliance", "Integrations", "Labs"):
        assert group_hdr in help_text

    # 3. `why` reports Stage 2 NOT_MEASURED and appends Docs URL for audited deny reason_codes
    demo_ws = tmp_path / "demo_why"
    monkeypatch.setattr(cli_mod, "rust_kernel_active", lambda: False)
    assert main(["demo", "--ros2", "--dir", str(demo_ws)]) == 0
    demo_out = capsys.readouterr().out
    assert "Optional: add the faster Rust checker with 'uvx --with graft-core robot-gate demo --ros2'." in demo_out
    assert "https://graftrobotics.ai/docs/#code-KEEPOUT_VIOLATION" in demo_out

    assert main(["why", "--dir", str(demo_ws)]) == 1
    why_out = capsys.readouterr().out
    assert "NOT_MEASURED — run with --live before arming physical hardware" in why_out
    assert "Docs: https://graftrobotics.ai/docs/#code-KEEPOUT_VIOLATION" in why_out

    # 4. `compliance-pack` explains PARTIAL/FAIL controls on a workspace without skills/
    no_skills_ws = tmp_path / "no_skills"
    assert main(["init", "--dir", str(no_skills_ws), "--preset", "ur5e", "--sign"]) == 0
    assert main(["check", "--dir", str(no_skills_ws), "--sim-only"]) == 0
    capsys.readouterr()

    assert main(["compliance-pack", "--dir", str(no_skills_ws)]) == 0
    cp_out = capsys.readouterr().out
    assert "Software Evidence Checks: Incomplete" in cp_out
    assert "ai_self_evolving_behavior_bounding" in cp_out
    assert "skills/" in cp_out


def test_demo_ros2_passes_again_in_the_same_folder(tmp_path: Path, capsys) -> None:
    """A rerun used to FAIL: the first run's L1 promotion stayed in trust_ladder.json."""
    ws = tmp_path / "graft-demo"
    for _ in range(2):
        assert main(["demo", "--ros2", "--dir", str(ws), "--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["passed"] is True


ROBOT_MD_SO_ARM101 = """---
rcan_version: '3.0'
metadata:
  robot_name: myarm
  model: so-arm101
  rrn: ''
physics:
  type: arm
  dof: 6
  workspace:
    bounds_mm:
      x: [-200, 340]
      y: [-340, 340]
      z: [0, 250]
capabilities: [arm.reach, arm.home, status.report]
drivers:
  - protocol: feetech
    model: sts3215
---

# myarm
"""


def test_init_adopts_a_robot_md_manifest_without_rewriting_it(tmp_path: Path, capsys) -> None:
    ws = tmp_path / "myarm"
    ws.mkdir()
    (ws / "ROBOT.md").write_text(ROBOT_MD_SO_ARM101, encoding="utf-8")
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 2
    assert "robot-gate init --dir" in capsys.readouterr().err
    assert main(["init", "--dir", str(ws)]) == 0
    assert (ws / "ROBOT.md").read_text(encoding="utf-8") == ROBOT_MD_SO_ARM101
    assert (ws / "gate.yaml").is_file()
    assert "Using the existing ROBOT.md" in capsys.readouterr().out
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 0
    assert main(["init", "--dir", str(ws)]) == 0, "running init again is harmless"


def test_compliance_pack_reads_rrn_from_robot_md_metadata(tmp_path: Path, capsys) -> None:
    import zipfile

    ws = tmp_path / "myarm"
    ws.mkdir()
    (ws / "ROBOT.md").write_text(
        ROBOT_MD_SO_ARM101.replace("rrn: ''", "rrn: 'RRN-000000000016'"), encoding="utf-8"
    )
    assert main(["init", "--dir", str(ws), "--sign"]) == 0
    assert main(["check", "--dir", str(ws), "--sim-only"]) == 0
    main(["compliance-pack", "--dir", str(ws)])
    capsys.readouterr()
    zips = list(ws.rglob("graft-compliance-pack.zip"))
    assert zips
    with zipfile.ZipFile(zips[0]) as z:
        passport = json.loads(z.read("GRAFT_CELL_PASSPORT.json"))
    assert "RRN-000000000016" in json.dumps(passport)
