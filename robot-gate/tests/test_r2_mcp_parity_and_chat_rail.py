"""Regression tests for Round-2 user/LLM MCP parity bugs and persistent left-side Workbench chat rail."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from robot_gate.cli import main as cli_main
from robot_gate.cra_sbom import run_cra_hardening_check
from robot_gate.eu_compliance import load_hardware_safety_boundary
from robot_gate.gate import GateConfig
from robot_gate.mcp_server import RobotGateMCPServer, build_connect_agent_bundle

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_r2_1_plugin_scaffolder_passes_cra_hardening_and_boundary_check(tmp_path: Path) -> None:
    cell_dir = tmp_path / "plugin-cell"
    p = subprocess.Popen(
        ["node", str(REPO_ROOT / "scripts" / "workbench-mcp.mjs")],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1.0"}},
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scaffold_robot_cell",
                "arguments": {
                    "workspaceDir": str(cell_dir),
                    "preset": "ur5e",
                    "cellName": "Parity Test UR5e",
                    "organization": "Acme Integrators GmbH",
                    "writeNow": True,
                    "toolSummary": "Scaffold test cell",
                },
            },
        },
    ]
    out, _ = p.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=20)
    assert p.returncode == 0
    assert (cell_dir / "ROBOT.md").is_file()
    assert (cell_dir / "foreseen_changes.yaml").is_file()
    assert (cell_dir / "hardware_safety_boundary.json").is_file()

    # CHARTER wording & schema checks
    fc_text = (cell_dir / "foreseen_changes.yaml").read_text(encoding="utf-8")
    assert "version: 0.1-draft" in fc_text
    assert "# FORESEEN-SIG " in fc_text
    assert "non_substantial" not in fc_text.lower()
    assert "substantial_modification" not in fc_text.lower()

    hsb_text = (cell_dir / "hardware_safety_boundary.json").read_text(encoding="utf-8")
    assert "\u2014" not in hsb_text

    # Must PASS Python boundary check AND CRA hardening check!
    doc, _, errs = load_hardware_safety_boundary(cell_dir)
    assert doc is not None and errs == [], f"HSB errors: {errs}"
    rep = run_cra_hardening_check(cell_dir)
    by_id = {c.id: c for c in rep.checks}
    assert by_id["signed_manifest"].status == "PASS"
    assert by_id["signed_foreseen_changes"].status == "PASS"
    assert by_id["no_leaked_private_keys"].status == "PASS"
    assert rep.passed is True


def test_r2_2_workbench_mcp_has_bridge_workspace_guard() -> None:
    src = (REPO_ROOT / "scripts" / "workbench-mcp.mjs").read_text(encoding="utf-8")
    assert "function isBridgeBoundToWorkspace(" in src
    assert "const bridgeMatched = isBridgeBoundToWorkspace(workspaceDir, state);" in src
    assert "if (!dryRunRequested && real && bridgeMatched && state.armed === true)" in src
    assert src.count("if (liveHardware && isBridgeBoundToWorkspace(workspaceDir, stateBefore))") == 2


def test_r2_3_oss_mcp_annex_m_check_accepts_transient_boolean_fail_closed(tmp_path: Path) -> None:
    srv = RobotGateMCPServer(tmp_path, GateConfig())
    # Using plugin-style transient=True MUST deny prohibited skull_forehead impact!
    res = srv._call_tool("annex_m_check", {"body_region": "skull_forehead", "force_n": 100, "transient": True})
    assert res["ok"] is True
    assert res["allowed"] is False
    assert res["contact_mode"] == "transient"

    # Conflicting contact_mode + transient MUST fail closed
    conflict = srv._call_tool(
        "annex_m_check",
        {"body_region": "chest", "force_n": 50, "contact_mode": "quasi_static", "transient": True},
    )
    assert conflict["ok"] is False
    assert conflict["allowed"] is False
    assert "conflicting" in conflict["error"]


def test_r2_4_connect_supports_cursor_in_cli_and_mcp(tmp_path: Path) -> None:
    out_dir = tmp_path / "cursor-kit"
    rc = cli_main(["connect", "--client", "cursor", "--robot", "ur5e", "--env", "industrial", "--out", str(out_dir)])
    assert rc == 0
    assert (out_dir / "cursor-mcp.json").is_file()
    cfg = json.loads((out_dir / "cursor-mcp.json").read_text(encoding="utf-8"))
    assert "graft-robotics" in cfg["mcpServers"]
    r_sh = subprocess.run(["bash", "-n", str(out_dir / "connect-graft.sh")], capture_output=True, text=True)
    assert r_sh.returncode == 0

    bundle = build_connect_agent_bundle(client="cursor", robot="ur5e")
    assert bundle["client"] == "cursor"
    assert bundle["config_filename"] == ".cursor/mcp.json"


def test_r2_5_oss_mcp_scaffold_and_plan_aliases(tmp_path: Path) -> None:
    srv = RobotGateMCPServer(tmp_path, GateConfig())
    # Accept plugin-style cellName + preset aliases without falling back to so-arm101
    sc = srv._call_tool(
        "robot_scaffold_cell",
        {"cellName": "ur5e_alias_cell", "preset": "ur5e", "organization": "Alias Lab"},
    )
    assert sc["ok"] is True
    assert sc["robot_name"] == "ur5e_alias_cell"
    assert sc["robot_type"] == "ur5e"

    # Accept plugin-style target_m + label in robot_dry_run_plan without raw KeyError
    dry = srv._call_tool(
        "robot_dry_run_plan",
        {"goal": "alias perch", "steps": [{"label": "perch", "target_m": [0.2, 0.0, 0.3], "velocity_mps": 0.2}]},
    )
    assert "approved" in dry

    # Missing coordinates returns clean error dict (no exception)
    bad = srv._call_tool("robot_dry_run_plan", {"goal": "bad", "steps": [{"label": "no-coords"}]})
    assert bad["ok"] is False and "missing target_xyz_m" in bad["error"]


def test_r2_6_safety_gate_protects_antigravity_edits_and_signed_files() -> None:
    gate_js = str(REPO_ROOT / "scripts" / "safety-gate.mjs")
    for target_file in ("ROBOT.md", "envelope.json", "foreseen_changes.yaml", "hardware_safety_boundary.json"):
        payload = {
            "tool_name": "edit_file",
            "tool_input": {"Path": f"/tmp/cell/{target_file}", "Target": "a", "Replacement": "b"},
        }
        r = subprocess.run(["node", gate_js], input=json.dumps(payload), capture_output=True, text=True, timeout=10)
        assert r.returncode == 0
        out = json.loads(r.stdout.strip())
        decision = out.get("decision") or (out.get("hookSpecificOutput") or {}).get("permissionDecision")
        assert decision in ("ask", "force_ask", "deny"), f"Expected edit confirmation for {target_file}, got {out}"


def test_workbench_uses_full_width_and_native_host_conversation() -> None:
    wb = (REPO_ROOT / "ui" / "workbench.html").read_text(encoding="utf-8")
    assert 'class="workspace-shell"' in wb
    assert '<main class="main">' in wb
    # Duplicate left chat box removed so the Workbench pairs cleanly alongside the host's native LLM conversation pane
    assert '<aside class="chat-dock" id="chatDock"' not in wb
    # Active tab is still included in context sent to the host conversation via bridge.sendMessage
    assert '"Context: tab " + (state.activeTab || "cell")' in wb
    assert "bridge.sendMessage(prompt)" in wb
