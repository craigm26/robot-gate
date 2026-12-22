"""Regression tests for Microduck preset parity and Plugin <-> CLI handoff (MD-1..MD-8)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_ROOT = Path(__file__).resolve().parents[1]
WORKBENCH_MCP = REPO_ROOT / "scripts" / "workbench-mcp.mjs"
RG_BIN = PKG_ROOT / ".venv" / "bin" / "robot-gate"


def _rg_cmd(*args: str) -> list[str]:
    if RG_BIN.is_file():
        return [str(RG_BIN), *args]
    return [sys.executable, "-m", "robot_gate.cli", *args]


def _mcp_calls(cmd: list[str], calls: list[tuple[str, dict]]) -> dict[int, dict]:
    proc = subprocess.Popen(
        cmd,
        cwd=REPO_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    msgs: list[dict] = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "pytest-microduck", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    for idx, (name, arguments) in enumerate(calls, start=2):
        msgs.append(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
    out, _ = proc.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=30)
    resps: dict[int, dict] = {}
    for line in out.splitlines():
        try:
            d = json.loads(line)
            if "id" in d:
                resps[int(d["id"])] = d
        except Exception:
            continue
    return resps


def test_cli_init_and_connect_microduck(tmp_path: Path) -> None:
    """MD-5: robot-gate init and connect accept microduck with biped tools."""
    init_dir = tmp_path / "init-md"
    p_init = subprocess.run(
        _rg_cmd("init", "--dir", str(init_dir), "--preset", "microduck", "--sign"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_init.returncode == 0, p_init.stderr
    md_text = (init_dir / "ROBOT.md").read_text(encoding="utf-8")
    assert "microduck" in md_text
    assert "biped.walk_waypoint_bounded" in md_text

    conn_dir = tmp_path / "connect-md"
    p_conn = subprocess.run(
        _rg_cmd("connect", "--client", "claude", "--robot", "microduck", "--env", "lab", "--out", str(conn_dir)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_conn.returncode == 0, p_conn.stderr
    conn_md = (conn_dir / "ROBOT.md").read_text(encoding="utf-8")
    assert "biped.walk_waypoint_bounded" in conn_md
    assert "end_effector:" not in conn_md


def test_oss_mcp_scaffold_microduck_no_fallback(tmp_path: Path) -> None:
    """MD-5: OSS stdio MCP robot_scaffold_cell applies microduck instead of falling back to so-arm101."""
    resps = _mcp_calls(
        _rg_cmd("mcp", "--dir", str(tmp_path)),
        [
            (
                "robot_scaffold_cell",
                {
                    "robot_name": "Pollen MicroDuck Test",
                    "robot_type": "microduck",
                    "declared_by": "Pollen Lab",
                },
            )
        ],
    )
    payload = json.loads(resps[2]["result"]["content"][0]["text"])
    assert payload["ok"] is True
    assert payload["preset_applied"] == "microduck"


def test_plugin_to_cli_handoff_microduck_md1_md2_md3_md6_md7(tmp_path: Path) -> None:
    """MD-1, MD-2, MD-3, MD-6, MD-7, MD-8: Plugin scaffold -> Python check/pack/registry -> Plugin reload."""
    cell_dir = tmp_path / "plugin-md"
    cell_dir.mkdir()

    resps = _mcp_calls(
        ["node", str(WORKBENCH_MCP)],
        [
            (
                "scaffold_robot_cell",
                {
                    "preset": "microduck",
                    "cellName": "MicroDuck Handoff",
                    "organization": "Pollen Lab",
                    "workspaceDir": str(cell_dir),
                    "writeNow": True,
                },
            ),
            ("get_cell_status", {"workspaceDir": str(cell_dir)}),
        ],
    )
    st = resps[3]["result"]["structuredContent"]
    assert st["mode"] == "sim"
    assert st["charter"]["signed"] is True
    assert st["joints"][0]["name"] == "left_hip_yaw"
    assert st["joints"][0]["voltageV"] == 5.0

    robot_md = (cell_dir / "ROBOT.md").read_text(encoding="utf-8")
    assert "biped.walk_waypoint_bounded" in robot_md
    assert "gripper.open" not in robot_md
    assert "\u2014" not in robot_md

    # Run Python check (writes bounded-embodiment 0.2 .robot-gate/envelope.json)
    subprocess.run(
        _rg_cmd("check", "--dir", str(cell_dir), "--sim-only"),
        capture_output=True,
        text=True,
        check=False,
    )
    env_dot = json.loads((cell_dir / ".robot-gate" / "envelope.json").read_text(encoding="utf-8"))
    assert env_dot["machine"]["class"] == "legged"

    # MD-6: registry check treats SLIP_RISK as ADVISORY_ONLY for gripper-less Microduck
    p_reg = subprocess.run(
        _rg_cmd("registry", "check", "--dir", str(cell_dir)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert "[ADVISORY_ONLY] GRAFT-ADV-2026-0008" in p_reg.stdout

    # MD-2: compliance-pack verifies Plugin camelCase trust_ladder.json hash chain cleanly
    pack_zip = tmp_path / "md-pack.zip"
    p_pack = subprocess.run(
        _rg_cmd("compliance-pack", "--dir", str(cell_dir), "--out", str(pack_zip)),
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_pack.returncode == 0, p_pack.stderr
    assert "trust_ladder.json hash chain invalid" not in p_pack.stdout

    # MD-1: Plugin loadCellState stays signed=True after Python rewrote .robot-gate/envelope.json
    resps_after = _mcp_calls(
        ["node", str(WORKBENCH_MCP)],
        [
            ("get_cell_status", {"workspaceDir": str(cell_dir)}),
            (
                "propose_motion",
                {
                    "workspaceDir": str(cell_dir),
                    "target_m": [0.20, 0.0, 0.244],
                    "velocity_mps": 0.20,
                    "force_n": 5.0,
                },
            ),
        ],
    )
    assert resps_after[2]["result"]["structuredContent"]["charter"]["signed"] is True
    # No gate runs for this signed cell. The bounds check still runs and passes, but only the
    # cell's own gate gives an ALLOW.
    after = resps_after[3]["result"]["structuredContent"]
    assert after["verdict"] == "NO_ANSWER"
    assert after["denyCodes"] == ["GATE_NO_ANSWER"]

    # Split-brain bounds tamper MUST still fail closed
    tampered = json.loads((cell_dir / "envelope.json").read_text(encoding="utf-8"))
    tampered["workspace"]["max_m"][0] = 9.99
    (cell_dir / "envelope.json").write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    resps_tamper = _mcp_calls(
        ["node", str(WORKBENCH_MCP)],
        [("get_cell_status", {"workspaceDir": str(cell_dir)})],
    )
    assert resps_tamper[2]["result"]["structuredContent"]["charter"]["signed"] is False
