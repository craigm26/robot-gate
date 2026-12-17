"""Agents engage a HOLD; people release it.

No Python MCP tool releases a HOLD or reads the clear token; ``robot_estop`` only latches. The
handover tool cannot empty the cell's ``.robot-gate`` folder (where the HOLD file lives). Every
place in the repository that reads the clear token file is a person-only command or the gate.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from robot_gate.gate import GateConfig
from robot_gate.handover_wizard import HandoverError, run_handover_wizard
from robot_gate.mcp_server import TOOL_ANNOTATIONS, TOOL_DEFINITIONS, RobotGateMCPServer

REPO = Path(__file__).resolve().parents[2]
SRC = REPO / "robot-gate" / "src" / "robot_gate"


def test_no_python_mcp_tool_releases_a_hold() -> None:
    names = {t["name"] for t in TOOL_DEFINITIONS}
    assert not [n for n in names if re.search(r"release|clear|unlatch|resume", n)], names
    # Engaging stays: robot_estop and swarm_segment_hold latch.
    assert {"robot_estop", "swarm_segment_hold"} <= set(TOOL_ANNOTATIONS)
    text = (SRC / "mcp_server.py").read_text(encoding="utf-8")
    for needle in ("/v1/release", "/v1/estop/clear", "release_hold(", "clear_estop(", "clear_token", "graft-clear"):
        assert needle not in text, needle


def test_robot_estop_latches_and_reports_no_release(tmp_path: Path) -> None:
    server = RobotGateMCPServer(tmp_path, GateConfig())
    server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "robot_estop", "arguments": {"reason": "test"}}})
    assert server.runtime.estop_latched is True
    # Calling it again (or any tool) never clears it.
    server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                           "params": {"name": "robot_get_status", "arguments": {}}})
    assert server.runtime.estop_latched is True


def test_handover_cannot_empty_the_cell_state_folder(tmp_path: Path) -> None:
    cell = tmp_path / "cell"
    state = cell / ".robot-gate"
    state.mkdir(parents=True)
    (state / "hold.json").write_text('{"reason": "test"}\n', encoding="utf-8")
    for out in (state, state / "bundle"):
        with pytest.raises(HandoverError, match=".robot-gate"):
            run_handover_wizard(workspace_dir=cell, out=out, force=True)
    assert (state / "hold.json").is_file()


def test_only_person_commands_and_the_gate_read_the_clear_token_file() -> None:
    """``clear_token_paths`` / ``find_clear_token`` / ``read_clear_token_file`` are used only by
    the gate (it writes the file) and by person-only commands; no JS file reads it."""
    readers: set[str] = set()
    for py in SRC.rglob("*.py"):
        text = py.read_text(encoding="utf-8")
        if re.search(r"\b(find_clear_token|read_clear_token_file|clear_token_paths)\(", text):
            readers.add(py.name)
    assert readers <= {"device_auth.py", "server.py", "phone_cli.py", "golive.py"}, readers
    for js in list((REPO / "scripts").glob("*.mjs")) + list((REPO / "ui").glob("*.html")):
        if js.name == "safety-gate.mjs":  # names the file only to block reading it
            continue
        text = js.read_text(encoding="utf-8")
        assert "graft-clear.token" not in text and "graft-clear-" not in text, js.name
        assert "GRAFT_CLEAR_TOKEN" not in text, js.name
