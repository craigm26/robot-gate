"""Every MCP tool carries a title and behaviour hints; initialize negotiates the protocol version."""

from __future__ import annotations

from pathlib import Path

import pytest

from robot_gate.gate import GateConfig
from robot_gate.mcp_server import (
    MCP_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    TOOL_ANNOTATIONS,
    RobotGateMCPServer,
)

HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")


def _server(tmp_path: Path) -> RobotGateMCPServer:
    return RobotGateMCPServer(tmp_path, GateConfig())


def test_every_listed_tool_has_title_and_all_hints(tmp_path: Path) -> None:
    tools = _server(tmp_path).handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    assert tools and {t["name"] for t in tools} == set(TOOL_ANNOTATIONS)
    for tool in tools:
        ann = tool["annotations"]
        assert tool["title"] == ann["title"] and ann["title"]
        for hint in HINTS:
            assert isinstance(ann[hint], bool), (tool["name"], hint)
        assert not (ann["readOnlyHint"] and ann["destructiveHint"]), tool["name"]


def test_motion_is_destructive_and_checks_are_read_only() -> None:
    assert TOOL_ANNOTATIONS["robot_execute_plan"]["destructiveHint"] is True
    assert TOOL_ANNOTATIONS["robot_execute_plan"]["openWorldHint"] is True
    assert TOOL_ANNOTATIONS["robot_scaffold_cell"]["destructiveHint"] is True
    assert TOOL_ANNOTATIONS["robot_dry_run_plan"]["readOnlyHint"] is False
    assert TOOL_ANNOTATIONS["robot_get_status"]["openWorldHint"] is True
    assert TOOL_ANNOTATIONS["robot_estop"]["openWorldHint"] is True
    for name in ("robot_get_status", "robot_verify_audit", "graft_passport_verify", "change_status"):
        assert TOOL_ANNOTATIONS[name]["readOnlyHint"] is True, name


@pytest.mark.parametrize(
    ("requested", "expected"),
    [("2025-06-18", "2025-06-18"), ("2024-11-05", "2024-11-05"), ("1999-01-01", MCP_PROTOCOL_VERSION), (None, MCP_PROTOCOL_VERSION)],
)
def test_initialize_negotiates_protocol_version(tmp_path: Path, requested: str | None, expected: str) -> None:
    params = {"capabilities": {}} if requested is None else {"protocolVersion": requested, "capabilities": {}}
    resp = _server(tmp_path).handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params})
    assert resp["result"]["protocolVersion"] == expected
    assert MCP_PROTOCOL_VERSION == SUPPORTED_PROTOCOL_VERSIONS[0]
