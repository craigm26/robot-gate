"""The Python MCP ``robot_estop`` also latches the gate that serves the cell.

When a robot-gate answers on the cell URL (``GRAFT_CELL_URL``), the tool sends ``POST /v1/hold``
there as well as latching its own runtime, and reports both results. When nothing answers it
says so. The tool's name, description, annotations and the tool count do not change.

A stand-in gate on 127.0.0.1:<random> records what it receives; nothing reaches a real gate.
robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hold_support import build_cell, dead_url  # noqa: E402
from robot_gate.mcp_server import TOOL_ANNOTATIONS, TOOL_DEFINITIONS, RobotGateMCPServer  # noqa: E402


class StandInGate:
    """Answers POST /v1/hold like a robot-gate does, and records every request."""

    def __init__(self, *, reply: dict[str, Any] | None = None, status: int = 200) -> None:
        self.requests: list[tuple[str, str, dict[str, Any]]] = []
        self.reply = reply if reply is not None else {"hold_latched": True, "estop_latched": True, "hold_complete": True}
        self.status = status
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw or b"{}")
                except ValueError:
                    body = {}
                outer.requests.append(("POST", self.path, body))
                data = json.dumps(outer.reply).encode()
                self.send_response(outer.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _server(tmp_path: Path, monkeypatch: Any) -> RobotGateMCPServer:
    cell = build_cell(tmp_path, monkeypatch)
    return RobotGateMCPServer(cell.root, cell.cfg)


def test_robot_estop_latches_the_serving_gate_and_reports_both(tmp_path: Path, monkeypatch: Any) -> None:
    gate = StandInGate()
    try:
        srv = _server(tmp_path, monkeypatch)
        monkeypatch.setenv("GRAFT_CELL_URL", gate.url)
        out = srv._call_tool("robot_estop", {"reason": "agent saw a fault"})
        assert gate.requests == [("POST", "/v1/hold", {"reason": "agent saw a fault"})]
        assert out["estop_latched"] is True and srv.runtime.estop_latched is True
        sg = out["serving_gate"]
        assert sg["url"] == gate.url
        assert sg["answered"] is True and sg["hold_latched"] is True and sg["error"] is None
    finally:
        gate.close()


def test_robot_estop_says_when_no_gate_answers(tmp_path: Path, monkeypatch: Any) -> None:
    srv = _server(tmp_path, monkeypatch)
    url = dead_url()
    monkeypatch.setenv("GRAFT_CELL_URL", url)
    out = srv._call_tool("robot_estop", {})
    assert srv.runtime.estop_latched is True and out["estop_latched"] is True
    sg = out["serving_gate"]
    assert sg["url"] == url and sg["answered"] is False and sg["hold_latched"] is False
    assert "no gate answered" in sg["say"]


def test_robot_estop_does_not_trust_an_answer_that_is_not_a_latched_hold(tmp_path: Path, monkeypatch: Any) -> None:
    gate = StandInGate(reply={"detail": "Not Found"}, status=404)
    try:
        srv = _server(tmp_path, monkeypatch)
        monkeypatch.setenv("GRAFT_CELL_URL", gate.url)
        out = srv._call_tool("robot_estop", {"reason": "x"})
        sg = out["serving_gate"]
        assert sg["answered"] is True and sg["hold_latched"] is False
        assert srv.runtime.estop_latched is True
    finally:
        gate.close()


def test_the_tool_surface_is_unchanged() -> None:
    tool = next(t for t in TOOL_DEFINITIONS if t["name"] == "robot_estop")
    assert tool["description"].startswith("Latch deterministic software gateway hold")
    assert tool["inputSchema"]["properties"] == {"reason": {"type": "string", "default": "mcp_agent_estop"}}
    assert TOOL_ANNOTATIONS["robot_estop"]["title"] == "Engage software hold"
