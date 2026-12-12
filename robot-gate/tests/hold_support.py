"""Shared helpers for the HOLD path tests: an in-process gate with create_app options, a stand-in
graft-watchdog, a real uvicorn server on a random loopback port (so a test can send a stop whose
body comes late or never), and small readers.

Everything binds 127.0.0.1 on a port the system picks; nothing reaches a real gate, a real
watchdog or a serial device. robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850
E-stop.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from fastapi.testclient import TestClient

from hitl_support import Cockpit, Phone
from robot_gate.server import GRIPPER_SERVO_ID, FeetechSTS3215Bus, create_app
from test_hitl_authorize import _healthy_servos, _make_workspace

LOOPBACK = ("127.0.0.1", 50001)
RELEASE = {"tier": "commission", "operator": "test operator", "physical_estop_verified": True}
WAIT_S = 20.0  # an upper bound for a broken build only; a passing run never waits this long


def build_cell(tmp_path: Path, monkeypatch: Any, **app_kwargs: Any) -> SimpleNamespace:
    """Like test_hitl_authorize.make_cell, but passes ``app_kwargs`` to create_app."""
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.setenv("GRAFT_OLLAMA_URL", "http://127.0.0.1:9")
    for var in ("GRAFT_VAULT_API_KEY", "GRAFT_WATCHDOG_URL", "GRAFT_API_TOKEN", "GRAFT_SIGNING_KEY_PATH", "GRAFT_CELL_URL"):
        monkeypatch.delenv(var, raising=False)
    writes: list[dict[str, Any]] = []

    def mock_arm_writer(self: Any, **kw: Any) -> dict[str, Any]:
        writes.append({"kind": "arm", **{k: v for k, v in kw.items() if k != "joints_deg"}})
        return {
            "speed_steps_s": kw.get("speed_steps_s", 0),
            "torque_limit_raw": kw.get("torque_limit_raw", 0),
            "commanded_joints": dict(kw.get("joints_deg") or {}),
            "readback_servos": _healthy_servos()["servos"],
        }

    def mock_gripper_writer(self: Any, **kw: Any) -> dict[str, Any]:
        writes.append({"kind": "gripper", **kw})
        return {"servo_id": GRIPPER_SERVO_ID, "port": "mock://bus", "commanded_steps": 0, "readback": {}}

    monkeypatch.setattr(FeetechSTS3215Bus, "write_arm_goal_positions", mock_arm_writer)
    monkeypatch.setattr(FeetechSTS3215Bus, "write_gripper_goal_position", mock_gripper_writer)
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", lambda self, **kw: _healthy_servos())
    phone = Phone("approver-phone-1")
    backup = Phone("approver-laptop-backup")
    cfg = _make_workspace(tmp_path, [phone, backup])
    app = create_app(tmp_path, cfg, **app_kwargs)
    client = TestClient(app)
    return SimpleNamespace(
        root=tmp_path,
        cfg=cfg,
        app=app,
        runtime=app.state.runtime,
        client=client,
        console=TestClient(app, client=LOOPBACK),
        clear_headers={"X-Graft-Clear-Token": app.state.clear_token},
        phone=phone,
        backup=backup,
        cockpit=Cockpit(client, phone),
        writes=writes,
    )


def release(cell: SimpleNamespace) -> Any:
    return cell.console.post("/v1/release", json=RELEASE, headers=cell.clear_headers)


class FakeWatchdog:
    """A graft-watchdog stand-in on 127.0.0.1:<random>. Records /stop, counts /heartbeat and
    /clear. ``clear_delay`` makes /clear take effect late; ``health_delay`` slows /health."""

    def __init__(self) -> None:
        self.stops: list[dict[str, Any]] = []
        self.heartbeats = 0
        self.clears = 0
        self.state = "ARMED"
        self.clear_delay = 0.0
        self.health_delay = 0.0
        self.health_entered = threading.Event()
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def _reply(self, obj: dict[str, Any]) -> None:
                body = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if outer.health_delay:
                    outer.health_entered.set()
                    time.sleep(outer.health_delay)
                self._reply({"state": outer.state, "heartbeat_age_ms": 5, "timeout_ms": 3000})

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                if self.path.endswith("/stop"):
                    try:
                        outer.stops.append({"t": time.monotonic(), **json.loads(raw or b"{}")})
                    except ValueError:
                        outer.stops.append({"t": time.monotonic()})
                    outer.state = "TRIPPED"
                elif self.path.endswith("/heartbeat"):
                    outer.heartbeats += 1
                elif self.path.endswith("/clear"):
                    outer.clears += 1
                    if outer.clear_delay:
                        time.sleep(outer.clear_delay)
                    outer.state = "ARMED"
                self._reply({"ok": True})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._t.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def dead_url() -> str:
    """A loopback URL where nothing listens."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


class LiveServer:
    """The gate app under a real uvicorn server on 127.0.0.1:<random> (proxy_headers off, as serve)."""

    def __init__(self, app: Any) -> None:
        import uvicorn

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        assert self.port not in (8785, 8795)
        cfg = uvicorn.Config(app, host="127.0.0.1", port=self.port, proxy_headers=False, log_level="warning", lifespan="off")
        self.server = uvicorn.Server(cfg)
        self._t = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True)
        self._t.start()
        deadline = time.monotonic() + WAIT_S
        while not self.server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("uvicorn did not start")
            time.sleep(0.01)

    def raw(self) -> socket.socket:
        return socket.create_connection(("127.0.0.1", self.port), timeout=WAIT_S)

    def send_stop(self, path: str, body: bytes, *, send_body: bool = True, body_delay_s: float = 0.0) -> socket.socket:
        s = self.raw()
        s.sendall(
            f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n".encode()
        )
        if body_delay_s:
            time.sleep(body_delay_s)
        if send_body:
            s.sendall(body)
        return s

    def stop(self, path: str, body: bytes = b"{}") -> tuple[int, Any]:
        s = self.send_stop(path, body)
        try:
            return read_reply(s)
        finally:
            s.close()

    def close(self) -> None:
        self.server.should_exit = True
        self._t.join(timeout=WAIT_S)


def read_reply(s: socket.socket, timeout: float = WAIT_S) -> tuple[int, Any]:
    s.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1]) if head else 0
    length = 0
    for ln in head.split(b"\r\n")[1:]:
        k, _, v = ln.partition(b":")
        if k.strip().lower() == b"content-length":
            length = int(v.strip())
    while len(rest) < length:
        chunk = s.recv(65536)
        if not chunk:
            break
        rest += chunk
    try:
        return status, json.loads(rest[:length] or b"{}")
    except ValueError:
        return status, rest[:length].decode(errors="replace")


def audit_rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    p = cell.root / cell.cfg.audit_path
    out: list[dict[str, Any]] = []
    if p.exists():
        for ln in p.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(ln))
            except ValueError:
                out.append({"event": "<unparseable>", "raw": ln[:80]})
    return out


def wait_for(pred: Any, timeout: float = WAIT_S, step: float = 0.005) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step)
    return bool(pred())
