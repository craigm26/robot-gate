"""The Python MCP ``robot_estop`` also latches the gate that serves the cell.

The tool latches its own runtime first, then sends ``POST /v1/hold`` to the gate that holds the
cell's serve lock (the host and port that gate recorded; a wildcard host is reached on loopback;
a TLS gate over https pinned to the cell's own certificate). When ``GRAFT_CELL_URL`` is set and
names another address, the HOLD goes there as well. With no serve lock held it goes to
``GRAFT_CELL_URL`` (or 127.0.0.1:8785) as before. A gate counts as latched for this cell only
when its ``/v1/ready`` names this cell. When nothing answers it says so. The tool's name,
description, annotations and the tool count do not change.

A stand-in gate on 127.0.0.1:<random> records what it receives; nothing reaches a real gate.
robot-gate is a software check (0 PL/SIL); a HOLD is not an ISO 13850 E-stop.
"""

from __future__ import annotations

import json
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

import port_guard  # noqa: E402
from hold_support import build_cell, dead_url  # noqa: E402
from robot_gate.gate import acquire_serve_lock  # noqa: E402
from robot_gate.mcp_server import TOOL_ANNOTATIONS, TOOL_DEFINITIONS, RobotGateMCPServer  # noqa: E402


class StandInGate:
    """Answers POST /v1/hold like a robot-gate does, and GET /v1/ready with the cell it names
    (``robot``), and records every request. ``tls`` serves https with that certificate pair."""

    def __init__(
        self,
        *,
        reply: dict[str, Any] | None = None,
        status: int = 200,
        robot: dict[str, Any] | None = None,
        tls: tuple[Path, Path] | None = None,
        busy_s: float = 0.0,
    ) -> None:
        self.requests: list[tuple[str, str, dict[str, Any]]] = []
        self.reply = reply if reply is not None else {"hold_latched": True, "estop_latched": True, "hold_complete": True}
        self.status = status
        self.robot = robot
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                outer.requests.append(("GET", self.path, {}))
                if self.path != "/v1/ready" or outer.robot is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                data = json.dumps({"schema": "robot-gate.ready/0.1", "robot": outer.robot}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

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
        self.port = int(self.httpd.server_address[1])
        scheme = "http"
        if tls is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(tls[0]), str(tls[1]))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self.port}"

        def serve() -> None:
            # ``busy_s``: the gate's loop is busy at first. Connections wait in the listen queue,
            # and nothing is read or answered (no TLS handshake either) until it is free.
            if busy_s:
                time.sleep(busy_s)
            self.httpd.serve_forever()

        threading.Thread(target=serve, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _server(tmp_path: Path, monkeypatch: Any) -> RobotGateMCPServer:
    cell = build_cell(tmp_path, monkeypatch)
    return RobotGateMCPServer(cell.root, cell.cfg)


def _this_cell(srv: RobotGateMCPServer) -> dict[str, Any]:
    return {"ruri": srv.runtime.hitl.ruri(), "cell_id": srv.runtime.hitl.cell_id()}


@pytest.fixture()
def refused_ports(monkeypatch: Any) -> list[int]:
    """Every connection the tests' port guard refused (8785 and 8795), recorded and still refused."""
    seen: list[int] = []
    real = port_guard._check

    def check(address: Any, what: str) -> None:
        if isinstance(address, tuple) and len(address) >= 2 and address[1] in port_guard.REAL_PORTS:
            seen.append(int(address[1]))
        real(address, what)

    monkeypatch.setattr(port_guard, "_check", check)
    return seen


def _serve_lock(root: Path, host: str, port: int, tls: bool | None = None) -> Any:
    """Hold the cell's serve lock as `robot-gate serve` does, recording ``host`` and ``port``
    (and, when given, whether the gate serves TLS, as serve records it)."""
    lock = acquire_serve_lock(root)
    if tls is None:
        lock.write_info(host=host, port=port)
    else:
        lock.write_info(host=host, port=port, tls=tls)
    return lock


def test_the_stop_goes_to_the_port_in_the_serve_lock_never_to_8785(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    srv = _server(tmp_path, monkeypatch)
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    gate = StandInGate(robot=_this_cell(srv))
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "agent saw a fault"})
    finally:
        lock.release()
        gate.close()
    assert refused_ports == [], "the stop was sent toward port 8785"
    assert ("POST", "/v1/hold", {"reason": "agent saw a fault"}) in gate.requests
    sg = out["serving_gate"]
    assert sg["url"] == gate.url and sg["answered"] is True and sg["hold_latched"] is True
    assert "8785" not in json.dumps(sg)
    # The MCP runtime's own latch and the HOLD file stay as they were.
    assert srv.runtime.estop_latched is True and out["estop_latched"] is True
    assert (srv.root / ".robot-gate" / "hold.json").is_file()


def test_a_wildcard_host_in_the_serve_lock_is_reached_on_loopback(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    srv = _server(tmp_path, monkeypatch)
    gate = StandInGate(robot=_this_cell(srv))
    lock = _serve_lock(srv.root, "0.0.0.0", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "x"})
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    assert ("POST", "/v1/hold", {"reason": "x"}) in gate.requests
    assert out["serving_gate"]["url"] == f"http://127.0.0.1:{gate.port}"
    assert out["serving_gate"]["hold_latched"] is True


def test_a_cell_url_that_differs_gets_the_hold_too_and_the_reply_says_which_answered(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    srv = _server(tmp_path, monkeypatch)
    serving = StandInGate(robot=_this_cell(srv))
    other = StandInGate(robot={"ruri": "rcan://local.rcan/graft/robot-gate/0000", "cell_id": "another_cell"})
    lock = _serve_lock(srv.root, "127.0.0.1", serving.port)
    monkeypatch.setenv("GRAFT_CELL_URL", other.url)
    try:
        out = srv._call_tool("robot_estop", {"reason": "x"})
    finally:
        lock.release()
        serving.close()
        other.close()
    assert refused_ports == []
    assert ("POST", "/v1/hold", {"reason": "x"}) in serving.requests
    assert ("POST", "/v1/hold", {"reason": "x"}) in other.requests
    sg = out["serving_gate"]
    assert sg["url"] == serving.url and sg["hold_latched"] is True
    by_url = {g["url"]: g for g in sg["gates"]}
    assert by_url[serving.url]["hold_latched"] is True and by_url[serving.url]["this_cell"] is True
    # The gate at GRAFT_CELL_URL latched, but it serves another cell: never reported as this cell's.
    assert by_url[other.url]["answered"] is True and by_url[other.url]["this_cell"] is False
    assert by_url[other.url]["hold_latched"] is False
    assert serving.url in sg["say"] and other.url in sg["say"]


def test_a_gate_that_cannot_be_matched_to_this_cell_is_not_reported_latched(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    srv = _server(tmp_path, monkeypatch)
    gate = StandInGate(robot=None)  # answers the HOLD, but not /v1/ready
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "x"})
    finally:
        lock.release()
        gate.close()
    sg = out["serving_gate"]
    assert sg["answered"] is True and sg["hold_latched"] is False
    assert "could not be matched to this cell" in sg["say"]
    assert srv.runtime.estop_latched is True


def test_a_tls_gate_is_reached_over_https_pinned_to_the_cells_certificate(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    cert, key, _sha, _created = ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    gate = StandInGate(robot=_this_cell(srv), tls=(cert, key))
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "tls"})
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    assert ("POST", "/v1/hold", {"reason": "tls"}) in gate.requests
    sg = out["serving_gate"]
    assert sg["url"] == f"https://127.0.0.1:{gate.port}" and sg["hold_latched"] is True


def test_a_tls_gate_with_another_certificate_still_gets_the_hold_and_is_not_counted(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    """The gate that holds the serve lock presents another certificate than the file in the cell
    (the file was replaced while the gate runs, say). A HOLD carries no secret and a stop is
    never withheld: the gate gets it. It is not reported as this cell's gate, whatever it says."""
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    ensure_self_signed_cert(srv.root / TLS_DIR_REL)  # the cell's own certificate
    cert, key, _sha, _created = ensure_self_signed_cert(tmp_path / "elsewhere-tls")
    gate = StandInGate(robot=_this_cell(srv), tls=(cert, key))
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "tls"})
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    assert gate.requests == [("POST", "/v1/hold", {"reason": "tls"})]  # the HOLD, and no question after it
    sg = out["serving_gate"]
    assert sg["answered"] is True and sg["hold_latched"] is False
    assert "reports the HOLD latched" in sg["say"] and "not this cell's" in sg["say"]
    assert "Only this MCP server's own runtime is held for certain" in sg["say"]
    assert srv.runtime.estop_latched is True


def test_a_tls_gate_with_another_certificate_that_does_not_latch_says_so(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    cert, key, _sha, _created = ensure_self_signed_cert(tmp_path / "elsewhere-tls")
    gate = StandInGate(reply={"detail": "no"}, status=404, robot=_this_cell(srv), tls=(cert, key))
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "tls"})
    finally:
        lock.release()
        gate.close()
    assert [r[:2] for r in gate.requests] == [("POST", "/v1/hold")]
    sg = out["serving_gate"]
    assert sg["hold_latched"] is False and "did not report a latched HOLD" in sg["say"]
    assert srv.runtime.estop_latched is True


@pytest.mark.parametrize("how", ["serve_lock", "cell_url_https"])
def test_a_tls_gate_still_gets_the_hold_when_the_cell_has_no_readable_certificate(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int], how: str
) -> None:
    """The cell's certificate file cannot be read (here it is a link, which the cell's files never
    follow), so there is no pin. A TLS gate at the serve lock's port, or at an https
    ``GRAFT_CELL_URL``, still gets the HOLD (a stop is never withheld), gets nothing else, and is
    not counted as this cell's gate. The reply says its certificate could not be checked."""
    import os
    import time

    from robot_gate.device_auth import TLS_CERT_NAME, TLS_DIR_REL, ensure_self_signed_cert
    from robot_gate.mcp_server import _CERT_NOT_THIS_CELLS

    srv = _server(tmp_path, monkeypatch)
    cert, key, _sha, _created = ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    elsewhere = tmp_path / "cert-elsewhere.crt"
    elsewhere.write_bytes(cert.read_bytes())
    os.unlink(srv.root / TLS_DIR_REL / TLS_CERT_NAME)
    os.symlink(elsewhere, srv.root / TLS_DIR_REL / TLS_CERT_NAME)
    gate = StandInGate(robot=_this_cell(srv), tls=(elsewhere, key))
    lock = None
    if how == "serve_lock":
        lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
        monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    else:
        monkeypatch.setenv("GRAFT_CELL_URL", f"https://127.0.0.1:{gate.port}")
    try:
        t0 = time.monotonic()
        out = srv._call_tool("robot_estop", {"reason": "tls_nopin"})
        took = time.monotonic() - t0
    finally:
        if lock is not None:
            lock.release()
        gate.close()
    assert refused_ports == []
    assert gate.requests == [("POST", "/v1/hold", {"reason": "tls_nopin"})]  # the HOLD, and no question after it
    assert took < 3.5
    sg = out["serving_gate"]
    assert len(sg["gates"]) == 1
    g = sg["gates"][0]
    assert g["url"] == f"https://127.0.0.1:{gate.port}"
    assert g["answered"] is True and g["gate_reports_latched"] is True
    assert g["hold_latched"] is False and g["error"] == _CERT_NOT_THIS_CELLS
    assert sg["hold_latched"] is False
    assert "could not be checked against this cell's" in sg["say"]
    assert "presented a certificate that is not this cell's" not in sg["say"]
    assert "Only this MCP server's own runtime is held for certain" in sg["say"]
    assert srv.runtime.estop_latched is True


def test_a_plain_gate_is_latched_for_this_cell_when_the_cell_keeps_an_old_certificate(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    """The cell holds a certificate from an earlier ``serve --tls`` but the gate now serves plain
    http: https is tried first and fails at once, then http latches this cell's gate."""
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    gate = StandInGate(robot=_this_cell(srv))
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    try:
        out = srv._call_tool("robot_estop", {"reason": "plain"})
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    assert [r[:2] for r in gate.requests] == [("POST", "/v1/hold"), ("GET", "/v1/ready")]
    sg = out["serving_gate"]
    assert sg["url"] == gate.url and sg["hold_latched"] is True and sg["error"] is None


def test_a_pinned_tls_gate_that_is_busy_for_two_seconds_still_gets_the_hold(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    """The gate serves TLS with the cell's certificate and its loop is busy for 2 s when the stop
    arrives. The https attempt keeps all the time there is: the HOLD is delivered when the loop
    comes back, and it is reported latched for this cell (XM F1: a half-time split lost it)."""
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    cert, key, _sha, _created = ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    gate = StandInGate(robot=_this_cell(srv), tls=(cert, key), busy_s=2.0)
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    t0 = time.monotonic()
    try:
        out = srv._call_tool("robot_estop", {"reason": "busy_tls"})
        took = time.monotonic() - t0
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    assert ("POST", "/v1/hold", {"reason": "busy_tls"}) in gate.requests
    sg = out["serving_gate"]
    assert sg["hold_latched"] is True and "it serves this cell" in sg["say"], sg
    assert took < 3.5


def test_a_plain_gate_that_answers_late_is_reported_latched_not_unanswered(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    """A plain gate, no certificate in the cell, busy for 2 s: it latches, and the tool says so
    (XM F2: the first attempt was cut at half time and the reply said "no gate answered")."""
    srv = _server(tmp_path, monkeypatch)
    gate = StandInGate(robot=_this_cell(srv), busy_s=2.0)
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "busy_plain"})
    finally:
        lock.release()
        gate.close()
    assert ("POST", "/v1/hold", {"reason": "busy_plain"}) in gate.requests
    sg = out["serving_gate"]
    assert sg["hold_latched"] is True and "no gate answered" not in sg["say"], sg


@pytest.mark.parametrize("case", ["http_url_tls_gate", "https_url_plain_gate"])
def test_a_cell_url_with_the_other_scheme_still_delivers_the_hold(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int], case: str
) -> None:
    """GRAFT_CELL_URL names the gate with the scheme it does not speak, and no gate holds the
    serve lock. The HOLD is delivered all the same (XM F3). A TLS gate that cannot be matched to
    this cell is not counted; a plain gate whose /v1/ready names this cell is."""
    from robot_gate.device_auth import ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    if case == "http_url_tls_gate":
        cert, key, _sha, _created = ensure_self_signed_cert(tmp_path / "gate-tls")
        gate = StandInGate(robot=_this_cell(srv), tls=(cert, key))
        monkeypatch.setenv("GRAFT_CELL_URL", f"http://127.0.0.1:{gate.port}")
    else:
        gate = StandInGate(robot=_this_cell(srv))
        monkeypatch.setenv("GRAFT_CELL_URL", f"https://127.0.0.1:{gate.port}")
    try:
        out = srv._call_tool("robot_estop", {"reason": "other_scheme"})
    finally:
        gate.close()
    assert refused_ports == []
    posts = [r for r in gate.requests if r[:2] == ("POST", "/v1/hold")]
    assert posts == [("POST", "/v1/hold", {"reason": "other_scheme"})], gate.requests
    sg = out["serving_gate"]
    if case == "http_url_tls_gate":
        assert sg["hold_latched"] is False and "not counted as this cell's gate" in sg["say"], sg
        assert [r[:2] for r in gate.requests] == [("POST", "/v1/hold")]  # nothing is asked of it
    else:
        assert sg["hold_latched"] is True and "it serves this cell" in sg["say"], sg
    assert srv.runtime.estop_latched is True


def test_a_reply_that_names_the_cell_over_another_certificate_is_not_trusted(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """The gate presents the cell's certificate for the HOLD and another one for the read that
    names the cell (XM F4). That read is not trusted: the gate is not counted as this cell's."""
    import socket

    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    cert, key, _sha, _created = ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    cert2, key2, _sha2, _created2 = ensure_self_signed_cert(tmp_path / "other-tls")
    ctxs = []
    for c, k in ((cert, key), (cert2, key2)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(c), str(k))
        ctxs.append(ctx)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    port = int(listener.getsockname()[1])
    seen: list[str] = []
    robot = _this_cell(srv)

    def serve() -> None:
        for i in range(2):
            try:
                raw, _addr = listener.accept()
                with ctxs[i].wrap_socket(raw, server_side=True) as s:
                    head = b""
                    while b"\r\n\r\n" not in head:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        head += chunk
                    line = head.split(b"\r\n", 1)[0].decode("latin-1")
                    seen.append(line)
                    doc = {"hold_latched": True, "hold_complete": True} if line.startswith("POST") else {
                        "schema": "robot-gate.ready/0.1", "robot": robot}
                    data = json.dumps(doc).encode()
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                              + str(len(data)).encode() + b"\r\nConnection: close\r\n\r\n" + data)
            except OSError:
                return

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    lock = _serve_lock(srv.root, "127.0.0.1", port)
    try:
        out = srv._call_tool("robot_estop", {"reason": "two_certs"})
    finally:
        lock.release()
        listener.close()
    th.join(2)
    assert [ln.split(" ")[0] for ln in seen][:1] == ["POST"], seen
    sg = out["serving_gate"]
    assert sg["hold_latched"] is False, sg
    assert "could not be matched to this cell" in sg["say"], sg


def test_a_plain_gate_with_a_leftover_certificate_is_sent_plain_http_first(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int]
) -> None:
    """The upgrade state: the cell holds a certificate from an earlier serve --tls, and the gate
    now runs plain behind the phone link. The serve lock says which scheme the gate speaks, so the
    plain POST goes out first and waits in the gate's queue. A gate busy past the tool's 3 s still
    latches when its loop comes back, after the tool has given up (YM-1)."""
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    ensure_self_signed_cert(srv.root / TLS_DIR_REL)  # left over: the gate below does not use it
    gate = StandInGate(robot=_this_cell(srv), busy_s=3.6)
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port, tls=False)
    try:
        out = srv._call_tool("robot_estop", {"reason": "busy_past_cap"})
        sg = out["serving_gate"]
        assert sg["hold_latched"] is False and "may or may not have latched" in sg["say"], sg
        assert sg["url"] == f"http://127.0.0.1:{gate.port}", sg
        end = time.monotonic() + 3.0
        while time.monotonic() < end and not gate.requests:
            time.sleep(0.05)
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    assert ("POST", "/v1/hold", {"reason": "busy_past_cap"}) in gate.requests


@pytest.mark.parametrize("tls", [True, False])
def test_the_serve_lock_says_which_scheme_goes_first(
    tmp_path: Path, monkeypatch: Any, refused_ports: list[int], tls: bool
) -> None:
    """What serve recorded wins over the guess from the cell's certificate: a TLS gate is reached
    over https first even when the cell has no readable certificate, and a plain gate over http
    first even when the cell has one."""
    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    if tls:
        cert, key, _sha, _created = ensure_self_signed_cert(tmp_path / "gate-tls")  # not in the cell
        gate = StandInGate(robot=_this_cell(srv), tls=(cert, key))
    else:
        ensure_self_signed_cert(srv.root / TLS_DIR_REL)  # in the cell, but the gate runs plain
        gate = StandInGate(robot=_this_cell(srv))
    from robot_gate import mcp_server

    orders: list[list[str]] = []
    real_hold_one_gate = mcp_server._hold_one_gate

    def spy(target: dict[str, Any], *a: Any, **k: Any) -> None:
        orders.append(list(target["schemes"]))
        real_hold_one_gate(target, *a, **k)

    monkeypatch.setattr(mcp_server, "_hold_one_gate", spy)
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port, tls=tls)
    try:
        out = srv._call_tool("robot_estop", {"reason": "scheme_first"})
    finally:
        lock.release()
        gate.close()
    assert refused_ports == []
    # The order itself: the recorded scheme first, whatever certificate the cell holds.
    assert orders == [["https", "http"] if tls else ["http", "https"]], orders
    assert [r for r in gate.requests if r[:2] == ("POST", "/v1/hold")] == [("POST", "/v1/hold", {"reason": "scheme_first"})]
    sg = out["serving_gate"]
    assert sg["url"] == f"{'https' if tls else 'http'}://127.0.0.1:{gate.port}", sg
    # The TLS gate's certificate is not the cell's: it got the HOLD and is not counted. The plain
    # gate names this cell: counted.
    assert sg["hold_latched"] is (not tls), sg


class DripGate:
    """Accepts, starts a reply and then sends one byte every 0.3 s. ``finish()`` sends the rest of
    a latched HOLD reply at once and closes. Connections after that are closed at once."""

    def __init__(self) -> None:
        import socket

        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(16)
        self.port = int(self.s.getsockname()[1])
        self.finished = threading.Event()
        self.closed = threading.Event()
        self.threads: list[threading.Thread] = []
        th = threading.Thread(target=self._accept, daemon=True)
        th.start()
        self.threads.append(th)

    def _accept(self) -> None:
        self.s.settimeout(0.1)
        while not self.closed.is_set():
            try:
                c, _ = self.s.accept()
            except OSError:
                continue
            if self.finished.is_set():
                c.close()
                continue
            th = threading.Thread(target=self._drip, args=(c,), daemon=True)
            th.start()
            self.threads.append(th)

    def _drip(self, c: Any) -> None:
        import time

        try:
            c.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
            while not self.finished.wait(0.3):
                if self.closed.is_set():
                    return
                c.sendall(b"a")
            body = json.dumps({"hold_latched": True, "estop_latched": True, "hold_complete": True}).encode()
            c.sendall(
                b"\r\nContent-Type: application/json\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            time.sleep(0.1)
        except OSError:
            pass
        finally:
            c.close()

    def finish(self) -> None:
        self.finished.set()

    def close(self) -> None:
        self.finished.set()
        self.closed.set()
        for th in self.threads:
            th.join(2.0)
        self.s.close()


def _hold_threads() -> list[threading.Thread]:
    return [t for t in threading.enumerate() if t.name == "robot-gate-mcp-hold" and t.is_alive()]


@pytest.mark.parametrize("cell_cert", [True, False])
def test_the_reply_does_not_change_after_it_is_returned(tmp_path: Path, monkeypatch: Any, cell_cert: bool) -> None:
    """A gate that drips its reply past the time cap: the tool returns within the cap, says no
    reply came in time, and what it returned stays as it was when the gate answers later."""
    import copy
    import time

    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    if cell_cert:  # https first (refused at once by the plain peer), then http drips past the cap
        ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    gate = DripGate()
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    try:
        t0 = time.monotonic()
        out = srv._call_tool("robot_estop", {"reason": "drip"})
        took = time.monotonic() - t0
        before = copy.deepcopy(out)
        gate.finish()
        time.sleep(1.0)
    finally:
        lock.release()
        gate.close()
    time.sleep(1.0)
    assert took < 3.5
    assert out == before
    g = out["serving_gate"]["gates"][0]
    assert g["answered"] is False and g["hold_latched"] is False and g["gate_reports_latched"] is False
    assert "hold_complete" not in g and "robot" not in g
    if cell_cert:
        assert g["say"] == f"no reply from http://127.0.0.1:{gate.port} within 3 s; it may or may not have latched"
    assert _hold_threads() == []


@pytest.mark.parametrize("cell_cert", [True, False])
def test_no_worker_thread_outlives_the_call(tmp_path: Path, monkeypatch: Any, cell_cert: bool) -> None:
    """The gate keeps dripping after the tool returned: its socket is shut at the deadline, so
    no worker thread is left a second later."""
    import time

    from robot_gate.device_auth import TLS_DIR_REL, ensure_self_signed_cert

    srv = _server(tmp_path, monkeypatch)
    if cell_cert:  # https first (refused at once by the plain peer), then http drips past the cap
        ensure_self_signed_cert(srv.root / TLS_DIR_REL)
    gate = DripGate()
    lock = _serve_lock(srv.root, "127.0.0.1", gate.port)
    monkeypatch.delenv("GRAFT_CELL_URL", raising=False)
    try:
        t0 = time.monotonic()
        srv._call_tool("robot_estop", {"reason": "drip"})
        took = time.monotonic() - t0
        time.sleep(1.0)
        left_while_dripping = _hold_threads()
    finally:
        lock.release()
        gate.close()
    time.sleep(1.0)
    assert took < 3.5
    assert left_while_dripping == []
    assert _hold_threads() == []


def test_a_gate_that_never_answers_costs_at_most_the_time_cap(tmp_path: Path, monkeypatch: Any) -> None:
    import socket
    import time

    from robot_gate.mcp_server import _hold_serving_gate

    srv = _server(tmp_path, monkeypatch)
    quiet = socket.socket()
    quiet.bind(("127.0.0.1", 0))
    quiet.listen(4)  # accepts, never answers
    lock = _serve_lock(srv.root, "127.0.0.1", quiet.getsockname()[1])
    try:
        t0 = time.monotonic()
        res = _hold_serving_gate("x", root=srv.root, timeout_s=0.5)
        took = time.monotonic() - t0
    finally:
        lock.release()
        quiet.close()
    assert took < 1.5
    assert res["hold_latched"] is False and res["answered"] is False


def test_robot_estop_latches_the_serving_gate_and_reports_both(tmp_path: Path, monkeypatch: Any) -> None:
    srv = _server(tmp_path, monkeypatch)
    gate = StandInGate(robot=_this_cell(srv))
    try:
        monkeypatch.setenv("GRAFT_CELL_URL", gate.url)
        out = srv._call_tool("robot_estop", {"reason": "agent saw a fault"})
        assert gate.requests[0] == ("POST", "/v1/hold", {"reason": "agent saw a fault"})
        assert [r for r in gate.requests if r[0] == "POST"] == [("POST", "/v1/hold", {"reason": "agent saw a fault"})]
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
