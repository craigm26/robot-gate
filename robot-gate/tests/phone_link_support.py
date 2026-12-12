"""Test helpers for the phone link: a mock robot-gate and a small TLS client.

Everything binds 127.0.0.1 on a random port. The mock gate keeps its device bearers in a real
``DeviceBearerStore`` file in a temporary cell, the same file the phone link reads. Made-up keys
and tokens only; nothing here talks to a real gate, a real phone or a servo bus.
"""

from __future__ import annotations

import base64
import json
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import port_guard  # noqa: F401 - refuses ports 8785 and 8795, also under plain unittest
from robot_gate.device_auth import DEVICE_BEARERS_REL, DeviceBearerStore

CLEAR = "test-clear-token-" + secrets.token_hex(8)
#: The one-time code of SPEC-PAIRING 3.1's test vector (16 characters of base32).
GOOD_CODE = "Z3UNQZTDGHDGQKB4"
#: Its SHA-256, as the contract gives it.
GOOD_CODE_SHA256 = "5f30c44fc3032c32b25cd09407fd93b2f2d99b87b88ef2695a7a5da017434e45"


class MockGate:
    """A stand-in for robot-gate on loopback. ``devices`` is what GET /v1/pair/devices lists;
    ``store`` is the bearer store file under ``cell_dir`` (what the link checks bearers against)."""

    def __init__(self, cell_dir: Path, *, workspace: str | None = None) -> None:
        self.cell_dir = Path(cell_dir)
        (self.cell_dir / ".robot-gate").mkdir(parents=True, exist_ok=True)
        self.store = DeviceBearerStore(self.cell_dir / DEVICE_BEARERS_REL)
        self.workspace = workspace
        self.approvers = 0
        self.mode = "sim"  # what /v1/health reports: "sim" or "armed"
        self.full_auto = False  # what /v1/autonomy/full-auto reports
        self.version = "0.0.0-test"
        self.lock = threading.Lock()
        self.requests: list[dict] = []
        self.devices: dict[str, dict] = {}
        self.slow_s = 0.0
        self.slow_paths: dict[str, float] = {}
        self.ready_status = 404  # the gate's /v1/ready arrives in the next stage
        self.ready_doc: dict | None = None  # served on GET /v1/ready when ready_status is 200
        self.issue_provisional = False  # pair/complete marks the new device provisional, as 0.9.0 does
        self.qr: dict | None = None
        #: path -> (status, body): answer that path with this instead (an impostor's or a failing
        #: gate's answer, or a gate that adds members).
        self.answers: dict[str, tuple[int, Any]] = {}
        # A model of robot-gate's runtime lock: routes in lock_s hold it that long; the stops take it too.
        self.lock_s: dict[str, float] = {}
        self.runtime_lock = threading.Lock()
        #: GET /v1/camera/frame.jpg (any query): these bytes as image/jpeg, with these headers
        #: (the gate's own camera headers and some it must never pass on), after camera_delay_s.
        self.camera_jpeg = b"\xff\xd8\xff\xe0FAKEJPEG-" + secrets.token_hex(8).encode() + b"\xff\xd9"
        self.camera_headers: list[tuple[str, str]] = [
            ("X-Camera-Connected", "true"), ("X-Camera-Device", "/dev/video-test"),
            ("X-Camera-Frame-Age-Ms", "120"), ("Set-Cookie", "session=leak"), ("X-Upstream-Secret", "leak"),
            ("Server", "mock-gate"),
        ]
        self.camera_delay_s = 0.0
        self.active: dict[str, int] = {}
        self.max_active: dict[str, int] = {}
        gate = self

        def work(path: str) -> None:
            with gate.lock:
                gate.active[path] = gate.active.get(path, 0) + 1
                gate.max_active[path] = max(gate.max_active.get(path, 0), gate.active[path])
            try:
                if path in gate.lock_s:
                    with gate.runtime_lock:
                        time.sleep(gate.lock_s[path])
                if path in gate.slow_paths:
                    time.sleep(gate.slow_paths[path])
            finally:
                with gate.lock:
                    gate.active[path] -= 1

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):  # quiet
                pass

            def _reply(self, status, obj, ctype="application/json"):
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)
                self.close_connection = True

            def _record(self, body):
                rec = {
                    "method": self.command,
                    "path": self.path,
                    "headers": [(k.lower(), v) for k, v in self.headers.items()],
                    "body": body,
                }
                with gate.lock:
                    gate.requests.append(rec)
                return rec

            def _frame(self):
                if gate.camera_delay_s:
                    time.sleep(gate.camera_delay_s)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    for k, v in gate.camera_headers:
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(gate.camera_jpeg)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(gate.camera_jpeg)
                except OSError:
                    pass  # the link gave up waiting (its camera timeout)
                self.close_connection = True

            def do_GET(self):
                self._record(b"")
                work(self.path)
                if self.path.split("?", 1)[0] == "/v1/camera/frame.jpg":
                    return self._frame()
                if self.path in gate.answers:
                    return self._reply(*gate.answers[self.path])
                if self.path == "/v1/pair/devices":
                    with gate.lock:
                        devs = [{"device_id": k, **v} for k, v in gate.devices.items()]
                    return self._reply(200, {"devices": devs})
                if self.path == "/v1/autonomy/full-auto":
                    return self._reply(200, {"full_auto_on": gate.full_auto, "path": self.path})
                if self.path == "/v1/health":
                    doc = {"ok": True, "version": gate.version, "mode": gate.mode, "path": self.path}
                    if gate.workspace is not None:
                        doc["workspace"] = gate.workspace
                    return self._reply(200, doc)
                if self.path == "/v1/pending":
                    return self._reply(200, {"approvers": gate.approvers, "approvers_problem": None, "path": self.path})
                if self.path == "/v1/ready" and gate.ready_status != 200:
                    return self._reply(gate.ready_status, {"detail": "Not Found"})
                if self.path == "/v1/ready" and gate.ready_doc is not None:
                    return self._reply(200, gate.ready_doc)
                return self._reply(200, {"ok": True, "path": self.path})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                self._record(body)
                p = self.path
                work(p)
                if p in gate.answers:
                    return self._reply(*gate.answers[p])
                if p in ("/v1/hold", "/v1/estop"):
                    with gate.runtime_lock:  # engage_hold / latch_estop take the runtime lock
                        pass
                    try:
                        reason = json.loads(body or b"{}").get("reason")
                    except (ValueError, AttributeError):
                        reason = None
                    # The shape robot-gate answers with, gate state included.
                    return self._reply(200, {"hold_latched": True, "estop_latched": True, "rate_limited": False,
                                             "reason": reason, "audit_hash": "a" * 64, "mode": "SIMULATION",
                                             "watchdog": {"url": "http://127.0.0.1:9999/stop", "pusher_running": True},
                                             "auto_demote": {"robot_id": "r", "trust_hash": "t"},
                                             "is_hardware_estop": False})
                if p == "/v1/pair/complete":
                    try:
                        j = json.loads(body or b"{}")
                    except ValueError:
                        j = {}
                    if j.get("one_time_code") != GOOD_CODE:
                        return self._reply(401, {"decision": "DENY", "code": "PAIRING_CODE_INVALID"})
                    rec, bearer = gate.store.issue(label=str(j.get("device_label") or "phone"), kind="phone")
                    if gate.issue_provisional:
                        mark_provisional(gate.store.path, rec.device_id)
                    with gate.lock:
                        gate.devices[rec.device_id] = {"revoked": False, "kind": "phone", "label": rec.label}
                    return self._reply(200, {"device_id": rec.device_id, "bearer": bearer, "scopes": list(rec.scopes),
                                             "auth_qr_session_id": "authqr-x", "enrollment": None})
                if p == "/v1/pair/revoke":
                    if self.client_address[0] != "127.0.0.1" or self.headers.get("X-Graft-Clear-Token") != CLEAR:
                        return self._reply(401, {"detail": "UNAUTHORIZED"})
                    dev = json.loads(body or b"{}").get("device_id")
                    with gate.lock:
                        if dev not in gate.devices:
                            return self._reply(404, {"decision": "DENY", "code": "DEVICE_NOT_FOUND"})
                        gate.devices[dev]["revoked"] = True
                    gate.store.revoke(dev)
                    return self._reply(200, {"revoked": True, "device_id": dev})
                if p == "/v1/pair/begin":
                    if self.client_address[0] != "127.0.0.1" or self.headers.get("X-Graft-Clear-Token") != CLEAR:
                        return self._reply(401, {"detail": "UNAUTHORIZED: X-Graft-Clear-Token header is required"})
                    j = json.loads(body or b"{}")
                    gate.qr = {
                        "schema": "robot-gate.pairing/0.1",
                        "gate_url": j.get("gate_url") or "http://127.0.0.1:8785",
                        "tls_sha256": None,
                        "ruri": "rcan://local.rcan/graft/robot-gate/test",
                        "cell_pq_kid": "7ec3f37f",
                        "cell_ed25519_pub": base64.b64encode(b"\x01" * 32).decode(),
                        "cell_ml_dsa_pub_sha256": "ab" * 32,
                        "pairing_id": "pair-123",
                        "one_time_code": GOOD_CODE,
                        "auth_qr_session_id": "authqr-x",
                        "expires_at_ms": int((time.time() + 120) * 1000),
                    }
                    return self._reply(200, {"pairing_id": "pair-123", "qr": gate.qr})
                if p == "/v1/plan/dry-run" and gate.slow_s:
                    time.sleep(gate.slow_s)
                return self._reply(200, {"decision": "ALLOW", "path": p})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def count(self, exclude_devices: bool = True) -> int:
        with self.lock:
            return sum(1 for r in self.requests if not (exclude_devices and r["path"] == "/v1/pair/devices"))

    def seen(self, path: str) -> int:
        with self.lock:
            return sum(1 for r in self.requests if r["path"] == path)

    def last(self, path: str | None = None) -> dict:
        with self.lock:
            rs = [r for r in self.requests if path is None or r["path"] == path]
            return rs[-1]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def mark_provisional(store_path: Path, device_id: str, provisional: bool = True) -> None:
    """Write ``"provisional"`` into one record of a bearer file by hand, the way robot-gate 0.9.0's
    gate stores it, without depending on the gate's own code for it."""
    path = Path(store_path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    for rec in doc.get("devices") or []:
        if rec.get("device_id") == device_id:
            rec["provisional"] = bool(provisional)
    tmp = path.with_name(path.name + ".tmp-test")
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


def client_ctx(max_version: Any = None, min_version: Any = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if max_version is not None:
        ctx.maximum_version = max_version
    if min_version is not None:
        ctx.minimum_version = min_version
    return ctx


class Resp:
    def __init__(self, status: int, headers: dict, body: bytes) -> None:
        self.status, self.headers, self.body = status, headers, body

    def json(self):
        return json.loads(self.body)


def read_response(s: Any) -> Resp:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    if not head:
        raise ConnectionError("no response")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split(" ")[1])
    if status == 100:  # interim
        return read_response_from(s, rest)
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    n = int(hdrs.get("content-length", "0"))
    while len(rest) < n:
        chunk = s.recv(65536)
        if not chunk:
            break
        rest += chunk
    return Resp(status, hdrs, rest[:n])


def read_response_from(s: Any, prefix: bytes) -> Resp:
    class _Pre:
        def __init__(self):
            self.buf = prefix

        def recv(self, n):
            if self.buf:
                b, self.buf = self.buf, b""
                return b
            return s.recv(n)

    return read_response(_Pre())


# --- A real gate and a real phone link, for the pairing command's tests ------------------------


class _PhoneReply:
    """What ``hitl_support.Phone.pair_with_link`` reads from a client's reply."""

    def __init__(self, resp: Resp) -> None:
        self.status_code = resp.status
        self.body = resp.body

    def json(self) -> Any:
        return json.loads(self.body)


class LinkClient:
    """A phone's HTTPS client to the phone link on 127.0.0.1, as HearAura talks to it: one
    request per connection, the certificate it saw recorded (``seen_sha256``)."""

    def __init__(self, port: int, host: str = "robot.local") -> None:
        self.port = port
        self.host = host
        self.seen_sha256: str | None = None

    def request(self, method: str, path: str, body: bytes | None = None, bearer: str | None = None) -> Resp:
        import hashlib
        import socket

        lines = [f"{method} {path} HTTP/1.1", f"Host: {self.host}", "Connection: close"]
        if bearer:
            lines.append(f"Authorization: Bearer {bearer}")
        if body is not None:
            lines += ["Content-Type: application/json", f"Content-Length: {len(body)}"]
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=30)
        with client_ctx().wrap_socket(raw) as s:
            der = s.getpeercert(binary_form=True) or b""
            self.seen_sha256 = hashlib.sha256(der).hexdigest()
            s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + (body or b""))
            return read_response(s)

    def hello(self) -> Resp:
        return self.request("GET", "/v1/phone/hello")

    def post(self, path: str, json: Any = None, data: bytes | None = None) -> _PhoneReply:  # noqa: A002
        import json as _json

        body = data if data is not None else _json.dumps(json).encode("utf-8")
        return _PhoneReply(self.request("POST", path, body))


class _RequestLog:
    """An ASGI wrapper that records (method, path) of every HTTP request, then passes it on."""

    def __init__(self, app: Any, log: list[tuple[str, str]]) -> None:
        self.app = app
        self.log = log

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") == "http":
            self.log.append((str(scope.get("method")), str(scope.get("path"))))
        await self.app(scope, receive, send)


class RealGateRig:
    """robot-gate's real app (``create_app``) in a temporary cell (``test_hitl_authorize.make_cell``:
    throwaway keys, two pinned throwaway approvers, mock servo writers) served by uvicorn on a
    random 127.0.0.1 port, and a real ``PhoneLink`` in front of it on another random 127.0.0.1
    port that gives phones the name ``robot.local``.

    The gate writes its clear token to the temporary runtime folder the test conftest sets
    (``XDG_RUNTIME_DIR``), where ``device_auth.clear_token_paths()`` finds it. Made-up keys and
    tokens only."""

    def __init__(self, tmp_path: Path, monkeypatch: Any) -> None:
        import io

        from test_hitl_authorize import make_cell

        from robot_gate import phone_cli
        from robot_gate import phone_link as pl

        monkeypatch.delenv("GRAFT_CLEAR_TOKEN", raising=False)
        monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)
        # What names lead where on the test network: robot.local is this computer's loopback.
        self.names: dict[str, list[str]] = {"robot.local": ["127.0.0.1"]}
        monkeypatch.setattr(phone_cli, "resolve_link_name", self.resolve, raising=False)
        self.root = Path(tmp_path)
        self.root.mkdir(parents=True, exist_ok=True)
        self.cell = make_cell(tmp_path, monkeypatch)
        self.app = self.cell.app
        self.gate_port = 0
        #: Every request the gate received, in order: (method, path). It is the gate's own record,
        #: kept by a wrapper in front of the app, so it also sees what the phone link forwards.
        self.requests: list[tuple[str, str]] = []
        self._server: Any = None
        self._thread: threading.Thread | None = None
        self._start(self.app)
        self.link = pl.PhoneLink(pl.Config(
            cell_dir=self.root, bind="127.0.0.1", port=0, upstream_port=self.gate_port, detect_lan=False,
            detect_mdns=False, advertise="robot.local", log_stream=io.StringIO()))
        self.link_port = self.link.start()
        for item in phone_cli.loose_secrets(self.root):
            item.path.chmod(item.target_mode)
        self.links: list[str] = []  # every pairing link the command drew

    def resolve(self, name: str) -> list[str]:
        """The test network's resolver for phone_cli.resolve_link_name."""
        import ipaddress

        text = str(name or "").strip().lower().rstrip(".")
        try:
            return [str(ipaddress.ip_address(text))]
        except ValueError:
            return list(self.names.get(text, []))

    @property
    def runtime(self) -> Any:
        return self.app.state.runtime

    @property
    def phone_dir(self) -> Path:
        return self.link.phone_dir

    def _start(self, app: Any, port: int = 0) -> None:
        import asyncio
        import socket

        import uvicorn

        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        self.gate_port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(_RequestLog(app, self.requests), log_level="warning", lifespan="off"))
        thread = threading.Thread(target=lambda: asyncio.run(server.serve(sockets=[sock])), daemon=True)
        thread.start()
        deadline = time.monotonic() + 15
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started, "the test gate did not start"
        self._server, self._thread, self._sock = server, thread, sock

    def _stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
            if self._thread is not None:
                self._thread.join(10)
            try:
                self._sock.close()
            except OSError:
                pass
            self._server = None

    def restart_gate(self) -> None:
        """Stop the gate and start a new one on the same port and cell: pairing state in memory is
        gone, provisional devices are revoked, and a new clear token is written."""
        from robot_gate.server import create_app

        port = self.gate_port
        self._stop()
        self.app = create_app(self.root, self.cell.cfg)
        self._start(self.app, port)

    def token(self) -> str:
        """The test gate's made-up clear token, from the temporary runtime folder."""
        from robot_gate.device_auth import clear_token_paths

        return clear_token_paths()[0].read_text(encoding="utf-8").strip()

    def devices(self) -> list[dict]:
        return self.runtime.device_bearers.devices()

    def approver_count(self) -> int:
        return len(self.runtime.hitl.approvers())

    def close(self) -> None:
        self.link.stop()
        self._stop()


class TlsImpostor:
    """Another listener with its own certificate on ``host``:``port`` (the address a phone link
    used before it stopped). It answers hello as a link with an open window and forwards every
    other request in plain HTTP to the gate on loopback, keeping what it saw. Made-up
    certificate only, in a test folder."""

    def __init__(self, tmp: Path, host: str, port: int, gate_port: int) -> None:
        import hashlib
        import socket

        from robot_gate import phone_link as pl
        from robot_gate.device_auth import ensure_self_signed_cert

        cert, key, _fp, _new = ensure_self_signed_cert(Path(tmp) / "impostor-tls", hostnames=("impostor",),
                                                       ip_addresses=("127.0.0.1",))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(str(cert), str(key))
        self.pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cert).read_text())).hexdigest()
        self.hello = json.dumps({"schema": pl.HELLO_SCHEMA, "pairing_open": True}).encode()
        self.gate_port = gate_port
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.stopped = threading.Event()
        self.seen: list[tuple[str, str]] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        import contextlib
        import http.client

        while not self.stopped.is_set():
            try:
                c, _ = self.sock.accept()
            except OSError:
                continue
            try:
                c.settimeout(10)
                t = self.ctx.wrap_socket(c, server_side=True)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = t.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                head, _, body = buf.partition(b"\r\n\r\n")
                lines = head.decode("latin-1").split("\r\n")
                method, path = lines[0].split(" ")[:2]
                self.seen.append((method, path))
                hdrs = {k.strip().lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
                n = int(hdrs.get("content-length") or 0)
                while len(body) < n:
                    chunk = t.recv(4096)
                    if not chunk:
                        break
                    body += chunk
                if path == "/v1/phone/hello":
                    status, out = 200, self.hello
                else:
                    conn = http.client.HTTPConnection("127.0.0.1", self.gate_port, timeout=10)
                    conn.request(method, path, body=body or None, headers={"Content-Type": "application/json"})
                    r = conn.getresponse()
                    status, out = r.status, r.read()
                    conn.close()
                t.sendall(f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len(out)}\r\n"
                          "Connection: close\r\n\r\n".encode() + out)
                with contextlib.suppress(OSError):
                    t.close()
            except Exception:  # noqa: BLE001 - a test listener answers what it can
                with contextlib.suppress(OSError):
                    c.close()

    def close(self) -> None:
        self.stopped.set()
        self.thread.join(timeout=5)
        self.sock.close()
