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
        # A model of robot-gate's runtime lock: routes in lock_s hold it that long; the stops take it too.
        self.lock_s: dict[str, float] = {}
        self.runtime_lock = threading.Lock()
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

            def do_GET(self):
                self._record(b"")
                work(self.path)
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
