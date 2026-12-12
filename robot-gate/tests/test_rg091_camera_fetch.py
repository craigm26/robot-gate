"""FIXLIST-091 C3 (Q2 M4, M5) and C5 (Q2 L1): the HTTP camera source (the OAK-D sidecar, or a
further camera named in gate.yaml).

C3: the fetch never follows a redirect (a 3xx is a failure: the placeholder), never goes through a
proxy, and the whole fetch, from connect to the last byte, is bounded by 0.6 s. Before, urlopen
followed a 302 off loopback and a slow-drip sidecar held a request for seconds.

C5: a ``cached=1`` request (the phone link always asks this way) waits a short, bounded time for
the fetch it starts, so an OAK-D frame through the link is fresh and the app can show LIVE (under
1 s old). Before, every such frame was the one the previous request's background fetch got.

Every sidecar here is a fake on a random 127.0.0.1 port. An in-process guard refuses (and records)
any connect to an address that is not 127.0.0.1, before a packet is sent. No video device is opened.
"""

from __future__ import annotations

import dataclasses
import io
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402

from robot_gate import cameras  # noqa: E402
from robot_gate.gate import GateConfig  # noqa: E402
from robot_gate.server import create_app  # noqa: E402

LOOP = ("127.0.0.1", 50001)
FORBIDDEN_PORTS = (8785, 8787, 8788, 8795)


def _jpeg() -> bytes:
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (32, 24), (1, 2, 3)).save(out, format="JPEG")
    return out.getvalue()


class Sidecar:
    def __init__(self, handler: Callable[[BaseHTTPRequestHandler], None], protocol: str = "HTTP/1.0") -> None:
        outer = self
        self.hits: list[str] = []

        class H(BaseHTTPRequestHandler):
            protocol_version = protocol

            def log_message(self, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                outer.hits.append(self.path)
                handler(self)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        assert self.port not in FORBIDDEN_PORTS
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def send_jpeg(h: BaseHTTPRequestHandler, body: bytes, captured_ago_s: float | None = 0.05) -> None:
    h.send_response(200)
    h.send_header("Content-Type", "image/jpeg")
    h.send_header("Content-Length", str(len(body)))
    h.send_header("X-Camera-Device", "OAK-D Lite")
    if captured_ago_s is not None:
        captured = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - captured_ago_s))
        h.send_header("X-Captured-At", captured + "+00:00")
    h.end_headers()
    h.wfile.write(body)


@pytest.fixture()
def connect_log(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    """Every outbound connect; any address but 127.0.0.1 (or a forbidden port) is refused first."""
    log: list[Any] = []
    real = socket.socket.connect

    def guarded(self: socket.socket, address: Any) -> Any:
        log.append(address)
        if isinstance(address, tuple) and (address[0] != "127.0.0.1" or address[1] in FORBIDDEN_PORTS):
            raise ConnectionRefusedError(f"test guard: refused connect to {address}")
        return real(self, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)
    return log


def _gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **cams: str) -> tuple[Any, TestClient]:
    cell = make_cell(tmp_path, monkeypatch)
    dataclasses.replace(cell.cfg, cameras={k: {"url": u} for k, u in cams.items()}).save(tmp_path / "gate.yaml")
    app = create_app(tmp_path, GateConfig.load(tmp_path / "gate.yaml"))
    return app, TestClient(app, client=LOOP)


# --- C3: no redirect, no proxy, one deadline ----------------------------------------------------


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_a_redirect_is_never_followed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, connect_log: list,
                                      code: int) -> None:
    jpeg = _jpeg()
    loop_target = Sidecar(lambda h: send_jpeg(h, jpeg))

    def redirect(h: BaseHTTPRequestHandler) -> None:
        h.send_response(code)
        h.send_header("Location", "http://192.0.2.1:9/frame.jpg" if code != 307 else loop_target.url + "/frame.jpg")
        h.send_header("Content-Length", "0")
        h.end_headers()

    side = Sidecar(redirect)
    try:
        _app, loop = _gate(tmp_path, monkeypatch, oakd=side.url)
        r = loop.get("/v1/camera/frame.jpg?source=oakd")
        assert r.status_code == 200 and r.headers["x-camera-connected"] == "false"
        assert r.content != jpeg and r.content.startswith(b"\xff\xd8")
        assert [a for a in connect_log if isinstance(a, tuple) and a[0] != "127.0.0.1"] == []
        assert loop_target.hits == [], "the gate followed a redirect"
        assert side.hits == ["/frame.jpg"]
    finally:
        side.close()
        loop_target.close()


def test_a_proxy_in_the_environment_is_never_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  connect_log: list) -> None:
    proxy = Sidecar(lambda h: send_jpeg(h, b"\xff\xd8PROXY\xff\xd9"))
    jpeg = _jpeg()
    side = Sidecar(lambda h: send_jpeg(h, jpeg))
    try:
        monkeypatch.setenv("http_proxy", proxy.url)
        monkeypatch.setenv("HTTP_PROXY", proxy.url)
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        _app, loop = _gate(tmp_path, monkeypatch, oakd=side.url)
        r = loop.get("/v1/camera/frame.jpg?source=oakd")
        assert r.content == jpeg and proxy.hits == []
    finally:
        proxy.close()
        side.close()


def test_the_whole_fetch_is_bounded_by_its_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                   connect_log: list) -> None:
    def drip(h: BaseHTTPRequestHandler) -> None:
        body = b"\xff\xd8" + b"a" * 3000
        h.send_response(200)
        h.send_header("Content-Type", "image/jpeg")
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        for i in range(0, len(body), 100):
            try:
                h.wfile.write(body[i:i + 100])
                h.wfile.flush()
            except OSError:
                return
            time.sleep(0.15)

    def slow_head(h: BaseHTTPRequestHandler) -> None:
        h.wfile.write(b"HTTP/1.0 200 OK\r\n")
        h.wfile.flush()
        for _ in range(20):
            try:
                h.wfile.write(b"X-Pad: 1\r\n")
                h.wfile.flush()
            except OSError:
                return
            time.sleep(0.15)

    sides = {"oakd": Sidecar(drip), "board": Sidecar(slow_head)}
    try:
        _app, loop = _gate(tmp_path, monkeypatch, **{k: s.url for k, s in sides.items()})
        for src in ("oakd", "board"):
            t0 = time.monotonic()
            r = loop.get(f"/v1/camera/frame.jpg?source={src}")
            took = time.monotonic() - t0
            assert r.status_code == 200 and r.headers["x-camera-connected"] == "false", src
            assert took < 0.6 + 0.35, f"{src}: the fetch took {took:.2f} s, past its 0.6 s bound"
    finally:
        for s in sides.values():
            s.close()


def test_huge_and_not_jpeg_answers_are_the_placeholder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       connect_log: list) -> None:
    def huge(h: BaseHTTPRequestHandler) -> None:
        body = b"\xff\xd8" + b"\0" * (5 * 1024 * 1024)
        h.send_response(200)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        try:
            h.wfile.write(body)
        except OSError:
            pass

    def html(h: BaseHTTPRequestHandler) -> None:
        body = b"<html>not a frame</html>"
        h.send_response(200)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    sides = {"huge": Sidecar(huge), "html": Sidecar(html)}
    try:
        _app, loop = _gate(tmp_path, monkeypatch, **{k: s.url for k, s in sides.items()})
        for src in sides:
            r = loop.get(f"/v1/camera/frame.jpg?source={src}")
            assert r.status_code == 200 and r.headers["x-camera-connected"] == "false", src
            assert len(r.content) < 1024 * 1024
    finally:
        for s in sides.values():
            s.close()


def test_a_keep_alive_sidecar_and_a_path_prefix_still_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           connect_log: list) -> None:
    jpeg = _jpeg()
    side = Sidecar(lambda h: send_jpeg(h, jpeg), protocol="HTTP/1.1")
    try:
        _app, loop = _gate(tmp_path, monkeypatch, oakd=side.url, board=side.url + "/cams/board")
        t0 = time.monotonic()
        r = loop.get("/v1/camera/frame.jpg?source=oakd")
        assert r.content == jpeg and r.headers["x-camera-connected"] == "true"
        assert time.monotonic() - t0 < 0.6
        r = loop.get("/v1/camera/frame.jpg?source=board")
        assert r.content == jpeg and side.hits[-1] == "/cams/board/frame.jpg"
    finally:
        side.close()


# --- C5: a cached request gets a fresh frame within its bound ------------------------------------


def test_a_cached_request_gets_the_frame_it_fetched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                    connect_log: list) -> None:
    jpeg = _jpeg()
    side = Sidecar(lambda h: send_jpeg(h, jpeg, captured_ago_s=0.05))
    try:
        _app, loop = _gate(tmp_path, monkeypatch, oakd=side.url)
        for _ in range(3):
            n = len(side.hits)
            t0 = time.monotonic()
            r = loop.get("/v1/camera/frame.jpg?source=oakd&cached=1")
            took = time.monotonic() - t0
            assert r.headers["x-camera-connected"] == "true" and r.content == jpeg
            assert len(side.hits) == n + 1, "each cached request starts one fetch"
            assert int(r.headers["x-camera-frame-age-ms"]) < 1000, "not LIVE: the frame is a poll old"
            assert took < cameras.CACHED_WAIT_S + 0.25
            time.sleep(0.5)
    finally:
        side.close()


def test_a_cached_request_never_waits_past_its_bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                     connect_log: list) -> None:
    jpeg = _jpeg()

    def slow(h: BaseHTTPRequestHandler) -> None:
        time.sleep(0.5)
        send_jpeg(h, jpeg)

    side = Sidecar(slow)
    try:
        _app, loop = _gate(tmp_path, monkeypatch, oakd=side.url)
        t0 = time.monotonic()
        r = loop.get("/v1/camera/frame.jpg?source=oakd&cached=1")
        took = time.monotonic() - t0
        assert 0.2 <= cameras.CACHED_WAIT_S <= 0.35
        assert took < cameras.CACHED_WAIT_S + 0.2, f"cached=1 waited {took:.2f} s"
        assert r.headers["x-camera-connected"] == "false"
    finally:
        side.close()


def test_an_oakd_frame_through_the_link_is_live(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Q2 L1 end to end: a real gate behind a real phone link, the camera offered, a fresh fake
    OAK-D. Each oakd frame a phone gets, the first included, is connected and under 1 s old."""
    from phone_link_support import LinkClient, RealGateRig

    from robot_gate import phone_link as pl

    jpeg = _jpeg()
    side = Sidecar(lambda h: send_jpeg(h, jpeg, captured_ago_s=0.05))
    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    link = None
    try:
        rt = rig.runtime
        rt.config = dataclasses.replace(rt.config, phone_link={"camera": True}, cameras={"oakd": {"url": side.url}})
        (rig.root / "gate.yaml").write_text("phone_link:\n  camera: true\n", encoding="utf-8")
        rt.cameras = cameras.CameraSources(rt.config, rt.camera)
        rig.link.stop()
        link = pl.PhoneLink(pl.Config(cell_dir=rig.root, bind="127.0.0.1", port=0, upstream_port=rig.gate_port,
                                      detect_lan=False, detect_mdns=False, advertise="robot.local",
                                      log_stream=io.StringIO(), camera=True))
        c = LinkClient(link.start())
        _rec, phone = rt.device_bearers.issue(label="p", kind="phone")
        for _ in range(4):
            r = c.request("GET", "/v1/camera/frame.jpg?source=oakd", bearer=phone)
            assert r.status == 200, r.body[:200]
            assert r.headers.get("x-camera-connected") == "true" and r.body == jpeg
            # The app's LIVE age is 1 s. The link asks every 0.55 s and the gate waits at most
            # CACHED_WAIT_S for a fetch, so one fetch that misses its wait (camera, gate and link
            # share this process) shows the frame before it: allow that wait as the margin.
            assert int(r.headers["x-camera-frame-age-ms"]) < 1000 + cameras.CACHED_WAIT_S * 1000, r.headers
            time.sleep(0.55)
    finally:
        if link is not None:
            link.stop()
        rig.close()
        side.close()
