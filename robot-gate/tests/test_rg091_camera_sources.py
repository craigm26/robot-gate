"""0.9.1, item 5 (decision 1 of 2026-12-12): named camera sources on GET /v1/camera/frame.jpg.

``source=wrist`` (the default) is the gripper camera the gate owns; ``source=oakd`` is one frame
from the OAK-D sidecar on loopback, at the URL in gate.yaml. Here the sidecar is always a FAKE
HTTP server on a random 127.0.0.1 port; no test reaches 127.0.0.1:8787 or opens a video device
(``BOB_CAMERA_DISABLED`` is set by ``make_cell``). ``/v1/ready`` gains ``camera: {offered,
sources}`` as an added member.
"""

from __future__ import annotations

import io
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402

from robot_gate import cameras  # noqa: E402
from robot_gate.gate import GateConfig  # noqa: E402
from robot_gate.server import create_app  # noqa: E402


def _jpeg(color: tuple[int, int, int] = (10, 200, 30)) -> bytes:
    from PIL import Image

    out = io.BytesIO()
    Image.new("RGB", (64, 48), color).save(out, format="JPEG")
    return out.getvalue()


class FakeOakd:
    """Stands in for sidecars/oakd-depth/oakd_depth.py: GET /frame.jpg with its headers."""

    def __init__(self) -> None:
        self.delay_s = 0.0
        self.status = 200
        self.requests: list[str] = []
        self.frame = _jpeg()
        self.captured_ago_s = 0.2
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a: Any) -> None:
                pass

            def do_GET(self) -> None:
                outer.requests.append(self.path)
                if outer.delay_s:
                    time.sleep(outer.delay_s)
                if self.path != "/frame.jpg" or outer.status != 200:
                    body = b'{"ok": false}'
                    self.send_response(503 if outer.status != 200 else 404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                captured = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - outer.captured_ago_s))
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(outer.frame)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Captured-At", captured + "+00:00")
                self.send_header("X-Camera-Device", "OAK-D Lite")
                self.send_header("X-Camera-Connected", "true")
                self.end_headers()
                self.wfile.write(outer.frame)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        assert self.port not in (8785, 8787, 8788, 8795)
        self.url = f"http://127.0.0.1:{self.port}"
        self._t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._t.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _dead_url() -> str:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return f"http://127.0.0.1:{port}"


@pytest.fixture()
def oakd():
    f = FakeOakd()
    try:
        yield f
    finally:
        f.close()


def _cell_with(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **gate_yaml: Any) -> SimpleNamespace:
    import dataclasses

    tmp_path.mkdir(parents=True, exist_ok=True)
    cell = make_cell(tmp_path, monkeypatch)
    dataclasses.replace(cell.cfg, **gate_yaml).save(tmp_path / "gate.yaml")
    cfg = GateConfig.load(tmp_path / "gate.yaml")
    app = create_app(tmp_path, cfg)
    return SimpleNamespace(**{**vars(cell), "cfg": cfg, "app": app, "runtime": app.state.runtime,
                              "client": TestClient(app)})


def test_no_source_is_the_wrist_camera_as_before(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    r = cell.client.get("/v1/camera/frame.jpg")
    assert r.status_code == 200 and r.headers["content-type"] == "image/jpeg"
    assert r.content.startswith(b"\xff\xd8")
    assert r.headers["x-camera-connected"] == "false" and r.headers["x-camera-device"] == "none"
    assert "no-store" in r.headers["cache-control"]
    assert "x-camera-frame-age-ms" not in r.headers  # no frame yet, so no age
    w = cell.client.get("/v1/camera/frame.jpg?source=wrist")
    assert w.status_code == 200 and w.headers["x-camera-connected"] == "false"


def test_wrist_frame_carries_its_age(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    cam = cell.runtime.camera
    cam._record_frame(_jpeg(), "/dev/video0", "usb cam", "test")
    cam._latest_monotonic -= 0.3
    r = cell.client.get("/v1/camera/frame.jpg")
    assert r.headers["x-camera-connected"] == "true" and r.headers["x-camera-device"] == "/dev/video0"
    assert 250 <= int(r.headers["x-camera-frame-age-ms"]) < 5000


def test_cached_never_waits_for_a_first_frame(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    cam = cell.runtime.camera
    waits: list[float] = []
    real = cam.ensure_started

    def spy(*, wait_s: float = 0.0) -> None:
        waits.append(wait_s)
        real(wait_s=wait_s)

    monkeypatch.setattr(cam, "ensure_started", spy)
    t0 = time.monotonic()
    r = cell.client.get("/v1/camera/frame.jpg?cached=1")
    assert r.status_code == 200 and r.headers["x-camera-connected"] == "false"
    assert waits == [0.0] and time.monotonic() - t0 < 1.0
    cell.client.get("/v1/camera/frame.jpg")
    assert waits[-1] == 1.8  # without cached=1 the old wait is unchanged


def test_oakd_frame_comes_from_the_sidecar_url_in_gate_yaml(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                           oakd: FakeOakd) -> None:
    cell = _cell_with(tmp_path, monkeypatch, cameras={"oakd": {"url": oakd.url}})
    r = cell.client.get("/v1/camera/frame.jpg?source=oakd")
    assert r.status_code == 200 and r.content == oakd.frame
    assert r.headers["x-camera-connected"] == "true" and r.headers["x-camera-device"] == "OAK-D-Lite"
    assert 100 <= int(r.headers["x-camera-frame-age-ms"]) < 5000
    assert oakd.requests == ["/frame.jpg"]


def test_oakd_cached_answers_from_memory_and_fetches_in_the_background(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, oakd: FakeOakd
) -> None:
    cell = _cell_with(tmp_path, monkeypatch, cameras={"oakd": {"url": oakd.url}})
    oakd.delay_s = 0.4
    t0 = time.monotonic()
    first = cell.client.get("/v1/camera/frame.jpg?source=oakd&cached=1")
    # FIXLIST-091 C5: cached=1 waits for the fetch it starts, at most cameras.CACHED_WAIT_S.
    assert time.monotonic() - t0 < cameras.CACHED_WAIT_S + 0.2, "cached=1 waited past its bound"
    assert first.headers["x-camera-connected"] == "false" and first.content.startswith(b"\xff\xd8")
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        r = cell.client.get("/v1/camera/frame.jpg?source=oakd&cached=1")
        if r.headers["x-camera-connected"] == "true":
            break
        time.sleep(0.05)
    assert r.headers["x-camera-connected"] == "true" and r.content == oakd.frame


@pytest.mark.parametrize("trouble", ["down", "slow", "error", "not_loopback"])
def test_any_oakd_failure_is_the_placeholder_and_not_connected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                              oakd: FakeOakd, trouble: str) -> None:
    url = oakd.url
    if trouble == "down":
        url = _dead_url()
    elif trouble == "slow":
        oakd.delay_s = 2.0
    elif trouble == "error":
        oakd.status = 503
    else:
        url = f"http://192.0.2.10:{oakd.port}"
    cell = _cell_with(tmp_path, monkeypatch, cameras={"oakd": {"url": url}})
    t0 = time.monotonic()
    r = cell.client.get("/v1/camera/frame.jpg?source=oakd")
    took = time.monotonic() - t0
    assert r.status_code == 200 and r.content.startswith(b"\xff\xd8") and r.content != oakd.frame
    assert r.headers["x-camera-connected"] == "false"
    assert took < 1.5, f"the oakd fetch took {took:.2f} s"


def test_the_default_oakd_url_is_the_sidecars_and_is_never_fetched_here(tmp_path: Path) -> None:
    cfg = GateConfig()
    conf = cameras.camera_config(cfg)
    assert conf["oakd"] == {"url": "http://127.0.0.1:8787", "path": "/frame.jpg"}
    assert cameras.loopback_url("http://127.0.0.1:8787/") == "http://127.0.0.1:8787"
    assert cameras.loopback_url("https://127.0.0.1:8787") is None
    assert cameras.loopback_url("http://example.com:8787") is None


def test_a_further_camera_is_one_gate_yaml_line(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                oakd: FakeOakd) -> None:
    cell = _cell_with(tmp_path, monkeypatch, cameras={"board": {"url": oakd.url}})
    r = cell.client.get("/v1/camera/frame.jpg?source=board")
    assert r.status_code == 200 and r.headers["x-camera-connected"] == "true" and r.content == oakd.frame
    assert cell.client.get("/v1/camera/frame.jpg?source=nope").status_code == 404


def test_ready_says_whether_the_camera_is_offered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    doc = cell.client.get("/v1/ready").json()
    # 0.10.0 added frame_sizes (null before a first frame).
    assert doc["camera"] == {"offered": False, "sources": ["wrist", "oakd"], "frame_sizes": {"oakd": None}}
    on = _cell_with(tmp_path / "on", monkeypatch, phone_link={"camera": True})
    assert on.client.get("/v1/ready").json()["camera"] == {"offered": True, "sources": ["wrist", "oakd"],
                                                           "frame_sizes": {"oakd": None}}


@pytest.mark.parametrize("value", ["true", 1, "yes", None, ["camera"]])
def test_only_a_yaml_true_offers_the_camera(tmp_path: Path, value: Any) -> None:
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump({"phone_link": {"camera": value}}), encoding="utf-8")
    assert cameras.phone_camera_offered(GateConfig.load(tmp_path / "gate.yaml")) is False


def test_unset_keys_stay_out_of_a_saved_gate_yaml(tmp_path: Path) -> None:
    GateConfig().save(tmp_path / "gate.yaml")
    raw = yaml.safe_load((tmp_path / "gate.yaml").read_text())
    assert "phone_link" not in raw and "cameras" not in raw


def test_device_header_is_safe_for_the_link() -> None:
    assert cameras.device_header("OAK-D Lite") == "OAK-D-Lite"
    assert cameras.device_header("/dev/video0") == "/dev/video0"
    assert cameras.device_header("") == "none" and cameras.device_header(None) == "none"
    assert cameras.device_header("a\r\nX-Evil: 1") == "a-X-Evil:-1"
