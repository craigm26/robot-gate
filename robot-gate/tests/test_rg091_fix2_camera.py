"""0.9.1 fix list 2 (FIXLIST-091-2), the camera and phone link items: R2-1, the camera Host check,
the Content-Length regex, and L3 (``gripper_released`` through the phone link).

Each test failed at 20eb31d and passes with the fix it names. They are the second look's
reproductions (review-scratch R2, r2-check) turned into tests. In-process gates (``make_cell``,
mock servos, ``BOB_CAMERA_DISABLED``), a real gate under uvicorn on a random loopback port
(``RealGateRig``), a mock gate, and fake cameras on random loopback ports. A marker frame is put in
the wrist camera's memory; no video device is opened and no real port is reached.
"""

from __future__ import annotations

import dataclasses
import io
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from phone_link_support import LinkClient, RealGateRig  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_phone_link import LinkCase  # noqa: E402

from robot_gate import cameras  # noqa: E402
from robot_gate import phone_link as pl  # noqa: E402
from robot_gate.server import create_app  # noqa: E402

FRAME = "/v1/camera/frame.jpg"
ROUTES = (FRAME, "/v1/camera/stream.mjpg?max_frames=1", "/v1/camera/status")
REAL = b"\xff\xd8\xff\xe0FIX2-CAMERA-FRAME-" + b"q" * 32 + b"\xff\xd9"
LAN = ("10.0.0.9", 40000)
LOOP = ("127.0.0.1", 40001)


def _put(rt: Any) -> None:
    cam = rt.camera
    with cam._lock:
        cam._latest_jpeg, cam._latest_monotonic, cam._device = REAL, time.monotonic(), "/dev/video-fake"


def _gate_yaml(root: Path, on: bool | None) -> None:
    path = root / "gate.yaml"
    raw = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None) or {}
    if on is None:
        raw.pop("phone_link", None)
    else:
        raw["phone_link"] = {"camera": on}
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")


def _network_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, bind: str = "0.0.0.0") -> tuple[Any, Any]:
    """A gate started with the camera offered in its gate.yaml."""
    cell = make_cell(tmp_path, monkeypatch)
    _gate_yaml(tmp_path, True)
    app = create_app(tmp_path, dataclasses.replace(cell.cfg, phone_link={"camera": True}), bind_host=bind)
    return app, app.state.runtime


# --- R2-1: the gate decides from the current gate.yaml ---------------------------------------------


@pytest.mark.parametrize("change", ["false", "removed", "broken"])
def test_r2_1_turning_the_camera_off_in_gate_yaml_takes_effect_at_once_on_a_network_bind(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str) -> None:
    app, rt = _network_gate(tmp_path, monkeypatch)
    lan = TestClient(app, client=LAN, raise_server_exceptions=False)
    _rec, phone = rt.device_bearers.issue(label="p", kind="phone")
    auth = {"Authorization": f"Bearer {phone}"}
    _put(rt)
    on = lan.get(FRAME, headers=auth)
    assert on.status_code == 200 and REAL in on.content
    assert lan.get("/v1/ready", headers=auth).json()["camera"]["offered"] is True
    time.sleep(0.02)  # a new mtime for the cache
    if change == "false":
        _gate_yaml(tmp_path, False)
    elif change == "removed":
        _gate_yaml(tmp_path, None)
    else:
        (tmp_path / "gate.yaml").write_text("phone_link: {camera: true\n", encoding="utf-8")
    for route in ROUTES:
        _put(rt)
        r = lan.get(route, headers=auth)
        assert r.status_code == 404 and REAL not in r.content, (route, r.status_code)
        assert r.json()["code"] == "CAMERA_OFF"
    assert lan.get("/v1/ready", headers=auth).json()["camera"]["offered"] is False


def test_r2_1_the_link_with_its_flag_sends_no_frame_after_gate_yaml_is_turned_off(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The second look's case: a link started with --camera, a gate started with the camera on,
    then gate.yaml set false with no restart."""
    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    try:
        rig.link.cfg = dataclasses.replace(rig.link.cfg, camera=True)
        _gate_yaml(rig.root, True)
        rig.runtime.config = dataclasses.replace(rig.runtime.config, phone_link={"camera": True})
        c = LinkClient(rig.link_port)
        _r, phone = rig.runtime.device_bearers.issue(label="p", kind="phone")
        _put(rig.runtime)
        on = c.request("GET", FRAME, bearer=phone)
        assert on.status == 200 and on.body == REAL
        time.sleep(0.02)
        _gate_yaml(rig.root, False)
        time.sleep(0.6)  # the link's per-phone frame limit
        _put(rig.runtime)
        off = c.request("GET", FRAME, bearer=phone)
        assert off.status == 404 and REAL not in off.body, off.body[:200]
        assert c.request("GET", "/v1/ready", bearer=phone).json()["camera"]["offered"] is False
    finally:
        rig.close()


class TestLinkFlagAloneServesNoFrame(LinkCase):
    """The link no longer serves frames on its --camera flag alone: gate.yaml decides."""

    cfg_overrides = {"camera": True}

    def test_flag_on_and_no_gate_yaml_is_off(self) -> None:
        _dev, bearer = self.pair()
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual(r.status, 404)
        self.assertEqual(r.json()["code"], "LINK_CAMERA_OFF")
        with self.gate.lock:
            self.assertEqual([q for q in self.gate.requests if q["path"].startswith(FRAME)], [])


def test_r2_1_the_gate_yaml_read_is_cached_by_its_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _gate_yaml(tmp_path, True)
    reads = {"n": 0}
    real = pl.camera_in_gate_yaml

    def counting(cell: Path) -> bool:
        reads["n"] += 1
        return real(cell)

    monkeypatch.setattr(pl, "camera_in_gate_yaml", counting)
    for _ in range(5):
        assert cameras.camera_on_in_gate_yaml(tmp_path) is True
    assert reads["n"] <= 1
    time.sleep(0.02)
    _gate_yaml(tmp_path, False)
    assert cameras.camera_on_in_gate_yaml(tmp_path) is False
    (tmp_path / "gate.yaml").unlink()
    assert cameras.camera_on_in_gate_yaml(tmp_path) is False


# --- The camera Host check (DNS rebinding) ---------------------------------------------------------


@pytest.mark.parametrize("host", ["rebind.attacker.example:8785", "rebind.attacker.example", "evil.localhost.example:1",
                                  "127.0.0.1.attacker.example:8785", ""])
def test_host_a_camera_route_from_a_rebound_name_is_421(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                         host: str) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    loop = TestClient(cell.app, client=LOOP, raise_server_exceptions=False)
    for route in ROUTES:
        _put(cell.runtime)
        r = loop.get(route, headers={"Host": host})
        assert r.status_code == 421 and REAL not in r.content, (route, host, r.status_code)
        assert r.json()["code"] == "CAMERA_HOST_NOT_ALLOWED"


@pytest.mark.parametrize("host", ["127.0.0.1:8785", "127.0.0.1", "localhost:1234", "LOCALHOST", "[::1]:8785",
                                  "[::1]"])
def test_host_a_camera_route_by_a_loopback_name_still_answers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                               host: str) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    loop = TestClient(cell.app, client=LOOP)
    _put(cell.runtime)
    r = loop.get(FRAME, headers={"Host": host})
    assert r.status_code == 200 and r.content == REAL
    assert loop.get(ROUTES[1], headers={"Host": host}).status_code == 200
    assert loop.get(ROUTES[2], headers={"Host": host}).status_code == 200


def test_host_the_gates_own_bind_name_still_answers_a_phone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app, rt = _network_gate(tmp_path, monkeypatch, bind="192.168.1.50")
    lan = TestClient(app, client=LAN, raise_server_exceptions=False)
    _rec, phone = rt.device_bearers.issue(label="p", kind="phone")
    _put(rt)
    r = lan.get(FRAME, headers={"Authorization": f"Bearer {phone}", "Host": "192.168.1.50:8785"})
    assert r.status_code == 200 and r.content == REAL
    r = lan.get(FRAME, headers={"Authorization": f"Bearer {phone}", "Host": "rebind.attacker.example:8785"})
    assert r.status_code == 421


def test_host_only_the_camera_routes_check_it_stops_still_answer(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    loop = TestClient(cell.app, client=LOOP)
    h = {"Host": "rebind.attacker.example:8785"}
    assert loop.get("/v1/health", headers=h).status_code == 200
    r = loop.post("/v1/hold", json={"reason": "x"}, headers=h)
    assert r.status_code == 200 and r.json()["hold_latched"] is True


def test_host_the_phone_link_still_gets_frames_from_a_real_gate(tmp_path: Path,
                                                                monkeypatch: pytest.MonkeyPatch) -> None:
    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    try:
        _gate_yaml(rig.root, True)
        c = LinkClient(rig.link_port)
        _r, phone = rig.runtime.device_bearers.issue(label="p", kind="phone")
        _put(rig.runtime)
        r = c.request("GET", FRAME, bearer=phone)
        assert r.status == 200 and r.body == REAL
        assert c.request("POST", "/v1/hold", body=b"{}").status == 200
    finally:
        rig.close()


# --- The Content-Length regex of the camera fetch -------------------------------------------------


JPEG = b"\xff\xd8" + b"x" * 500 + b"\xff\xd9"


def _keepalive_camera(content_length_last: bool) -> tuple[socket.socket, list[socket.socket]]:
    """A camera on a random loopback port that ignores ``Connection: close`` (keeps the
    connection open) and puts Content-Length before or after another header."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    conns: list[socket.socket] = []

    def run() -> None:
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            conns.append(c)
            c.recv(4096)
            hdr = [b"HTTP/1.1 200 OK", b"Content-Type: image/jpeg"]
            pair = [b"X-Camera-Device: fake", b"Content-Length: %d" % len(JPEG)]
            hdr += pair if content_length_last else pair[::-1]
            c.sendall(b"\r\n".join(hdr) + b"\r\n\r\n" + JPEG)

    threading.Thread(target=run, daemon=True).start()
    return s, conns


@pytest.mark.parametrize("content_length_last", [True, False])
def test_cl_a_keepalive_camera_frame_is_read_whatever_the_header_order(content_length_last: bool) -> None:
    srv, conns = _keepalive_camera(content_length_last)
    try:
        src = cameras.HttpFrameSource("t", f"http://127.0.0.1:{srv.getsockname()[1]}")
        t0 = time.monotonic()
        jpeg, connected, _dev, _age, err = src.frame(cached_only=False)
        took = time.monotonic() - t0
        assert connected is True and jpeg == JPEG, err
        assert took < 0.3, f"the frame waited for the deadline ({took:.3f} s)"
    finally:
        srv.close()
        for c in conns:
            c.close()


# --- L3: gripper_released passes through the phone link's paired stop reply -----------------------


class TestStopReplyCarriesGripperReleased(LinkCase):
    def test_paired_stop_reply_has_gripper_released(self) -> None:
        _dev, bearer = self.pair()
        for value in (True, False, "not_needed", "in_progress"):
            with self.subTest(value=value):
                self.gate.answers["/v1/hold"] = (200, {"hold_latched": True, "estop_latched": True,
                                                       "gripper_released": value})
                r = self.req("POST", "/v1/hold", body=b"{}", bearer=bearer)
                self.assertEqual(r.status, 200)
                self.assertEqual(r.json().get("gripper_released"), value)

    def test_unpaired_stop_reply_still_has_no_gripper_released(self) -> None:
        self.gate.answers["/v1/hold"] = (200, {"hold_latched": True, "gripper_released": True})
        r = self.req("POST", "/v1/hold", body=b"{}")
        self.assertEqual(r.json(), {"hold_latched": True})
