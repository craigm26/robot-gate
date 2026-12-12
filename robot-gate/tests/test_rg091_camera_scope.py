"""FIXLIST-091 C1 and C2: who gets the camera from the gate itself.

C1 (Q2 H1): every camera route (``frame.jpg``, ``stream.mjpg``, ``status``) needs the camera scope
for a device bearer, on every bind. Before, only ``frame.jpg`` did, so a Watch, glasses or agent
bearer got live frames from ``stream.mjpg`` on a network-bound gate.

C2 (Q2 M2, M3): the gate refuses camera routes to device bearers unless gate.yaml offers the camera
(``phone_link: {camera: true}``), so ``/v1/ready`` ``camera.offered``, the phone link and a network
bind agree.

Unchanged: a caller on this machine with no bearer (the workbench, the chess bridge) and the
GRAFT_API_TOKEN holder still get frames. In-process gates (``make_cell``: mock servos,
``BOB_CAMERA_DISABLED``); a marker frame is put in the wrist camera's memory; no video device is
opened and no sidecar port is reached.
"""

from __future__ import annotations

import dataclasses
import time
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from phone_link_support import mark_provisional  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402

from robot_gate import device_auth as da  # noqa: E402
from robot_gate.server import create_app  # noqa: E402

LAN = ("10.0.0.9", 40000)
LOOP = ("127.0.0.1", 40001)
REAL = b"\xff\xd8\xff\xe0C1C2-HOME-FRAME-" + b"y" * 32 + b"\xff\xd9"
ROUTES = ("/v1/camera/frame.jpg", "/v1/camera/stream.mjpg?max_frames=1", "/v1/camera/status")


def _put(rt: Any) -> None:
    cam = rt.camera
    with cam._lock:
        cam._latest_jpeg, cam._latest_monotonic, cam._device = REAL, time.monotonic(), "/dev/video-fake"


def _gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, bind: str, offered: bool) -> tuple[Any, Any]:
    cell = make_cell(tmp_path, monkeypatch)
    cfg = dataclasses.replace(cell.cfg, phone_link={"camera": True}) if offered else cell.cfg
    if offered:  # the gate decides from its current gate.yaml (FIXLIST-091-2 R2-1)
        (tmp_path / "gate.yaml").write_text("phone_link:\n  camera: true\n", encoding="utf-8")
    app = create_app(tmp_path, cfg, bind_host=bind)
    return app, app.state.runtime


def _ask(client: TestClient, rt: Any, route: str, token: str | None) -> tuple[int, bool, dict]:
    _put(rt)
    r = client.get(route, headers={"Authorization": f"Bearer {token}"} if token else {})
    try:
        body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    except ValueError:
        body = {}
    return r.status_code, REAL in r.content, body


# --- C1: the camera scope on every camera route ------------------------------------------------


def test_required_scope_is_camera_on_every_camera_route() -> None:
    for path in ("/v1/camera/frame.jpg", "/v1/camera/stream.mjpg", "/v1/camera/status"):
        assert da.required_scope("GET", path) == da.SCOPE_CAMERA, path
    assert da.required_scope("GET", "/v1/ready") == da.SCOPE_READ


@pytest.mark.parametrize("bind, client_addr", [("0.0.0.0", LAN), ("0.0.0.0", LOOP), ("127.0.0.1", LOOP)])
@pytest.mark.parametrize("kind", ["watch", "glasses", "agent"])
def test_no_bearer_without_the_camera_scope_gets_a_camera_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                bind: str, client_addr: tuple, kind: str) -> None:
    app, rt = _gate(tmp_path, monkeypatch, bind=bind, offered=True)
    client = TestClient(app, client=client_addr, raise_server_exceptions=False)
    _rec, tok = rt.device_bearers.issue(label=kind, kind=kind)
    for route in ROUTES:
        status, real, body = _ask(client, rt, route, tok)
        assert (status, real) == (403, False), (route, status, body)
        assert body.get("code") == "DEVICE_SCOPE_DENIED", body
    # The same bearer still reads what it may read.
    assert client.get("/v1/ready", headers={"Authorization": f"Bearer {tok}"}).status_code == 200


@pytest.mark.parametrize("bind, client_addr", [("0.0.0.0", LAN), ("127.0.0.1", LOOP)])
def test_a_phone_gets_every_camera_route_when_offered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                      bind: str, client_addr: tuple) -> None:
    app, rt = _gate(tmp_path, monkeypatch, bind=bind, offered=True)
    client = TestClient(app, client=client_addr, raise_server_exceptions=False)
    _rec, tok = rt.device_bearers.issue(label="p", kind="phone")
    assert _ask(client, rt, ROUTES[0], tok)[:2] == (200, True)
    assert _ask(client, rt, ROUTES[1], tok)[:2] == (200, True)
    assert _ask(client, rt, ROUTES[2], tok)[0] == 200


@pytest.mark.parametrize("bind", ["0.0.0.0", "127.0.0.1"])
def test_an_unknown_revoked_or_provisional_bearer_gets_no_frame_on_loopback(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bind: str) -> None:
    app, rt = _gate(tmp_path, monkeypatch, bind=bind, offered=True)
    loop = TestClient(app, client=LOOP, raise_server_exceptions=False)
    assert _ask(loop, rt, ROUTES[0], "rgd_" + "x" * 43)[:2] == (401, False)
    rec, tok = rt.device_bearers.issue(label="p", kind="phone")
    rt.device_bearers.revoke(rec.device_id)
    assert _ask(loop, rt, ROUTES[1], tok)[:2] == (401, False)
    rec2, tok2 = rt.device_bearers.issue(label="p2", kind="phone")
    mark_provisional(rt.device_bearers.path, rec2.device_id)
    status, real, body = _ask(loop, rt, ROUTES[0], tok2)
    assert (status, real, body.get("code")) == (403, False, "DEVICE_PROVISIONAL")


@pytest.mark.parametrize("offered", [False, True])
def test_the_loopback_workbench_still_gets_frames_without_a_bearer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                   offered: bool) -> None:
    app, rt = _gate(tmp_path, monkeypatch, bind="127.0.0.1", offered=offered)
    loop = TestClient(app, client=LOOP)
    for route in ROUTES[:2]:
        assert _ask(loop, rt, route, None)[:2] == (200, True), route
    assert _ask(loop, rt, ROUTES[2], None)[0] == 200


# --- C2: the gate's own off switch for device bearers ------------------------------------------


@pytest.mark.parametrize("bind, client_addr", [("0.0.0.0", LAN), ("0.0.0.0", LOOP), ("127.0.0.1", LOOP)])
def test_a_phone_gets_no_camera_route_when_not_offered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                       bind: str, client_addr: tuple) -> None:
    app, rt = _gate(tmp_path, monkeypatch, bind=bind, offered=False)
    client = TestClient(app, client=client_addr, raise_server_exceptions=False)
    assert TestClient(app, client=LOOP).get("/v1/ready").json()["camera"]["offered"] is False
    _rec, tok = rt.device_bearers.issue(label="p", kind="phone")
    for route in ROUTES:
        status, real, body = _ask(client, rt, route, tok)
        assert (status, real, body.get("code")) == (404, False, "CAMERA_OFF"), (route, status, body)
        assert "Camera is off at the robot" in body.get("reason", "")


def test_the_api_token_holder_is_unchanged_on_a_network_bind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cell = make_cell(tmp_path, monkeypatch)
    app = create_app(tmp_path, cell.cfg, bind_host="0.0.0.0", api_token="t" * 40)
    rt = app.state.runtime
    lan = TestClient(app, client=LAN)
    status, real, _ = _ask(lan, rt, ROUTES[0], "t" * 40)
    assert (status, real) == (200, True)
