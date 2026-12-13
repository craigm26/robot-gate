"""H1: a device bearer (a paired phone) gets only JSON, a JPEG or PNG frame, or the MJPEG camera
stream from the gate, whatever route it calls and however it gets there (robot-gate 0.10.0, fix
round 3).

Round 2 scrubbed every JSON reply, but any other reply went out as it was. On a network bind a
paired phone's bearer could call ``GET /v1/compliance-pack`` and get a zip whose
``gate_receipt.json`` holds the by-id servo port and the adapter's serial number, and ``GET /``
or ``/console`` (the HTML console) names ``/dev/ttyACM0``. Now the gate keeps an allow-list of
reply types for device bearers and refuses every other one with ``DEVICE_REPLY_TYPE_REFUSED``;
the compliance pack and the console are refused before they run. The phone link refuses the
same way whatever an older gate sends.

The sweeps are built from ``app.routes``: every route, every method, success and error paths,
every content type (a zip is unpacked), bodies and headers, directly and through a real
``PhoneLink`` in front of a real gate. Everything is in process or on random 127.0.0.1 ports:
mock servos, throwaway keys, no serial device, no real gate.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient
from hitl_support import Phone
from test_phone_link import LinkCase
from test_ready import pair_phone
from test_rg0100_d2_no_device_leaks import SERIAL_ADAPTER, _leaky_cell

from robot_gate import device_auth as da
from robot_gate import phone_link as pl
from robot_gate.server import FeetechSTS3215Bus, create_app

FAKE_SERIAL = "5A7B012345"
NEVER = ("/dev/", "by-id", "127.0.0.1:", "[::1]:", "localhost:", FAKE_SERIAL, "SN0001", "ttyUSB", "ttyACM")
ALLOWED = ("application/json", "image/jpeg", "image/png", "multipart/x-mixed-replace")
REFUSED = "DEVICE_REPLY_TYPE_REFUSED"


def _leaks(text: str) -> list[str]:
    return [w for w in NEVER if w.lower() in text.lower()]


def _real_like_read(self: Any, **kw: Any) -> dict[str, Any]:
    from test_hitl_authorize import _healthy_servos

    port = kw.get("port") or self.default_port
    d = dict(_healthy_servos())
    d["port"] = port
    d["source"] = f"bob_sts3215_readonly:{port}"
    return d


def _cant_open(self: Any, **kw: Any) -> dict[str, Any]:
    raise RuntimeError(f"could not open port {SERIAL_ADAPTER}: [Errno 2] No such file or directory")


def _media(ctype: str | None) -> str:
    return (ctype or "").split(";", 1)[0].strip().lower()


def _scan(status: int, headers: dict[str, str], body: bytes) -> list[str]:
    """Device words anywhere in a reply (body of any content type, a zip unpacked, headers), and
    a reply type a device bearer must never get."""
    found = [f"body: {w}" for w in _leaks(body.decode("utf-8", "replace"))]
    for k, v in headers.items():
        found += [f"header {k}: {w}" for w in _leaks(f"{k}: {v}")]
    ctype = _media(headers.get("content-type"))
    if body and ctype not in ALLOWED:
        found.append(f"reply type {ctype or '(none)'}")
    if body[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            for n in zf.namelist():
                found += [f"zip {n}: {w}" for w in _leaks(n + zf.read(n).decode("utf-8", "replace"))]
    return found


def _fill(path: str) -> str:
    return re.sub(r"\{[^}]+\}", "x", path)


#: Bodies for every POST: empty, the live check, a move, a skill, an approval quoting the port,
#: chat words. Success and error paths both.
POST_BODIES: tuple[dict[str, Any], ...] = (
    {},
    {"live": True},
    {"kind": "bob.move", "args": {"pose": "ready"}, "model_id": "test/model"},
    {"skill_name": "sweep"},
    {"plan_hash": "0" * 64, "authorization": {"x": SERIAL_ADAPTER}},
    {"text": "move to ready"},
)


def _route_calls(app: Any) -> list[tuple[str, str]]:
    """Every (method, path) the app serves, from ``app.routes``; a GET also as HEAD. The stops
    come last (a HOLD changes what later replies say)."""
    calls: set[tuple[str, str]] = set()
    for r in app.routes:
        methods = getattr(r, "methods", None) or set()
        path = getattr(r, "path", None)
        if not path:
            continue
        for m in methods:
            calls.add((m, path))
            if m == "GET":
                calls.add(("HEAD", path))
    stops = {c for c in calls if c[1] in da.STOP_ROUTES}
    return sorted(calls - stops) + sorted(stops)


def _leaky_with_receipt(tmp_path: Any, monkeypatch: Any) -> Any:
    """The D2 leaky cell, with the robot's own live check run first (as go-live does) so the
    signed gate receipt on disk names the by-id port."""
    c = _leaky_cell(tmp_path, monkeypatch)
    c.runtime.servo_bus.default_port = SERIAL_ADAPTER
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _real_like_read)
    r = c.console.post("/v1/check", json={"live": True})
    assert r.status_code == 200 and SERIAL_ADAPTER in r.text, r.text[:400]
    return c


def _phone_headers(c: Any, name: str) -> dict[str, str]:
    got = pair_phone(c, Phone(name))
    return {"Authorization": f"Bearer {got['bearer']}"}


# --- the allow-list itself ----------------------------------------------------------------------


def test_the_allow_list_names_json_frames_and_the_stream_only() -> None:
    for ok in ("application/json", "application/json; charset=utf-8", "image/jpeg", "image/png",
               "multipart/x-mixed-replace; boundary=frame", "Application/JSON"):
        assert da.device_reply_type_allowed(ok), ok
    for bad in ("application/zip", "text/html; charset=utf-8", "text/plain", "application/octet-stream",
                "", None, "application/jsonx", "image/svg+xml", "multipart/form-data", "text/event-stream"):
        assert not da.device_reply_type_allowed(bad), bad
    assert da.DEVICE_REPLY_TYPE_REFUSED == REFUSED
    for path in ("/", "/console", "/v1/compliance-pack"):
        assert path in da.DEVICE_REFUSED_PATHS


# --- straight at the gate -------------------------------------------------------------------------


def test_the_compliance_pack_is_refused_to_a_phone_on_a_network_bind(tmp_path, monkeypatch) -> None:
    c = _leaky_with_receipt(tmp_path, monkeypatch)
    h = _phone_headers(c, "p-h1-pack")
    app = create_app(c.root, c.cfg, bind_host="0.0.0.0")
    try:
        remote = TestClient(app, client=("192.168.1.50", 50123), raise_server_exceptions=False)
        for method in ("GET", "HEAD"):
            r = remote.request(method, "/v1/compliance-pack", headers=h)
            assert r.status_code == 403, (method, r.status_code, r.headers.get("content-type"))
            assert _media(r.headers.get("content-type")) == "application/json"
            assert not _scan(r.status_code, dict(r.headers), r.content), _scan(r.status_code, dict(r.headers), r.content)
            if method == "GET":
                doc = r.json()
                assert doc["code"] == REFUSED and doc["decision"] == "DENY"
                assert "robot" in doc["reason"]
        for path in ("/", "/console"):
            r = remote.get(path, headers=h)
            assert r.status_code == 403 and r.json()["code"] == REFUSED, (path, r.status_code)
            assert "ttyACM" not in r.text
    finally:
        app.state.runtime.shutdown()


def test_the_robot_itself_still_gets_the_pack_and_the_console(tmp_path, monkeypatch) -> None:
    c = _leaky_with_receipt(tmp_path, monkeypatch)
    r = c.console.get("/v1/compliance-pack")
    assert r.status_code == 200 and _media(r.headers.get("content-type")) == "application/zip"
    with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
        assert any(n.endswith("gate_receipt.json") for n in zf.namelist())
    page = c.console.get("/")
    assert page.status_code == 200 and _media(page.headers.get("content-type")) == "text/html"


def test_an_error_inside_a_route_reaches_a_phone_as_json(tmp_path, monkeypatch) -> None:
    c = _leaky_cell(tmp_path, monkeypatch)
    c.runtime.servo_bus.default_port = SERIAL_ADAPTER
    h = _phone_headers(c, "p-h1-500")
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _cant_open)
    raw = TestClient(c.app, client=("127.0.0.1", 50001), raise_server_exceptions=False)
    r = raw.get("/v1/servos/read", headers=h)
    assert r.status_code >= 400
    assert _media(r.headers.get("content-type")) == "application/json", (r.status_code, r.headers, r.text[:200])
    assert not _scan(r.status_code, dict(r.headers), r.content)


@pytest.mark.parametrize("variant", ["port_opens", "port_fails"])
def test_every_route_every_method_straight_at_the_gate(tmp_path, monkeypatch, variant) -> None:
    c = _leaky_with_receipt(tmp_path, monkeypatch)
    if variant == "port_fails":
        monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _cant_open)
    tel = c.runtime.latest_servo_telemetry
    tel["error"] = f"could not open {SERIAL_ADAPTER}; http://[::1]:8788 localhost:8791 SN0001 127.0.0.2:8787"
    h = _phone_headers(c, f"p-h1-{variant}")
    raw = TestClient(c.app, client=("127.0.0.1", 50001), raise_server_exceptions=False)
    leaks: dict[str, list[str]] = {}
    counted = {"GET": 0, "HEAD": 0, "POST": 0}
    refused: set[str] = set()
    for method, path in _route_calls(c.app):
        p = _fill(path)
        if path.endswith(".mjpg"):
            p += "?max_frames=1"
        if method == "POST":
            bodies: tuple[dict[str, Any] | None, ...] = POST_BODIES
        else:
            bodies = (None,)
        for b in bodies:
            r = raw.request(method, p, headers=h, json=b)
            found = _scan(r.status_code, dict(r.headers), r.content)
            if found:
                leaks[f"{method} {p} {json.dumps(b)} -> {r.status_code}"] = found
            counted[method] = counted.get(method, 0) + 1
            if method == "GET" and r.status_code == 403 and r.json().get("code") == REFUSED:
                refused.add(path)
    assert not leaks, leaks
    assert counted["GET"] >= 30 and counted["POST"] >= 250, counted
    assert refused == set(da.DEVICE_REFUSED_PATHS), refused


def test_the_camera_stream_still_reaches_a_phone(tmp_path, monkeypatch) -> None:
    import dataclasses

    c = _leaky_cell(tmp_path, monkeypatch)
    (c.root / "gate.yaml").write_text("phone_link:\n  camera: true\n", encoding="utf-8")
    c.runtime.config = dataclasses.replace(c.runtime.config, phone_link={"camera": True})
    h = _phone_headers(c, "p-h1-stream")
    r = c.console.get("/v1/camera/stream.mjpg?max_frames=1", headers=h)
    assert r.status_code == 200, r.text[:300]
    assert _media(r.headers.get("content-type")) == "multipart/x-mixed-replace"
    assert r.content.startswith(b"--frame")
    f = c.console.get("/v1/camera/frame.jpg", headers=h)
    assert f.status_code == 200 and _media(f.headers.get("content-type")) == "image/jpeg"


# --- through a real phone link ------------------------------------------------------------------------


def test_every_route_every_method_through_a_real_phone_link(tmp_path, monkeypatch) -> None:
    from phone_link_support import LinkClient, RealGateRig

    from robot_gate.serial_port import SOURCE_BY_ID, ServoPortChoice

    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    try:
        rt = rig.runtime
        rt.servo_port_choice = ServoPortChoice(
            port=SERIAL_ADAPTER, source=SOURCE_BY_ID, aliases=(SERIAL_ADAPTER, "/dev/ttyUSB0"), candidates=2,
            by_id=({"path": SERIAL_ADAPTER, "device": "/dev/ttyUSB0", "servo_adapter": True},),
            not_chosen_reason=f"two adapters, one is {SERIAL_ADAPTER}",
        )
        rt.servo_bus.default_port = SERIAL_ADAPTER
        monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _real_like_read)
        tel = dict(_real_like_read(rt.servo_bus))
        tel["error"] = f"could not open {SERIAL_ADAPTER}; http://[::1]:8788 SN0001"
        rt.latest_servo_telemetry = tel
        _r, phone = rt.device_bearers.issue(label="p", kind="phone")
        c = LinkClient(rig.link_port)
        leaks: dict[str, list[str]] = {}
        n = 0
        for method, path in _route_calls(rig.app):
            p = _fill(path)
            body = json.dumps({"live": True} if path == "/v1/check" else {}).encode() if method == "POST" else None
            r = c.request(method, p, body=body, bearer=phone)
            n += 1
            found = _scan(r.status, r.headers, r.body if method != "HEAD" else b"")
            if found:
                leaks[f"{method} {p} -> {r.status}"] = found
        assert not leaks, leaks
        assert n >= 100, n
    finally:
        rig.close()


class TestTheLinkRefusesOtherReplyTypes(LinkCase):
    """Whatever an older gate sends on a route the link forwards: only the allow-list reaches the
    phone; a zip, a page, text or bytes become DEVICE_REPLY_TYPE_REFUSED."""

    def test_a_zip_a_page_text_or_bytes_is_refused(self) -> None:
        _dev, bearer = self.pair()
        for ctype in ("application/zip", "text/html; charset=utf-8", "text/plain", "application/octet-stream"):
            self.gate.answers["/v1/status"] = (200, {"detail": f"port {SERIAL_ADAPTER}"}, ctype)
            r = self.req("GET", "/v1/status", bearer=bearer)
            self.assertEqual(r.status, 403, (ctype, r.status, r.body[:200]))
            self.assertEqual(r.json()["code"], REFUSED, ctype)
            self.assertEqual(_media(r.headers.get("content-type")), "application/json")
            self.assertEqual(_leaks(r.body.decode("utf-8", "replace")), [], ctype)

    def test_a_json_reply_still_goes_on(self) -> None:
        _dev, bearer = self.pair()
        self.gate.answers["/v1/status"] = (200, {"ok": True}, "application/json")
        r = self.req("GET", "/v1/status", bearer=bearer)
        self.assertEqual((r.status, r.json()), (200, {"ok": True}))

    def test_the_link_and_the_gate_share_one_allow_list(self) -> None:
        self.assertIs(pl.device_reply_type_allowed, da.device_reply_type_allowed)
