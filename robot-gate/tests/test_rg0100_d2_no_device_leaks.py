"""D2: nothing that names a device reaches a paired phone.

A paired phone (a device bearer, through the phone link or straight) used to get the wrist
camera's device path in ``X-Camera-Device`` (``/dev/video0``, or a by-id name that carries the
camera's serial number), ``/v1/ready`` ``live_check.serial_port`` and ``serial_by_id`` (by-id
paths with the servo adapter's serial), sidecar URLs with their ports in ``/v1/status`` and
``/v1/health``, and an offline placeholder JPEG that printed device paths. Now: a product label,
redacted fields, hidden strings and fixed words. Callers on the robot itself (loopback, no
device bearer) get what they got before.
"""

from __future__ import annotations

import re
import time
import unittest

from hitl_support import Phone
from hold_support import build_cell
from test_phone_link_camera import FRAME, CameraOn
from test_ready import pair_phone

from robot_gate import cameras as C
from robot_gate import phone_link as pl
from robot_gate.gate_yaml_edit import write_camera
from robot_gate.serial_port import SOURCE_BY_ID, ServoPortChoice
from robot_gate.server import GripperCameraManager

SERIAL_ADAPTER = "/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0-5A7B012345"
BRIO = "/dev/v4l/by-id/usb-046d_Brio_101_2624AP7552U8-video-index0"
#: What must never be in a reply to a phone: device paths, by-id names, loopback ports and the
#: two serial numbers above.
LEAK = re.compile(r"/dev/|by-id|127\.0\.0\.1:|localhost:|5A7B012345|2624AP7552U8|ttyUSB|video0")


def _leaky_cell(tmp_path, monkeypatch):
    c = build_cell(tmp_path, monkeypatch)
    c.runtime.servo_port_choice = ServoPortChoice(
        port=SERIAL_ADAPTER, source=SOURCE_BY_ID, aliases=(SERIAL_ADAPTER, "/dev/ttyUSB0"), candidates=2,
        by_id=({"path": SERIAL_ADAPTER, "device": "/dev/ttyUSB0", "servo_adapter": True},),
        not_chosen_reason=f"two adapters, one is {SERIAL_ADAPTER}",
    )
    # Servo telemetry as a live read leaves it: the port and source name the adapter.
    assert c.console.get("/v1/servos/read").status_code == 200
    tel = c.runtime.latest_servo_telemetry
    tel["port"] = SERIAL_ADAPTER
    tel["source"] = f"bob_sts3215_readonly:{SERIAL_ADAPTER}"
    tel["error"] = f"could not open {SERIAL_ADAPTER}"
    return c


def test_every_get_a_phone_may_make_carries_no_device_name(tmp_path, monkeypatch) -> None:
    c = _leaky_cell(tmp_path, monkeypatch)
    got = pair_phone(c, Phone("p-d2"))
    h = {"Authorization": f"Bearer {got['bearer']}"}
    checked = 0
    for method, path in sorted(pl.BEARER_ROUTES):
        if method != "GET" or path.startswith("/v1/camera"):
            continue
        r = c.console.get(path, headers=h)
        assert r.status_code < 500, (path, r.status_code)
        assert not LEAK.search(r.text), (path, LEAK.findall(r.text))
        checked += 1
    assert checked >= 8
    lc = c.console.get("/v1/ready", headers=h).json()["live_check"]
    assert lc["serial_port"] is None and lc["serial_port_set"] is True
    assert lc["serial_by_id"] == [] and lc["serial_not_chosen_reason"] is None


def test_callers_on_the_robot_still_get_the_port(tmp_path, monkeypatch) -> None:
    c = _leaky_cell(tmp_path, monkeypatch)
    lc = c.console.get("/v1/ready").json()["live_check"]
    assert lc["serial_port"] == SERIAL_ADAPTER and lc["serial_by_id"][0]["path"] == SERIAL_ADAPTER
    assert "serial_port_set" not in lc
    st = c.console.get("/v1/health").text
    assert "127.0.0.1:" in st  # the watchdog URL, unchanged for the robot's own callers


def test_the_gate_sends_a_phone_a_camera_label_and_the_robot_the_device(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    assert write_camera(c.root / "gate.yaml", True)
    wrist = c.runtime.cameras.wrist
    frame = wrist.render_placeholder_jpeg("x")
    monkeypatch.setattr(wrist, "get_frame_with_age", lambda **_kw: (frame, True, BRIO, 12))
    got = pair_phone(c, Phone("p-d2c"))
    r = c.console.get(FRAME + "?cached=1", headers={"Authorization": f"Bearer {got['bearer']}"})
    assert r.status_code == 200, r.text
    assert r.headers["x-camera-device"] == "Logitech Brio 101"
    r2 = c.console.get(FRAME + "?cached=1")
    assert r2.status_code == 200 and "by-id" in r2.headers["x-camera-device"]


def test_labels_never_carry_a_path_or_a_serial() -> None:
    cases = {
        BRIO: "Logitech Brio 101",
        "usb-046d_Brio_101_2624AP7552U8-video-index0": "Logitech Brio 101",
        "/dev/video0": "USB camera",
        "configured:video0": "USB camera",
        "OAK-D-Lite": "OAK-D-Lite",
        "14442C10D13EABCE00": "USB camera",
        "": "USB camera",
    }
    for raw, want in cases.items():
        assert C.camera_product_label(raw) == want, raw
        assert not LEAK.search(C.camera_product_label(raw))
    assert C.camera_product_label(None, "OAK-D-Lite") == "OAK-D-Lite"
    assert C.scrub_for_device({"a": [f"port {SERIAL_ADAPTER}", "http://127.0.0.1:8791", "ok"]}) == {
        "a": ["port (hidden from phones)", "(hidden from phones)", "ok"]}  # only the device part (G1)


def test_the_offline_placeholder_prints_no_path_or_url(monkeypatch) -> None:
    for err in ("unable to read frames from candidates: ['/dev/video0', '/dev/video1']",
                f"ConnectionRefusedError: http://127.0.0.1:8791 {BRIO}", "Gripper camera offline", ""):
        lines = GripperCameraManager.placeholder_lines(err)
        assert not any(LEAK.search(ln) or "/dev" in ln for ln in lines), (err, lines)
    drawn: list[str] = []
    from PIL import ImageDraw

    real_text = ImageDraw.ImageDraw.text

    def spy(self, xy, text, *a, **kw):
        drawn.append(str(text))
        return real_text(self, xy, text, *a, **kw)

    monkeypatch.setattr(ImageDraw.ImageDraw, "text", spy)
    mgr = GripperCameraManager.__new__(GripperCameraManager)
    mgr._width, mgr._height = 640, 480
    jpeg = mgr.render_placeholder_jpeg("unable to read frames from candidates: ['/dev/video0']")
    assert jpeg.startswith(b"\xff\xd8") and drawn
    assert not any(LEAK.search(t) or "/dev" in t for t in drawn), drawn


def test_an_offline_http_camera_placeholder_has_fixed_words(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    seen: list[str] = []
    wrist = c.runtime.cameras.wrist
    monkeypatch.setattr(wrist, "render_placeholder_jpeg", lambda sub="": seen.append(sub) or b"\xff\xd8\xff\xd9")
    src = c.runtime.cameras.http["oakd"]
    monkeypatch.setattr(src, "frame", lambda **_kw: (None, False, BRIO, None,
                                                      f"ConnectionRefusedError: http://127.0.0.1:8787 {BRIO}"))
    got = c.runtime.cameras.frame("oakd", cached_only=True)
    assert got is not None and got["connected"] is False and got["label"] == "Logitech Brio 101"
    assert seen == ["Overhead camera (OAK-D) offline"]


class TestTheLinkSendsOnlyALabel(CameraOn):
    def test_a_by_id_device_from_an_older_gate_becomes_a_label(self):
        _dev, bearer = self.pair()
        for raw, want in ((BRIO, "Logitech Brio 101"), ("/dev/video0", "USB camera")):
            self.gate.camera_headers = [("X-Camera-Connected", "true"), ("X-Camera-Device", raw),
                                        ("X-Camera-Frame-Age-Ms", "5")]
            r = self.req("GET", FRAME, bearer=bearer)
            self.assertEqual(r.status, 200, r.body)
            self.assertEqual(r.headers["x-camera-device"], want)
            time.sleep(0.55)  # stay under 2 frames per second


if __name__ == "__main__":
    unittest.main()
