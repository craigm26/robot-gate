"""FIXLIST-091 C2 (Q2 M2): /v1/ready camera.offered, the phone link and the gate agree.

gate.yaml ``phone_link: {camera: true}`` is the one switch. The gate refuses device bearers the
camera without it (test_rg091_camera_scope.py); here a real gate (uvicorn on a random 127.0.0.1
port, ``make_cell``: mock servos, made-up keys) sits behind a real phone link, and:

* a link started with ``--camera`` while gate.yaml does not offer the camera gives the phone 404
  ``LINK_CAMERA_OFF``, as ``/v1/ready`` says ``offered: false`` (before: a frame);
* gate.yaml turned on after the link started gives the phone a frame, as ``/v1/ready`` says
  ``offered: true`` (before: 404 until the link restarted);
* the off answer tells the person what turns the camera on (gate.yaml), not a flag that cannot.

No video device is opened; the wrist frame is put in the gate's memory by hand.
"""

from __future__ import annotations

import dataclasses
import io
import time
from pathlib import Path

import pytest
import yaml

pytest.importorskip("rcan.hitl")

from phone_link_support import LinkClient, RealGateRig  # noqa: E402

from robot_gate import phone_cli  # noqa: E402
from robot_gate import phone_link as pl  # noqa: E402

FRAME = "/v1/camera/frame.jpg"
REAL = b"\xff\xd8\xff\xe0C2-AGREE-FRAME-" + b"z" * 32 + b"\xff\xd9"


def _put(rt) -> None:
    cam = rt.camera
    with cam._lock:
        cam._latest_jpeg, cam._latest_monotonic, cam._device = REAL, time.monotonic(), "/dev/video-fake"


def _link(rig: RealGateRig, camera: bool) -> pl.PhoneLink:
    return pl.PhoneLink(pl.Config(cell_dir=rig.root, bind="127.0.0.1", port=0, upstream_port=rig.gate_port,
                                  detect_lan=False, detect_mdns=False, advertise="robot.local",
                                  log_stream=io.StringIO(), camera=camera))


def _offer_in_gate_yaml(root: Path, rig: RealGateRig) -> None:
    path = root / "gate.yaml"
    raw = (yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else None) or {}
    raw["phone_link"] = {"camera": True}
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")
    # The gate reads gate.yaml when it starts: this is the gate after its restart.
    rig.runtime.config = dataclasses.replace(rig.runtime.config, phone_link={"camera": True})


def test_link_with_the_flag_and_gate_yaml_off_agree_on_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    link = None
    try:
        rig.link.stop()
        argv = phone_cli.serve_argv(exe="robot-gate", cell=rig.root, gate_port=rig.gate_port, port=0,
                                    bind="127.0.0.1", host=None, ip=None, camera=True)
        link = _link(rig, "--camera" in argv)
        c = LinkClient(link.start())
        _r, phone = rig.runtime.device_bearers.issue(label="p", kind="phone")
        ready = c.request("GET", "/v1/ready", bearer=phone)
        assert ready.json()["camera"]["offered"] is False
        _put(rig.runtime)
        frame = c.request("GET", FRAME, bearer=phone)
        assert frame.status == 404, frame.body[:200]
        assert REAL not in frame.body
        assert frame.json()["code"] == "LINK_CAMERA_OFF"
        assert "gate.yaml" in frame.json()["reason"]
    finally:
        if link is not None:
            link.stop()
        rig.close()


def test_gate_yaml_turned_on_after_the_link_started_agrees_on_on(tmp_path: Path,
                                                                 monkeypatch: pytest.MonkeyPatch) -> None:
    rig = RealGateRig(tmp_path / "cell", monkeypatch)
    try:
        c = LinkClient(rig.link_port)  # the rig's link: started with the camera off
        _r, phone = rig.runtime.device_bearers.issue(label="p", kind="phone")
        off = c.request("GET", FRAME, bearer=phone)
        assert (off.status, off.json()["code"]) == (404, "LINK_CAMERA_OFF")
        _offer_in_gate_yaml(rig.root, rig)
        assert c.request("GET", "/v1/ready", bearer=phone).json()["camera"]["offered"] is True
        time.sleep(0.6)  # the link's per-phone frame limit
        _put(rig.runtime)
        on = c.request("GET", FRAME, bearer=phone)
        assert on.status == 200, on.body[:200]
        assert on.body == REAL
    finally:
        rig.close()


def test_the_off_words_name_gate_yaml() -> None:
    assert "gate.yaml" in pl.CAMERA_OFF_WORDS and "--camera" not in pl.CAMERA_OFF_WORDS
    assert pl.CAMERA_OFF_WORDS.startswith("Camera is off at the robot")
