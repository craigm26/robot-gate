"""D1: the phone may ask for every camera the robot's gate.yaml names, not only wrist and oakd.

Bob's gate.yaml has ``cameras: {side: {url: http://127.0.0.1:8791}}``. The gate serves ``side``,
but the phone link's list was fixed to wrist and oakd, so ``?source=side`` got 400 through the
link. The link now takes the names from gate.yaml (read per request, like the camera switch,
with the gate's own name rule), keeps the camera on/off switch and the gate's 421 Host check,
and an unknown source at the gate answers a stable code. ``/v1/ready`` ``camera.sources`` lists
the configured names. Nothing here connects to 8791 (tests/port_guard.py refuses it).
"""

from __future__ import annotations

import os
import time
import unittest

from hitl_support import Phone
from test_hitl_authorize import make_cell
from test_phone_link_camera import FRAME, CameraOn
from test_ready import pair_phone

from robot_gate import phone_link as pl
from robot_gate.gate_yaml_edit import write_camera

BOB_GATE_YAML = "phone_link:\n  camera: true\ncameras:\n  side:\n    url: http://127.0.0.1:8791\n"


def _touch_new(path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    st = os.stat(path)
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))  # a new stat key, always


class TestLinkTakesTheNamesFromGateYaml(CameraOn):
    def setUp(self) -> None:
        super().setUp()
        _touch_new(self.cell / "gate.yaml", BOB_GATE_YAML)

    def test_side_from_gate_yaml_reaches_the_gate(self):
        _dev, bearer = self.pair()
        r = self.req("GET", f"{FRAME}?source=side", bearer=bearer)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.frames_seen(), [FRAME + "?source=side&cached=1"])
        self.assertEqual(pl.camera_sources_in_gate_yaml(self.cell), ("wrist", "oakd", "side"))

    def test_the_list_is_read_per_request(self):
        _dev, bearer = self.pair()
        _touch_new(self.cell / "gate.yaml", "phone_link:\n  camera: true\n")
        r = self.req("GET", f"{FRAME}?source=side", bearer=bearer)
        self.assertEqual((r.status, r.json()["code"]), (400, "LINK_CAMERA_SOURCE_UNKNOWN"))
        self.assertNotIn("side", r.json()["reason"])  # the words name no camera (nobody verified yet)
        _touch_new(self.cell / "gate.yaml", BOB_GATE_YAML.replace("side", "board"))
        time.sleep(0.6)
        r = self.req("GET", f"{FRAME}?source=board", bearer=bearer)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(self.frames_seen(), [FRAME + "?source=board&cached=1"])

    def test_the_gates_name_rule_and_nothing_normalised(self):
        _touch_new(self.cell / "gate.yaml", "phone_link:\n  camera: true\ncameras:\n  Side:\n    url: "
                   "http://127.0.0.1:8791\n  wrist:\n    url: x\n  9bad:\n    url: x\n  ok_2: nope\n")
        self.assertEqual(pl.camera_sources_in_gate_yaml(self.cell), ("wrist", "oakd", "side"))
        _dev, bearer = self.pair()
        for q in ("source=Side", "source=SIDE", "source=side&x=1", "source=9bad", "source=ok_2", "source=%73ide"):
            with self.subTest(query=q):
                r = self.req("GET", f"{FRAME}?{q}", bearer=bearer)
                self.assertIn(r.status, (400, 404), r.body)
        self.assertEqual(self.frames_seen(), [])
        r = self.req("GET", f"{FRAME}?source=side", bearer=bearer)
        self.assertEqual(r.status, 200, r.body)

    def test_camera_off_still_wins(self):
        _dev, bearer = self.pair()
        _touch_new(self.cell / "gate.yaml", BOB_GATE_YAML.replace("camera: true", "camera: false"))
        r = self.req("GET", f"{FRAME}?source=side", bearer=bearer)
        self.assertEqual((r.status, r.json()["code"]), (404, "LINK_CAMERA_OFF"))
        self.assertEqual(self.frames_seen(), [])

    def test_still_needs_a_bearer(self):
        r = self.req("GET", f"{FRAME}?source=side")
        self.assertEqual((r.status, r.json()["code"]), (401, "LINK_DEVICE_BEARER_REQUIRED"))


def test_no_gate_yaml_means_the_built_in_names(tmp_path) -> None:
    assert pl.camera_sources_in_gate_yaml(tmp_path) == ("wrist", "oakd")
    (tmp_path / "gate.yaml").write_text("cameras: [not, a, map\n", encoding="utf-8")
    assert pl.camera_sources_in_gate_yaml(tmp_path) == ("wrist", "oakd")


def _with_side(tmp_path, monkeypatch):
    import test_hitl_authorize as tha

    real = tha._make_workspace

    def make(root, phones):
        import dataclasses

        cfg = dataclasses.replace(real(root, phones), cameras={"side": {"url": "http://127.0.0.1:8791"}})
        cfg.save(root / "gate.yaml")
        return cfg

    monkeypatch.setattr(tha, "_make_workspace", make)
    return make_cell(tmp_path, monkeypatch)


def test_ready_lists_the_configured_names(tmp_path, monkeypatch) -> None:
    c = _with_side(tmp_path, monkeypatch)
    doc = c.client.get("/v1/ready").json()
    assert doc["camera"]["sources"] == ["wrist", "oakd", "side"]
    got = pair_phone(c, Phone("p-d1"))
    doc = c.client.get("/v1/ready", headers={"Authorization": f"Bearer {got['bearer']}"}).json()
    assert doc["camera"]["sources"] == ["wrist", "oakd", "side"]


def test_an_unknown_source_at_the_gate_has_a_stable_code_and_the_host_check_holds(tmp_path, monkeypatch) -> None:
    c = _with_side(tmp_path, monkeypatch)
    assert write_camera(c.root / "gate.yaml", True)
    got = pair_phone(c, Phone("p-d1b"))
    h = {"Authorization": f"Bearer {got['bearer']}"}
    r = c.client.get(f"{FRAME}?source=nosuch&cached=1", headers=h)
    assert r.status_code == 404 and r.json()["code"] == "CAMERA_SOURCE_UNKNOWN", r.text
    assert r.json()["sources"] == ["wrist", "oakd", "side"]
    # The 421 Host check (DNS rebinding) still comes first, for a configured name too.
    r = c.client.get(f"{FRAME}?source=side&cached=1", headers={**h, "Host": "evil.example:8785"})
    assert r.status_code == 421 and r.json()["code"] == "CAMERA_HOST_NOT_ALLOWED"


if __name__ == "__main__":
    unittest.main()
