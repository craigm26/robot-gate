"""The camera frame through the phone link (robot-gate 0.9.1, SPEC section 1 of the cockpit visibility plan).

GET /v1/camera/frame.jpg with an optional ?source=wrist|oakd, for a paired phone's bearer with the
camera scope, only when the camera is turned on at the robot. The link always asks the gate for a
cached frame (cached=1), waits at most 0.6 s for it, passes on three X-Camera-* headers and drops
every other upstream header, limits frames per device on their own limiter and in-flight slots,
and writes one line when a device starts viewing and one when it stops.

Everything binds 127.0.0.1 on random ports: the mock gate of tests/phone_link_support.py answers
the frame; no camera, gate or phone is real.
"""

from __future__ import annotations

import json
import threading
import time
import unittest

from phone_link_support import mark_provisional
from test_phone_link import LinkCase

from robot_gate import phone_link as pl
from robot_gate import device_auth as da
from robot_gate.device_auth import DEVICE_BEARERS_REL, DEVICE_KIND_SCOPES

FRAME = "/v1/camera/frame.jpg"


def _hand_issue(case: LinkCase, kind: str, scopes: tuple[str, ...] | None = None) -> tuple[str, str]:
    """A device of ``kind`` the mock gate lists, issued straight into its bearer store; with
    ``scopes`` given, the record in the file is rewritten to hold exactly those (an older gate's
    record, or a narrowed one)."""
    rec, bearer = case.gate.store.issue(label=f"test {kind}", kind=kind)
    with case.gate.lock:
        case.gate.devices[rec.device_id] = {"revoked": False, "kind": kind, "label": rec.label}
    if scopes is not None:
        path = case.cell / DEVICE_BEARERS_REL
        doc = json.loads(path.read_text(encoding="utf-8"))
        for item in doc["devices"]:
            if item["device_id"] == rec.device_id:
                item["scopes"] = list(scopes)
        tmp = path.with_name(path.name + ".tmp-test")
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(path)
    return rec.device_id, bearer


#: A phone record exactly as robot-gate 0.9.0 wrote it: the five phone scopes, no camera.
SCOPES_090_PHONE = ("read", "propose", "authorize", "heartbeat", "hold")


class CameraOn(LinkCase):
    cfg_overrides = {"camera": True}

    def setUp(self) -> None:
        super().setUp()
        # The camera is on only in gate.yaml; the link's flag alone serves nothing (FIXLIST-091-2 R2-1).
        (self.cell / "gate.yaml").write_text("phone_link:\n  camera: true\n", encoding="utf-8")

    def frames_seen(self) -> list[str]:
        with self.gate.lock:
            return [r["path"] for r in self.gate.requests if r["path"].startswith(FRAME)]


class TestCameraRouteIsListed(unittest.TestCase):
    def test_route_is_a_bearer_route(self):
        self.assertIn(("GET", FRAME), pl.BEARER_ROUTES)
        self.assertEqual(pl.CAMERA, ("GET", FRAME))
        self.assertNotIn(("GET", "/v1/camera/stream.mjpg"), pl.ALLOWED_ROUTES)
        self.assertNotIn(("GET", "/v1/camera/status"), pl.ALLOWED_ROUTES)

    def test_defaults(self):
        cfg = pl.Config()
        self.assertFalse(cfg.camera, "the camera is off unless turned on at the robot")
        self.assertEqual(cfg.camera_timeout, 0.6)
        self.assertEqual((cfg.camera_rate_per_s, cfg.camera_rate_burst), (2.0, 2))
        self.assertEqual(cfg.camera_view_idle_s, 60.0)
        self.assertEqual(pl.CAMERA_SOURCES, ("wrist", "oakd"))


class TestCameraOffByDefault(LinkCase):
    def test_off_answers_404_with_a_plain_code(self):
        _dev, bearer = self.pair()
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual(r.status, 404)
        self.assertEqual(r.json()["code"], "LINK_CAMERA_OFF")
        self.assertIn("Camera is off at the robot", r.json()["reason"])
        r = self.req("GET", FRAME + "?source=oakd", bearer=bearer)
        self.assertEqual((r.status, r.json()["code"]), (404, "LINK_CAMERA_OFF"))
        self.assertEqual(self.gate.seen(FRAME), 0)
        with self.gate.lock:
            self.assertFalse([r for r in self.gate.requests if r["path"].startswith("/v1/camera")])

    def test_off_still_needs_a_bearer(self):
        r = self.req("GET", FRAME)
        self.assertEqual((r.status, r.json()["code"]), (401, "LINK_DEVICE_BEARER_REQUIRED"))

    def test_listen_json_says_off(self):
        self.assertIs(pl.read_listen_info(self.pdir)["camera"], False)


class TestCameraFrame(CameraOn):
    def test_phone_gets_the_frame_and_three_headers(self):
        _dev, bearer = self.pair()
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual(r.status, 200, r.body)
        self.assertEqual(r.body, self.gate.camera_jpeg)
        self.assertEqual(r.headers["content-type"], "image/jpeg")
        self.assertEqual(r.headers["x-camera-connected"], "true")
        self.assertEqual(r.headers["x-camera-device"], "USB camera")  # 0.10.0 D2: a label, never the path
        self.assertEqual(r.headers["x-camera-frame-age-ms"], "120")
        self.assertEqual(r.headers["cache-control"], "no-store")
        for dropped in ("set-cookie", "x-upstream-secret", "server", "date"):
            self.assertNotIn(dropped, r.headers)
        self.assertEqual(self.frames_seen(), [FRAME + "?cached=1"])

    def test_listen_json_says_on(self):
        self.assertIs(pl.read_listen_info(self.pdir)["camera"], True)

    def test_sources_and_cached_flag_upstream(self):
        _dev, bearer = self.pair()
        for src in ("wrist", "oakd"):
            r = self.req("GET", f"{FRAME}?source={src}", bearer=bearer)
            self.assertEqual(r.status, 200, r.body)
            time.sleep(0.55)  # stay under 2 frames per second
        self.assertEqual(self.frames_seen(), [FRAME + "?source=wrist&cached=1", FRAME + "?source=oakd&cached=1"])

    def test_any_other_query_is_refused_by_the_link(self):
        _dev, bearer = self.pair()
        for q in ("source=usb", "source=WRIST", "source=wrist&x=1", "x=1&source=wrist", "cached=0",
                  "source=wrist&cached=0", "", "source=", "source=wrist;", "source=%77rist", "source=oakd#",
                  "source=wrist&source=oakd"):
            with self.subTest(query=q):
                r = self.req("GET", f"{FRAME}?{q}", bearer=bearer)
                self.assertIn(r.status, (400, 404), r.body)
                if r.status == 400:
                    self.assertEqual(r.json()["code"], "LINK_CAMERA_SOURCE_UNKNOWN")
        self.assertEqual(self.frames_seen(), [])

    def test_other_headers_with_bad_values_are_dropped(self):
        _dev, bearer = self.pair()
        self.gate.camera_headers = [("X-Camera-Connected", "maybe"), ("X-Camera-Device", "x" * 300),
                                    ("X-Camera-Frame-Age-Ms", "-5")]
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual(r.status, 200)
        for h in ("x-camera-connected", "x-camera-device", "x-camera-frame-age-ms"):
            self.assertNotIn(h, r.headers)

    def test_headers_pass_only_on_this_route(self):
        _dev, bearer = self.pair()
        self.gate.answers["/v1/pending"] = (200, {"ok": True})
        r = self.req("GET", "/v1/pending", bearer=bearer)
        self.assertEqual(r.status, 200)
        self.assertNotIn("x-camera-connected", r.headers)


class TestCameraScope(CameraOn):
    def test_watch_glasses_and_agent_are_refused(self):
        for kind in ("watch", "glasses", "agent"):
            with self.subTest(kind=kind):
                _dev, bearer = _hand_issue(self, kind)
                r = self.req("GET", FRAME, bearer=bearer)
                self.assertEqual(r.status, 403, r.body)
                self.assertEqual(r.json()["code"], "LINK_SCOPE_DENIED")
                # The same device still reads what it may.
                self.assertEqual(self.req("GET", "/v1/pending", bearer=bearer).status, 200)
        self.assertEqual(self.frames_seen(), [])

    def test_provisional_phone_never_gets_a_frame(self):
        dev, bearer = self.pair()
        mark_provisional(self.gate.store.path, dev)
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual((r.status, r.json()["code"]), (403, "LINK_DEVICE_PROVISIONAL"))
        self.assertEqual(self.frames_seen(), [])

    def test_phone_paired_under_090_gets_camera_without_pairing_again(self):
        _dev, bearer = _hand_issue(self, "phone", SCOPES_090_PHONE)
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual(r.status, 200, r.body)

    def test_a_narrowed_phone_does_not(self):
        _dev, bearer = _hand_issue(self, "phone", ("read", "hold"))
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual((r.status, r.json()["code"]), (403, "LINK_SCOPE_DENIED"))

    def test_only_the_phone_kind_has_the_scope(self):
        self.assertIn(da.SCOPE_CAMERA, DEVICE_KIND_SCOPES["phone"])
        for kind in ("watch", "glasses", "agent"):
            self.assertNotIn(da.SCOPE_CAMERA, DEVICE_KIND_SCOPES[kind])


class TestCameraRate(CameraOn):
    def test_third_frame_in_a_second_is_429_and_ready_still_answers(self):
        self.gate.ready_status = 200
        _dev, bearer = self.pair()
        got = [self.req("GET", FRAME, bearer=bearer).status for _ in range(3)]
        self.assertEqual(got[:2], [200, 200])
        self.assertEqual(got[2], 429)
        r = self.req("GET", FRAME, bearer=bearer)
        self.assertEqual(r.json()["code"], "LINK_CAMERA_RATE_LIMITED")
        # Frames take nothing from /v1/ready's own limit (2 per second per phone).
        self.assertEqual([self.req("GET", "/v1/ready", bearer=bearer).status for _ in range(2)], [200, 200])
        time.sleep(0.6)
        self.assertEqual(self.req("GET", FRAME, bearer=bearer).status, 200)

    def test_limit_is_per_device(self):
        _d1, b1 = self.pair()
        _d2, b2 = _hand_issue(self, "phone")
        self.assertEqual([self.req("GET", FRAME, bearer=b1).status for _ in range(3)], [200, 200, 429])
        self.assertEqual([self.req("GET", FRAME, bearer=b2).status for _ in range(2)], [200, 200])


class TestCameraIpLimitIsItsOwn(CameraOn):
    cfg_overrides = {"camera": True, "rate_per_s": 0.001, "rate_burst": 3, "camera_rate_per_s": 1000.0,
                     "camera_rate_burst": 1000}

    def test_refused_frames_never_spend_the_shared_request_budget(self):
        self.gate.ready_status = 200
        _dev, bearer = self.pair()  # one of the three shared requests
        for _ in range(12):
            self.req("GET", FRAME, bearer=bearer)
        # The shared per-address budget still has its two requests for the card and the ready read.
        self.assertEqual(self.req("GET", "/v1/pending", bearer=bearer).status, 200)
        self.assertEqual(self.req("GET", "/v1/ready", bearer=bearer).status, 200)


class TestStalledCamera(CameraOn):
    """max_inflight is 2 in these tests: two stalled frames must not take either shared slot."""

    def setUp(self) -> None:
        super().setUp()
        self.gate.ready_status = 200
        self.gate.camera_delay_s = 3.0
        self.dev, self.bearer = self.pair()
        _d2, self.bearer2 = _hand_issue(self, "phone")

    def _stalled_frames(self, n_each: int = 1) -> list[threading.Thread]:
        results: list[tuple[int, float]] = []
        self.frame_results = results

        def one(b: str) -> None:
            t = time.monotonic()
            r = self.req("GET", FRAME, bearer=b)
            results.append((r.status, time.monotonic() - t))

        ts = [threading.Thread(target=one, args=(b,)) for b in (self.bearer, self.bearer2) for _ in range(n_each)]
        for t in ts:
            t.start()
        time.sleep(0.15)
        return ts

    def test_stalled_frame_gives_up_within_the_timeout(self):
        t = time.monotonic()
        r = self.req("GET", FRAME, bearer=self.bearer)
        took = time.monotonic() - t
        self.assertEqual(r.status, 504, r.body)
        self.assertEqual(r.json()["code"], "LINK_CAMERA_TIMEOUT")
        self.assertLess(took, 1.5)

    def test_ready_and_card_answer_while_frames_stall(self):
        ts = self._stalled_frames()
        t = time.monotonic()
        self.assertEqual(self.req("GET", "/v1/ready", bearer=self.bearer).status, 200)
        self.assertEqual(self.req("GET", "/v1/pending", bearer=self.bearer).status, 200)
        self.assertLess(time.monotonic() - t, 1.5)
        for th in ts:
            th.join(5)
        self.assertEqual(sorted(s for s, _ in self.frame_results), [504, 504])
        self.assertTrue(all(d < 1.5 for _, d in self.frame_results), self.frame_results)

    def test_hold_is_not_delayed_by_stalled_frames(self):
        ts = self._stalled_frames(n_each=2)
        t = time.monotonic()
        r = self.req("POST", "/v1/hold", body=b'{"reason":"t"}')
        self.assertEqual(r.status, 200)
        self.assertLess(time.monotonic() - t, 1.0)
        for th in ts:
            th.join(5)


class TestViewingLines(CameraOn):
    cfg_overrides = {"camera": True, "camera_rate_per_s": 1000.0, "camera_rate_burst": 1000,
                     "camera_ip_rate_per_s": 1000.0, "camera_ip_rate_burst": 1000,
                     "camera_view_idle_s": 0.6, "reap_interval": 0.05}

    def view_lines(self) -> list[str]:
        return [ln for ln in self.log.getvalue().splitlines() if "camera-view" in ln]

    def test_one_line_to_start_and_one_to_stop_for_sixty_frames(self):
        dev, bearer = self.pair()
        for i in range(60):
            src = "?source=oakd" if i % 2 else ""
            self.assertEqual(self.req("GET", FRAME + src, bearer=bearer).status, 200)
        lines = self.view_lines()
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(f"camera-view start device={dev}", lines[0])
        deadline = time.monotonic() + 5
        while len(self.view_lines()) < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        lines = self.view_lines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn(f"camera-view stop device={dev}", lines[1])
        self.assertIn("frames=60", lines[1])
        text = self.log.getvalue()
        self.assertNotIn("FAKEJPEG", text)
        self.assertNotIn(bearer, text)

    def test_link_stop_ends_a_view(self):
        dev, bearer = self.pair()
        self.assertEqual(self.req("GET", FRAME, bearer=bearer).status, 200)
        self.link.stop()
        lines = self.view_lines()
        self.assertEqual(len(lines), 2, lines)
        self.assertIn(f"camera-view stop device={dev}", lines[1])

    def test_refused_frames_start_no_view(self):
        _dev, bearer = _hand_issue(self, "watch")
        self.assertEqual(self.req("GET", FRAME, bearer=bearer).status, 403)
        self.assertEqual(self.view_lines(), [])

    def test_no_frame_is_written_to_the_link_folder(self):
        _dev, bearer = self.pair()
        for _ in range(5):
            self.req("GET", FRAME, bearer=bearer)
        for path in self.cell.rglob("*"):
            if path.is_file():
                self.assertNotIn(b"FAKEJPEG", path.read_bytes(), str(path))


if __name__ == "__main__":
    unittest.main()
