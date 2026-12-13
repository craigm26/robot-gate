"""G1: no reply to a paired phone names a serial port, a by-id name, a serial number, a device
path or a loopback URL, whatever the method (robot-gate 0.10.0, fix round 2).

Round 1 (D2) scrubbed only GET replies. A paired phone that ran the live check (POST /v1/check,
the go-live path) still got ``metrics.mode = "bob_sts3215_readonly:/dev/serial/by-id/..."`` (the
servo adapter's serial number) and, when the port could not be opened, the exception text that
quotes the port. ``/v1/plan/execute`` returned ``HARDWARE_WRITE_ERROR`` with the exception text
and a hint naming ``/dev/ttyACM0``. Now one scrub covers every JSON reply to a device bearer (gate
side) and every JSON reply the phone link sends a phone. Callers on the robot (no device bearer)
get the reply unchanged.

Everything is in process: a mock servo bus, throwaway keys, no serial device, no real gate.
"""

from __future__ import annotations

import re
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone, gate_clean_dry_run
from hold_support import build_cell
from test_ready import pair_phone
from test_rg0100_d2_no_device_leaks import SERIAL_ADAPTER, _leaky_cell

from robot_gate import cameras as C
from robot_gate import phone_link as pl
from robot_gate.server import FeetechSTS3215Bus

#: The fake adapter serial in SERIAL_ADAPTER, and a short serial a camera name can carry.
FAKE_SERIAL = "5A7B012345"
SHORT_SERIAL = "SN0001"
#: What must never be in a reply to a phone (the G1 list).
NEVER = ("/dev/", "by-id", "127.0.0.1:", "[::1]:", "localhost:", FAKE_SERIAL, SHORT_SERIAL)


def _leaks(text: str) -> list[str]:
    return [w for w in NEVER if w in text]


def _real_like_read(self: Any, **kw: Any) -> dict[str, Any]:
    """read_all_servos as the real code fills it: the source names the port (server.py)."""
    from test_hitl_authorize import _healthy_servos

    port = kw.get("port") or self.default_port
    d = dict(_healthy_servos())
    d["port"] = port
    d["source"] = f"bob_sts3215_readonly:{port}"
    return d


def _cant_open(self: Any, **kw: Any) -> dict[str, Any]:
    raise RuntimeError(f"could not open port {SERIAL_ADAPTER}: [Errno 2] No such file or directory")


def _phone_headers(c: Any, name: str) -> dict[str, str]:
    got = pair_phone(c, Phone(name))
    return {"Authorization": f"Bearer {got['bearer']}"}


def test_a_passing_live_check_sends_a_phone_no_port(tmp_path, monkeypatch) -> None:
    c = _leaky_cell(tmp_path, monkeypatch)
    c.runtime.servo_bus.default_port = SERIAL_ADAPTER
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _real_like_read)
    h = _phone_headers(c, "p-g1-ok")
    r = c.console.post("/v1/check", json={"live": True}, headers=h)
    assert r.status_code == 200, r.text
    assert not _leaks(r.text), _leaks(r.text)
    doc = r.json()
    hw = next(s for s in doc["stages"] if s["name"] == "hardware_drift")
    assert hw["metrics"]["measured"] is True
    # The receipt the phone got was changed, so it carries no signature that would not verify.
    assert doc.get("redacted_for_phone") is True
    assert not any("signature" in k for k in doc)
    # The robot's own callers (no device bearer) still get the port and the signed receipt.
    r2 = c.console.post("/v1/check", json={"live": True})
    assert r2.status_code == 200 and SERIAL_ADAPTER in r2.text and r2.json().get("signature_b64")


def test_a_failing_live_check_sends_a_phone_no_port(tmp_path, monkeypatch) -> None:
    c = _leaky_cell(tmp_path, monkeypatch)
    c.runtime.servo_bus.default_port = SERIAL_ADAPTER
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _cant_open)
    h = _phone_headers(c, "p-g1-fail")
    r = c.console.post("/v1/check", json={"live": True}, headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["passed"] is False
    assert not _leaks(r.text), _leaks(r.text)
    # The words around the hidden part stay readable.
    hw = next(s for s in r.json()["stages"] if s["name"] == "hardware_drift")
    assert hw["summary"].startswith("telemetry/drift check error: could not open port"), hw["summary"]


def _go_live(c: Any) -> None:
    gate_clean_dry_run(c.client)
    prom = c.cockpit.promote()
    assert prom.status_code == 200, prom.json()
    chk = c.client.post("/v1/check", json={"live": True})
    assert chk.status_code == 200 and chk.json()["passed"] is True, chk.text[:2000]
    arm = c.cockpit.arm()
    assert arm.status_code == 200, arm.json()


def _fail_arm_writes(c: Any, monkeypatch: Any, boom: Any) -> None:
    """The bus write raises, still behind the gate's approval guard (hitl.guard_bus)."""
    bus = c.runtime.servo_bus
    monkeypatch.setattr(bus, "write_arm_goal_positions",
                        c.runtime.hitl._guarded(lambda **kw: boom(bus, **kw), "write_arm_goal_positions"))


def test_an_execute_hardware_error_sends_a_phone_no_port(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    # Pair first: pairing pins the phone's key in ROBOT.md, which voids an earlier check.
    h = _phone_headers(c, "p-g1-exec")
    _go_live(c)

    def boom(self: Any, **kw: Any) -> dict[str, Any]:
        raise RuntimeError(f"could not open port {SERIAL_ADAPTER}")

    _fail_arm_writes(c, monkeypatch, boom)
    c.cockpit.ensure_attested()
    view = c.cockpit.dry_run("bob.move", {"pose": "ready"})
    assert view.get("pending_auth"), view
    r = c.console.post(
        "/v1/plan/execute",
        json={"plan_hash": view["plan_hash"], "authorization": c.phone.sign(view)},
        headers=h,
    )
    assert r.status_code == 503, r.text
    assert "HARDWARE_WRITE_ERROR" in r.text
    assert not _leaks(r.text) and "ttyACM0" not in r.text, r.text


def test_a_robot_caller_still_gets_the_hardware_error_words(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    _go_live(c)

    def boom(self: Any, **kw: Any) -> dict[str, Any]:
        raise RuntimeError(f"could not open port {SERIAL_ADAPTER}")

    _fail_arm_writes(c, monkeypatch, boom)
    c.cockpit.ensure_attested()
    view = c.cockpit.dry_run("bob.move", {"pose": "ready"})
    r = c.console.post("/v1/plan/execute", json={"plan_hash": view["plan_hash"], "authorization": c.phone.sign(view)})
    assert r.status_code == 503 and SERIAL_ADAPTER in r.text and "/dev/ttyACM0" in r.text


def _post_body(path: str) -> dict[str, Any]:
    if path == "/v1/check":
        return {"live": True}
    if path == "/v1/plan/dry-run":
        return {"kind": "bob.move", "args": {"pose": "ready"}, "model_id": "test/model"}
    if path in ("/v1/hold", "/v1/estop"):
        return {"reason": "g1 sweep"}
    return {}


def test_every_route_a_phone_may_call_answers_without_a_device_name(tmp_path, monkeypatch) -> None:
    c = _leaky_cell(tmp_path, monkeypatch)
    c.runtime.servo_bus.default_port = SERIAL_ADAPTER
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _cant_open)
    tel = c.runtime.latest_servo_telemetry
    tel["error"] = (f"could not open {SERIAL_ADAPTER}; sidecars http://[::1]:8788 and localhost:8791 "
                    f"and http://127.0.0.1:8787; camera {SHORT_SERIAL}")
    h = _phone_headers(c, "p-g1-sweep")
    routes = sorted(r for r in pl.BEARER_ROUTES if r != pl.CAMERA)
    # Stops last: a HOLD changes what later replies say.
    routes += sorted(pl.STOP_ROUTES)
    seen = {"GET": 0, "POST": 0}
    for method, path in routes:
        if method == "GET":
            r = c.console.get(path, headers=h)
        else:
            r = c.console.post(path, json=_post_body(path), headers=h)
        assert r.status_code < 500 or r.status_code == 503, (method, path, r.status_code, r.text[:400])
        assert not _leaks(r.text), (method, path, _leaks(r.text), r.text[:800])
        seen[method] += 1
    assert seen["GET"] >= 8 and seen["POST"] >= 15, seen


def test_the_scrub_hides_only_the_device_words() -> None:
    hidden = C.HIDDEN_FROM_PHONES
    cases = {
        f"could not open port {SERIAL_ADAPTER}: [Errno 2]": f"could not open port {hidden} [Errno 2]",
        "sidecar http://[::1]:8788/frame.jpg is down": f"sidecar {hidden} is down",
        "sidecar [::1]:8788 is down": f"sidecar {hidden} is down",
        "try localhost:8791 again": f"try {hidden} again",
        "watchdog http://127.0.0.1:8786": f"watchdog {hidden}",
        f"Arducam USB Camera {SHORT_SERIAL}": f"Arducam USB Camera {hidden}",
        "Check /dev/ttyACM0 connection and 12V servo power, then retry.":
            f"Check {hidden} connection and 12V servo power, then retry.",
    }
    for raw, want in cases.items():
        got = C.scrub_for_device(raw)
        assert got == want, (raw, got)
        assert not _leaks(got), got
    # Normal words, hashes, versions, ids and times are left alone.
    for keep in ("move to ready", "SNAP the gripper", "sha256:" + "ab" * 32, "robot-gate 0.10.0",
                 "rcan://example.com/bob/arm/12345678", "12:30:00", "L1_ATOMIC_ASSIST", "SN mode", "unsigned",
                 "localhost", "the video feed", "MAC address"):
        assert C.scrub_for_device(keep) == keep, keep
    # Base64, signatures and canonical bytes are never touched: "+SN0123..." can occur there by
    # chance, and a changed signature or plan bytes would fail the phone's own check.
    for b64 in ("AbC+SN0123abcd/xyz==", "q/SN9abcdef", "Zm9v/dev/YmFy"):
        assert C.scrub_for_device({"pending_auth": {"sig": b64}, "canonical_plan_bytes": b64}) == {
            "pending_auth": {"sig": b64}, "canonical_plan_bytes": b64}
    assert C.scrub_for_device("AbC+SN0123abcd/xyz==") == "AbC+SN0123abcd/xyz=="
    # A signed document that had to change loses its signature fields; one that did not keeps them.
    signed = {"stages": [{"mode": f"bob_sts3215_readonly:{SERIAL_ADAPTER}"}], "signature_b64": "x", "signature_alg": "a"}
    out = C.scrub_for_device(signed)
    assert out["redacted_for_phone"] is True and "signature_b64" not in out and "signature_alg" not in out
    clean = {"stages": [{"mode": "sim"}], "signature_b64": "x"}
    assert C.scrub_for_device(clean) == clean


def test_a_short_serial_never_reaches_a_camera_label() -> None:
    raw = "/dev/v4l/by-id/usb-Arducam_Technology_Co._Ltd._Arducam_USB_Camera_SN0001-video-index0"
    label = C.camera_product_label(raw)
    assert SHORT_SERIAL not in label and label.startswith("Arducam"), label


def test_the_link_scrubs_whatever_an_older_gate_sends() -> None:
    body = (
        b'{"passed":false,"signature_b64":"x","stages":[{"summary":"could not open port '
        + SERIAL_ADAPTER.encode()
        + b'","url":"http://[::1]:8788"}]}'
    )
    out = pl.scrub_reply_for_phone(body, "application/json")
    assert not _leaks(out.decode("utf-8")), out
    assert b"signature_b64" not in out and b"redacted_for_phone" in out
    # Not JSON, or nothing to hide: the bytes go on unchanged.
    assert pl.scrub_reply_for_phone(b'{"ok":true}', "application/json") == b'{"ok":true}'
    assert pl.scrub_reply_for_phone(b"\xff\xd8jpeg", "image/jpeg") == b"\xff\xd8jpeg"
    assert re.search(rb"hidden from phones", out)
