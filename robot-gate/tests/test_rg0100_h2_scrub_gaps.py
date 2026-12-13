"""H2: forms of a device name the phone scrub did not know (robot-gate 0.10.0, fix round 3).

Round 2 hid ``127.0.0.1:port``, ``[::1]:port``, ``localhost:port``, ``SN0001`` and paths with
``/dev/`` or ``by-id``. Not hidden were any other 127.0.0.0/8 address, ``::ffff:127.0.0.1`` and
the long IPv6 loopback forms, a lowercase ``sn0001``, ``S/N 123`` and ``serial: ...``, a bare by-id
name without its ``/dev/serial/by-id/`` folder, a URL-encoded path, and dict keys (only values
were scrubbed). No gate reply sends these today; the scrub now hides them anyway. Base64,
signatures and plan bytes stay untouched (d7b6e45).
"""

from __future__ import annotations

import pytest

from robot_gate import cameras as C
from robot_gate import phone_link as pl

H = C.HIDDEN_FROM_PHONES


@pytest.mark.parametrize(
    "raw, want",
    [
        # any 127.0.0.0/8 host:port, with or without a scheme
        ("sidecar 127.0.0.2:8787 is down", f"sidecar {H} is down"),
        ("try http://127.1.2.3:8791/frame.jpg", f"try {H}"),
        ("bound 127.255.255.254:80.", f"bound {H}"),
        # IPv4-mapped and the long IPv6 loopback forms
        ("peer [::ffff:127.0.0.1]:8788 gone", f"peer {H} gone"),
        ("peer ::ffff:127.0.0.1:8788 gone", f"peer {H} gone"),
        ("peer [0:0:0:0:0:0:0:1]:8787 gone", f"peer {H} gone"),
        ("peer [0000:0000:0000:0000:0000:0000:0000:0001]:8787 gone", f"peer {H} gone"),
        ("peer [::0:1]:8787 gone", f"peer {H} gone"),
        ("peer [0::1]:8787 gone", f"peer {H} gone"),
        ("peer [0:0:0:0:0:ffff:127.0.0.1]:8787 gone", f"peer {H} gone"),
        ("url http://[0:0:0:0:0:0:0:1]:8788/x", f"url {H}"),
        # short serials, any case, and the S/N and serial: forms
        ("camera sn0001", f"camera {H}"),
        ("camera Sn0001ab", f"camera {H}"),
        ("label S/N 123456", f"label {H}"),
        ("label S/N:ABC123", f"label {H}"),
        ("label s/n 123", f"label {H}"),
        ("adapter serial: 5A7B012345 found", f"adapter {H} found"),
        ("adapter Serial Number: A1B2C3 found", f"adapter {H} found"),
        ("adapter serial_no=0042 found", f"adapter {H} found"),
        ("adapter serial #A9F00123", f"adapter {H}"),
        # a bare by-id or by-path name without its folder
        ("port usb-1a86_USB_Serial-if00-port0-5A7B012345 busy", f"port {H} busy"),
        ("cam usb-046d_Brio_101_2624AP7552U8-video-index0", f"cam {H}"),
        ("cam pci-0000:00:14.0-usb-0:2:1.0-video-index0", f"cam {H}"),
        ("node platform-xhci-hcd.0-usb-0:1:1.0-port0", f"node {H}"),
        # URL-encoded paths (once or twice)
        ("open %2Fdev%2FttyACM0 failed", f"open {H} failed"),
        ("open %2fdev%2fserial%2fby-id%2fx failed", f"open {H} failed"),
        ("open %252Fdev%252FttyUSB0 failed", f"open {H} failed"),
        ("GET /v1/x?port=%2Fdev%2FttyACM0", f"GET {H}"),
    ],
)
def test_the_scrub_hides_each_new_form(raw: str, want: str) -> None:
    assert C.scrub_for_device(raw) == want


@pytest.mark.parametrize(
    "keep",
    [
        "move to ready", "SNAP the gripper", "SN2 lever", "SN mode", "the serial bus", "serial port",
        "serial: none", "serial number unknown", "sha256:" + "ab" * 32, "robot-gate 0.10.0", "v127.0.0.1",
        "127.0.0.1", "version 1.127.0.0:1", "12:30:00", "::1", "rcan://example.com/bob/arm/12345678",
        "https://robot.local:8795", "usb-c cable", "a usb-serial adapter", "pci-e card", "100%", "50%2F",
        "snack 0001", "unsigned", "L1_ATOMIC_ASSIST", "the video feed", "localhost", "fe80::1%eth0",
    ],
)
def test_normal_words_are_left_alone(keep: str) -> None:
    assert C.scrub_for_device(keep) == keep


def test_dict_keys_are_scrubbed_as_well_as_values() -> None:
    doc = {
        "/dev/serial/by-id/usb-1a86_USB_Serial-if00-port0-5A7B012345": {"ok": True},
        "/dev/ttyACM0": 1,
        "sidecars": {"http://127.0.0.1:8787": "up", "name": "oakd"},
        "plain": "word",
    }
    out = C.scrub_for_device(doc)
    flat = repr(out)
    for w in ("/dev/", "by-id", "5A7B012345", "127.0.0.1:", "ttyACM"):
        assert w not in flat, (w, flat)
    # Two keys that both hide to the same words both stay, and keep their values.
    hidden_keys = [k for k in out if k.startswith(H)]
    assert len(hidden_keys) == 2, out
    assert sorted(repr(out[k]) for k in hidden_keys) == sorted([repr({"ok": True}), "1"])
    assert out["sidecars"] == {H: "up", "name": "oakd"}
    assert out["plain"] == "word"


def test_serial_keys_hide_their_value() -> None:
    out = C.scrub_for_device({"serial": "5A7B012345", "serial_number": "A1B2C3", "serial_port_set": True,
                              "sn": "0042AB", "serial_count": 2})
    assert out["serial"] == H and out["serial_number"] == H and out["sn"] == H
    assert out["serial_port_set"] is True and out["serial_count"] == 2


def test_opaque_fields_stay_untouched_with_the_new_forms() -> None:
    # base64, signatures and plan bytes can hold any of the new forms by chance.
    for b64 in ("Ab/sn0001xyz==", "q%2Fdev%2Fx", "usb-1a86_x-if00", "AAA127.0.0.2:8787", "serial:0042AB"):
        doc = {"pending_auth": {"sig": b64}, "canonical_plan_bytes": b64, "signature_b64": b64, "pq_pub": b64,
               "key_b64": b64}
        assert C.scrub_for_device(doc) == doc
    # An opaque key is never renamed, even when its value is plain.
    assert C.scrub_for_device({"signature_b64": "/dev/ttyACM0"}) == {"signature_b64": "/dev/ttyACM0"}


def test_the_link_hides_the_new_forms_too() -> None:
    body = (b'{"detail":"open %2Fdev%2FttyACM0 at 127.0.0.2:8787 sn0001",'
            b'"/dev/ttyUSB0":{"serial":"5A7B012345"}}')
    out = pl.scrub_reply_for_phone(body, "application/json").decode("utf-8")
    for w in ("%2Fdev", "127.0.0.2:", "sn0001", "/dev/", "5A7B012345"):
        assert w not in out, (w, out)
