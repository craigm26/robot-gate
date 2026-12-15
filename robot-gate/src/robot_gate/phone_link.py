"""The phone link: robot-gate's own HTTPS listener for paired phones on this network.

``robot-gate phone serve`` runs it as its own process, in front of the gate. The gate keeps
its one listener on loopback (http://127.0.0.1:8785 by default), so every local client keeps
working. The link listens on the LAN address (port 8795 by default), terminates TLS with its
own self-signed P-256 certificate, and forwards an exact list of routes to the gate on
loopback. Everything else is 404 and never reaches the gate.

Through any proxy the gate sees every caller as 127.0.0.1, and it does not check bearers on
GET at all. So the link is the check:

* exact (method, path) allowlist, nothing normalised; everything else is 404;
* the upstream is always ``http://127.0.0.1:<gate port>``: no setting can point the link, or
  the bearers it forwards, at another host;
* it listens on the LAN address of the default route (never every interface, never a tailnet
  or VPN interface) unless ``--bind`` names another address;
* every allowed route except the stops, ``GET /v1/phone/hello`` and pairing completion needs
  a device bearer that the gate itself honours: the link reads the gate's own bearer file
  again whenever its (inode, size, mtime_ns) changes, checked on every request, and also
  requires the running gate to list the device as not revoked, so a device revoked at the
  gate is refused here from its next request;
* a provisional device (paired, match code not yet typed at the robot) may call only
  ``GET /v1/ready``; the stops need no bearer at all;
* every POST body may carry only the members the phone app sends on that route, and the link
  sets the proposer id itself;
* pairing completion is answered only while a pairing window is open at the robot. A code
  whose SHA-256 is not the window's is answered by the link itself and never reaches the gate;
  the right code is forwarded once, then the window closes;
* the stops (POST /v1/hold, POST /v1/estop) are forwarded with no bearer, with a body the link
  writes, and are exempt from every request limit. A connection that has sent a stop's request
  line is never closed to make room;
* ``POST /v1/check`` sends the gate exactly ``{"live": true}``, one at a time, at most once per
  20 s per device;
* ``GET /v1/camera/frame.jpg`` (0.9.1) is served only when the camera is turned on at the robot
  (gate.yaml ``phone_link: {camera: true}``, which the gate itself also requires of every device
  bearer) and only to a bearer with the camera scope (a paired phone), at most 2 frames per second per
  device, on its own limiter and in-flight slots, within 0.6 s, from the gate's cached frame. The
  frame is passed on and kept nowhere; the log gets one line when a device starts viewing and one
  when it stops.

This is software with no safety rating (0 PL/SIL). A software HOLD is not an emergency stop:
the hardwired ISO 13850 E-stop stays within reach.

Standard library plus ``cryptography`` (already a robot-gate dependency, for the certificate).
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, TextIO

from . import __version__
from .constants import DEFAULT_CONSOLE_PORT
from .cameras import CAMERA_OFF_WORDS as _CAMERA_OFF_WORDS
from .cameras import camera_product_label as _camera_product_label
from .cameras import camera_source_names as _camera_source_names
from .cameras import scrub_for_device as _scrub_for_device
from .device_auth import (
    DEVICE_BEARERS_REL,
    DEVICE_REPLY_TYPE_REFUSED,
    DEVICE_REPLY_TYPE_REFUSED_WORDS,
    ERR_REMOTE_ACTUATION_DENIED,
    PHONE_LINK_CERT_NAME,
    PHONE_LINK_DIR_REL,
    PHONE_LINK_KEY_NAME,
    REMOTE_NOC_ACTUATION_AND_ESCALATION_ROUTES,
    SCOPE_HOLD,
    SESSION_MODE_HEADER,
    SESSION_MODE_LOCAL_LAN,
    SESSION_MODE_REMOTE_NOC_OBSERVE,
    SESSION_PROOF_HEADER,
    TLS_CERT_NAME,
    TLS_KEY_NAME,
    DeviceBearerStore,
    device_reply_type_allowed,
    ensure_self_signed_cert,
    normalize_session_mode,
    required_scope,
    sign_session_mode_proof,
    verify_device_bearer_file,
)

# --- Fixed facts ----------------------------------------------------------------

UPSTREAM_HOST = "127.0.0.1"  # the link only ever talks to the gate on loopback
DEFAULT_UPSTREAM_PORT = DEFAULT_CONSOLE_PORT
DEFAULT_GATE_URL = f"http://{UPSTREAM_HOST}:{DEFAULT_UPSTREAM_PORT}"
DEFAULT_BIND = "lan"  # the IPv4 source address of the default route; never all interfaces
DEFAULT_PORT = 8795

CERT_NAME = PHONE_LINK_CERT_NAME
KEY_NAME = PHONE_LINK_KEY_NAME
LISTEN_NAME = "listen.json"
PAIR_WINDOW_NAME = "pairing-window.json"
STOPS_LOG_NAME = "stops.log"
LISTEN_SCHEMA = "robot-gate.phone-listen/0.1"
PAIR_WINDOW_SCHEMA = "robot-gate.phone-pairing-window/0.1"
#: What the link forwarded for the last pairing window: its id, the gate's status and code only.
PAIR_FORWARDED_NAME = "pairing-forwarded.json"
PAIR_FORWARDED_SCHEMA = "robot-gate.phone-pairing-forwarded/0.1"
_FORWARD_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
HELLO_SCHEMA = "robot-gate.phone-hello/0.1"

MAX_BODY = 256 * 1024
MAX_STOP_BODY = 1024
MAX_HEAD = 16 * 1024
MAX_HEADERS = 64
MAX_RESPONSE = 4 * 1024 * 1024
GATE_DEVICES_TIMEOUT = 5.0  # GET /v1/pair/devices; never on a stop's path
#: Used pairing codes the link remembers (memory only), and for how long after their expiry.
PAIR_USED_MAX = 32
PAIR_USED_KEEP_S = 3600
MAX_LEADING_CRLF = 8  # RFC 9112 2.2: ignore at least one empty line before the request line
MAX_JSON_DEPTH = 32
MAX_JSON_INT = 2**53
PAIR_WINDOW_MAX_S = 600
#: Wrong pairing codes the link answers itself (401 PAIRING_CODE_INVALID): at most one answer
#: per second per address and this many per window. They never reach the gate and never close
#: the window, so a device on the network cannot use up a pairing.
PAIR_WRONG_PER_WINDOW = 30
PAIR_WRONG_PER_ADDRESS_PER_S = 1.0
STOPS_LOG_MAX = 1024 * 1024

#: What the link sends the gate on POST /v1/check, whatever the phone sent.
CHECK_BODY = b'{"live":true}'


def camera_in_gate_yaml(cell: Path) -> bool:
    """True only when the cell's gate.yaml says ``phone_link: {camera: true}`` (a YAML true, nothing
    else). No gate.yaml, one that does not parse, or one the link cannot read: False (off)."""
    try:
        import yaml

        raw = yaml.safe_load((Path(cell) / "gate.yaml").read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - anything wrong with the file leaves the camera off
        return False
    section = raw.get("phone_link") if isinstance(raw, dict) else None
    return isinstance(section, dict) and section.get("camera") is True


#: gate.yaml path -> (its stat key, the camera source names read from it).
_GATE_YAML_SOURCES: dict[str, tuple[tuple[int, int, int, int], tuple[str, ...]]] = {}
_GATE_YAML_SOURCES_LOCK = threading.Lock()


def camera_sources_in_gate_yaml(cell: Path) -> tuple[str, ...]:
    """The camera source names a phone may ask for, as the cell's gate.yaml says NOW: ``wrist``,
    ``oakd`` and every name under ``cameras`` (the gate's own rule, cameras.camera_source_names:
    stripped, lower case, ``[a-z][a-z0-9_]{0,31}``). Read per request like the camera switch and
    cached by the file's mtime, ctime, size and inode. No gate.yaml, or one that does not parse:
    ``wrist`` and ``oakd`` only (robot-gate 0.10.0, D1)."""
    path = os.path.join(os.fspath(cell), "gate.yaml")
    try:
        st = os.stat(path)
    except OSError:
        return CAMERA_SOURCES
    key = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
    with _GATE_YAML_SOURCES_LOCK:
        hit = _GATE_YAML_SOURCES.get(path)
    if hit is not None and hit[0] == key:
        return hit[1]
    try:
        import yaml

        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        cams = raw.get("cameras") if isinstance(raw, dict) else None
    except Exception:  # noqa: BLE001 - a file the link cannot read names no extra camera
        cams = None
    names = _camera_source_names(cams)
    with _GATE_YAML_SOURCES_LOCK:
        _GATE_YAML_SOURCES[path] = (key, names)
    return names


def camera_query_source(query: str, cell: Path) -> str | None:
    """The source named by the exact query ``source=<name>`` when ``<name>`` is one the cell's
    gate.yaml offers now (:func:`camera_sources_in_gate_yaml`), else None. Nothing is
    normalised: ``source=WRIST``, a second member or an escape is refused."""
    if not query.startswith("source="):
        return None
    name = query[len("source="):]
    if not _CAMERA_NAME.fullmatch(name):
        return None
    return name if name in camera_sources_in_gate_yaml(cell) else None


def _deny_code(data: bytes) -> str | None:
    """The ``code`` of a JSON refusal body, or None."""
    try:
        doc = json.loads(data.decode("utf-8")) if len(data) < 65536 else None
    except (UnicodeDecodeError, ValueError):
        return None
    return doc.get("code") if isinstance(doc, dict) and isinstance(doc.get("code"), str) else None


def phone_dir(cell_dir: Path) -> Path:
    """The link's state folder under the cell: ``<cell>/.robot-gate/phone``."""
    return Path(cell_dir) / PHONE_LINK_DIR_REL


# --- The allowlist --------------------------------------------------------------
# Exact byte-for-byte (method, request-target) pairs. No route here takes a query
# string except CAMERA, which takes one of the exact strings in CAMERA_QUERIES; any other
# query string is never accepted. tests/fixtures/hearaura/gateclient-routes.json
# holds the same lists as the phone app's side of the contract; a test keeps them equal.

#: Stops. No bearer, never refused by a limit (robot_gate/device_auth.py STOP_ROUTES).
STOP_ROUTES = frozenset({("POST", "/v1/hold"), ("POST", "/v1/estop")})

#: Pairing completion: gated by the gate's one-time code, no bearer, and by the link's
#: pairing window (open only while a pairing is running at the robot).
PAIR_COMPLETE = ("POST", "/v1/pair/complete")

#: Answered by the link itself, no bearer: the schema and whether a pairing window is open.
#: Nothing else (no version).
HELLO = ("GET", "/v1/phone/hello")

#: The one route a provisional device may call (stops aside): the cheap readiness read.
READY = ("GET", "/v1/ready")

#: The live check: the link writes the body.
CHECK = ("POST", "/v1/check")

#: One camera frame (robot-gate 0.9.1). The only route that takes a query, and only one of the
#: exact queries in CAMERA_QUERIES. Off unless turned on at the robot (gate.yaml
#: ``phone_link.camera: true`` or ``phone serve --camera``); needs the bearer's camera scope.
#: The link always asks the gate for its cached frame (``cached=1``), so the gate never waits for
#: a first frame on the link's behalf.
CAMERA_PATH = "/v1/camera/frame.jpg"
#: The words of the link's LINK_CAMERA_OFF answer: the gate's own (cameras.CAMERA_OFF_WORDS).
CAMERA_OFF_WORDS = _CAMERA_OFF_WORDS
CAMERA = ("GET", CAMERA_PATH)
#: Camera sources every gate serves. A phone may also ask for any name under gate.yaml
#: ``cameras`` (camera_sources_in_gate_yaml, read per request). Without a source the gate picks
#: its default.
CAMERA_SOURCES: tuple[str, ...] = ("wrist", "oakd")
#: The exact query strings for the built-in sources, and the source each names.
CAMERA_QUERIES: dict[str, str] = {f"source={name}": name for name in CAMERA_SOURCES}
#: The form of a camera source name (the gate's own, cameras._NAME).
_CAMERA_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
#: Upstream response headers passed on, on the camera route only, and the values allowed.
#: X-Camera-Device is a product label (cameras.camera_product_label): no path, by-id name or
#: serial number reaches a phone (0.10.0, D2).
CAMERA_HEADERS: dict[str, re.Pattern[str]] = {
    "X-Camera-Connected": re.compile(r"true|false"),
    "X-Camera-Device": re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+()-]{0,63}"),
    "X-Camera-Frame-Age-Ms": re.compile(r"[0-9]{1,10}"),
}

#: Routes that need a device bearer the gate honours.
BEARER_ROUTES = frozenset(
    {
        # the phone's polling; /v1/ready is the cheap one
        ("GET", "/v1/ready"),
        ("GET", "/v1/status"),
        ("GET", "/v1/pending"),
        ("GET", "/v1/autonomy/full-auto"),
        # diagnose (no state change; /v1/status and /v1/audit/verify each verify the whole audit chain)
        ("GET", "/v1/health"),
        ("GET", "/v1/audit/verify"),
        # runtime.bob_arm_status(): cached telemetry, no bus I/O, no parameters
        ("GET", "/v1/bob/status"),
        # robot-gate 0.9.1: what a running sequence is doing (goal, steps, current step), read only
        ("GET", "/v1/activity"),
        ("POST", "/v1/plan/dry-run"),
        ("POST", "/v1/plan/execute"),
        ("POST", "/v1/pending/reject"),
        ("POST", "/v1/hitl/estop-attest/request"),
        ("POST", "/v1/hitl/estop-attest"),
        ("POST", "/v1/trust/request-promotion"),
        ("POST", "/v1/trust/promote"),
        ("POST", "/v1/arm"),
        ("POST", "/v1/trust/demote"),
        ("POST", "/v1/autonomy/full-auto/request"),
        ("POST", "/v1/autonomy/full-auto/activate"),
        ("POST", "/v1/autonomy/full-auto/heartbeat"),
        ("POST", "/v1/autonomy/full-auto/end"),
        CHECK,
        CAMERA,
    }
)

def scrub_reply_for_phone(data: bytes | None, ctype: str | None) -> bytes | None:
    """A gate reply as the link sends it on to a phone: in a JSON body every device path, by-id
    name, serial port, short serial number and loopback URL with a port is hidden, and a signed
    document that had to change loses its signature fields (cameras.scrub_for_device). Any other
    body, or one with nothing to hide, goes on byte for byte (robot-gate 0.10.0, G1)."""
    if not data or not (ctype or "").split(";", 1)[0].strip().lower().endswith("json"):
        return data
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return data
    clean = _scrub_for_device(doc)
    if clean == doc:
        return data
    return json.dumps(clean, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


ALLOWED_ROUTES = STOP_ROUTES | BEARER_ROUTES | frozenset({PAIR_COMPLETE, HELLO})

#: Remote-NOC L0_OBSERVE allowlists (used ONLY when Config.session_mode == "remote_noc_observe").
#: Kept strictly separate from local LAN ALLOWED_ROUTES / BEARER_ROUTES so existing LAN rules
#: and HearAura route-contract fixtures stay 100% intact.
REMOTE_NOC_READ_ROUTES = frozenset(
    {
        ("GET", "/v1/ready"),
        ("GET", "/v1/status"),
        ("GET", "/v1/health"),
        ("GET", "/v1/pending"),
        ("GET", "/v1/activity"),
        ("GET", "/v1/bob/status"),
        ("GET", "/v1/audit/verify"),
        ("GET", "/v1/autonomy/full-auto"),
        ("GET", "/v1/sensors/fabric"),
        ("GET", "/v1/interop/status"),
        ("GET", "/v1/swarm/board"),
        CAMERA,
    }
)
REMOTE_NOC_SWARM_HOLD = ("POST", "/v1/swarm/hold")
REMOTE_NOC_HOLD_ROUTES = STOP_ROUTES | frozenset({REMOTE_NOC_SWARM_HOLD})
REMOTE_NOC_ALLOWED_ROUTES = REMOTE_NOC_READ_ROUTES | REMOTE_NOC_HOLD_ROUTES | frozenset({HELLO})
SWARM_BOARD_PATH = "/v1/swarm/board"

#: Safety-direction routes: their own two in-flight slots, so a busy link never blocks them.
SAFETY_ROUTES = frozenset({("POST", "/v1/trust/demote"), ("POST", "/v1/autonomy/full-auto/end")})

#: Routes that hold robot-gate's runtime lock (the lock every HOLD needs) for real work: a full
#: audit-chain verify or a servo-bus read (arm, promote). One at a time through the link, and a
#: per-device rate.
COSTLY_ROUTES = frozenset(
    {("GET", "/v1/status"), ("GET", "/v1/audit/verify"), ("POST", "/v1/trust/promote"), ("POST", "/v1/arm")}
)

#: Routes whose body names a proposer; the link sets it.
PROPOSER_ROUTES = frozenset({"/v1/plan/dry-run", "/v1/trust/request-promotion", "/v1/autonomy/full-auto/request"})
#: The proposer the link sets for a person on a paired phone that names no surface: "phone:<device id>".
LINK_PROPOSER = "phone"
#: Surfaces an app may name for a person on the phone (``--surface``); the link sends
#: "<surface>:<device id>". The link's own "phone" always works. HearAura 1.8.0 and 1.8.1 send
#: "hearaura-cockpit", so it is accepted with no flags; ``--surface`` replaces this list.
DEFAULT_PERSON_SURFACES: tuple[str, ...] = ("hearaura-cockpit",)
#: Surfaces an app may name for a model proposing through the phone, as "<surface>:<provider id>"
#: (``--model-surface``; "phone" always counts). Only on /v1/plan/dry-run; the link sends
#: "<surface>:<provider>:<device id>", so each model keeps its own DENY throttle bucket at the gate
#: and the card names the device. HearAura sends "hearaura-bob:<provider>"; ``--model-surface``
#: replaces this list.
DEFAULT_MODEL_SURFACES: tuple[str, ...] = ("hearaura-bob",)
#: The gate keeps the first 128 characters of a proposer.
MAX_PROPOSER = 128

#: The only request headers ever sent upstream (Host, Content-Length and
#: Connection are set by the link itself).
FORWARDED_HEADERS = ("authorization", "content-type", "accept", "user-agent")

#: What a stop's reply may carry back. Unpaired callers learn only whether the cell is latched,
#: whether the hold finished and whether the watchdog was told.
STOP_REPLY_KEYS = ("decision", "allowed", "hold_latched", "estop_latched", "rate_limited", "hold_complete",
                   "watchdog_notified")
STOP_REPLY_KEYS_PAIRED = STOP_REPLY_KEYS + ("code", "already_latched", "audit_hash", "is_hardware_estop",
                                            "gripper_released")

_REQUEST_LINE = re.compile(rb"([A-Z]{1,16}) ([\x21-\x7e]{1,2048}) HTTP/1\.[01]")
#: Absolute-form stop (RFC 9112 3.2.2): treated as the stop whose path it names, nothing else.
_ABS_STOP_LINE = re.compile(
    rb"POST https?://(?:[A-Za-z0-9.\-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?(/v1/hold|/v1/estop) HTTP/1\.[01]"
)
_HEADER_LINE = re.compile(rb"([!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}):[ \t]*(.*?)[ \t]*")
_HEADER_VALUE_OK = re.compile(rb"[\t\x20-\x7e]*")
_CONTENT_LENGTH = re.compile(r"[0-9]{1,9}")
_DEVICE_BEARER = re.compile(r"Bearer (rgd_[A-Za-z0-9_-]{16,256})")
_DEVICE_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_PIN = re.compile(r"[0-9a-f]{64}")
_DNS_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*")
_STOP_REASON = re.compile(r"[a-z0-9_:-]{1,64}")
#: A pairing one-time code: 16 characters of RFC 4648 base32 (SPEC-PAIRING 3.1).
_PAIR_CODE = re.compile(r"[A-Z2-7]{16}")
#: A pairing window's code hash: SHA-256, lowercase hex.
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
#: An app surface name (the part before ":<device id>" in a proposer).
_SURFACE = re.compile(r"[a-z][a-z0-9-]{0,31}")
#: A model's provider id: 1 to 48 letters, digits, dots, dashes or underscores.
_PROVIDER_ID = re.compile(r"[A-Za-z0-9._-]{1,48}")
#: A pose name: a short identifier, already in the form the gate normalises to.
_POSE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_SAFE_REASON = re.compile(r"[A-Za-z0-9_:. -]{1,120}")
_NO_CONTROL = re.compile(r"[^\x00-\x1f\x7f]*")
_SINGLETON_HEADERS = frozenset(
    {"content-length", "transfer-encoding", "authorization", "content-type", "host", "expect"}
)


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def deny(code: str, reason: str, **extra: Any) -> dict[str, Any]:
    """The same refusal shape robot-gate uses (robot_gate/hitl.py deny_body)."""
    return {
        "decision": "DENY",
        "allowed": False,
        "code": code,
        "reason": f"{code}: {reason}",
        "detail": f"{code}: {reason}",
        "executed_on_hardware": False,
        **extra,
    }


# --- Body allowlist ---------------------------------------------------------------
# Per route, the members the phone app sends (and nothing else), with their types. Anything
# else is 422 before the gate is asked. This keeps `port`, `check_servo_health`, `robot_id`,
# `operator`, `force_demo` and friends away from the gate.

Check = Callable[[Any], bool]


def _text(maxlen: int) -> Check:
    return lambda v: isinstance(v, str) and 0 < len(v) <= maxlen and bool(_NO_CONTROL.fullmatch(v))


def _opt(c: Check) -> Check:
    return lambda v: v is None or c(v)


def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _printable(maxlen: int) -> Check:
    """A short printable string: no control, separator-only or unassigned characters."""
    return lambda v: isinstance(v, str) and 0 < len(v) <= maxlen and v.isprintable()


def _num_in(lo: float, hi: float, *, lo_open: bool = False) -> Check:
    """A finite JSON number (not a boolean) in [lo, hi], or (lo, hi] with lo_open."""
    def check(v: Any) -> bool:
        if not _num(v) or not math.isfinite(v):
            return False
        return (lo < v if lo_open else lo <= v) and v <= hi
    return check


def _int_in(lo: int, hi: int) -> Check:
    return lambda v: isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _bool(v: Any) -> bool:
    return isinstance(v, bool)


def _obj(v: Any) -> bool:
    return isinstance(v, dict)


def _list_of(c: Check, maxlen: int, minlen: int = 0) -> Check:
    return lambda v: isinstance(v, list) and minlen <= len(v) <= maxlen and all(c(x) for x in v)


_xyz = _list_of(_num, 3, 3)
_reason = lambda v: isinstance(v, str) and bool(_SAFE_REASON.fullmatch(v))  # noqa: E731
_AUTH_ONLY = {"authorization": _obj}

BODY_SCHEMAS: dict[str, dict[str, Check]] = {
    "/v1/plan/execute": {"plan_hash": _text(128), "authorization": _obj},
    "/v1/pending/reject": _AUTH_ONLY,
    "/v1/hitl/estop-attest": _AUTH_ONLY,
    "/v1/trust/promote": _AUTH_ONLY,
    "/v1/arm": _AUTH_ONLY,
    "/v1/autonomy/full-auto/activate": _AUTH_ONLY,
    "/v1/hitl/estop-attest/request": {"stop_device_id": _opt(_text(128)), "auth_qr_session_id": _opt(_text(256))},
    # proposer_id is set by the link. The arm-only card is `to_level` equal to the current tier with
    # `arm: true`. The gate offers only the current tier or the next one, never L3 through approvals,
    # so the link bounds `to_level` to 0-2 and leaves the rest to the gate.
    "/v1/trust/request-promotion": {"arm": _bool, "to_level": _int_in(0, 2), "auth_qr_session_id": _opt(_text(256)),
                                    "proposer_id": _text(128)},
    "/v1/trust/demote": {"target_level": _int_in(0, 3), "reason": _reason},
    "/v1/autonomy/full-auto/request": {
        "lease_minutes": _int_in(1, 24 * 60), "heartbeat_ed25519_pub": _text(256), "approver_principal_id": _text(256),
        "device_id": _text(64), "frozen_skill_hashes": _list_of(_text(128), 64), "proposer_id": _text(128),
    },
    "/v1/autonomy/full-auto/heartbeat": {"heartbeat": _obj},
    "/v1/autonomy/full-auto/end": {"reason": _reason},
    # SPEC-PAIRING 2.2: the one-time code (16 characters of RFC 4648 base32), kind "phone", a short
    # printable label, the approver enrollment, and HearAura 1.8.1's `client` marker.
    "/v1/pair/complete": {"one_time_code": lambda v: isinstance(v, str) and bool(_PAIR_CODE.fullmatch(v)),
                          "kind": lambda v: v == "phone", "device_label": _printable(64),
                          "enrollment": _opt(_obj), "client": lambda v: _pair_client(v)},
}


def _pair_client(v: Any) -> bool:
    """``client`` on pair/complete: exactly ``{"app": "hearaura", "match_code": 1}``."""
    if not isinstance(v, dict) or set(v) != {"app", "match_code"}:
        return False
    mc = v["match_code"]
    return v["app"] == "hearaura" and isinstance(mc, int) and not isinstance(mc, bool) and mc == 1

#: /v1/plan/dry-run: the kinds and members the phone app sends.
DRY_RUN_TOP = {"kind", "args", "goal", "steps", "model_id", "confidence", "proposer_id"}
#: The gate's own kind names: a move to a named pose ("bob.move"), the gripper, an intent plan.
NAMED_POSE_MOVE = "bob.move"
GRIPPER_COMMAND = "gripper.command"
DRY_RUN_KINDS = (NAMED_POSE_MOVE, GRIPPER_COMMAND, "intent.plan")
#: `model_id`: "none" for a person or the model's own id (at most 128). The gate stores it unbounded,
#: so the link bounds it.
MODEL_ID = _printable(128)
#: `confidence`: 0 to 1. The gate clamps it too; the link refuses anything outside 0...1.
CONFIDENCE = _num_in(0.0, 1.0)
#: A move to a named pose as the phone builds it: a pose name, optional gripper_pct 0-100, optional
#: speed_pct in (0, 100]; the same ranges the gate checks. No joints, XYZ, force, skill hash or serial
#: port: the phone never sends them to the real arm. Which pose names exist is the gate's decision
#: (UNKNOWN_POSE), or the link's ``pose_names`` when it is given one.
NAMED_POSE_MOVE_ARGS: dict[str, Check] = {
    "pose": lambda v: isinstance(v, str) and bool(_POSE.fullmatch(v)),
    "gripper_pct": _num_in(0.0, 100.0),
    "speed_pct": _num_in(0.0, 100.0, lo_open=True),
}
NAMED_POSE_MOVE_REQUIRED = ("pose",)
#: The gripper as the phone builds it: open, close, or set with position_pct 0-100. No force,
#: material, mass or serial port.
GRIPPER_ACTIONS = ("open", "close", "set")
GRIPPER_ARGS: dict[str, Check] = {
    "action": lambda v: v in GRIPPER_ACTIONS,
    "position_pct": _num_in(0.0, 100.0),
}
#: Members of one intent step the phone sends. `tool`, `postcondition` and `max_retries` are left
#: to their defaults at the gate.
INTENT_STEP: dict[str, Check] = {
    "name": _text(64), "target_xyz_m": _xyz, "gripper_pct": _num, "velocity_mps": _num, "force_n": _num,
}


# --- Addresses ----------------------------------------------------------------------


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path, 0o700)


def _lan_address_from_route_lookup() -> str | None:
    """Ask the kernel which source address a datagram to a documentation address would use.

    Connecting a UDP socket only looks the route up: nothing is sent, and no ``ip`` subprocess
    is run (that tool exits inside the service's sandbox because it may not change its
    capabilities).
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))
            address = probe.getsockname()[0]
    except OSError:
        return None
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if parsed.version != 4 or parsed.is_loopback or parsed.is_unspecified:
        return None
    return address


#: Interface name prefixes of tunnels, VPNs, tailnets and container bridges. The phone link never
#: listens on one of these by default: they reach other networks, not the robot's room.
NOT_LAN_INTERFACE_PREFIXES = (
    "tailscale", "wg", "tun", "tap", "ppp", "zt", "utun", "ipsec", "nordlynx", "vti", "gpd", "cscotun",
    "docker", "br-", "veth", "virbr", "lxcbr", "lxdbr", "cni", "flannel", "cali", "podman", "tinc",
)
#: Tailscale and other overlay networks hand out addresses here (RFC 6598 shared space); a home
#: or shop LAN does not use it.
TAILNET_RANGE = ipaddress.ip_network("100.64.0.0/10")


def interface_of(address: str) -> str | None:
    """The name of the interface whose (primary) IPv4 address is ``address``, or None.

    Linux only (SIOCGIFADDR on each interface); elsewhere None. Reads only."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        import fcntl
    except ImportError:
        return None
    try:
        names = [name for _idx, name in socket.if_nameindex()]
    except OSError:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for name in names:
                try:
                    raw = fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))
                except OSError:
                    continue
                if socket.inet_ntoa(raw[20:24]) == address:
                    return name
    except OSError:
        return None
    return None


def lan_address_problem(address: str, interface: str | None) -> str | None:
    """Why ``address`` is not this machine's LAN address for phones, or None when it is."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return f"{address!r} is not an IP address"
    if parsed.is_unspecified:
        return "it is every interface (0.0.0.0), which includes VPNs and tailnets"
    if parsed.is_loopback:
        return "it is loopback, which a phone cannot reach"
    if parsed.version == 4 and parsed in TAILNET_RANGE:
        return f"{address} is in {TAILNET_RANGE}, the range tailnets and other overlay networks use"
    if interface and interface.lower().startswith(NOT_LAN_INTERFACE_PREFIXES):
        return f"{address} belongs to {interface}, a VPN, tunnel or container interface"
    return None


def bind_address_problem(
    address: str,
    interface: str | None,
    *,
    session_mode: str = SESSION_MODE_LOCAL_LAN,
) -> str | None:
    """Session-mode-aware bind check.

    - In ``local_lan`` mode: identical to :func:`lan_address_problem` (blocks VPN/tailnet).
    - In ``remote_noc_observe`` mode: permits explicit non-LAN / ZTNA / tailnet interfaces
      (``100.64.0.0/10``, ``wg*``, ``tun*``, ``tailscale*``) for read-only L0_OBSERVE + HOLD,
      while still rejecting invalid IPs, wildcard ``0.0.0.0``/``::``, and loopback.
    """
    mode = normalize_session_mode(session_mode)
    if mode == SESSION_MODE_LOCAL_LAN:
        return lan_address_problem(address, interface)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return f"{address!r} is not an IP address"
    if parsed.is_unspecified:
        return "it is every interface (0.0.0.0 or ::); bind to an explicit ZTNA or tunnel IP instead"
    if parsed.is_loopback:
        return "it is loopback, which a remote NOC operator cannot reach"
    return None


def find_lan_address() -> tuple[str | None, str | None]:
    """(address, None) for the IPv4 source address of the default route, or (None, why)."""
    address = _lan_address_from_route_lookup()
    if address is None:
        return None, "this computer has no IPv4 default route"
    problem = lan_address_problem(address, interface_of(address))
    if problem:
        return None, f"the default route does not go to the local network: {problem}"
    return address, None


def detect_lan_address() -> str | None:
    """The IPv4 source address of the default route (sends nothing), or None when there is none
    or it belongs to a VPN, tailnet or container interface."""
    return find_lan_address()[0]


#: How phones are told the host (SPEC-PAIRING 3.1): four decimal octets, or DNS labels of
#: 1 to 63 characters A-Z, 0-9 and '-' with a letter in the last label, at most 63 in all.
_LINK_LABEL = re.compile(r"[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?")
_LINK_OCTETS = re.compile(r"(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}")


def link_host_ok(host: str) -> bool:
    """True when ``host`` fits the pairing link's HOST rule (SPEC-PAIRING 3.1), case ignored."""
    if not isinstance(host, str) or not 0 < len(host) <= 63:
        return False
    h = host.upper()
    if _LINK_OCTETS.fullmatch(h):
        return all(int(part) <= 255 for part in h.split("."))
    labels = h.split(".")
    if not all(_LINK_LABEL.fullmatch(label) for label in labels):
        return False
    return any(c.isalpha() for c in labels[-1])


def mdns_name() -> str:
    """``<hostname>.local`` for this machine (the first label of the host name, lower case)."""
    return socket.gethostname().split(".", 1)[0].lower() + ".local"


def _dns_name_bytes(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError("bad DNS label")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _skip_dns_name(data: bytes, i: int) -> int:
    """Index just after the (possibly compressed) name that starts at ``i``."""
    for _ in range(128):
        n = data[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n
    raise ValueError("DNS name too long")


def parse_mdns_a_answers(data: bytes, query_id: int) -> list[str]:
    """IPv4 addresses in the answer section of an mDNS reply to our query (A records only)."""
    if len(data) < 12:
        return []
    qid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if qid != query_id or not flags & 0x8000:
        return []
    out: list[str] = []
    try:
        i = 12
        for _ in range(qd):
            i = _skip_dns_name(data, i) + 4
        for _ in range(an):
            i = _skip_dns_name(data, i)
            rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[i : i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                out.append(socket.inet_ntoa(data[i : i + 4]))
            i += rdlen
    except (IndexError, struct.error, ValueError, OSError):
        return out
    return out


def mdns_lookup(name: str, *, timeout: float = 1.0) -> list[str]:
    """Ask the local network by mDNS who answers for ``name`` (a one-shot query, RFC 6762 6.7).

    Returns the IPv4 addresses in the answers; empty when nobody answers in ``timeout``.
    """
    try:
        qname = _dns_name_bytes(name)
    except (UnicodeEncodeError, ValueError):
        return []
    qid = secrets.randbits(16)
    packet = struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    found: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            s.sendto(packet, ("224.0.0.251", 5353))
            deadline = time.monotonic() + timeout
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    break
                s.settimeout(left)
                try:
                    data, _addr = s.recvfrom(4096)
                except (socket.timeout, TimeoutError):
                    break
                for a in parse_mdns_a_answers(data, qid):
                    if a not in found:
                        found.append(a)
                if found:
                    break
    except OSError:
        return found
    return found


def pick_address(
    *,
    host: str | None = None,
    ip: str | None = None,
    lan_ip: str | None = None,
    name: str | None = None,
    mdns: Callable[[str], list[str]] | None = mdns_lookup,
) -> str | None:
    """The address phones are given (listen.json, and the pairing QR).

    ``--host NAME`` wins, then ``--ip ADDRESS``; otherwise ``<hostname>.local`` when this machine
    answers for that name by mDNS (with its own LAN address) and the name fits the pairing
    link's alphabet (:func:`link_host_ok`), else the LAN IPv4 address. The phone checks the
    certificate pin, not the name.
    """
    if host:
        return host.strip().lower()
    if ip:
        return str(ipaddress.ip_address(ip.strip()))
    name = name or mdns_name()
    if mdns is not None and link_host_ok(name):
        answers = mdns(name)
        # Only this machine's own answer counts: another host could answer for the same name.
        if answers and (lan_ip is None or lan_ip in answers):
            return name
    return lan_ip


# --- Certificate ----------------------------------------------------------------


def check_host_arg(host: str | None) -> str | None:
    """``--host``: a host name (or IP address) a certificate can carry, else LinkSetupError.
    Checked on every run, not only when a certificate is made."""
    if host is None:
        return None
    value = host.strip() if isinstance(host, str) else ""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if not (value and len(value) <= 253 and _DNS_NAME.fullmatch(value)):
        raise LinkSetupError(f"--host takes a host name such as robot.local, not {host!r}")
    return value.lower()


def check_ip_arg(ip: str | None) -> str | None:
    """``--ip``: an IP address, else LinkSetupError. Checked on every run."""
    if ip is None:
        return None
    try:
        parsed = ipaddress.ip_address(ip.strip() if isinstance(ip, str) else "")
    except ValueError:
        raise LinkSetupError(f"--ip takes an IP address such as 192.168.1.20, not {ip!r}") from None
    if parsed.is_unspecified:
        raise LinkSetupError("--ip takes this computer's address on the robot's network, not 0.0.0.0 or ::")
    return str(parsed)


def split_names(values: Iterable[str]) -> tuple[list[str], list[str]]:
    """(DNS names, IP addresses) for the certificate. Raises ValueError on anything else."""
    dns: list[str] = []
    ips: list[str] = []
    for value in values:
        value = (value or "").strip()
        if not value:
            continue
        try:
            addr = str(ipaddress.ip_address(value))
            if addr not in ips:
                ips.append(addr)
            continue
        except ValueError:
            pass
        if len(value) <= 253 and _DNS_NAME.fullmatch(value):
            if value.lower() not in dns:
                dns.append(value.lower())
            continue
        raise ValueError(f"not a host name or IP address: {value!r}")
    return dns, ips


def ensure_link_cert(pdir: Path, *, names: Iterable[str] = (), new: bool = False) -> tuple[Path, Path, str, bool]:
    """Make the link's self-signed P-256 certificate when there is none; reuse it afterwards.

    Made with ``device_auth.ensure_self_signed_cert`` (no openssl call) and stored as
    ``cert.pem`` and ``key.pem`` (0600) in the link's folder (0700). ``names`` (host names and
    IP addresses) go into the certificate when it is made and are fixed after that; the phone
    checks the pin, not the name.

    An existing pair of files is always reused. A certificate is made when the folder has
    neither file (the first run, or both were deleted), and replaced only with ``new=True``
    (``phone on --new-certificate``). Either way ``created`` is True and the pin is new: a link
    that is running still presents the old certificate until it is restarted, and every phone
    must pair again. A folder that holds only one of the two files is refused rather than
    silently given a new pin.

    Returns (cert_path, key_path, tls_sha256, created).
    """
    pdir = Path(pdir)
    _ensure_private_dir(pdir)
    cert, key = pdir / CERT_NAME, pdir / KEY_NAME
    if not new:
        if cert.exists() and key.exists():
            os.chmod(key, 0o600)
            return cert, key, cert_pin(cert), False
        if cert.exists() or key.exists():
            have, missing = (cert, key) if cert.exists() else (key, cert)
            raise LinkSetupError(
                f"the phone link's folder has {have.name} but not {missing.name}. Phones pinned the old "
                "certificate, so a new one is made only on request: robot-gate phone on --new-certificate "
                "(every phone must pair again)"
            )
    dns, ips = split_names(names)
    work = Path(tempfile.mkdtemp(prefix=".cert-new-", dir=str(pdir)))
    try:
        os.chmod(work, 0o700)
        made_cert, made_key, _fp, _created = ensure_self_signed_cert(
            work, hostnames=dns or ("localhost",), ip_addresses=ips
        )
        os.chmod(made_key, 0o600)
        os.chmod(made_cert, 0o644)
        os.replace(made_key, key)
        os.replace(made_cert, cert)
    finally:
        for p in (work / TLS_CERT_NAME, work / TLS_KEY_NAME):
            with contextlib.suppress(FileNotFoundError):
                p.unlink()
        with contextlib.suppress(OSError):
            work.rmdir()
    return cert, key, cert_pin(cert), True


def cert_pin(cert_path: Path) -> str:
    """SHA-256 of the certificate's DER bytes, lowercase hex: the phone's `tls_sha256`."""
    der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text(encoding="ascii"))
    return hashlib.sha256(der).hexdigest()


def grouped(hexstr: str) -> str:
    return " ".join(hexstr[i : i + 8] for i in range(0, len(hexstr), 8))


def server_tls_context(cert: Path, key: Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_COMPRESSION | ssl.OP_CIPHER_SERVER_PREFERENCE | ssl.OP_NO_RENEGOTIATION
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")  # TLS 1.2 suites; TLS 1.3 suites are separate
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


# --- The upstream gate URL ------------------------------------------------------------


class LinkSetupError(Exception):
    """A setup problem the person must fix (exit code 2 in the commands)."""


def gate_url(port: int) -> str:
    """The one gate URL the link and the phone commands use: ``http://127.0.0.1:<port>``."""
    return f"http://{UPSTREAM_HOST}:{check_port(port, what='the gate port')}"


def check_port(port: Any, *, what: str = "the port") -> int:
    """A TCP port 1 to 65535, else LinkSetupError."""
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise LinkSetupError(f"{what} must be a number from 1 to 65535, not {port!r}")
    return port


def gate_serves_tls(port: int, *, timeout: float = 2.0) -> bool:
    """True when what listens on 127.0.0.1:``port`` completes a TLS handshake (a gate started
    with ``serve --tls``). The link speaks plain HTTP on loopback only, so it refuses such a gate.
    Sends no request and no credential."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((UPSTREAM_HOST, int(port)), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=None, do_handshake_on_connect=False) as s:
                s.settimeout(timeout)
                s.do_handshake()
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def tls_gate_sentence(port: int) -> str:
    return (
        f"The gate on 127.0.0.1:{port} is served with TLS (robot-gate serve --tls), and the phone link talks to "
        "the gate only over plain HTTP on this computer's loopback, so it will not run in front of it. "
        "Serve the gate on 127.0.0.1 without --tls; the phone link gives phones TLS."
    )


# --- The gate's bearer store ----------------------------------------------------------


def device_for_bearer(cell_dir: Path, bearer: str) -> str | None:
    """The device id for ``bearer`` if the gate's own store file honours it now, else None."""
    rec = verify_device_bearer_file(Path(cell_dir) / DEVICE_BEARERS_REL, bearer)
    return rec.device_id if rec is not None else None


@dataclass(frozen=True)
class BearerDevice:
    """A device the gate's bearer file honours now."""

    device_id: str
    provisional: bool
    #: The scopes the gate's bearer file gives the device (robot_gate.device_auth).
    scopes: tuple[str, ...] = ()
    #: Cryptographically bound session mode (`local_lan` or `remote_noc_observe`).
    session_mode: str = SESSION_MODE_LOCAL_LAN


class _ParsedBearerStore(DeviceBearerStore):
    """The gate's own ``DeviceBearerStore``, parsed from text the link has already read, so the
    file is opened once per reload and never by the store itself. The link only calls ``verify``."""

    def __init__(self, path: Path, text: str) -> None:
        self._text = text
        super().__init__(path)

    def _load(self) -> None:
        real = self.path
        self.path = _TextOnly(self._text)  # type: ignore[assignment]
        try:
            super()._load()
        finally:
            self.path = real


class _TextOnly:
    def __init__(self, text: str) -> None:
        self._text = text

    def exists(self) -> bool:
        return True

    def read_text(self, encoding: str = "utf-8") -> str:
        return self._text


@dataclass(frozen=True)
class _BearerSnapshot:
    sig: tuple[int, int, int, int] | None
    store: DeviceBearerStore | None
    provisional: dict[str, bool]


_NO_BEARERS = _BearerSnapshot(None, None, {})


class BearerFile:
    """The gate's bearer file (``<cell>/.robot-gate/device_bearers.json`` or ``--bearers-file``),
    read again whenever its (inode, size, mtime_ns) changes. The identity is checked on every
    bearer request, so a revoke the gate writes counts from the link's next request. The link
    keeps no bearer data of its own: the file holds token hashes only, compared in constant time
    by the gate's own ``DeviceBearerStore``.

    A device is provisional when its record says so (``"provisional": true``, written by the gate
    for a phone whose match code has not been typed at the robot yet). Records without the member
    (older gates) are not provisional. A missing, unreadable, oversized or corrupt file, or one
    that is not a regular file, honours nothing: any error while it is read or parsed means "not
    paired".

    What was read last is kept as one snapshot, replaced whole. ``peek`` answers from it with no
    file access and no lock of this class, so a stop never waits on the file.
    """

    MAX_BYTES = 8 * 1024 * 1024

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self._snap: _BearerSnapshot = _NO_BEARERS
        self.loads = 0

    def _stat(self) -> tuple[int, int, int, int] | None:
        try:
            st = os.stat(self.path)
        except (OSError, ValueError):
            return None
        return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)

    def _read(self) -> tuple[tuple[int, int, int, int], bytes | None] | None:
        """(identity, bytes) of the file as opened now; bytes None when it is not a regular file or
        is too large. Opened without blocking, so a FIFO or a device in its place never waits."""
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0)
        try:
            fd = os.open(self.path, flags)
        except (OSError, ValueError):
            return None
        try:
            st = os.fstat(fd)
            sig = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
            if not stat.S_ISREG(st.st_mode) or st.st_size > self.MAX_BYTES:
                return sig, None
            chunks: list[bytes] = []
            total = 0
            while total <= self.MAX_BYTES:
                chunk = os.read(fd, min(1 << 20, self.MAX_BYTES + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total > self.MAX_BYTES:
                return sig, None
            return sig, b"".join(chunks)
        except OSError:
            return None
        finally:
            os.close(fd)

    @staticmethod
    def _parse(sig: tuple[int, int, int, int], raw: bytes | None, path: Path) -> _BearerSnapshot:
        if raw is None:
            return _BearerSnapshot(sig, None, {})
        try:
            text = raw.decode("utf-8")
            doc = json.loads(text)
            if not isinstance(doc, dict):
                return _BearerSnapshot(sig, None, {})
            flags: dict[str, bool] = {}
            for item in doc.get("devices") or []:
                if isinstance(item, dict) and isinstance(item.get("device_id"), str):
                    flags[item["device_id"]] = item.get("provisional") is True
            return _BearerSnapshot(sig, _ParsedBearerStore(path, text), flags)
        except Exception:  # noqa: BLE001 - any error at all means "not paired", never a stuck request
            return _BearerSnapshot(sig, None, {})

    def _reload_locked(self) -> None:
        for _ in range(3):
            got = self._read()
            if got is None:
                self._snap = _NO_BEARERS
                return
            sig, raw = got
            snap = self._parse(sig, raw, self.path)
            if self._stat() != sig:
                continue  # replaced while it was read: read again
            self._snap = snap
            self.loads += 1
            return
        self._snap = _NO_BEARERS

    def refresh(self, *, wait: bool = True) -> None:
        """Read the file again if its identity changed. ``wait=False`` returns at once when another
        thread is already reading it."""
        if not self._lock.acquire(blocking=wait):
            return
        try:
            sig = self._stat()
            if sig is None:
                self._snap = _NO_BEARERS
            elif sig != self._snap.sig:
                self._reload_locked()
        except Exception:  # noqa: BLE001
            self._snap = _NO_BEARERS
        finally:
            self._lock.release()

    def peek(self, bearer: str) -> BearerDevice | None:
        """The device for ``bearer`` from the last read of the file: no file access, no lock of
        this class, never raises. For the stops."""
        snap = self._snap
        if snap.store is None:
            return None
        try:
            rec = snap.store.verify(bearer)
            if rec is None:
                return None
            flag = getattr(rec, "provisional", None)
            provisional = bool(flag) if isinstance(flag, bool) else snap.provisional.get(rec.device_id, False)
            smode = getattr(rec, "session_mode", SESSION_MODE_LOCAL_LAN)
            if smode != SESSION_MODE_LOCAL_LAN:
                smode = SESSION_MODE_REMOTE_NOC_OBSERVE
            return BearerDevice(
                rec.device_id,
                provisional,
                tuple(getattr(rec, "scopes", ()) or ()),
                session_mode=smode,
            )
        except Exception:  # noqa: BLE001
            return None

    def device(self, bearer: str) -> BearerDevice | None:
        """The device for ``bearer`` from the file as it is now (read again if it changed)."""
        self.refresh()
        return self.peek(bearer)


# --- The gate's listener -------------------------------------------------------------


def _proc_hex4(ip: str) -> str:
    return "%08X" % int.from_bytes(socket.inet_aton(ip), sys.byteorder)


def _proc_hex6(ip: str) -> str:
    b = socket.inet_pton(socket.AF_INET6, ip)
    return "".join("%08X" % int.from_bytes(b[i : i + 4], sys.byteorder) for i in range(0, 16, 4))


def gate_listener_uids(port: int) -> list[int] | None:
    """The uids that own a listening TCP socket a connection to 127.0.0.1:``port`` could reach
    (127.0.0.1, 0.0.0.0, ::, ::ffff:127.0.0.1, ::ffff:0.0.0.0). None if /proc cannot be read."""
    wanted = {
        "tcp": {f"{_proc_hex4('127.0.0.1')}:{port:04X}", f"{_proc_hex4('0.0.0.0')}:{port:04X}"},
        "tcp6": {f"{_proc_hex6(a)}:{port:04X}" for a in ("::", "::ffff:127.0.0.1", "::ffff:0.0.0.0")},
    }
    uids: list[int] = []
    read_any = False
    for name, want in wanted.items():
        text = None
        for base in ("/proc/net", "/proc/self/net"):
            try:
                text = Path(base, name).read_text(encoding="ascii")
                break
            except OSError:
                continue
        if text is None:
            continue
        read_any = True
        for line in text.splitlines()[1:]:
            f = line.split()
            if len(f) > 7 and f[3] == "0A" and f[1].upper() in want:
                with contextlib.suppress(ValueError):
                    uids.append(int(f[7]))
    return uids if read_any else None


def gate_listener_state(port: int, expected_uid: int) -> str:
    """'ok' (only the expected user listens), 'none', 'unknown' (/proc unreadable) or 'other'."""
    uids = gate_listener_uids(port)
    if uids is None:
        return "unknown"
    if not uids:
        return "none"
    return "ok" if all(u == expected_uid for u in uids) else "other"


def advertised_address_problem(address: str | None, bound: str) -> str | None:
    """Why phones given ``address`` would not reach a link listening on ``bound``, or None.

    An IP address must be the address the link listens on. A name is checked by the commands
    that show it to a phone (they resolve it and compare)."""
    text = str(address or "").strip()
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if str(ip) != str(ipaddress.ip_address(bound)):
        return (f"the phone link listens on {bound} but would give phones {ip}, where it does not listen; "
                "pass --bind and --ip with the same address")
    return None


def resolve_bind_address(
    bind: str,
    lan_ip: str | None,
    lan_problem: str | None = None,
    *,
    session_mode: str = SESSION_MODE_LOCAL_LAN,
) -> str:
    """The address the link listens on: the LAN address of the default route for ``"lan"``, or
    the address ``--bind`` names. Never every interface (0.0.0.0 or ::). Raises LinkSetupError."""
    mode = normalize_session_mode(session_mode)
    if bind != "lan":
        host = (bind or "").strip()
        try:
            parsed = ipaddress.ip_address(host)
        except ValueError:
            raise LinkSetupError(f"--bind takes an IP address of this computer, not {host!r}") from None
        if parsed.is_unspecified:
            raise LinkSetupError("the phone link never listens on every interface (0.0.0.0 or ::), which includes "
                                 "VPNs and tailnets; pass --bind with this computer's address on the robot's network")
        return str(parsed)
    if mode == SESSION_MODE_REMOTE_NOC_OBSERVE and not lan_ip:
        # In remote_noc_observe mode, a default-route address on a ZTNA/tailnet interface is allowed.
        raw_addr = _lan_address_from_route_lookup()
        if raw_addr and bind_address_problem(raw_addr, interface_of(raw_addr), session_mode=mode) is None:
            return raw_addr
    if not lan_ip:
        why = lan_problem or "could not find this computer's LAN address"
        raise LinkSetupError(f"{why}; pass --bind with this computer's address on the robot's network")
    return lan_ip


# --- Limits -------------------------------------------------------------------------


class RateLimiter:
    """Token bucket per key (client address, device and route, or log source)."""

    def __init__(self, rate_per_s: float, burst: int) -> None:
        self.rate = float(rate_per_s)
        self.burst = float(burst)
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if len(self._buckets) > 4096:
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < 60}
            tokens, last = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            ok = tokens >= 1.0
            self._buckets[key] = (tokens - 1.0 if ok else tokens, now)
            return ok


@dataclass
class Config:
    cell_dir: Path = Path(".")
    #: The link's own folder (certificate, listen.json, pairing window). None: <cell>/.robot-gate/phone.
    state_dir: Path | None = None
    #: The gate's bearer file. None: <cell>/.robot-gate/device_bearers.json.
    bearers_file: Path | None = None
    bind: str = DEFAULT_BIND
    port: int = DEFAULT_PORT
    upstream_port: int = DEFAULT_UPSTREAM_PORT
    gate_uid: int | None = None  # the uid robot-gate runs as; default: this process's uid
    #: The address phones are given (listen.json, the pairing QR). None: pick_address() at bind.
    advertise: str | None = None
    host_name: str | None = None  # --host NAME
    ip: str | None = None  # --ip ADDRESS
    detect_mdns: bool = True
    person_surfaces: tuple[str, ...] = DEFAULT_PERSON_SURFACES
    model_surfaces: tuple[str, ...] = DEFAULT_MODEL_SURFACES
    #: When given, a named-pose move must name one of these; otherwise the gate decides.
    pose_names: tuple[str, ...] | None = None
    max_body: int = MAX_BODY
    handshake_timeout: float = 5.0
    head_timeout: float = 5.0
    body_timeout: float = 10.0
    stop_body_timeout: float = 1.0
    write_timeout: float = 10.0
    upstream_timeout: float = 30.0
    stop_upstream_timeout: float = 10.0
    check_timeout: float = 45.0  # POST /v1/check: the gate reads the servos
    check_interval_s: float = 20.0  # at most one live check per device in this many seconds
    drain_s: float = 0.5
    drain_bytes: int = 64 * 1024
    max_connections: int = 256
    max_connections_per_ip: int = 16
    max_inflight: int = 8
    max_inflight_per_ip: int = 4
    safety_slots: int = 2
    costly_wait_s: float = 3.0
    rate_per_s: float = 10.0
    rate_burst: int = 40
    route_rate_per_s: float = 1.0  # per device, on COSTLY_ROUTES
    route_rate_burst: int = 2
    ready_rate_per_s: float = 2.0  # GET /v1/ready: at most 2 per second per device
    ready_rate_burst: int = 2
    #: The camera frame route (CAMERA). Off unless turned on at the robot in gate.yaml
    #: (``phone_link: {camera: true}``), read on each frame request; this flag alone turns nothing
    #: on (FIXLIST-091-2 R2-1). The gate decides last, from the same file (FIXLIST-091 C2).
    camera: bool = False
    camera_timeout: float = 0.6  # the whole upstream answer, from connect to the last byte
    camera_rate_per_s: float = 2.0  # per device, its own limiter
    camera_rate_burst: int = 2
    #: Per address, in place of the shared per-address limit, so frames (refused or not) never
    #: spend the requests a card or a /v1/ready read needs.
    camera_ip_rate_per_s: float = 5.0
    camera_ip_rate_burst: int = 5
    camera_slots: int = 2  # its own in-flight slots: a frame never takes a shared one
    camera_view_idle_s: float = 60.0  # a device stops viewing after this long with no frame
    pair_wrong_per_window: int = PAIR_WRONG_PER_WINDOW
    pair_wrong_per_address_per_s: float = PAIR_WRONG_PER_ADDRESS_PER_S
    device_cache_s: float = 1.0  # the gate's device list (GET /v1/pair/devices); never more than 1 s
    log_lines_per_s: float = 5.0  # per address, for refusals; stops are never dropped
    log_burst: int = 20
    log_summary_s: float = 5.0
    reap_interval: float = 0.25
    log_stream: TextIO | None = None
    extra_names: list[str] = field(default_factory=list)  # more certificate names (first run only)
    lan_ip: str | None = None
    detect_lan: bool = True
    #: Explicit session mode: ``local_lan`` (default physical-presence LAN rules) or
    #: ``remote_noc_observe`` (read-only supervision + immediate HOLD over non-LAN / ZTNA links).
    session_mode: str = SESSION_MODE_LOCAL_LAN
    #: Optional HMAC key used to cryptographically sign X-Graft-Session-Proof headers upstream.
    session_secret: bytes | None = None


class _Reply(Exception):
    """Answer the client with this status and body, then close."""

    def __init__(self, status: int, body: dict[str, Any] | None = None, note: str = "") -> None:
        super().__init__(status)
        self.status = status
        self.body = body
        self.note = note


class _BytesSocket:
    """A whole upstream answer already read, for http.client.HTTPResponse to parse."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def makefile(self, *_a: Any, **_k: Any) -> Any:
        import io

        return io.BytesIO(self._data)


class _Evicted(Exception):
    """The connection was closed by the link (ceiling or lifetime); nothing more to do."""


def _no_window_reply() -> _Reply:
    return _Reply(403, deny("LINK_NO_PAIRING_WINDOW", "no pairing is open at the robot; run "
                            "robot-gate phone pair at the robot and scan the new code"), "no-pairing-window")


@dataclass
class _Request:
    method: str
    target: str
    headers: list[tuple[str, str]] | None  # None: the header block did not parse
    header_error: str | None
    leftover: bytes
    #: CAMERA only: the source the phone named in the query, or None for the gate's default.
    camera_source: str | None = None
    #: Remote-NOC GET /v1/swarm/board only: validated query string (e.g. ``scope_uri=...``).
    upstream_query: str | None = None


@dataclass
class _Conn:
    cid: int
    ip: str
    port: int
    fd: int
    family: int
    t0: float
    phase: str  # pre | body | busy | stop | drain
    deadline: float


#: Phases in which a connection may be closed to make room: nothing has been sent to the gate yet
#: and it is not a stop, or the answer has already been written.
EVICTABLE = frozenset({"pre", "body", "drain"})




def pairing_code_sha256(one_time_code: str) -> str:
    """SHA-256 (lowercase hex) of a pairing one-time code, as the gate hashes it: the code is
    upper-cased first (SPEC-PAIRING 3.1)."""
    return hashlib.sha256(str(one_time_code).upper().encode("ascii")).hexdigest()


def write_pairing_window(pdir: Path, *, pairing_id: str, expires_at_ms: int, code_sha256: str | None = None,
                         one_time_code: str | None = None) -> Path:
    """Open the link's pairing window for one gate pairing session: the pairing id, the expiry
    and ``code_sha256``, the SHA-256 of the session's one-time code (give the hash, or the code
    and it is hashed here; the code itself is never written). The code is 80 random bits, so its
    hash is not a secret. Written at the robot by ``robot-gate phone pair`` after the gate began
    the session; the link answers a wrong code itself and forwards the right one once."""
    if code_sha256 is None:
        if one_time_code is None:
            raise ValueError("a pairing window needs code_sha256 (or the one-time code to hash)")
        code_sha256 = pairing_code_sha256(one_time_code)
    code_sha256 = str(code_sha256)
    if not _SHA256_HEX.fullmatch(code_sha256):
        raise ValueError("code_sha256 must be 64 lowercase hex characters")
    if not _DEVICE_ID.fullmatch(str(pairing_id)):
        raise ValueError("not a pairing id")
    d = Path(pdir)
    _ensure_private_dir(d)
    payload = {"schema": PAIR_WINDOW_SCHEMA, "pairing_id": str(pairing_id), "expires_at_ms": int(expires_at_ms),
               "code_sha256": code_sha256}
    tmp = d / f".{PAIR_WINDOW_NAME}.tmp-{os.getpid()}-{threading.get_ident()}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, d / PAIR_WINDOW_NAME)
    return d / PAIR_WINDOW_NAME


#: The most a pairing window or forward record may hold.
SMALL_STATE_FILE_MAX = 64 * 1024


def read_small_state_file(path: Path) -> str | None:
    """The text of a small state file of the link (the pairing window, the forward record), read
    the way :class:`BearerFile` reads the bearer file: opened without following a link and without
    blocking, so a FIFO or a device in its place is never waited on, and kept only when it is a
    regular file of at most 64 KiB in UTF-8. None otherwise."""
    flags = (os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0))
    try:
        fd = os.open(str(path), flags)
    except (OSError, ValueError):
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > SMALL_STATE_FILE_MAX:
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= SMALL_STATE_FILE_MAX:
            chunk = os.read(fd, SMALL_STATE_FILE_MAX + 1 - total)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > SMALL_STATE_FILE_MAX:
            return None
        return b"".join(chunks).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(fd)


def _small_json(path: Path) -> Any:
    text = read_small_state_file(path)
    if text is None:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def close_pairing_window(pdir: Path, *, pairing_id: str | None = None) -> None:
    """Close the pairing window (only the one for ``pairing_id`` when it is given). The file is
    read as :func:`read_small_state_file` reads it, so this never waits on it."""
    path = Path(pdir) / PAIR_WINDOW_NAME
    if pairing_id is not None:
        doc = _small_json(path)
        if not isinstance(doc, dict) or doc.get("pairing_id") != pairing_id:
            return
    with contextlib.suppress(FileNotFoundError):
        path.unlink()


def read_pairing_window(pdir: Path) -> dict[str, Any] | None:
    """The open pairing window (pairing_id, expires_at_ms, code_sha256), or None when there is
    none, it has expired, or the file is not one the pairing command writes (a regular file of
    at most 64 KiB, read without following a link and without blocking)."""
    doc = _small_json(Path(pdir) / PAIR_WINDOW_NAME)
    if not isinstance(doc, dict) or doc.get("schema") != PAIR_WINDOW_SCHEMA:
        return None
    wid, exp, code = doc.get("pairing_id"), doc.get("expires_at_ms"), doc.get("code_sha256")
    if not (isinstance(wid, str) and _DEVICE_ID.fullmatch(wid) and isinstance(exp, int) and not isinstance(exp, bool)
            and isinstance(code, str) and _SHA256_HEX.fullmatch(code)):
        return None
    now_ms = time.time() * 1000
    if not (now_ms < exp <= now_ms + PAIR_WINDOW_MAX_S * 1000):
        return None
    return {"pairing_id": wid, "expires_at_ms": exp, "code_sha256": code}


def write_pair_forwarded(pdir: Path, *, pairing_id: str, status: int | None, code: str | None) -> None:
    """Record, next to the pairing window, that the link forwarded this window's right code to
    the gate (``status`` None while the gate has not answered yet), and what the gate answered:
    the HTTP status and the refusal code, never the body. ``phone pair`` reads it to tell a
    phone the gate refused from a link that stopped. Never raises."""
    payload = {"schema": PAIR_FORWARDED_SCHEMA, "pairing_id": str(pairing_id),
               "status": int(status) if isinstance(status, int) else None,
               "code": code if isinstance(code, str) and _FORWARD_CODE.fullmatch(code) else None,
               "at_ms": int(time.time() * 1000)}
    d = Path(pdir)
    tmp = d / f".{PAIR_FORWARDED_NAME}.tmp-{os.getpid()}-{threading.get_ident()}"
    try:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            os.write(fd, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, d / PAIR_FORWARDED_NAME)
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink()


def read_pair_forwarded(pdir: Path, pairing_id: str) -> dict[str, Any] | None:
    """What the link recorded for ``pairing_id`` (``{"status": int or None, "code": str or None}``),
    or None when it forwarded nothing for that window (read as :func:`read_small_state_file` reads)."""
    doc = _small_json(Path(pdir) / PAIR_FORWARDED_NAME)
    if not isinstance(doc, dict) or doc.get("schema") != PAIR_FORWARDED_SCHEMA or doc.get("pairing_id") != pairing_id:
        return None
    status = doc.get("status")
    code = doc.get("code")
    return {"status": status if isinstance(status, int) and not isinstance(status, bool) else None,
            "code": code if isinstance(code, str) and _FORWARD_CODE.fullmatch(code) else None}


def read_listen_info(pdir: Path) -> dict[str, Any] | None:
    """listen.json as the running link wrote it, or None.

    Read with :func:`read_small_state_file` (FIXLIST-gate-4 P2): no link is followed and nothing
    is waited on, so a FIFO, a device, a link or a file over 64 KiB in its place counts as no
    listen.json."""
    text = read_small_state_file(Path(pdir) / LISTEN_NAME)
    if text is None:
        return None
    try:
        doc = json.loads(text)
    except ValueError:
        return None
    if not isinstance(doc, dict) or doc.get("schema") != LISTEN_SCHEMA:
        return None
    return doc


# --- The link ---------------------------------------------------------------------


class PhoneLink:
    def __init__(self, cfg: Config) -> None:
        check_host_arg(cfg.host_name)
        check_ip_arg(cfg.ip)
        self.cfg = cfg
        self.session_mode = normalize_session_mode(cfg.session_mode)
        self.cell_dir = Path(cfg.cell_dir)
        self.phone_dir = Path(cfg.state_dir) if cfg.state_dir is not None else phone_dir(self.cell_dir)
        self.bearer_store = Path(cfg.bearers_file) if cfg.bearers_file is not None else self.cell_dir / DEVICE_BEARERS_REL
        self.bearers = BearerFile(self.bearer_store)
        self.gate_uid = os.getuid() if cfg.gate_uid is None else int(cfg.gate_uid)
        self.lan_problem: str | None = None
        if cfg.lan_ip:
            self.lan_ip: str | None = cfg.lan_ip
        elif cfg.detect_lan:
            self.lan_ip, self.lan_problem = find_lan_address()
        else:
            self.lan_ip = None
        names = [mdns_name(), *(n for n in (cfg.advertise, cfg.host_name, cfg.ip, self.lan_ip) if n),
                 *cfg.extra_names]
        self.cert, self.key, self.pin, self.cert_created = ensure_link_cert(self.phone_dir, names=names)
        self._session_proof_key: bytes = (
            bytes(cfg.session_secret)
            if cfg.session_secret
            else hashlib.sha256(f"graft.phone_link.session:{self.pin}".encode("ascii")).digest()
        )
        self.ctx = server_tls_context(self.cert, self.key)
        self.person_surfaces = tuple(s for s in cfg.person_surfaces if _SURFACE.fullmatch(s))
        self.model_surfaces = tuple(s for s in cfg.model_surfaces if _SURFACE.fullmatch(s))
        self.address: str | None = None
        self.rate = RateLimiter(cfg.rate_per_s, cfg.rate_burst)
        self.route_rate = RateLimiter(cfg.route_rate_per_s, cfg.route_rate_burst)
        self.ready_rate = RateLimiter(cfg.ready_rate_per_s, cfg.ready_rate_burst)
        self.camera_rate = RateLimiter(cfg.camera_rate_per_s, cfg.camera_rate_burst)
        self.camera_ip_rate = RateLimiter(cfg.camera_ip_rate_per_s, cfg.camera_ip_rate_burst)
        self._camera_slot = threading.BoundedSemaphore(max(1, int(cfg.camera_slots)))
        # device id -> [started (monotonic), last frame (monotonic), frames, sources]: who is
        # viewing now. Memory only; no frame is kept anywhere.
        self._camera_views: dict[str, list[Any]] = {}
        self._camera_views_lock = threading.Lock()
        self.pair_wrong_rate = RateLimiter(cfg.pair_wrong_per_address_per_s, 1)
        self._inflight = threading.BoundedSemaphore(cfg.max_inflight)
        self._safety = threading.BoundedSemaphore(cfg.safety_slots)
        self._pair_slot = threading.BoundedSemaphore(1)
        self._costly = threading.BoundedSemaphore(1)
        self._check_slot = threading.BoundedSemaphore(1)
        self._check_lock = threading.Lock()
        self._check_last: dict[str, float] = {}
        self._inflight_ip_lock = threading.Lock()
        self._inflight_by_ip: dict[str, int] = {}
        self._conn_lock = threading.Lock()
        self._conns: dict[int, _Conn] = {}
        self._next_cid = 0
        self._conn_total = 0
        self._conn_by_ip: dict[str, int] = {}
        # The gate's device list: a dict replaced whole, so a stop reads it with no lock. The lock
        # guards the bookkeeping only and is never held across a gate call.
        self._gate_devices: dict[str, bool] = {}
        self._gate_devices_at = float("-inf")
        self._gate_devices_lock = threading.Lock()
        self._gate_devices_refresh: threading.Event | None = None
        self._gate_devices_failed_at = float("-inf")
        self._listener_lock = threading.Lock()
        self._listener_state = "unknown"
        self._listener_at = float("-inf")
        self._pair_lock = threading.Lock()
        self._pair_wrong: dict[str, int] = {}  # wrong codes answered per window
        self._pair_done: set[str] = set()
        # code_sha256 -> expires_at_ms of windows whose right code was forwarded, so the same code
        # again is answered as used (or expired), never as "no window". Memory only, bounded.
        self._pair_used: dict[str, int] = {}
        self._log_lock = threading.Lock()
        self._stops_log_lock = threading.Lock()
        self._log_budget = RateLimiter(cfg.log_lines_per_s, cfg.log_burst)
        self._log_suppressed: dict[str, int] = {}
        self._tl = threading.local()
        self._sock: socket.socket | None = None
        self.bound_host: str | None = None
        self._stopping = threading.Event()
        self._thread: threading.Thread | None = None
        self._reaper: threading.Thread | None = None
        self._bearer_thread: threading.Thread | None = None

    # -- lifecycle --

    def _resolve_bind(self) -> str:
        return resolve_bind_address(
            self.cfg.bind,
            self.lan_ip,
            self.lan_problem,
            session_mode=self.session_mode,
        )

    def _session_mode_headers(self, mode: str, device_id: str | None) -> list[tuple[str, str]]:
        if mode != SESSION_MODE_REMOTE_NOC_OBSERVE:
            return []
        proof = sign_session_mode_proof(
            self._session_proof_key,
            session_mode=mode,
            device_id=device_id,
        )
        return [
            (SESSION_MODE_HEADER, mode),
            (SESSION_PROOF_HEADER, proof),
        ]

    @staticmethod
    def _swarm_board_query(query: str) -> str | None:
        """Validate an optional ``scope_uri=...`` query string for Remote-NOC GET /v1/swarm/board."""
        if not query:
            return None
        parsed = urllib.parse.parse_qs(query, keep_blank_values=True, strict_parsing=True)
        if set(parsed.keys()) != {"scope_uri"} or len(parsed["scope_uri"]) != 1:
            return None
        from .shop_swarm import normalize_scope_uri

        try:
            norm = normalize_scope_uri(parsed["scope_uri"][0])
        except ValueError:
            return None
        if not norm:
            return None
        return urllib.parse.urlencode({"scope_uri": norm})

    def bind(self) -> int:
        host = self._resolve_bind()
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.create_server((host, self.cfg.port), family=family, backlog=128)
        self._sock.settimeout(0.5)
        self.bound_host = host
        port = self._sock.getsockname()[1]
        picked = not (self.cfg.advertise or self.cfg.host_name or self.cfg.ip)
        self.address = self.cfg.advertise or pick_address(
            host=self.cfg.host_name, ip=self.cfg.ip, lan_ip=self.lan_ip,
            mdns=mdns_lookup if self.cfg.detect_mdns else None,
        ) or host
        if picked and self.lan_ip and str(self.lan_ip) != host:
            # The name and the LAN address lead elsewhere: phones are given the address it listens on.
            self.address = host
        problem = advertised_address_problem(self.address, host)
        if problem is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
            self._sock = None
            raise LinkSetupError(problem)
        self._publish(host, port)
        return port

    def _publish(self, host: str, port: int) -> None:
        """listen.json in the link's folder: where it listens, the address phones are given and the
        certificate pin. No secret."""
        d = self.phone_dir
        payload = {
            "schema": LISTEN_SCHEMA,
            "address": self.address,
            "bind": host,
            "port": port,
            "tls_sha256": self.pin,
            "gate_url": f"http://{UPSTREAM_HOST}:{self.cfg.upstream_port}",
            "pid": os.getpid(),
            "version": __version__,
            "camera": bool(self.cfg.camera),
            "started_at_utc": _utc_now(),
            **(
                {"session_mode": self.session_mode}
                if self.session_mode != SESSION_MODE_LOCAL_LAN
                else {}
            ),
        }
        tmp = d / f".{LISTEN_NAME}.tmp-{os.getpid()}"
        try:
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
            try:
                os.write(fd, (json.dumps(payload, sort_keys=True) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            os.chmod(tmp, 0o644)
            os.replace(tmp, d / LISTEN_NAME)
        except OSError as exc:
            self._write_line(f"{_utc_now()} -:0 - - publish-failed 0ms {LISTEN_NAME} {type(exc).__name__}")

    def _unpublish(self) -> None:
        info = read_listen_info(self.phone_dir)
        if info is not None and info.get("pid") == os.getpid():
            with contextlib.suppress(OSError):
                (self.phone_dir / LISTEN_NAME).unlink()

    def serve_forever(self) -> None:
        assert self._sock is not None
        if self._reaper is None:
            self._reaper = threading.Thread(target=self._reap_loop, daemon=True)
            self._reaper.start()
        if self._bearer_thread is None:
            self.bearers.refresh()
            self._bearer_thread = threading.Thread(target=self._bearer_loop, daemon=True)
            self._bearer_thread.start()
        while not self._stopping.is_set():
            try:
                raw, addr = self._sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                if self._stopping.is_set():
                    break
                time.sleep(0.05)
                continue
            rec, evicted = self._admit(raw, addr)
            for v in evicted:
                self._log(v.ip, v.port, "-", "-", "evicted", v.t0, f"phase={v.phase} for={addr[0]}")
            if rec is None:
                self._log(addr[0], addr[1], "-", "-", "conn-limit", time.monotonic())
                with contextlib.suppress(OSError):
                    raw.close()
                continue
            try:
                threading.Thread(target=self._connection, args=(raw, addr, rec), daemon=True).start()
            except RuntimeError:
                self._release(rec)
                with contextlib.suppress(OSError):
                    raw.close()

    def start(self) -> int:
        port = self.bind()
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return port

    def stop(self) -> None:
        self._stopping.set()
        self._end_camera_views(idle_s=None)
        self._unpublish()
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=3)
        if self._reaper is not None:
            self._reaper.join(timeout=3)
        if self._bearer_thread is not None:
            self._bearer_thread.join(timeout=3)

    # -- connection slots --
    # Every connection is in the table with a phase and an absolute deadline. When an address is
    # at its cap, its own oldest evictable connection makes room. When the link is full, the
    # newcomer's own oldest evictable connection makes room; if it has none, the oldest evictable
    # connection of any address does, whatever the counts. Answered (draining) connections go
    # first. So a new connection, and with it a stop, always gets in while anything is evictable.
    # A connection that has sent a stop's request line, or is waiting on the gate, is never
    # evicted for room. A reaper closes anything past its deadline.

    def _admit(self, raw: socket.socket, addr: tuple) -> tuple[_Conn | None, list[_Conn]]:
        ip, port = addr[0], addr[1]
        now = time.monotonic()
        evicted: list[_Conn] = []
        with self._conn_lock:
            mine = self._conn_by_ip.get(ip, 0)
            victim = None
            if mine >= self.cfg.max_connections_per_ip:
                own = [c for c in self._conns.values() if c.ip == ip and c.phase in EVICTABLE]
                if not own:
                    return None, evicted
                victim = min(own, key=lambda c: (c.phase != "drain", c.t0))  # answered ones first
            elif self._conn_total >= self.cfg.max_connections:
                best = None
                for c in self._conns.values():
                    if c.phase not in EVICTABLE:
                        continue
                    key = (c.ip != ip, c.phase != "drain", c.t0)  # own first, answered first, oldest
                    if best is None or key < best[0]:
                        best = (key, c)
                if best is None:
                    return None, evicted
                victim = best[1]
            if victim is not None:
                self._evict_locked(victim)
                evicted.append(victim)
            self._next_cid += 1
            rec = _Conn(cid=self._next_cid, ip=ip, port=port, fd=raw.fileno(), family=raw.family, t0=now,
                        phase="pre", deadline=now + self.cfg.handshake_timeout + self.cfg.head_timeout + 1.0)
            self._conns[rec.cid] = rec
            self._conn_total += 1
            self._conn_by_ip[ip] = self._conn_by_ip.get(ip, 0) + 1
            return rec, evicted

    def _drop_locked(self, rec: _Conn) -> bool:
        if self._conns.pop(rec.cid, None) is None:
            return False
        self._conn_total -= 1
        n = self._conn_by_ip.get(rec.ip, 1) - 1
        if n <= 0:
            self._conn_by_ip.pop(rec.ip, None)
        else:
            self._conn_by_ip[rec.ip] = n
        return True

    def _evict_locked(self, rec: _Conn) -> None:
        """Called with _conn_lock held while the owner thread has not yet closed rec.fd (the owner
        removes its record under the same lock before it closes), so the fd is still that socket."""
        if not self._drop_locked(rec):
            return
        try:
            s = socket.fromfd(rec.fd, rec.family, socket.SOCK_STREAM)
        except OSError:
            return
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        finally:
            s.close()

    def _release(self, rec: _Conn) -> None:
        with self._conn_lock:
            self._drop_locked(rec)

    def _set_phase(self, phase: str, seconds: float) -> bool:
        """Move this thread's connection to ``phase`` with a fresh deadline. False if it was evicted."""
        rec = getattr(self._tl, "rec", None)
        if rec is None:
            return True
        with self._conn_lock:
            rec.phase = phase
            rec.deadline = time.monotonic() + seconds
            return rec.cid in self._conns

    def _bearer_loop(self) -> None:
        """Keep the bearer snapshot the stops read current (a stat every reap_interval; the file is
        read again only when it changed). Its own thread, so the reaper never touches a file."""
        while not self._stopping.wait(self.cfg.reap_interval):
            self.bearers.refresh(wait=False)

    def _reap_loop(self) -> None:
        last_summary = time.monotonic()
        while not self._stopping.wait(self.cfg.reap_interval):
            now = time.monotonic()
            reaped: list[_Conn] = []
            with self._conn_lock:
                for c in list(self._conns.values()):
                    if now > c.deadline:
                        self._evict_locked(c)
                        reaped.append(c)
            for c in reaped:
                self._log(c.ip, c.port, "-", "-", "lifetime", c.t0, f"phase={c.phase}")
            self._end_camera_views(idle_s=self.cfg.camera_view_idle_s)
            if now - last_summary >= self.cfg.log_summary_s:
                last_summary = now
                self._flush_log_summary()

    # -- logging: time, client, method, path, status, duration. Never bodies, bearers or the pin. --

    @staticmethod
    def _log_path(target: str) -> str:
        if (("GET", target) in ALLOWED_ROUTES) or (("POST", target) in ALLOWED_ROUTES):
            return target
        query = target[len(CAMERA_PATH) + 1:] if target.startswith(CAMERA_PATH + "?") else None
        if query is not None and query.startswith("source=") and _CAMERA_NAME.fullmatch(query[len("source="):]):
            return target
        path, sep, _query = target.partition("?")
        shown = path[:96] + ("..." if len(path) > 96 else "") + ("?<query>" if sep else "")
        return re.sub(r"rgd_[A-Za-z0-9_-]*", "rgd_<redacted>", shown)

    def _write_line(self, line: str) -> None:
        stream = self.cfg.log_stream or sys.stderr
        with self._log_lock:
            try:
                stream.write(line + "\n")
                stream.flush()
            except (OSError, ValueError):
                pass

    def _log(self, ip: str, port: Any, method: str, target: str, status: Any, t0: float, note: str = "",
             *, stop: bool = False) -> None:
        """One line per request. Refusals are budgeted per address; a stop is never
        dropped and is also appended to stops.log in the state dir."""
        ok = isinstance(status, int) and 200 <= status < 300
        if not stop and not ok and not self._log_budget.allow(ip):
            with self._log_lock:
                if len(self._log_suppressed) < 4096 or ip in self._log_suppressed:
                    self._log_suppressed[ip] = self._log_suppressed.get(ip, 0) + 1
            return
        ms = int((time.monotonic() - t0) * 1000)
        shown = self._log_path(target) if target != "-" else "-"
        line = f"{_utc_now()} {ip}:{port} {method} {shown} {status} {ms}ms"
        if note:
            line += f" {note}"
        self._write_line(line)
        if stop:
            self._append_stops_log(line)

    def _flush_log_summary(self) -> None:
        with self._log_lock:
            pending, self._log_suppressed = self._log_suppressed, {}
        for ip, n in sorted(pending.items()):
            self._write_line(f"{_utc_now()} {ip}:0 - - suppressed 0ms lines={n}")

    def _append_stops_log(self, line: str) -> None:
        path = self.phone_dir / STOPS_LOG_NAME
        with self._stops_log_lock:
            try:
                with contextlib.suppress(FileNotFoundError):
                    if path.stat().st_size > STOPS_LOG_MAX:
                        os.replace(path, self.phone_dir / (STOPS_LOG_NAME + ".1"))
                fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, (line + "\n").encode("utf-8", "replace"))
                finally:
                    os.close(fd)
            except OSError:
                pass

    # -- one connection, one request --

    def _connection(self, raw: socket.socket, addr: tuple, rec: _Conn) -> None:
        t0 = rec.t0
        ip, port = addr[0], addr[1]
        conn: ssl.SSLSocket | None = None
        self._tl.rec = rec
        try:
            raw.settimeout(self.cfg.handshake_timeout)
            try:
                conn = self.ctx.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                conn.do_handshake()
            except (OSError, ssl.SSLError, ValueError):
                self._log(ip, port, "-", "-", "tls-fail", t0)
                return
            self._request(conn, ip, port, t0)
        except _Evicted:
            pass
        except Exception as exc:  # noqa: BLE001 - one bad connection never stops the link
            self._log(ip, port, "-", "-", "error", t0, type(exc).__name__)
        finally:
            self._release(rec)  # before the close, so an eviction never touches a reused fd
            for s in (conn, raw):
                if s is not None:
                    with contextlib.suppress(OSError):
                        s.close()
            self._tl.rec = None

    def _read_head(self, conn: ssl.SSLSocket) -> tuple[bytes, bytes, str | None]:
        deadline = time.monotonic() + self.cfg.head_timeout
        buf = bytearray()
        stop_seen = False
        skipped = 0
        while True:
            while buf.startswith(b"\r\n") and skipped < MAX_LEADING_CRLF:
                del buf[:2]
                skipped += 1
            i = buf.find(b"\r\n\r\n")
            if i > MAX_HEAD:
                return bytes(buf[:MAX_HEAD]), b"", "too_large"
            if i >= 0:
                return bytes(buf[:i]), bytes(buf[i + 4 :]), None
            if not stop_seen and b"\r\n" in buf:
                stop_seen = True
                if self._parse_request_line(bytes(buf.split(b"\r\n", 1)[0])) in STOP_ROUTES:
                    # A stop is never evicted for room and never held up by a slow header block:
                    # it gets a short grace, then goes.
                    self._set_phase("stop", self._stop_lifetime())
                    deadline = min(deadline, time.monotonic() + self.cfg.stop_body_timeout)
            if len(buf) > MAX_HEAD:
                return bytes(buf), b"", "too_large"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(buf), b"", "timeout"
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(8192)
            except (socket.timeout, TimeoutError):
                return bytes(buf), b"", "timeout"
            except (OSError, ssl.SSLError):
                return bytes(buf), b"", "io"
            if not chunk:
                return bytes(buf), b"", "eof"
            buf += chunk

    def _stop_lifetime(self) -> float:
        return 2 * self.cfg.stop_body_timeout + self.cfg.stop_upstream_timeout + self.cfg.write_timeout + 5.0

    @staticmethod
    def _parse_request_line(line: bytes) -> tuple[str, str] | None:
        m = _ABS_STOP_LINE.fullmatch(line)
        if m:
            return "POST", m.group(1).decode("ascii")
        m = _REQUEST_LINE.fullmatch(line)
        if not m:
            return None
        return m.group(1).decode("ascii"), m.group(2).decode("ascii")

    @staticmethod
    def _parse_headers(lines: list[bytes]) -> tuple[list[tuple[str, str]] | None, str | None]:
        if len(lines) > MAX_HEADERS:
            return None, "too many header lines"
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for line in lines:
            if not line or line[:1] in (b" ", b"\t"):
                return None, "folded or empty header line"
            m = _HEADER_LINE.fullmatch(line)
            if not m or not _HEADER_VALUE_OK.fullmatch(m.group(2)):
                return None, "malformed header line"
            name = m.group(1).decode("ascii").lower()
            if name in _SINGLETON_HEADERS and name in seen:
                return None, f"duplicate {name} header"
            seen.add(name)
            out.append((name, m.group(2).decode("ascii")))
        return out, None

    def _request(self, conn: ssl.SSLSocket, ip: str, port: int, t0: float) -> None:
        head, leftover, err = self._read_head(conn)
        first, _, rest = head.partition(b"\r\n")
        line_complete = err is None or b"\r\n" in head
        parsed = self._parse_request_line(first) if line_complete else None

        if parsed is not None and parsed in STOP_ROUTES:
            headers, herr = (None, err or "head") if err else self._parse_headers(rest.split(b"\r\n") if rest else [])
            self._stop(conn, ip, port, t0, _Request(parsed[0], parsed[1], headers, herr, leftover))
            return

        if err is not None:
            status = {"too_large": 431, "timeout": 408}.get(err)
            if status:
                self._send(conn, status, None)
            self._log(ip, port, parsed[0] if parsed else "-", parsed[1] if parsed else "-", status or err, t0)
            return
        if parsed is None:
            self._send(conn, 400, None)
            self._log(ip, port, "-", "-", 400, t0, "bad request line")
            return
        method, target = parsed
        route_target, camera_source, upstream_query = target, None, None
        if method == "GET" and target.startswith(CAMERA_PATH + "?"):
            # The one route with a query: exactly source=<name>, nothing normalised, the name one
            # the cell's gate.yaml offers now (wrist, oakd and its cameras). The words list no
            # names: nobody is verified yet at this point.
            camera_source = camera_query_source(target[len(CAMERA_PATH) + 1:], self.cell_dir)
            if camera_source is None:
                self._send(conn, 400, deny("LINK_CAMERA_SOURCE_UNKNOWN", "ask for a camera the robot names in "
                                           "GET /v1/ready camera.sources, or no source for its default camera"))
                self._log(ip, port, method, target, 400, t0, "camera-source")
                return
            route_target = CAMERA_PATH
        elif (
            self.session_mode == SESSION_MODE_REMOTE_NOC_OBSERVE
            and method == "GET"
            and target.startswith(SWARM_BOARD_PATH + "?")
        ):
            try:
                upstream_query = self._swarm_board_query(target[len(SWARM_BOARD_PATH) + 1 :])
            except ValueError:
                upstream_query = None
            if upstream_query is None:
                self._send(conn, 400, deny("LINK_BAD_REQUEST", "invalid scope_uri query parameter"))
                self._log(ip, port, method, target, 400, t0, "swarm-scope-query")
                return
            route_target = SWARM_BOARD_PATH

        if self.session_mode == SESSION_MODE_REMOTE_NOC_OBSERVE:
            if method == "POST" and (
                route_target in REMOTE_NOC_ACTUATION_AND_ESCALATION_ROUTES
                or (method, route_target) == PAIR_COMPLETE
            ):
                self._send(
                    conn,
                    403,
                    deny(
                        ERR_REMOTE_ACTUATION_DENIED,
                        "Remote-NOC L0_OBSERVE sessions permit read-only inspection and immediate HOLD only; "
                        "live actuation, L1+ promotion, and remote pairing are denied without local physical-presence "
                        "E-stop or hardware-interlock attestation",
                        session_mode=self.session_mode,
                        software_pl_sil_credit=0,
                        is_hardware_estop=False,
                    ),
                )
                self._log(ip, port, method, target, 403, t0, "remote-noc-denied")
                return
            allowed_set = REMOTE_NOC_ALLOWED_ROUTES
        else:
            allowed_set = ALLOWED_ROUTES

        if (method, route_target) not in allowed_set:
            self._send(conn, 404, None)  # no detail
            self._log(ip, port, method, target, 404, t0)
            return
        headers, herr = self._parse_headers(rest.split(b"\r\n") if rest else [])
        req = _Request(method, route_target, headers, herr, leftover, camera_source, upstream_query)
        note = ""
        try:
            status, note = self._route(conn, ip, req)
        except _Reply as r:
            self._send(conn, r.status, r.body)
            status, note = r.status, r.note
        self._log(ip, port, method, target, status, t0, note)

    # -- helpers --

    @staticmethod
    def _header(headers: list[tuple[str, str]], name: str) -> str | None:
        for k, v in headers:
            if k == name:
                return v
        return None

    def _body_length(self, req: _Request) -> int:
        """Content-Length per the rules; raises _Reply."""
        h = req.headers or []
        if self._header(h, "transfer-encoding") is not None:
            raise _Reply(400, deny("LINK_BAD_REQUEST", "Transfer-Encoding is not accepted"), "transfer-encoding")
        raw = self._header(h, "content-length")
        if req.method == "GET":
            if raw not in (None, "0"):
                raise _Reply(400, deny("LINK_BAD_REQUEST", "a GET carries no body"), "get-body")
            return 0
        if raw is None:
            raise _Reply(411, deny("LINK_LENGTH_REQUIRED", "a POST must carry Content-Length"), "no-length")
        if not _CONTENT_LENGTH.fullmatch(raw):
            raise _Reply(400, deny("LINK_BAD_REQUEST", "Content-Length is not a plain number"), "bad-length")
        n = int(raw)
        if n > self.cfg.max_body:
            raise _Reply(413, deny("LINK_BODY_TOO_LARGE", f"the body limit is {self.cfg.max_body} bytes"), "too-large")
        return n

    def _read_body(self, conn: ssl.SSLSocket, leftover: bytes, n: int, timeout: float) -> bytes | None:
        buf = bytearray(leftover[:n])
        if len(leftover) > n:
            return None  # bytes after the body: pipelining or smuggling, refused
        deadline = time.monotonic() + timeout
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(min(65536, n - len(buf)))
            except (socket.timeout, TimeoutError, OSError, ssl.SSLError):
                return None
            if not chunk:
                return None
            buf += chunk
        return bytes(buf)

    def _maybe_continue(self, conn: ssl.SSLSocket, headers: list[tuple[str, str]]) -> None:
        exp = self._header(headers, "expect")
        if exp is None:
            return
        if exp.lower() != "100-continue":
            raise _Reply(417, deny("LINK_BAD_REQUEST", "unsupported Expect"), "expect")
        conn.settimeout(self.cfg.write_timeout)
        conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")

    def _send(self, conn: ssl.SSLSocket, status: int, body: dict[str, Any] | bytes | None, ctype: str = "application/json",
              extra_headers: list[tuple[str, str]] | None = None) -> None:
        if body is None:
            data = b""
        elif isinstance(body, bytes):
            data = body
        else:
            data = json.dumps(body, separators=(",", ":")).encode("utf-8")
        try:
            reason = http.HTTPStatus(status).phrase
        except ValueError:
            reason = "Status"
        head = [f"HTTP/1.1 {status} {reason}", f"Content-Length: {len(data)}", "Cache-Control: no-store",
                "X-Content-Type-Options: nosniff", "Connection: close"]
        if data:
            head.insert(1, f"Content-Type: {ctype}")
        head[1:1] = [f"{k}: {v}" for k, v in extra_headers or ()]
        try:
            conn.settimeout(self.cfg.write_timeout)
            conn.sendall(("\r\n".join(head) + "\r\n\r\n").encode("ascii") + data)
            self._linger(conn)
        except (OSError, ssl.SSLError, ValueError):
            pass

    def _linger(self, conn: ssl.SSLSocket) -> None:
        """Lingering close: read and drop what the client still sends for a short, fixed time, so
        the close does not reset the connection before it reads the answer. One wall-clock deadline
        and a byte cap, so a client that trickles bytes cannot hold the slot."""
        self._set_phase("drain", self.cfg.drain_s + 0.5)
        deadline = time.monotonic() + self.cfg.drain_s
        drained = 0
        while drained < self.cfg.drain_bytes:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            conn.settimeout(remaining)
            chunk = conn.recv(16384)
            if not chunk:
                return
            drained += len(chunk)

    def _upstream(self, method: str, path: str, headers: list[tuple[str, str]], body: bytes | None, timeout: float) -> tuple[int, str, bytes]:
        c = http.client.HTTPConnection(UPSTREAM_HOST, self.cfg.upstream_port, timeout=timeout)
        try:
            c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            c.putheader("Host", f"{UPSTREAM_HOST}:{self.cfg.upstream_port}")
            for k, v in headers:
                c.putheader(k, v)
            if method == "POST":
                c.putheader("Content-Length", str(len(body or b"")))
            c.putheader("Connection", "close")
            c.endheaders(body if body else None)
            r = c.getresponse()
            data = r.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                raise OSError("upstream answer too large")
            ctype = r.getheader("Content-Type") or "application/json"
            if len(ctype) > 128 or not re.fullmatch(r"[\x20-\x7e]+", ctype):
                ctype = "application/json"
            return r.status, ctype, data
        finally:
            c.close()

    def _upstream_camera(self, path: str, headers: list[tuple[str, str]]) -> tuple[int, str, bytes, list[tuple[str, str]]]:
        """GET a camera frame from the gate within camera_timeout in all (connect, headers and every
        byte of the body); raises TimeoutError past it. Returns the CAMERA_HEADERS whose values
        are in their allowed form; every other upstream header is dropped."""
        deadline = time.monotonic() + self.cfg.camera_timeout

        def left() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("camera frame took too long")
            return remaining

        lines = [f"GET {path} HTTP/1.1", f"Host: {UPSTREAM_HOST}:{self.cfg.upstream_port}",
                 *(f"{k}: {v}" for k, v in headers), "Connection: close"]
        raw = bytearray()
        sock = socket.create_connection((UPSTREAM_HOST, self.cfg.upstream_port), timeout=left())
        try:
            sock.settimeout(left())
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            while True:
                sock.settimeout(left())
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > MAX_RESPONSE + MAX_HEAD:
                    raise OSError("upstream answer too large")
        finally:
            sock.close()
        r = http.client.HTTPResponse(_BytesSocket(bytes(raw)))  # type: ignore[arg-type]
        r.begin()
        data = r.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise OSError("upstream answer too large")
        ctype = r.getheader("Content-Type") or "application/json"
        if len(ctype) > 128 or not re.fullmatch(r"[\x20-\x7e]+", ctype):
            ctype = "application/json"
        passed = []
        for name, form in CAMERA_HEADERS.items():
            v = r.getheader(name)
            if v is None:
                continue
            v = v.strip()
            if name == "X-Camera-Device":
                # Only a product label goes to a phone, whatever the gate sent (an older gate
                # sends the device path): /dev/video0 becomes "USB camera" (D2).
                v = _camera_product_label(v) if len(v) <= 256 else ""
            if v and form.fullmatch(v):
                passed.append((name, v))
        return r.status, ctype, data, passed

    def _camera_seen(self, device_id: str, source: str | None) -> None:
        """A frame went to ``device_id``: one line when it starts viewing, none per frame."""
        now = time.monotonic()
        with self._camera_views_lock:
            view = self._camera_views.get(device_id)
            started = view is None
            if started:
                view = self._camera_views[device_id] = [now, now, 0, []]
            view[1] = now
            view[2] += 1
            name = source or "default"
            if name not in view[3]:
                view[3].append(name)
        if started:
            self._write_line(f"{_utc_now()} camera-view start device={device_id} source={source or 'default'}")

    def _end_camera_views(self, *, idle_s: float | None) -> None:
        """One line per device that stopped viewing: idle for ``idle_s``, or all (``None``, the link stops)."""
        now = time.monotonic()
        ended: list[tuple[str, list[Any]]] = []
        with self._camera_views_lock:
            for dev, view in list(self._camera_views.items()):
                if idle_s is None or now - view[1] >= idle_s:
                    ended.append((dev, self._camera_views.pop(dev)))
        for dev, view in ended:
            why = "link-stopped" if idle_s is None else "idle"
            self._write_line(f"{_utc_now()} camera-view stop device={dev} frames={view[2]} "
                             f"seconds={int(round(view[1] - view[0]))} sources={','.join(view[3])} reason={why}")

    def _passthrough_headers(self, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
        out = []
        for name in ("accept", "user-agent"):
            v = self._header(headers, name)
            if v is not None and len(v) <= 256:
                out.append((name.title(), v))
        return out

    def _listener(self) -> str:
        """Is robot-gate (the expected uid) what listens on 127.0.0.1:upstream_port? Cached 1 s."""
        with self._listener_lock:
            now = time.monotonic()
            if now - self._listener_at >= 1.0:
                self._listener_state = gate_listener_state(self.cfg.upstream_port, self.gate_uid)
                self._listener_at = now
            return self._listener_state

    def _listener_for_stop(self) -> str:
        """The same check for a stop, without the lock: the cached answer when it is under 1 s old,
        else one read of /proc in this thread. Never waits for another request."""
        now = time.monotonic()
        if now - self._listener_at < 1.0:
            return self._listener_state
        try:
            state = gate_listener_state(self.cfg.upstream_port, self.gate_uid)
        except Exception:  # noqa: BLE001 - unknown: the stop still goes
            return "unknown"
        self._listener_state, self._listener_at = state, now
        return state

    def _require_gate_listener(self) -> None:
        state = self._listener()
        if state != "ok":
            raise _Reply(502, deny("LINK_GATE_UNREACHABLE", "the gate is not what listens on loopback"),
                         f"gate-listener-{state}")

    # -- the stops: never refused, never limited --

    def _stop(self, conn: ssl.SSLSocket, ip: str, port: int, t0: float, req: _Request) -> None:
        """Forward a stop with a body the link writes and answer with a filtered reply. The
        client's own reason is used only from a device the gate honours, and only if it is a short
        plain token.

        A stop never waits on another request: it takes no lock that a gate call can hold and reads
        no file. The device for the reason text comes from data already in memory (the last read
        of the bearer file and the gate's last device list), or is left out. The only waits are on
        the caller's own bytes (stop_body_timeout) and on the gate's own reply
        (stop_upstream_timeout)."""
        self._set_phase("stop", self._stop_lifetime())
        note = ""
        device = None
        h = req.headers
        if h is None:
            note = "stop-without-headers"
        else:
            m = _DEVICE_BEARER.fullmatch(self._header(h, "authorization") or "")
            if m:
                dev = self.bearers.peek(m.group(1))  # memory only: never waits on the file or the gate
                device = dev.device_id if dev is not None else None
                if device is not None and self._gate_devices.get(device) is False:
                    device = None  # the gate listed it as revoked (a dict replaced whole: no lock)
        client_reason = None
        consumed = False
        if device is not None and h is not None:
            raw_len = self._header(h, "content-length")
            if (self._header(h, "transfer-encoding") is None and raw_len is not None
                    and _CONTENT_LENGTH.fullmatch(raw_len) and 0 < int(raw_len) <= MAX_STOP_BODY):
                with contextlib.suppress(_Reply, OSError, ssl.SSLError):
                    self._maybe_continue(conn, h)
                got = self._read_body(conn, req.leftover, int(raw_len), self.cfg.stop_body_timeout)
                consumed = True
                with contextlib.suppress(UnicodeDecodeError, ValueError, AttributeError):
                    r = json.loads(got.decode("utf-8")).get("reason") if got else None
                    if isinstance(r, str) and _STOP_REASON.fullmatch(r):
                        client_reason = r
        kind = "hold" if req.target == "/v1/hold" else "estop"
        who = device if device is not None else "unpaired@" + re.sub(r"[^0-9A-Fa-f.:]", "", ip)[:45]
        reason = f"{client_reason or 'phone_' + kind}:via-phone-link:{who}"
        body = json.dumps({"reason": reason}, separators=(",", ":")).encode("utf-8")
        logged = ("stop " + (f"device={device} " if device else "unpaired ") + note).strip()
        if self._listener_for_stop() == "other":
            # Something other than robot-gate owns the port: never pretend a hold latched.
            self._send(conn, 502, deny("LINK_GATE_UNREACHABLE", "the gate is not what listens on loopback; "
                                       "use the red E-stop", hold_latched=False))
            self._log(ip, port, req.method, req.target, 502, t0, logged + " gate-listener-other", stop=True)
            return
        try:
            stop_headers = [("Content-Type", "application/json"), ("Accept", "application/json")]
            stop_headers.extend(self._session_mode_headers(self.session_mode, device))
            status, _ctype, data = self._upstream(
                "POST", req.target, stop_headers,
                body, self.cfg.stop_upstream_timeout)
        except (OSError, http.client.HTTPException):
            self._send(conn, 502, deny("LINK_GATE_UNREACHABLE", "the gate did not answer; use the red E-stop",
                                       hold_latched=False))
            self._log(ip, port, req.method, req.target, 502, t0, logged, stop=True)
            return
        if h is not None and not consumed:
            # The stop is already at the gate. Now read and drop a well-framed body (bounded), so the
            # close after the answer does not reset the connection before the caller reads it.
            raw_len = self._header(h, "content-length")
            if (self._header(h, "transfer-encoding") is None and raw_len is not None
                    and _CONTENT_LENGTH.fullmatch(raw_len) and 0 < int(raw_len) <= self.cfg.max_body):
                self._read_body(conn, req.leftover[: int(raw_len)], int(raw_len), self.cfg.stop_body_timeout)
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            doc = None
        keys = STOP_REPLY_KEYS_PAIRED if device is not None else STOP_REPLY_KEYS
        out = {k: doc[k] for k in keys if k in doc} if isinstance(doc, dict) else {}
        latched = isinstance(doc, dict) and (doc.get("hold_latched") is True or doc.get("estop_latched") is True)
        if 200 <= status < 300 and not latched:
            # A success without a true latch flag is not a hold: never pass it on as one.
            self._send(conn, 502, deny("LINK_HOLD_NOT_CONFIRMED", "the gate did not confirm the hold; "
                                       "use the red E-stop", hold_latched=False))
            self._log(ip, port, req.method, req.target, 502, t0, logged + f" not-latched upstream={status}",
                      stop=True)
            return
        self._send(conn, status, out)
        self._log(ip, port, req.method, req.target, status, t0, logged, stop=True)

    # -- everything else on the allowlist --

    def _device_for(self, bearer: str) -> str | None:
        """The device id if the gate's own bearer file honours ``bearer`` now (see BearerFile)."""
        dev = self._bearer_device(bearer)
        return dev.device_id if dev is not None else None

    def _bearer_device(self, bearer: str) -> BearerDevice | None:
        try:
            return self.bearers.device(bearer)
        except Exception:  # noqa: BLE001 - any error reading the file means "not paired"
            return None

    def _fetch_gate_devices(self) -> dict[str, bool]:
        status, _ct, data = self._upstream("GET", "/v1/pair/devices", [("Accept", "application/json")], None,
                                           GATE_DEVICES_TIMEOUT)
        if status != 200:
            raise OSError(f"gate device list HTTP {status}")
        doc = json.loads(data.decode("utf-8"))
        listed = doc.get("devices") if isinstance(doc, dict) else None
        if not isinstance(listed, list):
            raise ValueError("gate device list has no devices array")
        return {str(d.get("device_id")): not bool(d.get("revoked")) for d in listed if isinstance(d, dict)}

    def _gate_device_live(self, device_id: str) -> bool:
        """True if the running gate lists ``device_id`` and it is not revoked (GET /v1/pair/devices).
        Cached for device_cache_s (at most 1 s); refreshed on a miss with a list asked for after
        this request began. This also catches a link pointed at a different cell than the running
        gate's.

        One request at a time asks the gate; the others wait for that answer (bounded). The lock
        guards the bookkeeping only and is never held across the gate call, so a stop, which
        reads ``_gate_devices`` without it, never waits here."""
        asked = time.monotonic()
        give_up = asked + GATE_DEVICES_TIMEOUT + 1.0
        while True:
            with self._gate_devices_lock:
                # Fresh: asked for less than device_cache_s before this request began.
                fresh = asked - self._gate_devices_at < self.cfg.device_cache_s
                if self._gate_devices_at >= asked or (fresh and device_id in self._gate_devices):
                    # A list asked for after this request began, or a fresh one that names the device.
                    return self._gate_devices.get(device_id, False)
                if self._gate_devices_failed_at >= asked:
                    raise OSError("gate device list failed")
                event = self._gate_devices_refresh
                mine = event is None
                if mine:
                    event = self._gate_devices_refresh = threading.Event()
            assert event is not None
            if not mine:
                if not event.wait(max(0.0, give_up - time.monotonic())):
                    raise OSError("gate device list timed out")
                continue
            started = time.monotonic()
            try:
                listed = self._fetch_gate_devices()
            except BaseException:
                with self._gate_devices_lock:
                    self._gate_devices_failed_at = started
                    self._gate_devices_refresh = None
                event.set()
                raise
            with self._gate_devices_lock:
                self._gate_devices = listed
                self._gate_devices_at = started
                self._gate_devices_refresh = None
            event.set()
            return listed.get(device_id, False)

    def _check_bearer(self, headers: list[tuple[str, str]], route: tuple[str, str]) -> tuple[str, str]:
        bearer, dev = self._check_bearer_device(headers, route)
        return bearer, dev.device_id

    def _check_bearer_device(self, headers: list[tuple[str, str]], route: tuple[str, str]) -> tuple[str, BearerDevice]:
        raw = self._header(headers, "authorization")
        m = _DEVICE_BEARER.fullmatch(raw) if raw is not None else None
        if m is None:
            raise _Reply(401, deny("LINK_DEVICE_BEARER_REQUIRED", "pair this phone at the robot first"), "no-bearer")
        bearer = m.group(1)
        dev = self._bearer_device(bearer)
        if dev is None:
            raise _Reply(401, deny("LINK_DEVICE_BEARER_UNKNOWN", "the gate does not honour this device bearer; "
                                   "pair this phone again at the robot"), "unknown-bearer")
        device_id = dev.device_id
        if dev.provisional and route != READY:
            # Paired, but the match code has not been typed at the robot yet. Stops need no bearer.
            raise _Reply(403, deny("LINK_DEVICE_PROVISIONAL", "this phone is paired but not confirmed yet; type "
                                   "the match code at the robot first. Until then it can read GET /v1/ready "
                                   "and send HOLD"), f"device={device_id} provisional")
        self._require_gate_listener()  # never send a bearer to anything but robot-gate
        try:
            live = self._gate_device_live(device_id)
        except (OSError, ValueError, http.client.HTTPException):
            raise _Reply(502, deny("LINK_GATE_UNREACHABLE", "the gate did not answer"), f"device={device_id}") from None
        if not live:
            raise _Reply(401, deny("LINK_DEVICE_REVOKED", "the gate no longer lists this device"),
                         f"device={device_id} revoked")
        return bearer, dev

    @staticmethod
    def _parse_json_object(body: bytes) -> dict[str, Any]:
        def no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            d: dict[str, Any] = {}
            for k, v in pairs:
                if k in d:
                    raise ValueError("duplicate key")
                d[k] = v
            return d

        def no_constants(c: str) -> Any:
            raise ValueError(f"{c} is not JSON")

        def finite(v: Any, depth: int) -> None:
            # json.loads("1e999") is inf; parse_constant never sees it, so check every number.
            if depth > MAX_JSON_DEPTH:
                raise ValueError("too deep")
            if isinstance(v, float):
                if not math.isfinite(v):
                    raise ValueError("not a finite number")
            elif isinstance(v, int) and not isinstance(v, bool):
                if abs(v) > MAX_JSON_INT:
                    raise ValueError("integer out of range")
            elif isinstance(v, dict):
                for x in v.values():
                    finite(x, depth + 1)
            elif isinstance(v, list):
                for x in v:
                    finite(x, depth + 1)

        try:
            obj = json.loads(body.decode("utf-8"), object_pairs_hook=no_dupes, parse_constant=no_constants)
            finite(obj, 0)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise _Reply(400, deny("LINK_BAD_JSON", "the body must be one JSON object without duplicate keys "
                                   "or non-finite numbers"), "bad-json") from None
        if not isinstance(obj, dict):
            raise _Reply(400, deny("LINK_BAD_JSON", "the body must be one JSON object"), "bad-json")
        return obj

    @staticmethod
    def _refuse_member(where: str, name: str) -> _Reply:
        shown = re.sub(r"[^A-Za-z0-9_.-]", "?", str(name))[:40]
        return _Reply(422, deny("LINK_BODY_MEMBER_REFUSED", f"{where} may not carry '{shown}'"), "body-member")

    @staticmethod
    def _bad_member(where: str, name: str) -> _Reply:
        return _Reply(422, deny("LINK_BODY_MEMBER_INVALID", f"{where}: '{name}' has the wrong type or value"),
                      "body-member")

    def _check_members(self, where: str, obj: dict[str, Any], schema: dict[str, Check]) -> None:
        for k, v in obj.items():
            check = schema.get(k)
            if check is None:
                raise self._refuse_member(where, k)
            if not check(v):
                raise self._bad_member(where, k)

    def _check_body(self, target: str, obj: dict[str, Any], device_id: str | None) -> tuple[dict[str, Any], bool]:
        """Body allowlist. Returns (object, changed)."""
        if target == "/v1/plan/dry-run":
            self._check_dry_run(obj)
        else:
            self._check_members(target, obj, BODY_SCHEMAS[target])
        if target in PROPOSER_ROUTES:
            # The gate trusts proposer_id for the DENY throttle and the card .
            forced, is_model = self._proposer_for(target, obj.get("proposer_id"), device_id)
            if is_model:
                # A model must name itself (GateProposal.swift ProposalOrigin.validate): "none" and "unknown"
                # mean a person or an unnamed agent on the card.
                mid = obj.get("model_id")
                if not isinstance(mid, str) or mid.strip().lower() in ("", "none", "unknown"):
                    raise _Reply(422, deny("LINK_MODEL_ORIGIN_REFUSED", "a model proposal must carry the model's "
                                           "own id"), "model-origin")
            obj = {**obj, "proposer_id": forced}
            return obj, True
        return obj, False

    def _proposer_for(self, target: str, given: Any, device_id: str | None) -> tuple[str, bool]:
        """The proposer the gate sees: never the phone's own text.

        * none, "phone" or "phone:<this device>": a person on this phone, sent as "phone:<device id>";
        * one of the app's person surfaces (``person_surfaces``), alone or as
          "<surface>:<this device>": a person on that app, sent as "<surface>:<device id>";
        * on /v1/plan/dry-run only, "<model surface>:<provider id>" ("phone" or ``model_surfaces``; provider id
          from a short safe alphabet): a model, sent as "<surface>:<provider id>:<device id>", so each
          model has its own throttle bucket at the gate, apart from the person, and the card still
          names the device;
        * anything else: 422. Promotion and full-auto requests come from a person only.
        """
        refused = _Reply(422, deny("LINK_PROPOSER_REFUSED", "a phone proposes only as itself or as a model it "
                                   "names on a dry run"), "proposer")
        if not (isinstance(device_id, str) and _DEVICE_ID.fullmatch(device_id)):
            raise refused
        for surface in (LINK_PROPOSER, *self.person_surfaces):
            person = f"{surface}:{device_id}"
            if (given is None and surface == LINK_PROPOSER) or given == surface or given == person:
                return person, False
        if target == "/v1/plan/dry-run" and isinstance(given, str):
            for surface in (LINK_PROPOSER, *self.model_surfaces):
                prefix = surface + ":"
                if given.startswith(prefix) and _PROVIDER_ID.fullmatch(given[len(prefix):]):
                    out = f"{given}:{device_id}"
                    if len(out) <= MAX_PROPOSER:
                        return out, True
        raise refused

    def _check_dry_run(self, obj: dict[str, Any]) -> None:
        where = "/v1/plan/dry-run"
        for k in obj:
            if k not in DRY_RUN_TOP:
                raise self._refuse_member(where, k)
        kind = obj.get("kind", "intent.plan")
        if kind not in DRY_RUN_KINDS:
            raise self._bad_member(where, "kind")
        if "model_id" in obj and not MODEL_ID(obj["model_id"]):
            raise self._bad_member(where, "model_id")
        if "confidence" in obj and not CONFIDENCE(obj["confidence"]):
            raise self._bad_member(where, "confidence")
        if "proposer_id" in obj and not _text(128)(obj["proposer_id"]):
            raise self._bad_member(where, "proposer_id")
        if kind in (NAMED_POSE_MOVE, GRIPPER_COMMAND):
            for k in ("goal", "steps"):
                if k in obj:
                    raise self._refuse_member(f"{where} ({kind})", k)
            args = obj.get("args")
            if not isinstance(args, dict):
                raise self._bad_member(where, "args")
            if "port" in args:
                # A serial port in a move would be signed into the plan and opened on execute
                raise _Reply(422, deny("LINK_PORT_REFUSED", "a phone may not name a serial port"), "port-arg")
            if kind == NAMED_POSE_MOVE:
                self._check_members(f"{where} args", args, NAMED_POSE_MOVE_ARGS)
                for k in NAMED_POSE_MOVE_REQUIRED:
                    if k not in args:
                        raise self._bad_member(f"{where} args", k)
                if self.cfg.pose_names is not None and args["pose"] not in self.cfg.pose_names:
                    raise self._bad_member(f"{where} args", "pose")
            else:
                self._check_members(f"{where} args", args, GRIPPER_ARGS)
                action = args.get("action")
                if action is None:
                    raise self._bad_member(f"{where} args", "action")
                # "set" needs a position; "open" and "close" carry none (GateProposal.gripper).
                if (action == "set") != ("position_pct" in args):
                    raise self._bad_member(f"{where} args", "position_pct")
            return
        if "args" in obj:
            raise self._refuse_member(f"{where} (intent plan)", "args")
        if "goal" in obj and not _text(200)(obj["goal"]):
            raise self._bad_member(where, "goal")
        steps = obj.get("steps")
        if not isinstance(steps, list) or not 1 <= len(steps) <= 64:
            raise self._bad_member(where, "steps")
        for s in steps:
            if not isinstance(s, dict):
                raise self._bad_member(where, "steps")
            self._check_members(f"{where} step", s, INTENT_STEP)

    # -- pairing window --

    def _open_window(self) -> dict[str, Any] | None:
        """The open pairing window, or None. Opened at the robot by the pairing command
        (write_pairing_window) after the gate began a pairing session; closed after the right
        code has been forwarded once."""
        window = read_pairing_window(self.phone_dir)
        if window is None:
            return None
        with self._pair_lock:
            if window["pairing_id"] in self._pair_done:
                return None
        return window

    def _check_pair_code(self, window: dict[str, Any], code: Any, ip: str) -> None:
        """Answer a wrong one-time code here; never forward it and never count it against the
        window. Raises _Reply unless ``code`` is the window's code."""
        wid = window["pairing_id"]
        got = pairing_code_sha256(code) if isinstance(code, str) else ""
        if hmac.compare_digest(got, window["code_sha256"]):
            return
        limited = _Reply(429, deny("LINK_PAIR_RATE_LIMITED", "too many wrong pairing codes; wait a moment. "
                                   "Stops are never limited"), "pair-wrong-rate")
        with self._pair_lock:
            if self._pair_wrong.get(wid, 0) >= self.cfg.pair_wrong_per_window:
                raise limited
        if not self.pair_wrong_rate.allow(f"{ip} {wid}"):
            raise limited
        with self._pair_lock:
            if len(self._pair_wrong) > 1024:
                self._pair_wrong.clear()
            self._pair_wrong[wid] = self._pair_wrong.get(wid, 0) + 1
        raise _Reply(401, deny("PAIRING_CODE_INVALID", "unknown pairing code"), "pair-wrong-code")

    def _take_window(self, window: dict[str, Any]) -> bool:
        """Close the window before its right code goes to the gate: forwarded once, whatever the
        gate answers. False when another request already took it."""
        wid = window["pairing_id"]
        with self._pair_lock:
            if wid in self._pair_done:
                return False
            if len(self._pair_done) > 1024:
                self._pair_done.clear()
            self._pair_done.add(wid)
            self._pair_wrong.pop(wid, None)
            self._remember_used_locked(window["code_sha256"], int(window["expires_at_ms"]))
        # First the record that this window's code is on its way, then the window closes: a
        # reader never sees the window gone without the record.
        write_pair_forwarded(self.phone_dir, pairing_id=wid, status=None, code=None)
        close_pairing_window(self.phone_dir, pairing_id=wid)
        return True

    def _remember_used_locked(self, code_sha256: str, expires_at_ms: int) -> None:
        now_ms = time.time() * 1000
        keep = PAIR_USED_KEEP_S * 1000
        for k in [k for k, exp in self._pair_used.items() if exp + keep < now_ms]:
            del self._pair_used[k]
        while len(self._pair_used) >= PAIR_USED_MAX:
            del self._pair_used[next(iter(self._pair_used))]
        self._pair_used[code_sha256] = expires_at_ms

    def _has_used_codes(self) -> bool:
        with self._pair_lock:
            return bool(self._pair_used)

    def _answer_without_window(self, code: Any) -> _Reply:
        """No window is open. The right code of a window already used is answered as used until
        that window's expiry and as expired after it; anything else gets "no window"."""
        got = pairing_code_sha256(code) if isinstance(code, str) and code else ""
        found = None
        with self._pair_lock:
            for k, exp in self._pair_used.items():
                if got and hmac.compare_digest(got, k):
                    found = exp
        if found is not None:
            if time.time() * 1000 < found:
                return _Reply(401, deny("PAIRING_CODE_USED", "this pairing code was already used; run robot-gate "
                                        "phone pair at the robot for a new one"), "pair-code-used")
            return _Reply(401, deny("PAIRING_CODE_EXPIRED", "this pairing code expired; run robot-gate phone pair "
                                    "at the robot for a new one"), "pair-code-expired")
        return _no_window_reply()

    @contextlib.contextmanager
    def _slots(self, route: tuple[str, str], ip: str):
        """In-flight slots, taken only once the body is read: pairing has its own one
        slot, demote and full-auto end their own two, everything else the shared ones plus a
        per-address cap; costly routes also wait for the single costly slot; the live check has its own one slot."""
        undo: list[Callable[[], None]] = []
        busy = _Reply(503, deny("LINK_BUSY", "too many requests in flight; stops are never limited"), "busy")
        try:
            if route == PAIR_COMPLETE:
                sem = self._pair_slot
            elif route == CAMERA:
                # Its own slots: a frame never holds one a card, a /v1/ready read or a stop needs.
                sem = self._camera_slot
                busy = _Reply(429, deny("LINK_CAMERA_BUSY", "frames are already being fetched; try the next "
                                        "frame; stops are never limited"), "camera-busy")
            elif route == CHECK:
                sem = self._check_slot
                busy = _Reply(429, deny("LINK_CHECK_BUSY", "a live check is already running; wait for its result"),
                              "check-busy")
            elif route in SAFETY_ROUTES:
                sem = self._safety
            else:
                sem = self._inflight
            if not sem.acquire(blocking=False):
                raise busy
            undo.append(sem.release)
            if route not in (PAIR_COMPLETE, CHECK, CAMERA) and route not in SAFETY_ROUTES:
                with self._inflight_ip_lock:
                    if self._inflight_by_ip.get(ip, 0) >= self.cfg.max_inflight_per_ip:
                        raise busy
                    self._inflight_by_ip[ip] = self._inflight_by_ip.get(ip, 0) + 1

                def dec() -> None:
                    with self._inflight_ip_lock:
                        n = self._inflight_by_ip.get(ip, 1) - 1
                        if n <= 0:
                            self._inflight_by_ip.pop(ip, None)
                        else:
                            self._inflight_by_ip[ip] = n

                undo.append(dec)
            if route in COSTLY_ROUTES:
                if not self._costly.acquire(timeout=self.cfg.costly_wait_s):
                    raise busy
                undo.append(self._costly.release)
            yield
        finally:
            for f in reversed(undo):
                f()

    def _route(self, conn: ssl.SSLSocket, ip: str, req: _Request) -> tuple[int, str]:
        if req.headers is None:
            raise _Reply(400, deny("LINK_BAD_REQUEST", req.header_error or "bad headers"), "bad-headers")
        h = req.headers
        route = (req.method, req.target)
        n = self._body_length(req)
        if req.method == "POST":
            ct = (self._header(h, "content-type") or "").split(";", 1)[0].strip().lower()
            if ct != "application/json":
                raise _Reply(415, deny("LINK_UNSUPPORTED_MEDIA_TYPE", "send Content-Type: application/json"), "content-type")
        # Frames have their own per-address budget, so they never spend the shared one.
        if not (self.camera_ip_rate if route == CAMERA else self.rate).allow(ip):
            raise _Reply(429, deny("LINK_RATE_LIMITED", "too many requests; stops are never limited"), "rate")
        if route == HELLO:
            if req.leftover:
                raise _Reply(400, deny("LINK_BAD_REQUEST", "a GET carries no body"), "get-body")
            self._send(conn, 200, self.hello())
            return 200, "hello"

        fwd: list[tuple[str, str]] = []
        device_id = None
        window = None
        effective_mode = self.session_mode
        bearer_routes = (
            (REMOTE_NOC_READ_ROUTES | frozenset({REMOTE_NOC_SWARM_HOLD}))
            if self.session_mode == SESSION_MODE_REMOTE_NOC_OBSERVE
            else BEARER_ROUTES
        )
        if route in bearer_routes:
            bearer, dev = self._check_bearer_device(h, route)
            device_id = dev.device_id
            if dev.session_mode == SESSION_MODE_REMOTE_NOC_OBSERVE:
                effective_mode = SESSION_MODE_REMOTE_NOC_OBSERVE
            if effective_mode == SESSION_MODE_REMOTE_NOC_OBSERVE and (
                req.method == "POST" and req.target in REMOTE_NOC_ACTUATION_AND_ESCALATION_ROUTES
            ):
                raise _Reply(
                    403,
                    deny(
                        ERR_REMOTE_ACTUATION_DENIED,
                        "Remote-NOC L0_OBSERVE bearer may observe and HOLD only; live actuation and "
                        "L1+ trust escalation are denied",
                        session_mode=effective_mode,
                        software_pl_sil_credit=0,
                        is_hardware_estop=False,
                    ),
                    f"device={device_id} remote-noc-denied",
                )
            if route == REMOTE_NOC_SWARM_HOLD and SCOPE_HOLD not in dev.scopes:
                raise _Reply(
                    403,
                    deny("LINK_SCOPE_DENIED", "this device bearer lacks 'hold' scope for /v1/swarm/hold"),
                    f"device={device_id} swarm-hold-scope",
                )
            if route == CAMERA:
                self._check_camera(dev)
            fwd.append(("Authorization", f"Bearer {bearer}"))
            fwd.extend(self._session_mode_headers(effective_mode, device_id))
            if route in COSTLY_ROUTES and not self.route_rate.allow(f"{device_id} {req.target}"):
                raise _Reply(429, deny("LINK_ROUTE_RATE_LIMITED", "this route is limited per device; "
                                       "stops are never limited"), f"device={device_id} route-rate")
            if route == READY and not self.ready_rate.allow(device_id):
                raise _Reply(429, deny("LINK_ROUTE_RATE_LIMITED", "GET /v1/ready is limited to 2 per second per "
                                       "phone; stops are never limited"), f"device={device_id} ready-rate")
        if route == PAIR_COMPLETE:
            window = self._open_window()
            if window is None:
                if not self._has_used_codes():
                    raise _no_window_reply()
                # Read the body only to tell a used code from any other: nothing is forwarded.
                self._set_phase("body", self.cfg.body_timeout + 1.0)
                got = self._read_body(conn, req.leftover, n, self.cfg.body_timeout) if n else b""
                code = None
                with contextlib.suppress(Exception):
                    doc = json.loads(got.decode("utf-8")) if got else None
                    code = doc.get("one_time_code") if isinstance(doc, dict) else None
                raise self._answer_without_window(code)

        body = None
        if req.method == "POST":
            # The whole body is read before any in-flight slot is taken. While it is read the
            # connection may be closed to make room.
            self._set_phase("body", self.cfg.body_timeout + 1.0)
            if n:
                self._maybe_continue(conn, h)
            got = self._read_body(conn, req.leftover, n, self.cfg.body_timeout)
            if got is None:
                raise _Reply(400, deny("LINK_BAD_REQUEST", "the body did not match Content-Length"), "short-body")
            if route == CHECK:
                body = CHECK_BODY  # whatever the phone sent: the live check reads the gate's own bus
            elif route == REMOTE_NOC_SWARM_HOLD:
                raw_obj = self._parse_json_object(got) if n else {}
                allowed_keys = {"scope_uri", "reason", "source", "latch_local_cell"}
                for k in raw_obj:
                    if k not in allowed_keys:
                        raise self._refuse_member(req.target, k)
                clean_hold = {
                    **({"scope_uri": raw_obj["scope_uri"]} if "scope_uri" in raw_obj else {}),
                    **({"reason": str(raw_obj["reason"])[:120]} if "reason" in raw_obj else {}),
                    "source": f"remote_noc:{device_id or 'unknown'}",
                    **(
                        {"latch_local_cell": bool(raw_obj["latch_local_cell"])}
                        if "latch_local_cell" in raw_obj
                        else {}
                    ),
                }
                body = json.dumps(clean_hold, separators=(",", ":")).encode("utf-8")
            else:
                obj = self._parse_json_object(got) if n else {}
                obj, changed = self._check_body(req.target, obj, device_id)
                body = json.dumps(obj, separators=(",", ":")).encode("utf-8") if (changed or not n) else got
                if window is not None:
                    self._check_pair_code(window, obj.get("one_time_code"), ip)
                    self._require_gate_listener()
            fwd.append(("Content-Type", "application/json"))
        elif req.leftover:
            raise _Reply(400, deny("LINK_BAD_REQUEST", "a GET carries no body"), "get-body")
        fwd.extend(self._passthrough_headers(h))
        if route == CAMERA:
            return self._camera_frame(conn, ip, req, fwd, device_id)
        with self._slots(route, ip):
            if window is not None and not self._take_window(window):
                raise _Reply(401, deny("PAIRING_CODE_USED", "this pairing code was already used; run robot-gate "
                                       "phone pair at the robot for a new one"), "pair-code-used")
            timeout = self.cfg.upstream_timeout
            turn = None
            if route == CHECK:
                timeout = self.cfg.check_timeout
                turn = self._take_check_turn(device_id)
            try:
                if not self._set_phase("busy", timeout + self.cfg.write_timeout + 5.0):
                    raise _Evicted()
                try:
                    upstream_path = f"{req.target}?{req.upstream_query}" if req.upstream_query else req.target
                    status, ctype, data = self._upstream(req.method, upstream_path, fwd, body, timeout)
                except (socket.timeout, TimeoutError):
                    if route == CHECK:
                        # The gate may still be running it, so this keeps the turn.
                        turn = None
                        raise _Reply(504, deny("LINK_CHECK_TIMEOUT", f"the live check took longer than "
                                               f"{int(self.cfg.check_timeout)} s; its result is in the gate's "
                                               "audit log"), "check-timeout") from None
                    raise _Reply(502, deny("LINK_GATE_UNREACHABLE", "the gate did not answer"), "upstream") from None
                except (OSError, http.client.HTTPException):
                    raise _Reply(502, deny("LINK_GATE_UNREACHABLE", "the gate did not answer"), "upstream") from None
            except BaseException as exc:
                if turn is not None:
                    self._give_back_check_turn(*turn)  # never reached the gate, or failed there
                if window is not None:
                    # The right code left with this request; say what became of it.
                    refused = exc if isinstance(exc, _Reply) else None
                    write_pair_forwarded(self.phone_dir, pairing_id=window["pairing_id"],
                                         status=refused.status if refused is not None else 502,
                                         code=str(((refused.body if refused is not None else None) or {}).get("code")
                                                  or "LINK_GATE_UNREACHABLE"))
                raise
            if turn is not None and status >= 500:
                self._give_back_check_turn(*turn)  # a check that failed upstream costs no turn

        note = f"device={device_id}" if device_id else ""
        if route == PAIR_COMPLETE and window is not None:
            gate_code = None
            with contextlib.suppress(Exception):
                parsed = json.loads(data.decode("utf-8")) if data else None
                gate_code = parsed.get("code") if isinstance(parsed, dict) else None
            write_pair_forwarded(self.phone_dir, pairing_id=window["pairing_id"], status=status, code=gate_code)
        if route == PAIR_COMPLETE:
            # The window closed before the code went to the gate. The gate stored any new bearer
            # (as a hash) in its own file; the link records nothing.
            with self._gate_devices_lock:
                self._gate_devices_at = float("-inf")
            self.bearers.refresh()  # so the new phone's first HOLD already names it
            note = "paired" if status == 200 else "pair-forwarded"
        # Whatever the gate answered (an older gate scrubs nothing, and before 0.10.0 G1 no POST),
        # no device path, by-id name, serial number or loopback URL reaches the phone, and only
        # the reply types a phone may get (robot-gate 0.10.0, H1).
        self._refuse_reply_type(data, ctype, device_id)
        self._send(conn, status, scrub_reply_for_phone(data, ctype), ctype)
        return status, note

    @staticmethod
    def _refuse_reply_type(data: bytes | None, ctype: str | None, device_id: str | None) -> None:
        """Raises _Reply 403 DEVICE_REPLY_TYPE_REFUSED for a gate reply with a body whose type is
        not one a phone may get (device_auth.DEVICE_REPLY_TYPES, the gate's own list): a zip, a
        page, text or bytes from an older gate never reach the phone (robot-gate 0.10.0, H1)."""
        if data and not device_reply_type_allowed(ctype):
            raise _Reply(403, deny(DEVICE_REPLY_TYPE_REFUSED, DEVICE_REPLY_TYPE_REFUSED_WORDS),
                         f"device={device_id} reply-type" if device_id else "reply-type")

    # -- the camera frame --

    def _check_camera(self, dev: BearerDevice) -> None:
        """The camera route for a device the gate honours (not provisional): the camera scope, the
        camera turned on at the robot, then the device's own frame limit. Raises _Reply."""
        if required_scope(*CAMERA) not in dev.scopes:
            raise _Reply(403, deny("LINK_SCOPE_DENIED", "this device may not view the robot's camera; only a "
                                   "paired phone may"), f"device={dev.device_id} camera-scope")
        if not camera_in_gate_yaml(self.cell_dir):  # gate.yaml decides; --camera alone serves nothing
            raise _Reply(404, deny("LINK_CAMERA_OFF", CAMERA_OFF_WORDS), f"device={dev.device_id} camera-off")
        if not self.camera_rate.allow(dev.device_id):
            raise _Reply(429, deny("LINK_CAMERA_RATE_LIMITED", "at most 2 frames per second from each phone; "
                                   "stops are never limited"), f"device={dev.device_id} camera-rate")

    def _camera_frame(self, conn: ssl.SSLSocket, ip: str, req: _Request, fwd: list[tuple[str, str]],
                      device_id: str | None) -> tuple[int, str]:
        """Forward one frame request: the cached frame (``cached=1``), within camera_timeout, on the
        camera's own slots. Only CAMERA_HEADERS come back. The frame is sent on and kept nowhere."""
        query = (f"source={req.camera_source}&" if req.camera_source else "") + "cached=1"
        with self._slots(CAMERA, ip):
            if not self._set_phase("busy", self.cfg.camera_timeout + self.cfg.write_timeout + 5.0):
                raise _Evicted()
            try:
                status, ctype, data, passed = self._upstream_camera(f"{CAMERA_PATH}?{query}", fwd)
            except (socket.timeout, TimeoutError):
                raise _Reply(504, deny("LINK_CAMERA_TIMEOUT", f"the robot did not send a frame within "
                                       f"{self.cfg.camera_timeout:g} s"), f"device={device_id} camera-timeout") from None
            except (OSError, http.client.HTTPException):
                raise _Reply(502, deny("LINK_GATE_UNREACHABLE", "the gate did not answer"), "upstream") from None
        if status == 404 and _deny_code(data) == "CAMERA_OFF":
            # The gate's own off switch (gate.yaml): the same answer as the link's.
            raise _Reply(404, deny("LINK_CAMERA_OFF", CAMERA_OFF_WORDS), f"device={device_id} camera-off-at-gate")
        self._refuse_reply_type(data, ctype, device_id)
        if 200 <= status < 300 and device_id:
            self._camera_seen(device_id, req.camera_source)  # before the answer: its close may linger
        self._send(conn, status, data, ctype, extra_headers=passed)
        note = f"device={device_id}" if device_id else ""
        return status, note

    # -- the link's own answers --

    def pairing_open(self) -> bool:
        return self._open_window() is not None

    def hello(self) -> dict[str, Any]:
        """GET /v1/phone/hello: no bearer; exactly these two members in local_lan mode (no version:
        it would tell anyone on the network which release runs here)."""
        if self.session_mode == SESSION_MODE_REMOTE_NOC_OBSERVE:
            return {
                "schema": HELLO_SCHEMA,
                "pairing_open": False,
                "session_mode": self.session_mode,
            }
        return {"schema": HELLO_SCHEMA, "pairing_open": self.pairing_open()}

    def _take_check_turn(self, device_id: str | None) -> tuple[str, float]:
        """At most one live check per device in check_interval_s (called holding the check slot)."""
        key = device_id or "-"
        now = time.monotonic()
        with self._check_lock:
            last = self._check_last.get(key)
            if last is not None and now - last < self.cfg.check_interval_s:
                wait = max(1, int(math.ceil(self.cfg.check_interval_s - (now - last))))
                raise _Reply(429, deny("LINK_CHECK_RATE_LIMITED", f"one live check per {int(self.cfg.check_interval_s)} s "
                                       f"from each phone; try again in {wait} s", retry_after_s=wait),
                             f"device={device_id} check-rate")
            if len(self._check_last) > 1024:
                self._check_last.clear()
            self._check_last[key] = now
        return key, now

    def _give_back_check_turn(self, key: str, at: float) -> None:
        with self._check_lock:
            if self._check_last.get(key) == at:
                del self._check_last[key]


# --- Console helpers (run at the robot by a person) ----------------------------------


class ConsoleRequestFailed(Exception):
    pass


def validate_link_url(url: str) -> str:
    """The https URL phones are given must name a host and a port, and must not be loopback (a
    loopback URL would point the phone at itself)."""
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        raise ConsoleRequestFailed("the phone link URL must be https://HOST:PORT")
    if u.path not in ("",) or u.query or u.fragment:
        raise ConsoleRequestFailed("the phone link URL must have no path, query or fragment")
    try:
        port = u.port
    except ValueError:
        raise ConsoleRequestFailed("the phone link URL has a bad port") from None
    if port is None:
        raise ConsoleRequestFailed("the phone link URL must name the port")
    h = u.hostname.lower()
    if h == "localhost" or h.startswith("127.") or h in ("::1", "[::1]"):
        raise ConsoleRequestFailed("a loopback URL would point the phone at itself; use <hostname>.local or the LAN address")
    return url


def check_gate_listener(upstream_port: int, expected_uid: int | None) -> None:
    """Refuse to send the clear token unless robot-gate's user is what listens on the port."""
    uid = os.getuid() if expected_uid is None else int(expected_uid)
    state = gate_listener_state(upstream_port, uid)
    if state == "none":
        raise ConsoleRequestFailed(f"nothing listens on 127.0.0.1:{upstream_port}; start robot-gate first")
    if state != "ok":
        raise ConsoleRequestFailed(f"127.0.0.1:{upstream_port} is not held by robot-gate's user (uid {uid}) "
                                   f"[{state}]; the clear token was not sent")


def post_with_clear_token(path: str, body: bytes, clear_token: str, upstream_port: int,
                          timeout: float = 5.0) -> tuple[int, dict[str, Any]]:
    """POST a console route on the loopback gate with the clear token in its header. The token is
    never logged, put in argv or in the environment."""
    return console_call("POST", path, body, clear_token, upstream_port, timeout=timeout)


def console_call(method: str, path: str, body: bytes | None, clear_token: str, upstream_port: int,
                 timeout: float = 5.0) -> tuple[int, dict[str, Any]]:
    """GET or POST a console route on the loopback gate (always 127.0.0.1) with the clear token in
    its header. The token is never logged, put in argv or in the environment, and never goes
    anywhere but this one loopback connection."""
    if method not in ("GET", "POST"):
        raise ValueError("console calls are GET or POST")
    if not clear_token or not re.fullmatch(r"[\x21-\x7e]{1,512}", clear_token):
        raise ConsoleRequestFailed("the clear token is empty or has characters a header cannot carry")
    port = check_port(upstream_port, what="the gate port")
    c = http.client.HTTPConnection(UPSTREAM_HOST, port, timeout=timeout)
    try:
        c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        c.putheader("Host", f"{UPSTREAM_HOST}:{port}")
        c.putheader("Accept", "application/json")
        if body is not None:
            c.putheader("Content-Type", "application/json")
            c.putheader("Content-Length", str(len(body)))
        c.putheader("X-Graft-Clear-Token", clear_token)
        c.putheader("Connection", "close")
        c.endheaders(body)
        r = c.getresponse()
        status, data = r.status, r.read(MAX_RESPONSE)
    except (OSError, http.client.HTTPException) as exc:
        raise ConsoleRequestFailed(f"the gate on 127.0.0.1:{upstream_port} did not answer ({type(exc).__name__})") from None
    finally:
        c.close()
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        doc = {}
    return status, doc if isinstance(doc, dict) else {}


# --- Running it ------------------------------------------------------------------------


def run_link(cfg: Config, *, out: TextIO | None = None) -> int:
    """Run the link in the foreground until SIGTERM or Ctrl-C (what ``robot-gate phone serve``
    and its service run). Returns 0 on a clean stop, 2 when it cannot listen."""
    import signal

    out = out or sys.stderr
    try:
        link = PhoneLink(cfg)
        port = link.bind()
    except (LinkSetupError, RuntimeError, OSError, ValueError) as exc:
        out.write(f"robot-gate phone link: cannot listen: {exc}\n")
        return 2
    if link.cert_created:
        out.write(f"made a new certificate in {link.phone_dir}\n")
    shown = f"[{link.bound_host}]" if ":" in (link.bound_host or "") else link.bound_host
    out.write(f"robot-gate phone link on https://{shown}:{port} -> http://{UPSTREAM_HOST}:{cfg.upstream_port}\n")
    out.write(f"interface: {interface_of(link.bound_host or '') or 'not found'} ({link.bound_host})\n")
    out.write(f"phones are given: https://{link.address}:{port}\n")
    out.write(f"certificate SHA-256 (the phone's tls_sha256): {link.pin}\n")
    out.write("Software HOLD (0 PL/SIL). Use the red E-stop for emergencies.\n")
    out.flush()

    def _term(_sig: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    old = None
    if threading.current_thread() is threading.main_thread():
        old = signal.signal(signal.SIGTERM, _term)
    try:
        link.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        link.stop()
        if old is not None:
            signal.signal(signal.SIGTERM, old)
    return 0
