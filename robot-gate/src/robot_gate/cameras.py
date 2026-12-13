"""Named camera sources for ``GET /v1/camera/frame.jpg?source=<name>`` (robot-gate 0.9.1).

Decision 1 of 2026-12-12: the gate serves frames from named sources, so the phone (through the
phone link) and the chess bridge talk only to the gate, never to a sidecar port.

* ``wrist``: the gripper camera the gate already owns (``GripperCameraManager``). The default.
* ``oakd``: one frame from the OAK-D sidecar (``sidecars/oakd-depth/oakd_depth.py``,
  ``GET /frame.jpg``) on loopback, at the URL in gate.yaml (``cameras: {oakd: {url: ...}}``,
  default ``http://127.0.0.1:8787``), with a short timeout.
* Any further camera is one gate.yaml line (``cameras: {board: {url: http://127.0.0.1:8790}}``),
  served by the same code. Only loopback URLs are ever fetched, straight to the host in the URL:
  no proxy, and a redirect is a failure, never followed.

Any failure gives the gate's placeholder JPEG with ``X-Camera-Connected: false``; a frame is
never an error. ``cached=1`` starts at most one fetch in the background and waits for it at most
``CACHED_WAIT_S``, then answers from what the gate holds (the placeholder when it holds nothing).

Frames of a home: the gate keeps only the newest frame of each source in memory, never on
disk, and logs no frame. Information only (0 PL/SIL); a frame is never a gate bound.
"""

from __future__ import annotations

import http.client
import io
import math
import os
import re
import socket
import threading
import time
import urllib.parse
from collections.abc import Iterable, Mapping
from datetime import datetime
from typing import Any

DEFAULT_SOURCE = "wrist"
OAKD_SOURCE = "oakd"
DEFAULT_OAKD_URL = "http://127.0.0.1:8787"
#: The sidecar's colour frame route (oakd_depth.py: ``GET /frame.jpg``).
OAKD_FRAME_PATH = "/frame.jpg"
#: The whole fetch, from connect to the last byte (one deadline for every step).
FETCH_TIMEOUT_S = 0.6
#: The most a ``cached=1`` request waits for the fetch it starts, so a frame through the phone
#: link is fresh (under the app's 1 s LIVE age) and the link's 0.6 s bound still holds.
CACHED_WAIT_S = 0.3
#: The most header bytes taken from a camera's answer.
MAX_HEAD_BYTES = 64 * 1024
#: A frame older than this is not shown as connected (the wrist camera uses the same 5 s).
CONNECTED_MAX_AGE_S = 5.0
MAX_FRAME_BYTES = 4 * 1024 * 1024
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_DEVICE_SAFE = re.compile(r"[^A-Za-z0-9_./:@-]+")


#: What a phone (a device bearer) must never be sent: device paths, sysfs paths, run and home
#: paths (also URL-encoded), by-id and by-path names (they carry serial numbers; also bare,
#: without their folder), serial and video node names, short serial numbers (``SN0001``,
#: ``S/N 123``, ``serial: 5A7B0123``) and loopback URLs with a port (the sidecars), with any
#: 127.0.0.0/8 address, ``localhost``, ``[::1]``, the long IPv6 loopback forms and
#: ``::ffff:127.0.0.1``. robot-gate 0.10.0 (D2, G1, H2).
_V4_LOOPBACK = r"127(?:\.\d{1,3}){3}"
_V6_LOOPBACK = r"(?:(?:0{1,4}:){7}0{0,3}1|(?:0{1,4}(?::0{1,4}){0,5})?::(?:0{1,4}:){0,5}0{0,3}1)"
_V6_MAPPED = (r"(?:(?:0{1,4}:){5}|(?:0{1,4}(?::0{1,4}){0,4})?::)ffff:"
              r"(?:127(?:\.\d{1,3}){3}|7f[0-9a-f]{2}:[0-9a-f]{1,4})")
_LOOPBACK_HOSTPORT = (rf"(?:{_V4_LOOPBACK}|localhost|0\.0\.0\.0|\[(?:{_V6_LOOPBACK}|{_V6_MAPPED})\]"
                      rf"|{_V6_MAPPED}|::1):\d{{1,5}}")
#: ``SN0001`` (any case) or ``S/N 123`` / ``S/N:ABC123`` as a word of its own. Never inside base64
#: or a hash, where ``+SN01...`` or ``/SN9...`` can occur by chance.
_SHORT_SERIAL = (r"(?<![^\s:(\[,'\"])(?:S/N\s*[-_:#]?\s*(?=[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]{2,}"
                 r"|SN[-_:#]?\d[A-Za-z0-9]{2,})(?![A-Za-z0-9+/=_-])")
#: ``serial: 5A7B0123``, ``Serial Number: A1B2``, ``serial_no=0042``, ``serial #A9F0``: a value
#: with a digit in it after the word serial and a separator.
_SERIAL_LABEL = (r"\bserial(?:[ _-]?(?:number|num|no\.?))?\s*[:=#]\s*"
                 r"(?=[A-Za-z0-9_.-]*\d)[A-Za-z0-9][A-Za-z0-9_.-]{2,}")
#: Characters that end a path or URL inside a sentence.
_STOP = r"\s'\"`<>(){}\[\],;"
#: A by-id or by-path name without its folder: ``usb-1a86_USB_Serial-if00-port0-5A7B012345``,
#: ``pci-0000:00:14.0-usb-0:2:1.0-video-index0``. Plain words (``usb-c``) are not one.
_BARE_DEVICE_NAME = (rf"(?<![\w.-])(?:usb|pci|platform)-(?=[^{_STOP}]*(?:_|-if\d|-port\d|-video-index\d|-event-))"
                     rf"[^{_STOP}]+")
#: A device folder, plain or URL-encoded (once or twice).
_DEVICE_FOLDER = r"/dev/|/sys/|/run/|/home/|by-id|by-path|%(?:25)?2F(?:dev|sys|run|home)%(?:25)?2F"
DEVICE_LEAK = re.compile(
    rf"{_DEVICE_FOLDER}"
    rf"|(?<![\w.-]){_LOOPBACK_HOSTPORT}"
    r"|\btty(?:USB|ACM|AMA|THS|S)\d+|\bvideo\d+\b|\bconfigured:"
    rf"|{_SHORT_SERIAL}|{_SERIAL_LABEL}|{_BARE_DEVICE_NAME}",
    re.IGNORECASE,
)
#: The part of a string :data:`DEVICE_LEAK` is about: the whole path, URL or name, so only it
#: is hidden and the words around it stay (``could not open port (hidden from phones) ...``).
_DEVICE_LEAK_TOKEN = re.compile(
    rf"[^{_STOP}]*(?:{_DEVICE_FOLDER})[^{_STOP}]*"
    rf"|\b[a-z][a-z0-9+.-]*://{_LOOPBACK_HOSTPORT}[^{_STOP}]*"
    rf"|(?<![\w.-]){_LOOPBACK_HOSTPORT}[^{_STOP}]*"
    rf"|\btty(?:USB|ACM|AMA|THS|S)\d+\b|\bvideo\d+\b|\bconfigured:[^{_STOP}]*"
    rf"|{_SHORT_SERIAL}|{_SERIAL_LABEL}|{_BARE_DEVICE_NAME}",
    re.IGNORECASE,
)
#: What a phone sees in place of a hidden part.
HIDDEN_FROM_PHONES = "(hidden from phones)"
#: Key names of a signature over the document that holds them (a gate receipt, a signed
#: message). A document that had to be changed for a phone loses them: they no longer verify.
_SIGNATURE_KEY = re.compile(r"signature|^sig$|^pq_sig", re.IGNORECASE)
#: Keys whose values are opaque bytes (signatures, base64, public keys, canonical plan bytes):
#: never device words, and changing them by chance would break what a phone verifies.
_OPAQUE_KEY = re.compile(r"signature|^sig$|^pq_sig|_b64$|_bytes$|_pub$", re.IGNORECASE)
#: Keys whose string value is a serial number.
_SERIAL_KEY = re.compile(r"serial|serial_?(?:number|num|no)|sn|s/n", re.IGNORECASE)
#: A token that looks like a serial number: 8 or more letters and digits with at least one of
#: each, or 8 or more hex digits.
_SERIALISH = re.compile(r"(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{8,}|[0-9A-Fa-f]{8,}")
#: USB vendor ids the robot's cameras come from, for a by-id name that gives only the id.
_USB_VENDORS = {"046d": "Logitech", "03e7": "Luxonis", "045e": "Microsoft", "0c45": "Microdia", "05a3": "ARC"}
_LABEL_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+()-]{0,31}")
#: The label a phone gets for each kind of camera when nothing better is known.
WRIST_LABEL = "USB camera"
OAKD_LABEL = "OAK-D-Lite"


def camera_product_label(text: Any, default: str = WRIST_LABEL) -> str:
    """A camera name fit to show on a phone: a product label such as ``Logitech Brio 101`` or
    ``OAK-D-Lite``, never a path, a by-id name, a serial number, a vid:pid or a URL.

    A by-id name (``usb-046d_Brio_101_2624AP7552U8-video-index0``) gives its product words with
    the serial dropped and a known vendor id named; a plain node (``/dev/video0``,
    ``configured:video0``) gives ``default``. Anything else is kept only as words of letters,
    digits and ``.+()-``, without serial-looking words."""
    raw = str(text or "").strip()
    if not raw:
        return default
    if "/" in raw or DEVICE_LEAK.search(raw) or re.match(r"(?:usb|pci|platform)-", raw, re.IGNORECASE):
        base = raw.rsplit("/", 1)[-1]
        if base.lower().startswith("configured:"):
            base = base.split(":", 1)[1]
        m = re.fullmatch(r"(?:usb|pci|platform)-(.+?)(?:-video-index\d+)?", base, re.IGNORECASE)
        if m is None:
            return default
        toks = [t for t in m.group(1).split("_") if t]
        vendor = toks[0] if toks else ""
        words = toks[1:]
        if re.fullmatch(r"[0-9A-Fa-f]{4}", vendor):
            vname = _USB_VENDORS.get(vendor.lower())
        else:
            vname = vendor
        raw = " ".join(([vname] if vname else []) + words)
    words_out = []
    for tok in re.split(r"[\s_]+", raw):
        tok = tok.strip()
        if not tok or _SERIALISH.fullmatch(tok) or not _LABEL_TOKEN.fullmatch(tok) or DEVICE_LEAK.search(tok):
            continue
        if re.fullmatch(r"[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}", tok):
            continue
        words_out.append(tok)
    label = " ".join(words_out)[:64].strip()
    return label or default


def scrub_string_for_device(text: str, *, hidden: str = HIDDEN_FROM_PHONES) -> str:
    """``text`` with every device path, by-id name, serial port, short serial number and
    loopback URL with a port replaced by ``hidden``; the other words are kept. If anything
    :data:`DEVICE_LEAK` knows is still left, the whole string becomes ``hidden``."""
    if not DEVICE_LEAK.search(text):
        return text
    out = _DEVICE_LEAK_TOKEN.sub(hidden, text)
    return hidden if DEVICE_LEAK.search(out) else out


def scrub_for_device(obj: Any, *, hidden: str = HIDDEN_FROM_PHONES) -> Any:
    """A copy of a JSON value with every device path, by-id name, serial port, short serial
    number or loopback URL with a port in its strings replaced by ``hidden``
    (:func:`scrub_string_for_device`), in keys as well as values (two keys that hide to the same
    words are numbered), and a string under a serial-number key (``serial``, ``serial_number``,
    ``sn``) hidden whole. Values under opaque keys (signatures, base64, plan bytes) are never
    touched. A dict that had to change and carries signature fields (a signed gate receipt)
    loses them and gets ``redacted_for_phone: true``, because they would no longer verify. For
    every reply to a device bearer (a paired phone); callers on the robot itself get the reply
    unchanged (robot-gate 0.10.0, D2, G1 and H2)."""
    if isinstance(obj, str):
        return scrub_string_for_device(obj, hidden=hidden)
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _OPAQUE_KEY.search(k):
                key, val = k, v
            elif isinstance(k, str) and _SERIAL_KEY.fullmatch(k) and isinstance(v, str) and v.strip():
                key, val = k, hidden
            else:
                key = scrub_string_for_device(k, hidden=hidden) if isinstance(k, str) else k
                val = scrub_for_device(v, hidden=hidden)
            if key != k and key in out:
                # Two keys that hide to the same words both stay, numbered.
                n = 2
                while f"{key} {n}" in out:
                    n += 1
                key = f"{key} {n}"
            out[key] = val
        if out != obj and any(isinstance(k, str) and _SIGNATURE_KEY.search(k) for k in obj):
            out = {k: v for k, v in out.items() if not (isinstance(k, str) and _SIGNATURE_KEY.search(k))}
            out["redacted_for_phone"] = True
        return out
    if isinstance(obj, list):
        return [scrub_for_device(v, hidden=hidden) for v in obj]
    return obj


def scrub_headers_for_device(raw_headers: Iterable[tuple[bytes, bytes]]) -> list[tuple[bytes, bytes]]:
    """Reply headers fit for a device bearer: a header whose name or value names a device path, a
    by-id name, a serial port, a serial number or a loopback URL is dropped, not rewritten
    (robot-gate 0.10.0, H1)."""
    out = []
    for k, v in raw_headers:
        text = k.decode("latin-1") + ": " + v.decode("latin-1")
        if scrub_string_for_device(text) != text:
            continue
        out.append((k, v))
    return out


def device_header(text: Any) -> str:
    """A camera name fit for the ``X-Camera-Device`` header: letters, digits and ``_./:@-``
    only (spaces become ``-``), at most 128 characters, ``none`` when empty."""
    out = _DEVICE_SAFE.sub("-", str(text or "")).strip("-")[:128]
    return out or "none"


def loopback_url(url: Any) -> str | None:
    """``url`` without a trailing slash when it is ``http://`` on a loopback host, else None."""
    if not isinstance(url, str):
        return None
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return None
    if parts.scheme != "http" or (parts.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return None
    if parts.username or parts.password or parts.query or parts.fragment:
        return None
    return url.strip().rstrip("/")


def _captured_age_s(value: str | None, now_wall: float) -> float | None:
    """Seconds since an ISO 8601 ``X-Captured-At`` time, or None when absent or unreadable."""
    if not value:
        return None
    try:
        ts = datetime.fromisoformat(value.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
    return max(0.0, now_wall - ts)


def jpeg_size(data: bytes | None) -> tuple[int, int] | None:
    """(width, height) from a JPEG's SOF marker, or None. Reads bytes only (robot-gate 0.10.0:
    the OAK-D colour stream is 640x360, so no camera size is ever assumed)."""
    if not data or not data.startswith(b"\xff\xd8"):
        return None
    i, n = 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7 or marker == 0xFF:
            i += 1 if marker == 0xFF else 2
            continue
        seg = (data[i + 2] << 8) | data[i + 3]
        if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            if i + 9 <= n:
                h = (data[i + 5] << 8) | data[i + 6]
                w = (data[i + 7] << 8) | data[i + 8]
                return (w, h) if w > 0 and h > 0 else None
            return None
        if marker == 0xDA:  # start of scan: no SOF found before it
            return None
        i += 2 + seg
    return None


def intrinsics_for_frame(size: tuple[int, int] | None, reported: Mapping[str, Any] | None) -> dict[str, Any] | None:
    """Pinhole intrinsics for a frame of ``size`` from what the camera reported (the OAK-D sidecar
    gives fx, fy, cx, cy with the width and height they belong to). Scaled when the frame is the
    same shape at another resolution. None when nothing fits: never a 640x480 guess."""
    if size is None or not isinstance(reported, Mapping):
        return None
    try:
        fx, fy, cx, cy = (float(reported[k]) for k in ("fx", "fy", "cx", "cy"))
        rw, rh = int(reported["width"]), int(reported["height"])
    except (KeyError, TypeError, ValueError):
        return None
    w, h = size
    if rw <= 0 or rh <= 0 or not all(math.isfinite(v) and abs(v) < 1e7 for v in (fx, fy, cx, cy)):
        return None
    if (rw, rh) == (w, h):
        sx = sy = 1.0
    elif rw * h == rh * w:  # same shape, another resolution
        sx, sy = w / rw, h / rh
    else:
        return None  # a crop or another stream: the reported numbers do not describe this frame
    return {"fx": fx * sx, "fy": fy * sy, "cx": cx * sx, "cy": cy * sy, "width": w, "height": h,
            "provenance": "camera" if (sx, sy) == (1.0, 1.0) else "camera_scaled"}


class HttpFrameSource:
    """One loopback HTTP camera (the OAK-D sidecar, or a further one named in gate.yaml).

    Keeps the newest good frame in memory. :meth:`frame` fetches one now (within
    ``timeout_s``); :meth:`frame` with ``cached_only`` starts at most one background fetch and
    waits for it at most ``CACHED_WAIT_S`` before it answers from memory."""

    def __init__(self, name: str, url: str | None, *, path: str = OAKD_FRAME_PATH, timeout_s: float = FETCH_TIMEOUT_S,
                 default_device: str = "camera") -> None:
        self.name = name
        self.url = loopback_url(url)
        self.path = path if path.startswith("/") else "/" + path
        self.timeout_s = float(timeout_s)
        self.default_device = default_device
        self._lock = threading.Lock()
        self._jpeg: bytes | None = None
        self._device: str = default_device
        self._fetched_mono: float = 0.0
        self._age_at_fetch_s: float = 0.0
        self._error: str | None = None if self.url else "no loopback URL is configured for this camera"
        self._fetching = False
        self._fetched = threading.Event()  # set when the fetch in flight ends
        self._fetched.set()

    def frame_size(self) -> tuple[int, int] | None:
        """The newest cached frame's (width, height), read from its JPEG header; never fetches."""
        with self._lock:
            jpeg = self._jpeg
        return jpeg_size(jpeg)

    def _get(self) -> tuple[int, http.client.HTTPMessage, bytes]:
        """One GET of the frame, straight to the loopback host in the URL (no proxy, no redirect),
        within ``timeout_s`` in all: connect, the request, the headers and every byte of the body.
        Raises TimeoutError past it."""
        assert self.url is not None
        parts = urllib.parse.urlsplit(self.url + self.path)
        host, port = parts.hostname or "127.0.0.1", parts.port or 80
        deadline = time.monotonic() + self.timeout_s

        def left() -> float:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("the frame came too late")
            return remaining

        request = (f"GET {parts.path or '/'} HTTP/1.1\r\nHost: {parts.netloc}\r\nAccept: image/jpeg\r\n"
                   "Connection: close\r\n\r\n").encode("latin-1")
        raw = bytearray()
        want: int | None = None
        sock = socket.create_connection((host, port), timeout=left())
        try:
            sock.settimeout(left())
            sock.sendall(request)
            while True:
                sock.settimeout(left())
                chunk = sock.recv(65536)
                if not chunk:
                    break
                raw += chunk
                if len(raw) > MAX_FRAME_BYTES + MAX_HEAD_BYTES:
                    raise ValueError("the answer is too large for a frame")
                if want is None:
                    end = raw.find(b"\r\n\r\n")
                    if end < 0:
                        if len(raw) > MAX_HEAD_BYTES:
                            raise ValueError("the answer's headers are too large")
                        continue
                    # Each header line ends in CRLF: "$" matches before the LF, so the CR is allowed.
                    found = re.search(rb"(?im)^content-length:[ \t]*(\d{1,12})[ \t]*\r?$", bytes(raw[:end]))
                    want = end + 4 + int(found.group(1)) if found else -1
                if want >= 0 and len(raw) >= want:
                    break  # a keep-alive camera need not close the connection
        finally:
            sock.close()
        resp = http.client.HTTPResponse(_BytesSocket(bytes(raw)))  # type: ignore[arg-type]
        resp.begin()
        body = resp.read(MAX_FRAME_BYTES + 1)
        return resp.status, resp.msg, body

    def _fetch(self) -> None:
        if self.url is None:
            return
        try:
            status, headers, body = self._get()
            # Any other answer, a redirect included, is a failure: it is never followed.
            if status != 200 or len(body) > MAX_FRAME_BYTES or not body.startswith(b"\xff\xd8"):
                raise ValueError(f"not a JPEG frame (HTTP {status}, {len(body)} bytes)")
            device = headers.get("X-Camera-Device") or self.default_device
            age = _captured_age_s(headers.get("X-Captured-At"), time.time())
            connected = (headers.get("X-Camera-Connected") or "true").strip().lower() != "false"
            if not connected:
                raise ValueError("the camera says it is not connected")
            with self._lock:
                self._jpeg = body
                self._device = device_header(device)
                self._fetched_mono = time.monotonic()
                self._age_at_fetch_s = 0.0 if age is None else min(age, 3600.0)
                self._error = None
        except Exception as exc:  # noqa: BLE001 - a frame is never an error
            with self._lock:
                self._error = f"{type(exc).__name__}: {str(exc)[:120]}"

    def _background(self, done: threading.Event) -> None:
        try:
            self._fetch()
        finally:
            with self._lock:
                self._fetching = False
            done.set()

    def _start_background(self) -> threading.Event | None:
        """Start one fetch in the background unless one is in flight; the event of the fetch in
        flight (set when it ends), or None when there is no URL."""
        with self._lock:
            if self.url is None:
                return None
            if self._fetching:
                return self._fetched
            self._fetching = True
            done = self._fetched = threading.Event()
        threading.Thread(target=self._background, args=(done,), name=f"camera-{self.name}", daemon=True).start()
        return done

    def frame(self, *, cached_only: bool, wait_s: float = CACHED_WAIT_S) -> tuple[bytes | None, bool, str, int | None, str | None]:
        """``(jpeg or None, connected, device, age_ms or None, error)``. With ``cached_only`` it
        starts (or joins) one background fetch and waits for it at most ``wait_s``, so the frame
        is fresh when the camera answers in time and the request is never held past the bound."""
        if cached_only:
            done = self._start_background()
            if done is not None and wait_s > 0:
                done.wait(wait_s)
        else:
            self._fetch()
        with self._lock:
            if self._jpeg is None:
                return None, False, "none", None, self._error or "no frame yet"
            age_s = self._age_at_fetch_s + (time.monotonic() - self._fetched_mono)
            connected = age_s < CONNECTED_MAX_AGE_S
            return (self._jpeg if connected else None), connected, self._device, int(age_s * 1000), self._error


class _BytesSocket:
    """A whole HTTP answer already read, for ``http.client.HTTPResponse`` to parse."""

    def __init__(self, data: bytes) -> None:
        self._data = data

    def makefile(self, *_a: Any, **_k: Any) -> io.BytesIO:
        return io.BytesIO(self._data)


def configured_camera_entries(raw: Any) -> list[tuple[str, dict[str, Any]]]:
    """The gate.yaml ``cameras`` entries the gate serves, as (name, entry): the name stripped and
    lower-cased, matching ``[a-z][a-z0-9_]{0,31}``, not ``wrist``, its entry a mapping. One
    rule for the gate (:func:`camera_config`) and the phone link's camera list."""
    out: list[tuple[str, dict[str, Any]]] = []
    if not isinstance(raw, dict):
        return out
    for name, entry in raw.items():
        key = str(name).strip().lower()
        if key == DEFAULT_SOURCE or not _NAME.fullmatch(key) or not isinstance(entry, dict):
            continue
        out.append((key, entry))
    return out


def camera_source_names(raw: Any) -> tuple[str, ...]:
    """Every source name the gate serves for gate.yaml ``cameras`` = ``raw``: ``wrist``, ``oakd``,
    then each configured one, in order, once."""
    names = [DEFAULT_SOURCE, OAKD_SOURCE]
    for key, _entry in configured_camera_entries(raw):
        if key not in names:
            names.append(key)
    return tuple(names)


def camera_config(config: Any) -> dict[str, dict[str, Any]]:
    """Named HTTP camera sources from gate.yaml ``cameras``, with ``oakd`` always present (its
    URL defaults to the sidecar's ``http://127.0.0.1:8787``). ``wrist`` is never here."""
    raw = getattr(config, "cameras", None)
    out: dict[str, dict[str, Any]] = {OAKD_SOURCE: {"url": DEFAULT_OAKD_URL, "path": OAKD_FRAME_PATH}}
    for key, entry in configured_camera_entries(raw):
        base = dict(out.get(key) or {"path": "/frame.jpg"})
        if entry.get("url") is not None:
            base["url"] = entry.get("url")
        if isinstance(entry.get("path"), str) and entry["path"].strip():
            base["path"] = entry["path"].strip()
        out[key] = base
    return out


def phone_camera_offered(config: Any) -> bool:
    """gate.yaml ``phone_link: {camera: true}`` (a YAML true, nothing else). Default off."""
    section = getattr(config, "phone_link", None)
    return isinstance(section, dict) and section.get("camera") is True


#: gate.yaml path -> (its stat key, the camera value read from it). One small read per change.
_GATE_YAML_CAMERA: dict[str, tuple[tuple[int, int, int, int], bool]] = {}


def camera_on_in_gate_yaml(cell: Any) -> bool:
    """The camera switch as the cell's gate.yaml says it NOW (``phone_link: {camera: true}``, a
    YAML true, nothing else), read with the phone link's own reader and cached by the file's
    mtime, ctime, size and inode. No gate.yaml, one that does not parse or cannot be read: off.
    The gate decides from this on every device-bearer camera request and in ``/v1/ready``, so
    turning the camera off takes effect at once (FIXLIST-091-2 R2-1). Takes no lock."""
    path = os.path.join(os.fspath(cell), "gate.yaml")
    try:
        st = os.stat(path)
    except OSError:
        return False
    key = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
    hit = _GATE_YAML_CAMERA.get(path)
    if hit is not None and hit[0] == key:
        return hit[1]
    from . import phone_link  # here, not at the top: phone_link imports this module

    on = bool(phone_link.camera_in_gate_yaml(os.fspath(cell)))
    _GATE_YAML_CAMERA[path] = (key, on)
    return on


#: The words a device bearer gets when gate.yaml does not offer the camera (the link uses them too).
#: The words for a camera source the gate does not serve (404 CAMERA_SOURCE_UNKNOWN).
CAMERA_SOURCE_UNKNOWN_WORDS = ("This robot has no camera by that name. The names it serves are in GET /v1/ready "
                               "camera.sources")

CAMERA_OFF_WORDS = ("Camera is off at the robot. A person at the robot turns it on with phone_link: camera: true "
                    "in the cell's gate.yaml")


#: Host names the camera routes always answer to, on any port (besides the gate's own bind names).
LOOPBACK_HOST_NAMES = frozenset({"127.0.0.1", "::1", "localhost"})
_HOST_HEADER = re.compile(r"(\[[0-9a-f:.]{2,45}\]|[a-z0-9._-]{1,253})(?::[0-9]{1,5})?")

#: The words of a camera request whose Host is not one of the robot's own names (DNS rebinding).
CAMERA_HOST_WORDS = ("The camera answers only to this robot's own names: 127.0.0.1, localhost, [::1] or the "
                     "address the gate listens on. Open it by one of those.")


def _host_header_name(value: str) -> str | None:
    """The host name of a Host header, lower case, without port, brackets or a trailing dot."""
    m = _HOST_HEADER.fullmatch((value or "").strip().lower())
    if m is None:
        return None
    return m.group(1).strip("[]").rstrip(".") or None


def camera_host_refusal(request: Any) -> tuple[int, dict[str, Any], None] | None:
    """``(421, body, None)`` when a camera request's Host header is not one of the gate's own
    names, else None. Allowed: 127.0.0.1, [::1], localhost (any port), the host the gate was
    bound to, the address this connection reached (the server socket's own address), and this
    machine's host name (with ``.local``). A page on a name an attacker rebinds to 127.0.0.1
    carries that name in Host, so it gets no frame (FIXLIST-091-2, DNS rebinding)."""
    from .hitl import deny_body

    name = _host_header_name(request.headers.get("host") or "")
    if name is not None:
        allowed = set(LOOPBACK_HOST_NAMES)
        state = getattr(getattr(request, "app", None), "state", None)
        bind = getattr(state, "bind_host", None)
        if bind:
            allowed.add(str(bind).strip().lower().strip("[]"))
        server = (getattr(request, "scope", None) or {}).get("server")
        if server and server[0]:
            allowed.add(str(server[0]).strip().lower().strip("[]"))
        try:
            own = socket.gethostname().strip().lower()
        except OSError:
            own = ""
        if own:
            allowed.update({own, f"{own}.local"})
        if name in allowed:
            return None
    return 421, deny_body("CAMERA_HOST_NOT_ALLOWED", CAMERA_HOST_WORDS), None


def device_camera_refusal(request: Any, runtime: Any, path: str) -> tuple[int, dict[str, Any], dict[str, str] | None] | None:
    """Who may use a camera route, decided for a device bearer on every bind (FIXLIST-091 C1, C2).

    ``(status, body, headers)`` to refuse, or None to serve. First, for every caller, the Host
    header must be one of the gate's own names (:func:`camera_host_refusal`, 421). A caller with no device bearer (the
    workbench and the chess bridge on this machine, or the GRAFT_API_TOKEN holder) is not decided
    here: the gate's middleware already did. A device bearer needs the camera scope (the
    middleware checks it only for callers from another machine, so it is checked again here for
    one on this machine, such as the phone link forwarding a phone's bearer), and then the
    camera must be offered in the cell's current gate.yaml (``phone_link: {camera: true}``,
    :func:`camera_on_in_gate_yaml`), the same value ``/v1/ready`` reports as ``camera.offered``."""
    from .device_auth import TOKEN_PREFIX, provisional_allows, required_scope
    from .hitl import deny_body

    host_refused = camera_host_refusal(request)
    if host_refused is not None:  # every caller, first: a rebound name gets nothing
        return host_refused
    device = getattr(request.state, "device", None)
    if device is None:
        scheme, _, presented = (request.headers.get("authorization") or "").strip().partition(" ")
        presented = presented.strip() if scheme.lower() == "bearer" else ""
        if not presented.startswith(TOKEN_PREFIX):
            return None
        runtime.expire_pairing_enrollments()
        device = runtime.device_bearers.verify(presented)
    need = required_scope("GET", path)
    refusal: tuple[int, str, str] | None = None
    if device is None:
        refusal = (401, "DEVICE_BEARER_INVALID", "unknown or revoked device bearer")
    elif device.provisional and not provisional_allows("GET", path):
        refusal = (403, "DEVICE_PROVISIONAL",
                   "this phone is paired but not confirmed yet: type its match code at the robot first")
    elif need is None or need not in device.scopes:
        refusal = (403, "DEVICE_SCOPE_DENIED", f"this device bearer has no '{need or 'console'}' scope for {path}")
    if refusal is not None:
        status, code, words = refusal
        client = getattr(request, "client", None)
        runtime.refusal_rows.note("device.bearer", code, (client.host if client else "") or "unknown",
                                  {"endpoint": path, "code": code,
                                   "device_id": device.device_id if device is not None else None,
                                   "scope_needed": need})
        return status, deny_body(code, words), ({"WWW-Authenticate": "Bearer"} if status == 401 else None)
    if not camera_on_in_gate_yaml(runtime.root):
        return 404, deny_body("CAMERA_OFF", CAMERA_OFF_WORDS), None
    return None


class CameraSources:
    """The gate's named camera sources: ``wrist`` (the gripper camera manager) plus HTTP ones."""

    def __init__(self, config: Any, wrist: Any) -> None:
        self.wrist = wrist
        self.http: dict[str, HttpFrameSource] = {
            name: HttpFrameSource(name, entry.get("url"), path=str(entry.get("path") or "/frame.jpg"),
                                  default_device="OAK-D-Lite" if name == OAKD_SOURCE else name)
            for name, entry in camera_config(config).items()
        }

    def names(self) -> list[str]:
        return [DEFAULT_SOURCE, *self.http.keys()]

    def frame_sizes(self) -> dict[str, list[int] | None]:
        """The newest cached frame size per HTTP source (no fetch, no device opened)."""
        out: dict[str, list[int] | None] = {}
        for name, src in self.http.items():
            size = src.frame_size()
            out[name] = list(size) if size else None
        return out

    def frame(self, source: str | None, *, cached_only: bool, wait_s: float = 1.8) -> dict[str, Any] | None:
        """``{"jpeg", "connected", "device", "age_ms"}`` for ``source`` (None: the wrist camera),
        or None for a source the gate does not have. Never raises for a camera fault. ``label``
        is the product label a phone gets instead of ``device`` (:func:`camera_product_label`)."""
        name = (source or DEFAULT_SOURCE).strip().lower()
        if name == DEFAULT_SOURCE:
            jpeg, connected, device, age_ms = self.wrist.get_frame_with_age(wait_s=0.0 if cached_only else wait_s)
            return {"jpeg": jpeg, "connected": connected, "device": device_header(device), "age_ms": age_ms,
                    "label": camera_product_label(device, WRIST_LABEL)}
        src = self.http.get(name)
        if src is None:
            return None
        jpeg, connected, device, age_ms, _err = src.frame(cached_only=cached_only)
        default = OAKD_LABEL if name == OAKD_SOURCE else name
        if jpeg is None or not connected:
            # Fixed words only: the error text can name a device path or a URL (D2).
            label = "Overhead camera (OAK-D)" if name == OAKD_SOURCE else f"Camera {name}"
            jpeg = self.wrist.render_placeholder_jpeg(f"{label} offline")
            return {"jpeg": jpeg, "connected": False, "device": device_header(device), "age_ms": age_ms,
                    "label": camera_product_label(device, default)}
        return {"jpeg": jpeg, "connected": True, "device": device_header(device), "age_ms": age_ms,
                "label": camera_product_label(device, default)}
