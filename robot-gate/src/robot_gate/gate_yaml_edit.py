"""A minimal, comment-keeping edit of one gate.yaml key: ``phone_link: {camera: true|false}``.

robot-gate 0.10.0 (automatic camera): ``phone on`` and ``phone pair`` write this one key. The file
is never re-dumped: the edit changes one line, inserts one line, or appends a two-line block at the
end, so every other line and comment stays as it was. The result is parsed again and must equal the
old document with only that key changed; otherwise nothing is written.
"""

from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path
from typing import Any

import yaml

_TOP = re.compile(r"^phone_link[ \t]*:(?P<rest>.*?)(?P<nl>\r?\n)?$")
_CAMERA = re.compile(r"^(?P<indent>[ \t]+)camera[ \t]*:(?P<value>[^#\r\n]*?)(?P<tail>[ \t]+#.*)?(?P<nl>\r?\n)?$")
_SERIAL_PORT = re.compile(r"^serial_port[ \t]*:(?P<value>[^#\r\n]*?)(?P<tail>[ \t]+#.*)?(?P<nl>\r?\n)?$")


class GateYamlEditError(ValueError):
    """gate.yaml could not be changed safely; nothing was written."""


def _strip_comment(text: str) -> str:
    i = text.find(" #")
    return (text if i < 0 else text[:i]).strip() if not text.strip().startswith("#") else ""


def camera_value(text: str) -> Any:
    """``phone_link.camera`` as parsed (None when absent)."""
    doc = yaml.safe_load(text) if text.strip() else {}
    if not isinstance(doc, dict):
        return None
    pl = doc.get("phone_link")
    return pl.get("camera") if isinstance(pl, dict) else None


def set_camera_text(text: str, value: bool) -> str:
    """``text`` with ``phone_link.camera`` set to ``value``, changing as few lines as possible."""
    word = "true" if value else "false"
    try:
        old = yaml.safe_load(text) if text.strip() else {}
    except yaml.YAMLError as exc:
        raise GateYamlEditError(f"gate.yaml does not parse ({str(exc).splitlines()[0]})") from None
    if old is None:
        old = {}
    if not isinstance(old, dict):
        raise GateYamlEditError("gate.yaml is not a mapping")
    pl_old = old.get("phone_link")
    if "phone_link" in old and not isinstance(pl_old, dict) and pl_old is not None:
        raise GateYamlEditError("gate.yaml phone_link is not a mapping")
    lines = text.splitlines(keepends=True)
    nl = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    top = next((i for i, ln in enumerate(lines) if _TOP.match(ln)), None)
    if top is None:
        out = text if (not text or text.endswith("\n")) else text + nl
        out += f"phone_link:{nl}  camera: {word}{nl}"
    else:
        m = _TOP.match(lines[top])
        assert m is not None
        rest = _strip_comment(m.group("rest"))
        if rest and rest not in ("~", "null"):
            raise GateYamlEditError("gate.yaml phone_link is written on one line; edit it by hand")
        # The block's own lines: indented or blank or comment lines right after phone_link:.
        end = top + 1
        child_indent: str | None = None
        cam_line: int | None = None
        while end < len(lines):
            ln = lines[end]
            if ln.strip() == "" or ln.lstrip().startswith("#"):
                end += 1
                continue
            if not ln[:1] in (" ", "\t"):
                break
            indent = ln[: len(ln) - len(ln.lstrip(" \t"))]
            if child_indent is None:
                child_indent = indent
            if indent == child_indent and _CAMERA.match(ln):
                cam_line = end
            end += 1
        if cam_line is not None:
            cm = _CAMERA.match(lines[cam_line])
            assert cm is not None
            lines[cam_line] = f"{cm.group('indent')}camera: {word}{cm.group('tail') or ''}{cm.group('nl') or ''}"
        else:
            ind = child_indent or "  "
            head = lines[top]
            if rest in ("~", "null"):
                head = f"phone_link:{m.group('nl') or nl}"
            elif not head.endswith("\n"):
                head = head + nl
            lines[top] = head
            lines.insert(top + 1, f"{ind}camera: {word}{nl}")
        out = "".join(lines)
    try:
        new = yaml.safe_load(out)
    except yaml.YAMLError as exc:
        raise GateYamlEditError(f"the edit would not parse ({str(exc).splitlines()[0]})") from None
    want = dict(old)
    want["phone_link"] = {**(pl_old if isinstance(pl_old, dict) else {}), "camera": value}
    if new != want:
        raise GateYamlEditError("the edit would change more than phone_link.camera")
    return out


def serial_port_value(text: str) -> str | None:
    """``serial_port`` as parsed (None when absent or blank)."""
    doc = yaml.safe_load(text) if text.strip() else {}
    if not isinstance(doc, dict):
        return None
    val = doc.get("serial_port")
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def set_serial_port_text(text: str, value: str) -> str:
    """``text`` with top-level ``serial_port`` set to ``value``, changing as few lines as possible."""
    cleaned = str(value).strip()
    if not cleaned or not cleaned.isprintable() or any(c in cleaned for c in "\n\r\0"):
        raise GateYamlEditError("serial_port must be a single printable path")
    try:
        old = yaml.safe_load(text) if text.strip() else {}
    except yaml.YAMLError as exc:
        raise GateYamlEditError(f"gate.yaml does not parse ({str(exc).splitlines()[0]})") from None
    if old is None:
        old = {}
    if not isinstance(old, dict):
        raise GateYamlEditError("gate.yaml is not a mapping")
    escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    quoted = f'"{escaped}"'
    lines = text.splitlines(keepends=True)
    nl = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    top = next((i for i, ln in enumerate(lines) if _SERIAL_PORT.match(ln)), None)
    if top is None:
        out = text if (not text or text.endswith("\n")) else text + nl
        out += f"serial_port: {quoted}{nl}"
    else:
        m = _SERIAL_PORT.match(lines[top])
        assert m is not None
        lines[top] = f"serial_port: {quoted}{m.group('tail') or ''}{m.group('nl') or nl}"
        out = "".join(lines)
    try:
        new = yaml.safe_load(out)
    except yaml.YAMLError as exc:
        raise GateYamlEditError(f"the edit would not parse ({str(exc).splitlines()[0]})") from None
    want = dict(old)
    want["serial_port"] = cleaned
    if new != want:
        raise GateYamlEditError("the edit would change more than serial_port")
    return out


def _atomic_write_keeping_mode(path: Path, out: str) -> None:
    mode = path.stat().st_mode & 0o7777
    fd, tmp = tempfile.mkstemp(prefix=".gate.yaml.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(out)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_camera(path: Path, value: bool) -> bool:
    """Set ``phone_link.camera`` in the gate.yaml at ``path``. True when the file changed.
    Written to a temporary file next to it and renamed over it, keeping its mode."""
    text = path.read_text(encoding="utf-8")
    if camera_value(text) is value:
        return False
    out = set_camera_text(text, value)
    _atomic_write_keeping_mode(path, out)
    return True


def write_serial_port(path: Path, value: str) -> bool:
    """Set top-level ``serial_port`` in the gate.yaml at ``path``. True when the file changed.
    Written to a temporary file next to it and renamed over it, keeping its mode."""
    text = path.read_text(encoding="utf-8")
    cleaned = str(value).strip()
    if serial_port_value(text) == cleaned:
        return False
    out = set_serial_port_text(text, cleaned)
    _atomic_write_keeping_mode(path, out)
    return True


__all__ = [
    "GateYamlEditError",
    "camera_value",
    "serial_port_value",
    "set_camera_text",
    "set_serial_port_text",
    "write_camera",
    "write_serial_port",
]
