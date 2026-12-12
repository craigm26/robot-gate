"""Which serial port the gate drives: chosen once, at start.

A gate drives one servo bus. The port is chosen when the gate starts, in this
order:

1. ``serial_port`` in ``gate.yaml``;
2. the ``BOB_SERIAL_PORT`` environment variable;
3. the only device under ``/dev/serial/by-id``, when there is exactly one and it looks like a
   servo adapter: its device is a ``ttyACM`` or ``ttyUSB``, its by-id name carries a known USB
   serial chip (CH340/CH343, FTDI, CP210x, PL2303), and no other USB serial device is present
   without a by-id name of its own. Two links to one device count as one;
4. ``/dev/ttyACM0``.

When rule 3 does not choose a device by itself, every by-id device is still reported (see
:func:`by_id_devices`), so ``go-live`` can print the ``gate.yaml`` line for a person to set.

When a ``/dev/serial/by-id`` link names the same device as the chosen path,
the by-id link is used instead: a ``ttyACM`` number can move to another USB
device after a replug, the by-id name does not.

Callers never choose the port. A request that names a port is accepted only
when it names the configured one (or the device name it resolved to at start);
see ``FeetechSTS3215Bus.resolve_port``.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

DEFAULT_SERIAL_PORT = "/dev/ttyACM0"
SERIAL_PORT_ENV = "BOB_SERIAL_PORT"
BY_ID_DIR = Path("/dev/serial/by-id")

#: Where the port came from, in the words the gate prints.
SOURCE_GATE_YAML = "gate.yaml serial_port"
SOURCE_ENV = SERIAL_PORT_ENV
SOURCE_BY_ID = "the only device in /dev/serial/by-id"
SOURCE_DEFAULT = "the default"


@dataclass(frozen=True)
class ServoPortChoice:
    """The configured servo port, where it came from, and the other names it is known by."""

    port: str
    source: str
    #: Other names for the same device, computed once at start (the path it was configured
    #: as, the device it resolved to). A request naming one of these is the configured port.
    aliases: tuple[str, ...] = ()
    #: How many ``/dev/serial/by-id`` devices there were when the port was chosen (two links
    #: to one device count as one).
    candidates: int = 0
    #: Every ``/dev/serial/by-id`` device seen at start, with whether it looks like a servo
    #: adapter (see :func:`by_id_devices`).
    by_id: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    #: Why the only by-id device was not chosen by itself, or None.
    not_chosen_reason: str | None = None

    @property
    def source_word(self) -> str:
        """The source as one fixed word: ``gate.yaml``, ``env``, ``by-id`` or ``fallback``."""
        return {
            SOURCE_GATE_YAML: "gate.yaml",
            SOURCE_ENV: "env",
            SOURCE_BY_ID: "by-id",
        }.get(self.source, "fallback")

    def how_to_set(self) -> str:
        return f'set "serial_port" in gate.yaml (or {SERIAL_PORT_ENV}) and restart the gate'


def by_id_links(by_id_dir: Path = BY_ID_DIR) -> list[Path]:
    """The entries of ``/dev/serial/by-id``, sorted; empty when it is missing or unreadable."""
    try:
        if not by_id_dir.is_dir():
            return []
        return sorted(by_id_dir.iterdir())
    except OSError:
        return []


def _realpath(path: str) -> str:
    try:
        return os.path.realpath(path)
    except (OSError, ValueError, RuntimeError):
        return path


#: Words of a by-id name that name a USB serial chip used on servo adapter boards, as udev
#: writes them (vendor id or vendor name): WCH/QinHeng CH34x, FTDI, Silicon Labs CP210x,
#: Prolific PL2303.
KNOWN_USB_SERIAL_CHIPS = ("1a86", "qinheng", "wch", "0403", "ftdi", "10c4", "silicon", "067b", "prolific")
#: Chip model words, matched at the start of a word (CH340G, FT232R, CP2102, ...).
KNOWN_USB_SERIAL_MODELS = ("ch340", "ch341", "ch343", "ch9102", "ft232", "cp210", "pl2303")
_SERVO_TTY_RE = re.compile(r"tty(ACM|USB)[0-9]+")


def names_usb_serial_chip(by_id_name: str) -> bool:
    """True when a by-id name carries a known USB serial chip (see KNOWN_USB_SERIAL_CHIPS)."""
    words = [w for w in re.split(r"[_.\-]+", by_id_name.lower()) if w]
    return any(w in KNOWN_USB_SERIAL_CHIPS or w.startswith(KNOWN_USB_SERIAL_MODELS) for w in words)


def _usb_serial_ttys(dev_dir: Path | None) -> set[str]:
    """Names of the ``ttyACM*`` and ``ttyUSB*`` devices in ``dev_dir`` (names only)."""
    if dev_dir is None:
        return set()
    try:
        return {p.name for p in dev_dir.iterdir() if _SERVO_TTY_RE.fullmatch(p.name)}
    except OSError:
        return set()


def by_id_devices(by_id_dir: Path = BY_ID_DIR) -> list[dict[str, Any]]:
    """Each device under ``/dev/serial/by-id`` once (two links to one device count as one):
    ``path`` (the by-id link, the first by name), ``device`` (what it points to) and
    ``servo_adapter`` (a ``ttyACM``/``ttyUSB`` device whose name carries a known USB serial
    chip). Reads links and names only; never opens a device."""
    seen: dict[str, dict[str, Any]] = {}
    for link in by_id_links(by_id_dir):
        device = _realpath(str(link))
        entry = seen.get(device)
        name = link.name.lower()
        chip = names_usb_serial_chip(name)
        if entry is None:
            seen[device] = {
                "path": str(link),
                "device": device,
                "servo_adapter": bool(_SERVO_TTY_RE.fullmatch(os.path.basename(device)) and chip),
            }
        elif chip and _SERVO_TTY_RE.fullmatch(os.path.basename(device)):
            entry["servo_adapter"] = True
    return list(seen.values())


def check_config_port(value: Any) -> str | None:
    """``gate.yaml`` ``serial_port`` as the gate will use it: None when unset, else an absolute
    path. Anything else (a number, true, a list, a relative path) raises ValueError, so a typo
    never turns into a file opened relative to the gate's working folder."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(
            f"gate.yaml serial_port must be a device path such as /dev/serial/by-id/..., not {type(value).__name__}"
        )
    text = value.strip()
    if not text:
        return None
    if not text.startswith("/"):
        raise ValueError(f"gate.yaml serial_port must be an absolute device path (got {text!r})")
    return text


def stable_name(port: str, by_id_dir: Path = BY_ID_DIR) -> str:
    """The ``/dev/serial/by-id`` link that names the same device as ``port``, else ``port``."""
    if port.startswith(str(by_id_dir) + os.sep):
        return port
    target = _realpath(port)
    for link in by_id_links(by_id_dir):
        if _realpath(str(link)) == target:
            return str(link)
    return port


def choose_servo_port(
    config_port: str | None,
    *,
    environ: Mapping[str, str] | None = None,
    by_id_dir: Path = BY_ID_DIR,
    dev_dir: Path | None = None,
) -> ServoPortChoice:
    """Pick the gate's one servo port (see the module docstring for the order).

    ``dev_dir`` is where the ``ttyACM*``/``ttyUSB*`` names are counted: ``/dev`` for the real
    by-id folder, nothing for another folder unless given.

    Reads only symlinks and directory entries; never opens a device.
    """
    env = os.environ if environ is None else environ
    chosen = ""
    source = SOURCE_DEFAULT
    cfg = check_config_port(config_port) or ""
    env_port = str(env.get(SERIAL_PORT_ENV) or "").strip()
    devices = by_id_devices(by_id_dir)
    if dev_dir is None and Path(by_id_dir) == BY_ID_DIR:
        dev_dir = Path("/dev")
    not_chosen: str | None = None
    if cfg:
        chosen, source = cfg, SOURCE_GATE_YAML
    elif env_port:
        chosen, source = env_port, SOURCE_ENV
    else:
        chosen = DEFAULT_SERIAL_PORT
        if len(devices) == 1:
            only = devices[0]
            named = {os.path.basename(d["device"]) for d in devices}
            unnamed = _usb_serial_ttys(dev_dir) - named
            if not only["servo_adapter"]:
                not_chosen = (
                    f"{only['path']} does not look like a servo adapter (a ttyACM or ttyUSB device "
                    "with a known USB serial chip in its name)"
                )
            elif unnamed:
                not_chosen = (
                    f"another USB serial device ({', '.join(sorted(unnamed))}) has no by-id name of "
                    "its own, so the gate cannot tell which one is the arm"
                )
            else:
                chosen, source = only["path"], SOURCE_BY_ID
    port = stable_name(chosen, by_id_dir)
    aliases = []
    for name in (chosen, _realpath(port)):
        if name and name != port and name not in aliases:
            aliases.append(name)
    return ServoPortChoice(
        port=port,
        source=source,
        aliases=tuple(aliases),
        candidates=len(devices),
        by_id=tuple(dict(d) for d in devices),
        not_chosen_reason=not_chosen,
    )


__all__ = [
    "BY_ID_DIR",
    "DEFAULT_SERIAL_PORT",
    "SERIAL_PORT_ENV",
    "SOURCE_BY_ID",
    "SOURCE_DEFAULT",
    "SOURCE_ENV",
    "SOURCE_GATE_YAML",
    "KNOWN_USB_SERIAL_CHIPS",
    "KNOWN_USB_SERIAL_MODELS",
    "ServoPortChoice",
    "by_id_devices",
    "by_id_links",
    "check_config_port",
    "names_usb_serial_chip",
    "choose_servo_port",
    "stable_name",
]
