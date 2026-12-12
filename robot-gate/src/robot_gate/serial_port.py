"""Which serial port the gate drives: chosen once, at start.

A gate drives one servo bus. The port is chosen when the gate starts, in this
order:

1. ``serial_port`` in ``gate.yaml``;
2. the ``BOB_SERIAL_PORT`` environment variable;
3. the only device under ``/dev/serial/by-id``, when there is exactly one;
4. ``/dev/ttyACM0``.

When a ``/dev/serial/by-id`` link names the same device as the chosen path,
the by-id link is used instead: a ``ttyACM`` number can move to another USB
device after a replug, the by-id name does not.

Callers never choose the port. A request that names a port is accepted only
when it names the configured one (or the device name it resolved to at start);
see ``FeetechSTS3215Bus.resolve_port``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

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
    #: How many ``/dev/serial/by-id`` devices there were when the port was chosen.
    candidates: int = 0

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
    except (OSError, ValueError):
        return path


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
) -> ServoPortChoice:
    """Pick the gate's one servo port (see the module docstring for the order).

    Reads only symlinks and directory entries; never opens a device.
    """
    env = os.environ if environ is None else environ
    chosen = ""
    source = SOURCE_DEFAULT
    cfg = str(config_port or "").strip()
    env_port = str(env.get(SERIAL_PORT_ENV) or "").strip()
    links = by_id_links(by_id_dir)
    if cfg:
        chosen, source = cfg, SOURCE_GATE_YAML
    elif env_port:
        chosen, source = env_port, SOURCE_ENV
    else:
        if len(links) == 1:
            chosen, source = str(links[0]), SOURCE_BY_ID
        else:
            chosen = DEFAULT_SERIAL_PORT
    port = stable_name(chosen, by_id_dir)
    aliases = []
    for name in (chosen, _realpath(port)):
        if name and name != port and name not in aliases:
            aliases.append(name)
    return ServoPortChoice(port=port, source=source, aliases=tuple(aliases), candidates=len(links))


__all__ = [
    "BY_ID_DIR",
    "DEFAULT_SERIAL_PORT",
    "SERIAL_PORT_ENV",
    "SOURCE_BY_ID",
    "SOURCE_DEFAULT",
    "SOURCE_ENV",
    "SOURCE_GATE_YAML",
    "ServoPortChoice",
    "by_id_links",
    "choose_servo_port",
    "stable_name",
]
