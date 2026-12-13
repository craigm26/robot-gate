"""No test may reach a real gate or phone link on this machine.

robot-gate is developed on the computer that runs a real gate (port 8785) and its phone link
(port 8795). Connecting to either port, or binding either, raises ``RealPortRefused`` (a
``PermissionError``) before any packet is sent. Installed at import by ``conftest.py`` and by
``phone_link_support.py``, so it also holds when a test module is run with unittest. Tests use
random ports on 127.0.0.1 only.
"""

from __future__ import annotations

import socket
from typing import Any

#: The real gate's port and the real phone link's port, and (0.10.0) the sidecars on the robot
#: computer: 8772 (another robot service), 8787 (OAK-D), 8788 (iPhone LiDAR bridge) and 8791
#: (the side camera named in Bob's gate.yaml).
REAL_PORTS = frozenset({8772, 8785, 8787, 8788, 8791, 8795})

_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_bind = socket.socket.bind


class RealPortRefused(PermissionError):
    """A test tried to reach or take a port a real gate or phone link may use."""


def _check(address: Any, what: str) -> None:
    if isinstance(address, tuple) and len(address) >= 2 and address[1] in REAL_PORTS:
        raise RealPortRefused(f"tests must not {what} port {address[1]}: a real gate or phone link may "
                              "run on this computer; use port 0")


def _connect(self: socket.socket, address: Any) -> None:
    _check(address, "connect to")
    return _real_connect(self, address)


def _connect_ex(self: socket.socket, address: Any) -> int:
    _check(address, "connect to")
    return _real_connect_ex(self, address)


def _bind(self: socket.socket, address: Any) -> None:
    _check(address, "bind")
    return _real_bind(self, address)


def install() -> None:
    """Patch socket.socket once (every socket, SSL sockets included, goes through these)."""
    if getattr(socket.socket, "_robot_gate_port_guard", False):
        return
    socket.socket.connect = _connect  # type: ignore[method-assign]
    socket.socket.connect_ex = _connect_ex  # type: ignore[method-assign]
    socket.socket.bind = _bind  # type: ignore[method-assign]
    socket.socket._robot_gate_port_guard = True  # type: ignore[attr-defined]


install()
