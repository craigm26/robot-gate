"""The network token of a gate on a network address, kept in a file only the gate's account reads.

``robot-gate serve --host <address> --network-token`` uses it in place of ``GRAFT_API_TOKEN`` in the
environment: a gate in its own account is started through ``sudo``, which drops the environment, and
a token on a command line can be read by every program on the computer.

It is what glasses and agents send. It never releases a HOLD, pairs a phone or approves a move.
Host configuration with no safety rating (0 PL/SIL).
"""

from __future__ import annotations

import os
import re
import secrets
import stat
from pathlib import Path

from .state_files import open_state_file

NETWORK_TOKEN_REL = ".robot-gate/keys/graft-network.token"
_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,512}")


class NetworkTokenError(ValueError):
    """The file cannot be used. The message is for the person and never holds the token."""


def read(root: Path) -> str | None:
    """The token of the cell at ``root``; None when there is no file. Refuses a link, another
    account's file, a file others can read, and anything that is not one token."""
    path = Path(root) / NETWORK_TOKEN_REL
    try:
        fd = open_state_file(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise NetworkTokenError(f"the network token file {path} cannot be read ({exc.strerror or exc})") from None
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if st.st_uid != os.geteuid():
            raise NetworkTokenError(f"the network token file {path} belongs to another account")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise NetworkTokenError(f"other accounts can open the network token file {path} "
                                    "(chmod 600 makes it private again)")
        text = fh.read(1024).decode("ascii", "replace").strip()
    if not _TOKEN.fullmatch(text):
        raise NetworkTokenError(f"the network token file {path} does not hold a token. "
                                "Make a new one with --network-token new")
    return text


def make(root: Path) -> str:
    """Write a new token over any earlier one, which stops working at the gate's next start."""
    path = Path(root) / NETWORK_TOKEN_REL
    token = secrets.token_urlsafe(32)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(token + "\n")
        os.replace(tmp, path)
    except OSError as exc:
        tmp.unlink(missing_ok=True)
        raise NetworkTokenError(f"the network token file {path} cannot be written ({exc.strerror or exc})") from None
    return token
