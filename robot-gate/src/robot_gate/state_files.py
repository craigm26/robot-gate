"""Open a file in the cell's state folder without ever waiting on it.

The gate's state files (``.robot-gate/hold.json``, ``check.lock``, ``serve.lock`` and the
like) are opened the way the phone link reads the bearer file: without blocking, without
following a link in the last part of the path, and only when what is there is a regular file.
A FIFO, a device, a socket, a folder or a link in a state file's place is refused at once, so
the gate never waits on it. Reads are capped.

Host configuration with no safety rating (0 PL/SIL).
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

#: Flags added to every open here: never block on a FIFO or a device, never follow a link in
#: the last part of the path, never become the controlling terminal, close on exec.
_SAFE_FLAGS = (
    getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NOCTTY", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class NotARegularFile(OSError):
    """What is at the path is not a regular file (a FIFO, a device, a socket, a folder or a
    link). The message names no path."""


class StateFileTooLarge(OSError):
    """The file is larger than the caller reads. The message names no path."""


def open_state_file(path: Path | str, flags: int = os.O_RDONLY, mode: int = 0o600) -> int:
    """A descriptor for the regular file at ``path``, opened with ``flags`` plus no blocking and
    no link following. Raises ``FileNotFoundError`` when nothing is there,
    :class:`NotARegularFile` when it is not a regular file (or is a link), and ``OSError``
    when it cannot be opened. The caller closes the descriptor."""
    try:
        fd = os.open(str(path), flags | _SAFE_FLAGS, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise NotARegularFile(errno.ELOOP, "a link is where a state file should be") from None
        if exc.errno in (errno.EISDIR, errno.ENXIO, errno.ENODEV):
            raise NotARegularFile(exc.errno, "something that is not a file is where a state file should be") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotARegularFile(errno.EINVAL, "something that is not a file is where a state file should be")
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_state_file(path: Path | str, max_bytes: int) -> bytes:
    """The bytes of the regular file at ``path``, at most ``max_bytes``. Raises
    ``FileNotFoundError``, :class:`NotARegularFile`, :class:`StateFileTooLarge` or ``OSError``.
    Never blocks."""
    fd = open_state_file(path, os.O_RDONLY)
    try:
        if os.fstat(fd).st_size > max_bytes:
            raise StateFileTooLarge(errno.EFBIG, "the state file is larger than expected")
        chunks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            chunk = os.read(fd, min(1 << 16, max_bytes + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise StateFileTooLarge(errno.EFBIG, "the state file is larger than expected")
        return b"".join(chunks)
    finally:
        os.close(fd)


__all__ = ["NotARegularFile", "StateFileTooLarge", "open_state_file", "read_state_file"]
