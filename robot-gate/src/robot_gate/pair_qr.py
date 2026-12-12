"""The pairing QR as `robot-gate phone pair` draws it in a terminal (SPEC-PAIRING 3.1).

The QR holds the pairing link in two segments: the lowercase prefix ``hearaura://robot/pair/``
(byte mode) and the rest, which uses only ``0-9 A-Z . : / -`` (alphanumeric mode). Error
correction L, no boost, no Micro QR: version 5 (37 modules) for the usual hosts, version 6 for
long names.

The drawing does not use segno's own terminal writer, because that writer cannot set fixed
colours. Each character is one module wide and two modules tall: an upper half block with the
top module as foreground and the bottom module as background, dark modules black and light
modules white, and a reset at the end of every line. So the code is black on white whatever the
terminal's theme.

Colours, best first:

* ``truecolor``: ``ESC[38;2;0;0;0m`` and ``ESC[48;2;255;255;255m``, the exact colours. Used when
  the terminal says it has 24-bit colour (``COLORTERM=truecolor`` or ``24bit``, or a terminal
  known to have it).
* ``256``: colours 16 and 231 of the 256-colour table. They are the black and white ends of the
  fixed 6x6x6 colour cube, not part of the 16 colours a theme changes, so they are still black
  and white. Used when ``TERM`` names a 256-colour terminal (the usual case over SSH, which does
  not pass ``COLORTERM`` on).
* ``16``: black (30, 40) and bright white (97, 107). A theme may change their exact shade, but
  every theme draws black darker than bright white, so the code stays dark on light, which is
  what a camera needs.

The quiet zone is 4 modules when the window has room and never less than 2.

Software only (0 PL/SIL). The QR is how a phone finds the robot; it approves nothing.
"""

from __future__ import annotations

import math
import re
from typing import Any, Iterable, Mapping

PREFIX = "hearaura://robot/pair/"
QUIET_BEST = 4
QUIET_MIN = 2
UPPER_HALF = "▀"  # the upper half block

RESET = "\x1b[0m"
ALT_SCREEN_ON = "\x1b[?1049h"
ALT_SCREEN_OFF = "\x1b[?1049l"
CURSOR_HIDE = "\x1b[?25l"
CURSOR_SHOW = "\x1b[?25h"
CLEAR = "\x1b[2J\x1b[H"

COLOR_MODES = ("truecolor", "256", "16")

#: SGR parameters for (foreground, background) per mode, dark and light.
_FG = {
    "truecolor": {True: "38;2;0;0;0", False: "38;2;255;255;255"},
    "256": {True: "38;5;16", False: "38;5;231"},
    "16": {True: "30", False: "97"},
}
_BG = {
    "truecolor": {True: "48;2;0;0;0", False: "48;2;255;255;255"},
    "256": {True: "48;5;16", False: "48;5;231"},
    "16": {True: "40", False: "107"},
}

_TRUECOLOR_TERMS = ("xterm-kitty", "xterm-ghostty", "alacritty", "foot", "wezterm", "contour")
_TRUECOLOR_PROGRAMS = ("iTerm.app", "WezTerm", "vscode", "ghostty", "Hyper", "Tabby")
_REST = re.compile(r"[0-9A-Z.:/-]+")


def color_mode(env: Mapping[str, str]) -> str:
    """``truecolor``, ``256`` or ``16`` for the terminal described by ``env`` (see the module text)."""
    colorterm = (env.get("COLORTERM") or "").strip().lower()
    term = (env.get("TERM") or "").strip().lower()
    if colorterm in ("truecolor", "24bit"):
        return "truecolor"
    if (env.get("TERM_PROGRAM") or "") in _TRUECOLOR_PROGRAMS:
        return "truecolor"
    if term.endswith("-direct") or term in _TRUECOLOR_TERMS:
        return "truecolor"
    if "256" in term:
        return "256"
    return "16"


def split_link(link: str) -> tuple[str, str]:
    """(prefix, rest) of a pairing link: the 22-character lowercase prefix and the alphanumeric
    rest. Raises ValueError for anything that is not a 0.2 pairing link in that form."""
    if not isinstance(link, str) or not link.startswith(PREFIX):
        raise ValueError("not a pairing link")
    rest = link[len(PREFIX):]
    if not rest or not _REST.fullmatch(rest) or len(link) > 160:
        raise ValueError("the pairing link has characters a QR cannot hold in alphanumeric mode")
    return PREFIX, rest


def make_qr(link: str) -> Any:
    """The segno QR code for ``link``: two segments, error correction L, no boost, no Micro QR."""
    import segno

    prefix, rest = split_link(link)
    return segno.make([prefix, rest], error="l", boost_error=False, micro=False)


def matrix(qr: Any, border: int) -> list[list[bool]]:
    """Rows of modules (True = dark) with ``border`` light modules all round."""
    return [[bool(v) for v in row] for row in qr.matrix_iter(scale=1, border=border)]


def modules(qr: Any) -> int:
    """The number of modules on a side, without a quiet zone (37 for version 5)."""
    return int(qr.symbol_size(scale=1, border=0)[0])


def text_rows(size: int) -> int:
    """Terminal rows the code takes: two modules per row."""
    return int(math.ceil(size / 2))


def render(rows: list[list[bool]], mode: str = "truecolor") -> list[str]:
    """One string per terminal row: upper half blocks, explicit colours, a reset at the end."""
    if mode not in COLOR_MODES:
        raise ValueError(f"unknown colour mode {mode!r}")
    fg, bg = _FG[mode], _BG[mode]
    out: list[str] = []
    width = len(rows[0]) if rows else 0
    for r in range(0, len(rows), 2):
        top = rows[r]
        bottom = rows[r + 1] if r + 1 < len(rows) else [False] * width
        parts: list[str] = []
        last: tuple[bool, bool] | None = None
        for c in range(width):
            pair = (top[c], bottom[c])
            if pair != last:
                parts.append(f"\x1b[{fg[pair[0]]};{bg[pair[1]]}m")
                last = pair
            parts.append(UPPER_HALF)
        out.append("".join(parts) + RESET)
    return out


_SGR = re.compile(r"\x1b\[([0-9;]*)m")


def parse_render(lines: Iterable[str], mode: str = "truecolor") -> list[list[bool]]:
    """The modules back from :func:`render`'s output (used by tests to check the drawing module by
    module). Every character must be an upper half block under an explicit colour pair."""
    fg = {v: k for k, v in _FG[mode].items()}
    bg = {v: k for k, v in _BG[mode].items()}
    out: list[list[bool]] = []
    for line in lines:
        if not line.endswith(RESET):
            raise ValueError("a line does not end with a reset")
        body = line[: -len(RESET)]
        top: list[bool] = []
        bottom: list[bool] = []
        cur: tuple[bool, bool] | None = None
        i = 0
        while i < len(body):
            m = _SGR.match(body, i)
            if m:
                params = m.group(1)
                found = None
                for fk, fv in fg.items():
                    for bk, bv in bg.items():
                        if params == f"{fk};{bk}":
                            found = (fv, bv)
                if found is None:
                    raise ValueError(f"unexpected colour {params!r}")
                cur = found
                i = m.end()
                continue
            if body[i] != UPPER_HALF or cur is None:
                raise ValueError("unexpected character in the drawing")
            top.append(cur[0])
            bottom.append(cur[1])
            i += 1
        out += [top, bottom]
    return out


def fit_border(size: int, cols: int, rows: int, extra_rows: int) -> int | None:
    """The quiet zone that fits a window of ``cols`` x ``rows`` with ``extra_rows`` of text under
    the code: 4 when there is room, else 3, else 2; None when even 2 does not fit."""
    for q in range(QUIET_BEST, QUIET_MIN - 1, -1):
        side = size + 2 * q
        if side <= cols and text_rows(side) + extra_rows <= rows:
            return q
    return None


def needed(size: int, extra_rows: int) -> tuple[int, int]:
    """(columns, rows) the smallest drawing needs: quiet zone 2 (41 by 21 for version 5) plus the
    text rows under it."""
    side = size + 2 * QUIET_MIN
    return side, text_rows(side) + extra_rows


def wrapped_rows(text: str, cols: int) -> int:
    """How many terminal rows ``text`` takes in a window ``cols`` wide (it is wrapped at spaces)."""
    return len(wrap(text, cols))


def wrap(text: str, cols: int) -> list[str]:
    import textwrap

    return textwrap.wrap(text, width=max(10, cols), break_long_words=True, break_on_hyphens=False) or [""]
