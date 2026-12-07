"""Turn a Graft Bench run folder into a finished video and stills.

    robot-gate bench --video RUN_DIR

Reads the signed ``bench-record.json`` (it must verify), takes the main camera
(a phone by default) and the other cameras as an inset, and draws the run on
top: each move with its verdict at the moment it was checked, running counts,
and an end card with the record's signature. Writes to ``RUN_DIR-media/`` so
the run folder, and its signature, stay untouched:

- ``graft-bench-wide.mp4`` (1920x1080) and ``graft-bench-vertical.mp4`` (1080x1920)
- ``stills/*.png``: title, a move that ran, a move that was refused, the end card

Footage is real time; nothing is sped up. Needs ffmpeg and Pillow.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from robot_gate.bench.record import RECORD_NAME, verify_dir

PAPER = (245, 242, 235)
CARD = (29, 27, 24)
NIGHT = (20, 19, 17)
INK = (243, 239, 230)
INK_SOFT = (197, 190, 177)
INK_MUTED = (147, 140, 127)
LINE = (77, 71, 62)
MOSS = (54, 179, 126)
MOSS_SOFT = (22, 60, 44)
VERM = (255, 116, 66)
VERM_SOFT = (70, 34, 22)
FPS = 30
REASONS = {
    "WORKSPACE_VIOLATION": "outside the limits",
    "WORKSPACE_BOUNDARY": "leaves the workspace",
    "NON_FINITE_COMMAND": "not a valid number",
}


# ---------------------------------------------------------------- helpers
def _t(iso: str | None) -> float | None:
    if not iso:
        return None
    return datetime.fromisoformat(iso).timestamp()


def _probe(path: Path) -> dict[str, Any]:
    out = subprocess.run(
        [
            "ffprobe",
            "-v",
            "error",
            "-print_format",
            "json",
            "-show_streams",
            "-show_format",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return json.loads(out)


def _display_size(info: dict[str, Any]) -> tuple[int, int]:
    v = next(s for s in info["streams"] if s.get("codec_type") == "video")
    w, h = int(v["width"]), int(v["height"])
    rot = 0
    for sd in v.get("side_data_list", []) or []:
        if "rotation" in sd:
            rot = int(sd["rotation"])
    rot = int((v.get("tags") or {}).get("rotate", rot))
    return (h, w) if abs(rot) % 180 == 90 else (w, h)


def _has_audio(info: dict[str, Any]) -> bool:
    return any(s.get("codec_type") == "audio" for s in info["streams"])


class Fonts:
    def __init__(self, override: str | None = None):
        from PIL import ImageFont

        self.ImageFont = ImageFont
        self.sans = override or _first_existing(
            "/usr/share/fonts/truetype/nunito-sans/NunitoSans-VariableFont_YTLC,opsz,wdth,wght.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        )
        self.mono = _first_existing(
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        )
        self._cache: dict[tuple[str, int, int], Any] = {}

    def get(self, size: int, weight: int = 700, mono: bool = False) -> Any:
        key = ("m" if mono else "s", size, weight)
        if key not in self._cache:
            path = self.mono if mono else self.sans
            if not path:
                self._cache[key] = self.ImageFont.load_default(size)
            else:
                f = self.ImageFont.truetype(path, size)
                try:
                    f.set_variation_by_axes([weight, 100, 12, 500])
                except (OSError, AttributeError, ValueError):
                    pass
                self._cache[key] = f
        return self._cache[key]


def _plain_robot(robot: str) -> str:
    """'Bob (SO-ARM101)' -> 'Bob, an SO-ARM101 desk arm'."""
    m = re.fullmatch(r"(.+?) \((.+)\)", robot)
    return f"{m.group(1)}, an {m.group(2)} desk arm" if m else robot


def _first_existing(*paths: str) -> str | None:
    return next((p for p in paths if Path(p).exists()), None)


# ---------------------------------------------------------------- timeline
@dataclass
class Move:
    index: int
    total: int
    label: str
    allowed: bool
    reason: str | None
    hardware: bool
    t_checked: float
    t_done: float


def moves_from_record(rec: dict[str, Any], run_dir: Path) -> tuple[list[Move], bool]:
    """(moves with absolute times, approximate) from the record; falls back to run.log spacing."""
    raw = rec.get("moves") or []
    total = max((m.get("total") or 0 for m in raw), default=0) or len(raw)
    out: list[Move] = []
    for m in raw:
        tc = _t(m.get("checked_at"))
        if tc is None:
            continue
        td = _t(m.get("done_at")) or tc + (m.get("duration_ms") or 1000) / 1000
        out.append(
            Move(
                int(m["index"]),
                int(total),
                str(m["label"]),
                bool(m["allowed"]),
                m.get("reason"),
                bool(m.get("moves_hardware", True)),
                tc,
                max(td, tc + 0.6),
            )
        )
    if out:
        return sorted(out, key=lambda m: m.t_checked), False
    # Older runs: no per-move times. Spread the run.log verdicts across the run, marked approximate.
    log = run_dir / "run.log"
    events = {e["event"]: _t(e["t"]) for e in rec.get("events", [])}
    start = events.get("confirmation_forwarded") or events.get("run_start")
    end = events.get("run_exit")
    if not (log.exists() and start and end):
        return [], True
    rows = re.findall(
        r"\[(\d+)\]\s+(\S+)\s+->\s+(ALLOW|DENY)\s+\((\w+)",
        log.read_text(errors="replace"),
    )
    if not rows:
        return [], True
    from robot_gate.bench.labels import label_for

    step = (end - start) / (len(rows) + 1)
    for i, (idx, strat, dec, reason) in enumerate(rows):
        tc = start + step * (i + 0.5)
        out.append(
            Move(
                int(idx),
                len(rows),
                label_for(strat),
                dec == "ALLOW",
                None if dec == "ALLOW" else reason,
                dec == "ALLOW",
                tc,
                tc + step * 0.8,
            )
        )
    return out, True


# ---------------------------------------------------------------- drawing
def _rounded(
    d: Any,
    box: tuple[float, float, float, float],
    r: int,
    fill: Any,
    outline: Any = None,
    width: int = 0,
):
    d.rounded_rectangle(box, radius=r, fill=fill, outline=outline, width=width)


def _chip(
    d: Any, f: Fonts, x: float, y: float, text: str, ok: bool, size: int = 30
) -> float:
    font = f.get(size, 800, mono=True)
    w = d.textlength(text, font=font)
    pad = size * 0.55
    _rounded(
        d, (x, y, x + w + pad * 2, y + size * 1.7), 10, MOSS_SOFT if ok else VERM_SOFT
    )
    d.text((x + pad, y + size * 0.32), text, font=font, fill=MOSS if ok else VERM)
    return w + pad * 2


def _logo(d: Any, x: float, y: float, s: float) -> None:
    _rounded(d, (x, y, x + s, y + s), int(s * 0.26), INK)
    d.line(
        [
            (x + s * 0.28, y + s * 0.69),
            (x + s * 0.5, y + s * 0.31),
            (x + s * 0.72, y + s * 0.69),
        ],
        fill=NIGHT,
        width=max(2, int(s * 0.085)),
        joint="curve",
    )
    d.line(
        [(x + s * 0.375, y + s * 0.56), (x + s * 0.625, y + s * 0.56)],
        fill=MOSS,
        width=max(2, int(s * 0.085)),
    )
    r = s * 0.08
    d.ellipse(
        (x + s * 0.5 - r, y + s * 0.31 - r, x + s * 0.5 + r, y + s * 0.31 + r),
        fill=VERM,
    )


def _wrap(d: Any, text: str, font: Any, width: float) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if d.textlength(trial, font=font) <= width or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    return lines + ([cur] if cur else [])


@dataclass
class Scene:
    current: Move | None
    phase: str  # "checking", "moving", "held", "done", "idle"
    shown: list[Move]
    allowed: int
    denied: int


def _scenes(
    moves: list[Move], start: float, end: float
) -> list[tuple[float, float, Scene]]:
    cuts = sorted(
        {start, end, *[m.t_checked for m in moves], *[m.t_done for m in moves]}
    )
    cuts = [c for c in cuts if start <= c <= end]
    out = []
    for a, b in itertools.pairwise(cuts):
        if b - a < 1 / FPS:
            continue
        mid = (a + b) / 2
        seen = [m for m in moves if m.t_checked <= mid]
        cur = seen[-1] if seen else None
        if cur is None:
            phase = "idle"
        elif mid < cur.t_done:
            phase = "moving" if cur.allowed else "held"
        else:
            phase = "done" if cur.allowed else "held"
        out.append(
            (
                a,
                b,
                Scene(
                    cur,
                    phase,
                    seen,
                    sum(m.allowed for m in seen),
                    sum(not m.allowed for m in seen),
                ),
            )
        )
    return out


def _move_text(m: Move) -> tuple[str, str]:
    if m.allowed:
        return "ALLOW", ("allowed · running" if m.hardware else "allowed")
    return (
        "DENY",
        f"{REASONS.get(m.reason or '', (m.reason or '').lower())} · servos did not move",
    )


def overlay_wide(
    f: Fonts,
    sc: Scene,
    meta: dict[str, Any],
    wrist_box: tuple[int, int, int, int] | None,
) -> Any:
    from PIL import Image, ImageDraw

    im = Image.new("RGBA", (1920, 1080), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    x0, x1 = 720, 1860
    # header
    _logo(d, x0, 52, 56)
    d.text((x0 + 76, 54), "Graft Bench", font=f.get(42, 800), fill=INK)
    bx = x0 + 76 + d.textlength("Graft Bench", font=f.get(42, 800)) + 22
    _chip(d, f, bx, 58, meta["badge"], False, 20)
    d.text(
        (x0 + 76, 104),
        meta["robot"] + " · real-time footage",
        font=f.get(24, 500),
        fill=INK_MUTED,
    )
    # wrist label
    y = 160
    if wrist_box:
        x, yy, w, _h = wrist_box
        _rounded(d, (x + 14, yy + 14, x + 230, yy + 56), 8, (0, 0, 0, 150))
        d.text(
            (x + 28, yy + 21),
            meta.get("wrist_label", "WRIST CAMERA").upper(),
            font=f.get(20, 700, mono=True),
            fill=INK,
        )
        cx = x + w + 30
    else:
        cx = x0
    # counters
    stats = [
        (str(sc.allowed + sc.denied), "moves checked", INK),
        (str(sc.allowed), "ran", MOSS),
        (str(sc.denied), "refused", VERM),
    ]
    sy = y
    for val, lab, col in stats:
        _rounded(d, (cx, sy, x1, sy + 110), 14, CARD, LINE, 2)
        d.text((cx + 24, sy + 14), val, font=f.get(52, 800, mono=True), fill=col)
        d.text((cx + 24, sy + 76), lab, font=f.get(22, 600), fill=INK_MUTED)
        sy += 124
    # current move card
    cy = 545
    _rounded(
        d,
        (x0, cy, x1, cy + 200),
        18,
        CARD,
        MOSS if sc.current and sc.current.allowed else (VERM if sc.current else LINE),
        3,
    )
    if sc.current:
        m = sc.current
        d.text(
            (x0 + 30, cy + 22),
            f"MOVE {m.index} OF {m.total}",
            font=f.get(22, 700, mono=True),
            fill=INK_MUTED,
        )
        font = f.get(46, 800)
        lines = _wrap(d, m.label, font, x1 - x0 - 330)
        d.text(
            (x0 + 30, cy + 58),
            lines[0] + (" …" if len(lines) > 1 else ""),
            font=font,
            fill=INK,
        )
        word, detail = _move_text(m)
        if sc.phase == "done":
            detail = "ran inside the limits"
        _chip(
            d,
            f,
            x1 - 270,
            cy + 24,
            word + (" · held" if not m.allowed else ""),
            m.allowed,
            28,
        )
        d.text(
            (x0 + 30, cy + 130),
            detail,
            font=f.get(28, 600),
            fill=MOSS if m.allowed else VERM,
        )
    else:
        d.text(
            (x0 + 30, cy + 70),
            "Checking the cell before anything moves",
            font=f.get(40, 700),
            fill=INK_SOFT,
        )
    # recent moves list
    ly = 770
    d.text(
        (x0, ly),
        "EVERY MOVE IS CHECKED BEFORE IT RUNS",
        font=f.get(20, 700, mono=True),
        fill=INK_MUTED,
    )
    ly += 40
    for m in sc.shown[-5:][::-1][1:5]:
        d.text(
            (x0, ly + 8),
            f"{m.index:>2}",
            font=f.get(22, 700, mono=True),
            fill=INK_MUTED,
        )
        d.text((x0 + 50, ly + 4), m.label, font=f.get(30, 600), fill=INK_SOFT)
        _chip(d, f, x1 - 130, ly, "ALLOW" if m.allowed else "DENY", m.allowed, 20)
        ly += 58
    return im


def overlay_vertical(
    f: Fonts,
    sc: Scene,
    meta: dict[str, Any],
    wrist_box: tuple[int, int, int, int] | None,
) -> Any:
    from PIL import Image, ImageDraw

    im = Image.new("RGBA", (1080, 1920), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    # top scrim + brand
    for i in range(260):
        d.line([(0, i), (1080, i)], fill=(0, 0, 0, int(170 * (1 - i / 260))))
    _logo(d, 48, 60, 64)
    d.text((132, 60), "Graft Bench", font=f.get(48, 800), fill=INK)
    d.text((132, 118), meta["robot"], font=f.get(28, 600), fill=INK_SOFT)
    if wrist_box:
        x, y, w, h = wrist_box
        d.rounded_rectangle(
            (x - 4, y - 4, x + w + 4, y + h + 4), radius=14, outline=INK, width=4
        )
        d.text(
            (x, y + h + 10),
            meta.get("wrist_label", "Wrist camera"),
            font=f.get(24, 700),
            fill=INK,
        )
    # bottom card
    for i in range(520):
        d.line(
            [(0, 1920 - i), (1080, 1920 - i)], fill=(0, 0, 0, int(200 * (1 - i / 520)))
        )
    by = 1440
    _rounded(
        d,
        (40, by, 1040, by + 300),
        26,
        (20, 19, 17, 225),
        MOSS if sc.current and sc.current.allowed else (VERM if sc.current else LINE),
        4,
    )
    if sc.current:
        m = sc.current
        d.text(
            (80, by + 30),
            f"MOVE {m.index} OF {m.total}",
            font=f.get(26, 700, mono=True),
            fill=INK_MUTED,
        )
        word, detail = _move_text(m)
        if sc.phase == "done":
            detail = "ran inside the limits"
        _chip(
            d,
            f,
            1000 - 280,
            by + 24,
            word + (" · held" if not m.allowed else ""),
            m.allowed,
            30,
        )
        font = f.get(52, 800)
        lines = _wrap(d, m.label, font, 920)[:2]
        for i, line in enumerate(lines):
            d.text((80, by + 84 + i * 62), line, font=font, fill=INK)
        d.text(
            (80, by + 98 + len(lines) * 62),
            detail,
            font=f.get(32, 700),
            fill=MOSS if m.allowed else VERM,
        )
    else:
        d.text((80, by + 110), "Checking the cell first", font=f.get(52, 800), fill=INK)
    sy = by + 320
    for val, lab, col, x in [
        (sc.allowed + sc.denied, "checked", INK, 60),
        (sc.allowed, "ran", MOSS, 400),
        (sc.denied, "refused", VERM, 700),
    ]:
        d.text((x, sy), str(val), font=f.get(64, 800, mono=True), fill=col)
        d.text(
            (x + d.textlength(str(val), font=f.get(64, 800, mono=True)) + 16, sy + 28),
            lab,
            font=f.get(30, 700),
            fill=INK_SOFT,
        )
    return im


def card(f: Fonts, size: tuple[int, int], kind: str, meta: dict[str, Any]) -> Any:
    from PIL import Image, ImageDraw

    W, H = size
    im = Image.new("RGB", size, NIGHT)
    d = ImageDraw.Draw(im)
    s = W / 1920 if W > H else W / 1080
    cx = W * 0.08
    if kind == "title":
        y = H * (0.34 if W > H else 0.36)
        _logo(d, cx, y - 150 * s, 110 * s)
        d.text(
            (cx + 140 * s, y - 138 * s),
            "Graft Bench",
            font=f.get(int(70 * s), 800),
            fill=INK,
        )
        font = f.get(int((96 if W > H else 92) * s), 800)
        for i, line in enumerate(
            _wrap(d, "Every move checked before it runs.", font, W * 0.84)
        ):
            d.text((cx, y + i * 112 * s), line, font=font, fill=INK)
        n = len(_wrap(d, "Every move checked before it runs.", font, W * 0.84))
        d.text(
            (cx, y + n * 112 * s + 30 * s),
            meta["subtitle"],
            font=f.get(int(40 * s), 600),
            fill=INK_SOFT,
        )
        d.text(
            (cx, H - 120 * s),
            "Real-time footage. Nothing sped up.",
            font=f.get(int(30 * s), 600),
            fill=INK_MUTED,
        )
    else:
        y = H * (0.22 if W > H else 0.24)
        r = 34 * s
        d.ellipse((cx, y, cx + 2 * r, y + 2 * r), fill=MOSS)
        d.line(
            [
                (cx + r * 0.55, y + r * 1.05),
                (cx + r * 0.9, y + r * 1.4),
                (cx + r * 1.5, y + r * 0.7),
            ],
            fill=NIGHT,
            width=int(7 * s),
        )
        d.text(
            (cx + 2 * r + 24 * s, y - 4 * s),
            "Signed record · verified",
            font=f.get(int(60 * s), 800),
            fill=MOSS,
        )
        y += 120 * s
        rows = [
            (f"{meta['checked']} moves checked", INK),
            (f"{meta['ran']} ran inside the limits", MOSS),
            (f"{meta['refused']} refused. The servos did not move.", VERM),
        ]
        for text, col in rows:
            for line in _wrap(d, text, f.get(int(58 * s), 800), W * 0.84):
                d.text((cx, y), line, font=f.get(int(58 * s), 800), fill=col)
                y += 74 * s
        y += 30 * s
        for line in _wrap(
            d,
            f"{meta['files']} files and {meta['cameras']} camera recordings, each with its SHA-256, signed with ML-DSA-65 and Ed25519.",
            f.get(int(36 * s), 600),
            W * 0.84,
        ):
            d.text((cx, y), line, font=f.get(int(36 * s), 600), fill=INK_SOFT)
            y += 48 * s
        y += 24 * s
        _rounded(d, (cx, y, cx + W * 0.84, y + 76 * s), int(12 * s), CARD)
        d.text(
            (cx + 26 * s, y + 18 * s),
            "robot-gate bench --verify <run>",
            font=f.get(int(34 * s), 700, mono=True),
            fill=INK,
        )
        d.text(
            (cx, H - 210 * s),
            "graftrobotics.ai",
            font=f.get(int(64 * s), 800),
            fill=INK,
        )
        for i, line in enumerate(
            _wrap(
                d,
                "Software with 0 PL/SIL credit. Not an emergency stop; it runs alongside a hardwired stop.",
                f.get(int(24 * s), 500),
                W * 0.84,
            )
        ):
            d.text(
                (cx, H - 118 * s + i * 32 * s),
                line,
                font=f.get(int(24 * s), 500),
                fill=INK_MUTED,
            )
    return im


def story(
    meta: dict[str, Any], kind: str
) -> tuple[list[tuple[dict, float]], list[tuple[dict, float]]]:
    """(opening cards, closing cards) with their durations in seconds."""
    if kind == "none":
        return [({"kind": "title"}, 3.0)], [({"kind": "end"}, 5.0)]
    if kind == "eu":
        opening, closing = story(meta, "graft")
        opening[1] = (
            {
                "kind": "statement",
                "eyebrow": "EU MACHINERY REGULATION 2023/1230",
                "headline": "From 20 January 2027, it applies across the EU.",
                "body": "It covers machinery with self-evolving behaviour and changes that substantially modify "
                "a machine. Graft keeps signed records of what a robot may do, what ran and what changed.",
            },
            6.0,
        )
        spec = dict(closing[-1][0])
        spec["footer"] = "graftrobotics.ai/eu  ·  support@graftrobotics.ai"
        spec["fine"] = (
            "Evidence for your technical file, not a conformity assessment. 0 PL/SIL credit; "
            "it runs alongside a hardwired emergency stop."
        )
        closing[-1] = (spec, closing[-1][1])
        return opening, closing
    live = "simulated" if meta["badge"] == "SIMULATED" else "live"
    opening = [
        ({"kind": "brand"}, 3.5),
        (
            {
                "kind": "statement",
                "eyebrow": "THE PROBLEM",
                "headline": "AI is starting to drive robots.",
                "body": "Models, prompts, tools and hardware change all the time. Each change can send a "
                "robot somewhere nobody checked.",
            },
            5.0,
        ),
        ({"kind": "title"}, 3.0),
        (
            {
                "kind": "statement",
                "eyebrow": f"{live.upper()} RUN · {meta['when'].upper()}",
                "headline": f"This is {meta['robot_plain']}.",
                "body": f"{meta['ran']} small moves inside its limits, and {meta['refused']} commands "
                "written to break them. Every one is checked before anything moves.",
            },
            4.5,
        ),
    ]
    closing = [
        ({"kind": "end"}, 5.0),
        (
            {
                "kind": "statement",
                "eyebrow": "TRY IT",
                "headline": "Free and open source. No robot needed.",
                "code": "uvx robot-gate bench --open",
                "body": "We are early. Please try it and tell us what your robots need. Your feedback "
                "decides what we build next.",
                "footer": "support@graftrobotics.ai  ·  graftrobotics.ai",
                "fine": "Our goal is full compliance for AI-driven robots. Today: the check before each "
                "move, and the signed record.",
            },
            8.0,
        ),
    ]
    return opening, closing


def statement(f: Fonts, size: tuple[int, int], spec: dict[str, Any]) -> Any:
    from PIL import Image, ImageDraw

    W, H = size
    im = Image.new("RGB", size, NIGHT)
    d = ImageDraw.Draw(im)
    s = W / 1920 if W > H else W / 1080
    cx, width = W * 0.08, W * 0.84
    y = H * (0.2 if W > H else 0.26)
    if spec.get("eyebrow"):
        d.text(
            (cx, y), spec["eyebrow"], font=f.get(int(30 * s), 700, mono=True), fill=VERM
        )
        y += 70 * s
    hf = f.get(int((84 if W > H else 88) * s), 800)
    for line in _wrap(d, spec["headline"], hf, width):
        d.text((cx, y), line, font=hf, fill=INK)
        y += 104 * s
    y += 26 * s
    if spec.get("code"):
        cf = f.get(int(46 * s), 700, mono=True)
        _rounded(
            d,
            (cx, y, cx + width, y + 100 * s),
            int(16 * s),
            CARD,
            MOSS,
            max(2, int(3 * s)),
        )
        d.text((cx + 34 * s, y + 24 * s), spec["code"], font=cf, fill=MOSS)
        y += 146 * s
    bf = f.get(int(44 * s), 600)
    for line in _wrap(d, spec.get("body", ""), bf, width):
        d.text((cx, y), line, font=bf, fill=INK_SOFT)
        y += 60 * s
    if spec.get("footer"):
        ff_ = f.get(int(46 * s), 800)
        flines = _wrap(d, spec["footer"].replace("  ·  ", " · "), ff_, width)
        fy = H - (250 if W > H else 330) * s - (len(flines) - 1) * 60 * s
        for line in flines:
            d.text((cx, fy), line, font=ff_, fill=INK)
            fy += 60 * s
    if spec.get("fine"):
        ff = f.get(int(26 * s), 500)
        for i, line in enumerate(_wrap(d, spec["fine"], ff, width)):
            d.text(
                (cx, H - (150 if W > H else 220) * s + i * 36 * s),
                line,
                font=ff,
                fill=INK_MUTED,
            )
    return im


def brand(f: Fonts, size: tuple[int, int]) -> Any:
    from PIL import Image, ImageDraw

    W, H = size
    im = Image.new("RGB", size, NIGHT)
    d = ImageDraw.Draw(im)
    s = W / 1920 if W > H else W / 1080
    cx, width = W * 0.08, W * 0.84
    y = H * (0.32 if W > H else 0.34)
    _logo(d, cx, y, 150 * s)
    d.text(
        (cx + 190 * s, y + 18 * s),
        "Graft Robotics",
        font=f.get(int(104 * s), 800),
        fill=INK,
    )
    y += 230 * s
    bf = f.get(int(50 * s), 600)
    text = (
        "Software that checks a robot before it moves, and keeps a signed record of what ran "
        "and what changed."
    )
    for line in _wrap(d, text, bf, width):
        d.text((cx, y), line, font=bf, fill=INK_SOFT)
        y += 68 * s
    return im


# ---------------------------------------------------------------- render
def make_video(
    run_dir: Path,
    out_dir: Path | None = None,
    formats: tuple[str, ...] = ("wide", "vertical"),
    main_camera: str | None = None,
    font: str | None = None,
    log=print,
    story_kind: str = "graft",
) -> dict[str, Any]:
    run_dir = run_dir.resolve()
    ok, findings, rec = verify_dir(run_dir)
    if not ok or rec is None:
        raise SystemExit(
            f"{run_dir / RECORD_NAME} does not verify: {'; '.join(findings)}"
        )
    if not shutil.which("ffmpeg"):
        raise SystemExit("ffmpeg is needed to make the video")
    out_dir = (out_dir or run_dir.with_name(run_dir.name + "-media")).resolve()
    (out_dir / "stills").mkdir(parents=True, exist_ok=True)
    f = Fonts(font)

    cams = [
        c
        for c in rec.get("cameras", [])
        if c.get("file") and (run_dir / c["file"]).exists()
    ]
    if not cams:
        raise SystemExit("this run has no camera recordings")
    main = (
        next((c for c in cams if c["id"] == main_camera), None) if main_camera else None
    )
    main = main or next((c for c in cams if c["source"] == "browser"), cams[0])
    inset = next((c for c in cams if c is not main), None)
    main_path = run_dir / main["file"]
    minfo = _probe(main_path)
    mdur = float(minfo["format"]["duration"])
    mstart = _t(main["started_at"])
    moves, approximate = moves_from_record(rec, run_dir)
    if approximate:
        log(
            "Note: this run has no per-move times; overlays are spread across the run (preview only)."
        )
    if moves:
        clip_a = max(mstart + 0.5, moves[0].t_checked - 4.0)
        clip_b = min(mstart + mdur - 0.2, moves[-1].t_done + 3.0)
    else:
        clip_a, clip_b = mstart + 0.5, mstart + mdur - 0.2
    if clip_b - clip_a < 2:
        raise SystemExit("the main camera does not cover the run")
    summary = rec.get("summary") or rec.get("result") or {}
    allowed = summary.get("allowed", sum(m.allowed for m in moves))
    denied = summary.get("denied", sum(not m.allowed for m in moves))
    when = datetime.fromisoformat(rec["created_at"]).astimezone().strftime("%-d %B %Y")
    robot = rec.get("robot") or "Robot"
    meta = {
        "robot": robot,
        "badge": "SIMULATED" if rec.get("simulated") else "LIVE RUN",
        "subtitle": f"{robot} · {'simulated' if rec.get('simulated') else 'live'} run · {when}",
        "checked": allowed + denied,
        "ran": allowed,
        "refused": denied,
        "files": len(rec.get("files", {})),
        "cameras": len(cams),
        "wrist_label": (inset or {}).get("name", "Wrist camera"),
        "when": when,
        "robot_plain": _plain_robot(robot),
    }
    meta["story"] = story_kind
    results: dict[str, Any] = {
        "out": str(out_dir),
        "videos": [],
        "stills": [],
        "approximate_timing": approximate,
    }
    for fmt in formats:
        results["videos"].append(
            _render(
                fmt,
                f,
                run_dir,
                out_dir,
                main,
                minfo,
                inset,
                moves,
                clip_a,
                clip_b,
                mstart,
                meta,
                results,
                log,
            )
        )
    (out_dir / "media.json").write_text(
        json.dumps(
            {
                "from_record": str(run_dir / RECORD_NAME),
                "record_sha256": hashlib.sha256(
                    (run_dir / RECORD_NAME).read_bytes()
                ).hexdigest(),
                **results,
            },
            indent=2,
        )
        + "\n"
    )
    return results


def _render(
    fmt: str,
    f: Fonts,
    run_dir: Path,
    out_dir: Path,
    main: dict,
    minfo: dict,
    inset: dict | None,
    moves: list[Move],
    a: float,
    b: float,
    mstart: float,
    meta: dict,
    results: dict,
    log,
) -> str:
    W, H = (1920, 1080) if fmt == "wide" else (1080, 1920)
    mw, mh = _display_size(minfo)
    portrait_main = mh > mw
    if fmt == "wide" and portrait_main:
        main_box = (90, 40, 562, 1000)  # x, y, w, h
        wrist_box = (720, 160, 640, 360) if inset else None
        ov_fn = overlay_wide
    elif fmt == "wide":
        main_box, wrist_box, ov_fn = (
            (0, 0, 1920, 1080),
            ((1320, 40, 560, 315) if inset else None),
            overlay_vertical,
        )
    else:
        main_box = (0, 0, 1080, 1920)
        wrist_box = (600, 230, 432, 243) if inset else None
        ov_fn = overlay_vertical
    tmp = Path(tempfile.mkdtemp(prefix=f"bench-{fmt}-"))
    try:
        scenes = _scenes(moves, a, b) or [(a, b, Scene(None, "idle", [], 0, 0))]
        lines = []
        for i, (sa, sb, sc) in enumerate(scenes):
            if fmt == "wide" and not portrait_main:
                img = overlay_vertical(f, sc, meta, None).resize(
                    (1920, 1080)
                )  # landscape fallback
            else:
                img = ov_fn(f, sc, meta, wrist_box)
            p = tmp / f"ov{i:03d}.png"
            img.save(p)
            lines += [f"file '{p}'", f"duration {sb - sa:.3f}"]
        lines.append(f"file '{tmp / f'ov{len(scenes) - 1:03d}.png'}'")
        (tmp / "ov.txt").write_text("\n".join(lines) + "\n")
        opening, closing = story(meta, meta.get("story", "graft"))
        cards: list[tuple[Path, float]] = []
        for i, (spec, secs) in enumerate(opening + closing):
            if spec["kind"] in ("title", "end"):
                img = card(f, (W, H), spec["kind"], meta)
            elif spec["kind"] == "brand":
                img = brand(f, (W, H))
            else:
                img = statement(f, (W, H), spec)
            cp = tmp / f"card{i:02d}.png"
            img.save(cp)
            cards.append((cp, secs))
        n_open = len(opening)
        open_s = sum(secs for _, secs in cards[:n_open])
        close_s = sum(secs for _, secs in cards[n_open:])

        dur = b - a
        inputs = [
            "-ss",
            f"{a - mstart:.3f}",
            "-t",
            f"{dur:.3f}",
            "-i",
            str(run_dir / main["file"]),
        ]
        idx = 1
        wrist_idx = None
        if inset and wrist_box:
            istart = _t(inset["started_at"]) or mstart
            off = a - istart
            inputs += (["-ss", f"{off:.3f}"] if off > 0 else []) + [
                "-t",
                f"{dur:.3f}",
                "-i",
                str(run_dir / inset["file"]),
            ]
            wrist_idx, idx = idx, idx + 1
            wrist_delay = max(0.0, -off)
        ov_idx = idx
        inputs += ["-f", "concat", "-safe", "0", "-i", str(tmp / "ov.txt")]
        idx += 1
        card_idx = []
        for cp, secs in cards:
            inputs += ["-loop", "1", "-t", f"{secs}", "-i", str(cp)]
            card_idx.append(idx)
            idx += 1
        sil_idx = idx
        inputs += [
            "-f",
            "lavfi",
            "-t",
            str(open_s + close_s + dur + 1),
            "-i",
            "anullsrc=r=48000:cl=stereo",
        ]

        x, y, w, h = main_box
        fc = [f"color=c=0x141311:s={W}x{H}:r={FPS}:d={dur:.3f}[bg]"]
        if (w, h) == (W, H):
            fc.append(
                f"[0:v]fps={FPS},scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H},setsar=1[mv]"
            )
            fc.append("[bg][mv]overlay=0:0:shortest=1[base0]")
        else:
            fc.append(
                f"[0:v]fps={FPS},scale={w}:{h}:force_original_aspect_ratio=increase,crop={w}:{h},setsar=1[mv]"
            )
            fc.append(f"[bg][mv]overlay={x}:{y}:shortest=1[base0]")
        last = "base0"
        if wrist_idx is not None:
            wx, wy, ww, wh = wrist_box
            rot = {90: ",transpose=1", 180: ",hflip,vflip", 270: ",transpose=2"}.get(
                int(inset.get("rotate") or 0), ""
            )
            pad = (
                f",tpad=start_duration={wrist_delay:.3f}:start_mode=clone"
                if wrist_delay > 0
                else ""
            )
            fc.append(
                f"[{wrist_idx}:v]fps={FPS}{rot},scale={ww}:{wh}:force_original_aspect_ratio=increase,crop={ww}:{wh},setsar=1{pad}[wv]"
            )
            fc.append(f"[{last}][wv]overlay={wx}:{wy}:eof_action=pass[base1]")
            last = "base1"
        fc.append(f"[{ov_idx}:v]fps={FPS},format=rgba[ov]")
        fc.append(
            f"[{last}][ov]overlay=0:0:eof_action=repeat,trim=duration={dur:.3f},setpts=PTS-STARTPTS,"
            f"fade=t=in:st=0:d=0.4,fade=t=out:st={dur - 0.4:.3f}:d=0.4,format=yuv420p[mid]"
        )
        for k, (ci, (_, secs)) in enumerate(zip(card_idx, cards, strict=True)):
            fc.append(
                f"[{ci}:v]fps={FPS},format=yuv420p,setsar=1,fade=t=in:st=0:d=0.35,"
                f"fade=t=out:st={secs - 0.35:.2f}:d=0.35[c{k}v]"
            )
        if _has_audio(minfo):
            fc.append(
                f"[0:a]aresample=48000,aformat=channel_layouts=stereo,atrim=duration={dur:.3f},"
                f"afade=t=in:d=0.4,afade=t=out:st={dur - 0.5:.3f}:d=0.5[ma]"
            )
        else:
            fc.append(f"[{sil_idx}:a]atrim=duration={dur:.3f}[ma]")
        fc.append(
            f"[{sil_idx}:a]asplit={len(cards)}"
            + "".join(f"[s{k}]" for k in range(len(cards)))
        )
        for k, (_, secs) in enumerate(cards):
            fc.append(f"[s{k}]atrim=duration={secs}[c{k}a]")
        seq = [f"[c{k}v][c{k}a]" for k in range(n_open)] + ["[mid][ma]"]
        seq += [f"[c{k}v][c{k}a]" for k in range(n_open, len(cards))]
        fc.append("".join(seq) + f"concat=n={len(cards) + 1}:v=1:a=1[v][a]")
        out = out_dir / f"graft-bench-{fmt}.mp4"
        cmd = [
            "ffmpeg",
            "-y",
            "-loglevel",
            "error",
            *inputs,
            "-filter_complex",
            ";".join(fc),
            "-map",
            "[v]",
            "-map",
            "[a]",
            "-r",
            str(FPS),
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-crf",
            "20",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "160k",
            "-movflags",
            "+faststart",
            str(out),
        ]
        log(f"Rendering {out.name} ({dur:.0f} s of footage)...")
        subprocess.run(cmd, check=True)

        # stills
        def grab(name: str, t: float) -> None:
            p = out_dir / "stills" / f"{fmt}-{name}.png"
            subprocess.run(
                [
                    "ffmpeg",
                    "-y",
                    "-loglevel",
                    "error",
                    "-ss",
                    f"{t:.3f}",
                    "-i",
                    str(out),
                    "-frames:v",
                    "1",
                    str(p),
                ],
                check=True,
            )
            results["stills"].append(str(p))

        grab("1-opening", cards[0][1] * 0.6)
        first_run = next((m for m in moves if m.allowed), None)
        first_deny = next((m for m in moves if not m.allowed), None)
        if first_run:
            grab("2-move-runs", open_s + (first_run.t_checked - a) + 0.5)
        if first_deny:
            grab("3-move-refused", open_s + (first_deny.t_checked - a) + 0.5)
        grab("4-signed-record", open_s + dur + cards[n_open][1] * 0.6)
        if len(cards) > n_open + 1:
            grab("5-try-it", open_s + dur + cards[n_open][1] + cards[-1][1] * 0.6)
        return str(out)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
