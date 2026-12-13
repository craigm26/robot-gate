"""robot-gate 0.10.0: camera frame size from the JPEG itself; intrinsics never assume 640x480."""

from __future__ import annotations

import io

import pytest

from robot_gate.cameras import HttpFrameSource, intrinsics_for_frame, jpeg_size


def _jpeg(w: int, h: int) -> bytes:
    Image = pytest.importorskip("PIL.Image")
    buf = io.BytesIO()
    Image.new("RGB", (w, h), (40, 80, 120)).save(buf, format="JPEG")
    return buf.getvalue()


def test_jpeg_size_reads_the_header() -> None:
    assert jpeg_size(_jpeg(640, 360)) == (640, 360)
    assert jpeg_size(_jpeg(640, 480)) == (640, 480)
    assert jpeg_size(b"not a jpeg") is None and jpeg_size(None) is None


def test_intrinsics_follow_the_frame_not_a_640x480_guess() -> None:
    oakd = {"fx": 452.0, "fy": 452.0, "cx": 318.5, "cy": 178.2, "width": 640, "height": 360}
    k = intrinsics_for_frame((640, 360), oakd)
    assert k["cy"] == pytest.approx(178.2) and k["provenance"] == "camera"
    half = intrinsics_for_frame((320, 180), oakd)
    assert half["cy"] == pytest.approx(89.1) and half["fx"] == pytest.approx(226.0)
    # Numbers for a 640x480 stream do not describe a 640x360 frame (another shape): none.
    assert intrinsics_for_frame((640, 360), {**oakd, "height": 480, "cy": 240.0}) is None
    assert intrinsics_for_frame(None, oakd) is None


def test_cached_frame_size_never_fetches() -> None:
    src = HttpFrameSource("oakd", None)
    assert src.frame_size() is None
    src._jpeg = _jpeg(640, 360)
    assert src.frame_size() == (640, 360)
