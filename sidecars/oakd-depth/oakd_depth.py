#!/usr/bin/env python3
"""OAK-D Lite depth sidecar for the Graft Robotics Workbench.

Keeps one DepthAI pipeline open (colour CAM_A preview + stereo depth aligned to
CAM_A) and serves the latest frames and region measurements over loopback HTTP.

Depth here is passive stereo: an estimate, information only. It never becomes
a gate bound and provides 0 PL/SIL credit.

Endpoints (default 127.0.0.1:8787):
  GET  /health          device state, mxid, usb speed, fps, chip temp, intrinsics, rotation, valid %
  GET  /frame.jpg       latest colour frame        (?snapshot=<id> for a held pair)
  GET  /depth.png       latest depth, 16-bit mm    (?snapshot=<id>)
  GET  /depth_vis.jpg   latest depth as a colormap (?snapshot=<id>&max_mm=3000)
  GET  /pair            colour + depth vis with one timestamp, as JSON with a snapshot id
                        (?vis=0 to skip the depth image, ?pin=1 to keep it for 2 h, ?detect=1 for objects)
  GET  /detect          3D depth + colour object detection + scene metrics (?snapshot=<id>)
  POST /pin             {"snapshot": id}  keep a pair for 2 h (frozen-frame marking)
  POST /measure         {"kind": "box"|"point", "x", "y", "w"?, "h"?, "snapshot"?}
  POST /detect          {"snapshot"?, "max_objects"?}  3D depth + colour object detection

Needs depthai 2.x, numpy and opencv (all in ~/venvs/be-rec on the robot Pi).
"""

from __future__ import annotations

import argparse
import base64
import collections
import json
import logging
import threading
import time
import warnings
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np

try:
    import depthai as dai
except ImportError:  # keep the HTTP side importable for tests
    dai = None

LOG = logging.getLogger("oakd-depth")

WIDTH, HEIGHT = 640, 360
MIN_VALID_PCT = 5.0
MAX_VALID_MM = 15000  # OAK-D Lite stereo is meaningless past this
POINT_HALF = 6  # point window is (2*6+1)^2 pixels
RECENT_MAX = 48
PINNED_MAX = 24
PIN_TTL_S = 2 * 3600
DEFAULT_VIS_MAX_MM = 3000


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def rotate_image(img: np.ndarray, rotation: int) -> np.ndarray:
    if rotation == 90:
        return cv2.rotate(img, cv2.ROTATE_90_CLOCKWISE)
    if rotation == 180:
        return cv2.rotate(img, cv2.ROTATE_180)
    if rotation == 270:
        return cv2.rotate(img, cv2.ROTATE_90_COUNTERCLOCKWISE)
    return img


def rotate_intrinsics(k: dict, rotation: int, w: int, h: int) -> dict:
    """Pinhole intrinsics of the image after a clockwise rotation.

    Unrotated pixel (u, v) maps to: 90 cw -> (h-1-v, u); 180 -> (w-1-u, h-1-v);
    270 cw -> (v, w-1-u).
    """
    fx, fy, cx, cy = k["fx"], k["fy"], k["cx"], k["cy"]
    if rotation == 90:
        return {"fx": fy, "fy": fx, "cx": (h - 1) - cy, "cy": cx, "width": h, "height": w}
    if rotation == 180:
        return {"fx": fx, "fy": fy, "cx": (w - 1) - cx, "cy": (h - 1) - cy, "width": w, "height": h}
    if rotation == 270:
        return {"fx": fy, "fy": fx, "cx": cy, "cy": (w - 1) - cx, "width": h, "height": w}
    return {"fx": fx, "fy": fy, "cx": cx, "cy": cy, "width": w, "height": h}


def depth_vis(depth: np.ndarray, max_mm: int = DEFAULT_VIS_MAX_MM) -> np.ndarray:
    max_mm = max(200, int(max_mm))
    vis = cv2.applyColorMap(
        cv2.convertScaleAbs(np.clip(depth, 0, max_mm), alpha=255.0 / max_mm), cv2.COLORMAP_TURBO
    )
    vis[depth == 0] = 0
    return vis


def measure_region(depth: np.ndarray, intr: dict, req: dict) -> dict:
    """Median depth over valid pixels in a normalized box or around a point."""
    h, w = depth.shape[:2]
    kind = str(req.get("kind") or "box").lower()
    if kind not in ("box", "point"):
        raise ValueError("kind must be 'box' or 'point'")

    def unit(name):
        v = req.get(name)
        if not isinstance(v, (int, float)) or not (0.0 <= float(v) <= 1.0):
            raise ValueError(f"{name} must be a number in 0..1")
        return float(v)

    x, y = unit("x"), unit("y")
    if kind == "box":
        bw, bh = unit("w"), unit("h")
        if bw <= 0 or bh <= 0:
            raise ValueError("a box needs w and h > 0")
        x0, y0 = int(round(x * w)), int(round(y * h))
        x1, y1 = int(round(min(1.0, x + bw) * w)), int(round(min(1.0, y + bh) * h))
        x1, y1 = max(x1, x0 + 1), max(y1, y0 + 1)
        cu, cv = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    else:
        pu, pv = int(round(x * (w - 1))), int(round(y * (h - 1)))
        x0, y0 = max(0, pu - POINT_HALF), max(0, pv - POINT_HALF)
        x1, y1 = min(w, pu + POINT_HALF + 1), min(h, pv + POINT_HALF + 1)
        cu, cv = float(pu), float(pv)

    region = depth[y0:y1, x0:x1]
    valid = region[(region > 0) & (region < MAX_VALID_MM)]
    total = int(region.size)
    valid_pct = round(100.0 * valid.size / total, 1) if total else 0.0
    out = {
        "kind": kind,
        "region_px": [x0, y0, x1 - x0, y1 - y0],
        "pixels": total,
        "valid_pct": valid_pct,
        "median_mm": None,
        "median_m": None,
        "center_cam_m": None,
        "size_m": None,
        "spread_mm": None,
        "reason": None,
    }
    if valid.size == 0 or valid_pct < MIN_VALID_PCT:
        out["reason"] = f"only {valid_pct}% of pixels have stereo depth (need {MIN_VALID_PCT:g}%)"
        out["hint"] = "plain or shiny surfaces, closer than about 0.35 m, or out of range; this camera has no IR projector"
        return out
    z_mm = float(np.median(valid))
    z = z_mm / 1000.0
    p10, p90 = np.percentile(valid, [10, 90])
    fx, fy, cx, cy = intr["fx"], intr["fy"], intr["cx"], intr["cy"]
    out["median_mm"] = int(round(z_mm))
    out["median_m"] = round(z, 3)
    out["spread_mm"] = [int(p10), int(p90)]
    out["center_cam_m"] = [round((cu - cx) * z / fx, 3), round((cv - cy) * z / fy, 3), round(z, 3)]
    if kind == "box":
        out["size_m"] = [round((x1 - x0) * z / fx, 3), round((y1 - y0) * z / fy, 3)]
    return out


def _hue_name(h_deg: float, s: float, v: float) -> str:
    if v < 65:
        return "dark"
    if s < 48:
        return "light" if v > 175 else "neutral"
    if h_deg < 12 or h_deg >= 165:
        return "red"
    if h_deg < 24:
        return "orange"
    if h_deg < 36:
        return "yellow"
    if h_deg < 82:
        return "green"
    if h_deg < 104:
        return "cyan"
    if h_deg < 134:
        return "blue"
    return "purple"


def _box_iou(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> float:
    ax0, ay0, aw, ah = a
    bx0, by0, bw, bh = b
    ix0 = max(ax0, bx0)
    iy0 = max(ay0, by0)
    ix1 = min(ax0 + aw, bx0 + bw)
    iy1 = min(ay0 + ah, by0 + bh)
    iw = max(0.0, ix1 - ix0)
    ih = max(0.0, iy1 - iy0)
    inter = iw * ih
    if inter <= 0.0:
        return 0.0
    union = aw * ah + bw * bh - inter
    return inter / union if union > 0.0 else 0.0


def _depth_zone(median_m: float | None) -> str:
    if median_m is None:
        return "unknown"
    if median_m < 0.38:
        return "near"
    if median_m <= 0.85:
        return "bench"
    return "far"


def detect_scene(
    color: np.ndarray,
    depth: np.ndarray,
    intr: dict,
    *,
    max_objects: int = 8,
) -> dict:
    """Fast multi-cue 3D bench object detector (information only; 0 PL/SIL).

    Combines HSV chromatic saliency, dark-on-bench contrast masses, and aligned
    stereo-depth foreground clusters (< 1.15 m), enriched with metric size and
    distance via camera intrinsics.
    """
    t0 = time.perf_counter()
    h, w = color.shape[:2]
    frame_area = float(h * w)
    max_objects = max(1, min(16, int(max_objects)))

    gray = cv2.cvtColor(color, cv2.COLOR_BGR2GRAY)
    blur = cv2.GaussianBlur(color, (5, 5), 0)
    hsv = cv2.cvtColor(blur, cv2.COLOR_BGR2HSV)
    edges = cv2.Canny(gray, 55, 145)

    # Scene quality & proximity diagnostics
    sharp_var = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    sharp_label = "sharp" if sharp_var >= 75.0 else ("soft" if sharp_var >= 22.0 else "blurry")
    top_luma = float(np.mean(gray[: max(1, int(h * 0.35)), :]))
    bot_luma = float(np.mean(gray[int(h * 0.35) :, :]))
    mean_luma = float(np.mean(gray))
    if top_luma - bot_luma > 42.0 and top_luma > 160.0:
        lighting = "backlit"
    elif mean_luma < 58.0:
        lighting = "dim"
    elif mean_luma > 205.0:
        lighting = "bright"
    else:
        lighting = "balanced"

    fg_valid = depth[(depth >= 180) & (depth <= 2500)]
    nearest_m = round(float(np.percentile(fg_valid, 5)) / 1000.0, 3) if fg_valid.size >= 80 else None
    bench_valid = depth[(depth >= 200) & (depth <= 950)]
    bench_coverage_pct = round(100.0 * bench_valid.size / frame_area, 1)
    center_meas = measure_region(depth, intr, {"kind": "point", "x": 0.5, "y": 0.5})

    candidates: list[dict] = []
    k3 = np.ones((3, 3), np.uint8)
    k5 = np.ones((5, 5), np.uint8)
    k7 = np.ones((7, 7), np.uint8)

    def add_candidate(x0: int, y0: int, bw: int, bh: int, cue: str, solidity: float) -> None:
        area = bw * bh
        if area < 200 or area > frame_area * 0.58:
            return
        if bw < 14 or bh < 14:
            return
        nx = round(x0 / w, 4)
        ny = round(y0 / h, 4)
        nw = round(min(1.0 - nx, bw / w), 4)
        nh = round(min(1.0 - ny, bh / h), 4)
        if nw <= 0.01 or nh <= 0.01:
            return

        meas = measure_region(depth, intr, {"kind": "box", "x": nx, "y": ny, "w": nw, "h": nh})
        median_m = meas["median_m"]
        valid_pct = float(meas["valid_pct"] or 0.0)
        size_m = meas["size_m"]

        # Skip distant background clutter (> 1.15 m) or bright blown-out window glare for non-color cues
        if cue == "depth" and median_m is not None and median_m > 1.15:
            return
        if cue == "depth" and bh < 26:
            return

        roi_hsv = hsv[y0 : y0 + bh, x0 : x0 + bw]
        roi_edges = edges[y0 : y0 + bh, x0 : x0 + bw]
        edge_density = float(np.count_nonzero(roi_edges)) / float(max(1, roi_edges.size))
        mean_v = float(np.mean(roi_hsv[:, :, 2]))
        bright_ratio = float(np.count_nonzero(roi_hsv[:, :, 2] >= 215)) / float(max(1, roi_hsv.shape[0] * roi_hsv.shape[1]))
        if cue != "color" and (mean_v > 195.0 or bright_ratio > 0.42):
            return
        # Skip flat textureless tabletop/wall patches on depth-only cues
        if cue == "depth" and edge_density < 0.018 and mean_v > 120.0:
            return

        # For low-validity matte contrast boxes where background window leaks into the upper tail,
        # use the foreground 25th percentile when spread is extreme (> 1500 mm)
        if cue == "contrast" and meas["spread_mm"] and (meas["spread_mm"][1] - meas["spread_mm"][0]) > 1500:
            sub = depth[y0 : y0 + bh, x0 : x0 + bw]
            fg_sub = sub[(sub >= 180) & (sub <= 1150)]
            if fg_sub.size >= 30:
                z_mm = float(np.median(fg_sub))
                median_m = round(z_mm / 1000.0, 3)
                fx, fy, cx, cy = intr["fx"], intr["fy"], intr["cx"], intr["cy"]
                cu, cv = x0 + bw / 2.0, y0 + bh / 2.0
                meas["center_cam_m"] = [round((cu - cx) * median_m / fx, 3), round((cv - cy) * median_m / fy, 3), median_m]
                meas["size_m"] = [round(bw * median_m / fx, 3), round(bh * median_m / fy, 3)]
            else:
                median_m = None
                meas["center_cam_m"] = None
                meas["size_m"] = None

        sat_mask = roi_hsv[:, :, 1] >= 80
        if np.count_nonzero(sat_mask) >= max(25, int(roi_hsv.shape[0] * roi_hsv.shape[1] * 0.18)):
            h_vals = roi_hsv[:, :, 0][sat_mask]
            s_val = float(np.median(roi_hsv[:, :, 1][sat_mask]))
            v_val = float(np.median(roi_hsv[:, :, 2][sat_mask]))
            # Circular median for hue (handles red wrapping around 0/180)
            angles = h_vals.astype(np.float32) * (2.0 * np.pi / 180.0)
            mean_ang = float(np.arctan2(np.mean(np.sin(angles)), np.mean(np.cos(angles))))
            h_deg = (mean_ang * 180.0 / (2.0 * np.pi)) % 180.0
        else:
            h_deg = float(np.median(roi_hsv[:, :, 0]))
            s_val = float(np.median(roi_hsv[:, :, 1]))
            v_val = float(np.median(roi_hsv[:, :, 2]))

        color_name = _hue_name(h_deg, s_val, v_val)
        aspect = bw / float(max(1, bh))
        zone = _depth_zone(median_m)

        if median_m is not None and median_m < 0.36 and valid_pct >= 18.0:
            category = "obstacle"
            label = f"near {color_name} obstacle" if color_name not in ("neutral", "light", "dark") else "near obstacle"
        elif cue == "color" and color_name not in ("neutral", "light", "dark"):
            category = "object"
            if solidity >= 0.68 and 0.6 <= aspect <= 2.3 and area < frame_area * 0.12:
                noun = "block"
            elif aspect > 2.3:
                noun = "bar"
            elif aspect < 0.55:
                noun = "tall object"
            else:
                noun = "object"
            label = f"{color_name} {noun}"
        elif edge_density >= 0.065 and ((size_m and max(size_m) >= 0.14) or area >= frame_area * 0.08):
            category = "assembly"
            label = "robot / assembly"
        elif v_val < 78.0 and solidity >= 0.62:
            category = "box"
            label = "dark box" if aspect >= 1.15 else "dark object"
        else:
            category = "object"
            label = f"{color_name} object" if color_name != "neutral" else "bench object"

        conf = 0.45
        if cue == "color":
            conf += 0.25
        if valid_pct >= 12.0 and median_m is not None:
            conf += 0.18
        if valid_pct >= 40.0:
            conf += 0.07
        if solidity >= 0.65:
            conf += 0.04
        conf = round(min(0.98, conf), 2)

        actual_cue = "color+depth" if (cue == "color" and median_m is not None) else cue
        candidates.append(
            {
                "label": label,
                "category": category,
                "color_name": color_name,
                "cue": actual_cue,
                "confidence": conf,
                "zone": zone,
                "x": nx,
                "y": ny,
                "w": nw,
                "h": nh,
                "median_m": median_m,
                "center_cam_m": meas["center_cam_m"],
                "size_m": size_m,
                "valid_pct": valid_pct,
                "spread_mm": meas["spread_mm"],
                "_priority": (2 if cue == "color" else 1) + conf,
            }
        )

    # Cue 1: Vivid chromatic tabletop objects (e.g. red brick, colored tools/cups)
    chroma_mask = ((hsv[:, :, 1] >= 95) & (hsv[:, :, 2] >= 50)).astype(np.uint8) * 255
    chroma_mask = cv2.morphologyEx(chroma_mask, cv2.MORPH_OPEN, k3)
    chroma_mask = cv2.morphologyEx(chroma_mask, cv2.MORPH_CLOSE, k7)
    cnts, _ = cv2.findContours(chroma_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for c in cnts:
        area = cv2.contourArea(c)
        if area < 220:
            continue
        x0, y0, bw, bh = cv2.boundingRect(c)
        hull_area = max(1.0, cv2.contourArea(cv2.convexHull(c)))
        add_candidate(x0, y0, bw, bh, "color", area / hull_area)

    # Cue 2: 3D depth-clustered foreground structures (< 1.15 m) split on depth jumps
    fg_mask = ((depth >= 180) & (depth <= 1150)).astype(np.uint8) * 255
    depth_f = depth.astype(np.float32)
    gx = cv2.Sobel(depth_f, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(depth_f, cv2.CV_32F, 0, 1, ksize=3)
    depth_jump = (np.abs(gx) + np.abs(gy)) > 160.0
    fg_mask[depth_jump] = 0
    fg_mask = cv2.morphologyEx(fg_mask, cv2.MORPH_OPEN, k5)
    fg_mask = cv2.morphologyEx(fg_mask, cv2.MORPH_CLOSE, k7)
    cnts_d, _ = cv2.findContours(fg_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for c in cnts_d:
        area = cv2.contourArea(c)
        if area < 900:
            continue
        x0, y0, bw, bh = cv2.boundingRect(c)
        hull_area = max(1.0, cv2.contourArea(cv2.convexHull(c)))
        add_candidate(x0, y0, bw, bh, "depth", area / hull_area)

    # Cue 3: High-contrast dark bench boxes (handles low-texture matte black surfaces)
    dark_mask = ((hsv[:, :, 2] < 68) & (hsv[:, :, 1] < 95)).astype(np.uint8) * 255
    # Ignore bright window/ceiling top strip unless depth confirms close foreground
    dark_mask[: int(h * 0.22), :] = 0
    dark_mask = cv2.morphologyEx(dark_mask, cv2.MORPH_OPEN, k5)
    dark_mask = cv2.morphologyEx(dark_mask, cv2.MORPH_CLOSE, k7)
    cnts_k, _ = cv2.findContours(dark_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for c in cnts_k:
        area = cv2.contourArea(c)
        if area < 1200:
            continue
        x0, y0, bw, bh = cv2.boundingRect(c)
        hull_area = max(1.0, cv2.contourArea(cv2.convexHull(c)))
        add_candidate(x0, y0, bw, bh, "contrast", area / hull_area)

    # Merge overlapping or nearly touching non-chromatic assembly parts at similar depth (e.g. rover wheels + chassis)
    merged: list[dict] = []
    for cand in sorted(candidates, key=lambda d: (d["_priority"], -(d["median_m"] or 9.9)), reverse=True):
        if cand["cue"].startswith("color") or cand["label"] == "dark box":
            merged.append(cand)
            continue
        did_merge = False
        for m in merged:
            if m["cue"].startswith("color") or m["label"] == "dark box":
                continue
            pad = 0.015
            ax0, ay0, ax1, ay1 = cand["x"] - pad, cand["y"] - pad, cand["x"] + cand["w"] + pad, cand["y"] + cand["h"] + pad
            bx0, by0, bx1, by1 = m["x"] - pad, m["y"] - pad, m["x"] + m["w"] + pad, m["y"] + m["h"] + pad
            overlaps = ax0 < bx1 and ax1 > bx0 and ay0 < by1 and ay1 > by0
            dm = (
                abs(cand["median_m"] - m["median_m"])
                if (cand["median_m"] is not None and m["median_m"] is not None)
                else 0.0
            )
            if overlaps and dm <= 0.14 and (m["category"] == "assembly" or cand["category"] == "assembly"):
                nx0 = min(cand["x"], m["x"])
                ny0 = min(cand["y"], m["y"])
                nx1 = max(cand["x"] + cand["w"], m["x"] + m["w"])
                ny1 = max(cand["y"] + cand["h"], m["y"] + m["h"])
                if (nx1 - nx0) <= 0.62 and (nx1 - nx0) * (ny1 - ny0) <= 0.45:
                    m["x"] = round(nx0, 4)
                    m["y"] = round(ny0, 4)
                    m["w"] = round(nx1 - nx0, 4)
                    m["h"] = round(ny1 - ny0, 4)
                    m["category"] = "assembly"
                    m["label"] = "robot / assembly"
                    re = measure_region(depth, intr, {"kind": "box", "x": m["x"], "y": m["y"], "w": m["w"], "h": m["h"]})
                    if re["median_m"] is not None:
                        m["median_m"] = re["median_m"]
                        m["center_cam_m"] = re["center_cam_m"]
                        m["size_m"] = re["size_m"]
                        m["valid_pct"] = re["valid_pct"]
                        m["spread_mm"] = re["spread_mm"]
                        m["zone"] = _depth_zone(re["median_m"])
                    m["confidence"] = round(max(m["confidence"], cand["confidence"]), 2)
                    did_merge = True
                    break
        if not did_merge:
            merged.append(cand)

    # Non-maximum suppression keeping vivid chromatic items distinct from larger boxes behind them
    merged.sort(key=lambda d: (d["_priority"], -(d["median_m"] or 9.9)), reverse=True)
    kept: list[dict] = []
    for cand in merged:
        cbox = (cand["x"], cand["y"], cand["w"], cand["h"])
        dup = False
        for k in kept:
            kbox = (k["x"], k["y"], k["w"], k["h"])
            iou = _box_iou(cbox, kbox)
            if iou > 0.42:
                dup = True
                break
            # Suppress non-chromatic sub-box mostly inside an already-kept box
            if not cand["cue"].startswith("color"):
                ix0 = max(cbox[0], kbox[0])
                iy0 = max(cbox[1], kbox[1])
                ix1 = min(cbox[0] + cbox[2], kbox[0] + kbox[2])
                iy1 = min(cbox[1] + cbox[3], kbox[1] + kbox[3])
                inter = max(0.0, ix1 - ix0) * max(0.0, iy1 - iy0)
                c_area = cbox[2] * cbox[3]
                if c_area > 0 and (inter / c_area) > 0.72:
                    dup = True
                    break
        if not dup:
            kept.append(cand)
        if len(kept) >= max_objects:
            break

    # Final ordering: closest known objects first, then confidence
    kept.sort(key=lambda d: (d["median_m"] is None, d["median_m"] if d["median_m"] is not None else 99.0, -d["confidence"]))
    objects = []
    for idx, item in enumerate(kept, start=1):
        item.pop("_priority", None)
        item["id"] = f"det-{idx}"
        objects.append(item)

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {
        "objects": objects,
        "count": len(objects),
        "elapsed_ms": elapsed_ms,
        "scene": {
            "nearest_m": nearest_m,
            "center_m": center_meas["median_m"],
            "center_valid_pct": center_meas["valid_pct"],
            "bench_coverage_pct": bench_coverage_pct,
            "lighting": lighting,
            "sharpness": sharp_label,
            "sharpness_var": round(sharp_var, 1),
        },
        "source": "oakd-lite",
        "notice": "Passive stereo and vision estimates, information only. Never a gate bound; 0 PL/SIL.",
    }


class Snapshot:
    __slots__ = ("id", "ts", "color", "depth", "valid_pct", "_jpg", "_vis", "_detect")

    def __init__(self, sid: str, ts: float, color: np.ndarray, depth: np.ndarray, valid_pct: float):
        self.id, self.ts, self.color, self.depth, self.valid_pct = sid, ts, color, depth, valid_pct
        self._jpg = None
        self._vis = {}
        self._detect = {}

    def jpg(self) -> bytes:
        if self._jpg is None:
            self._jpg = cv2.imencode(".jpg", self.color, [cv2.IMWRITE_JPEG_QUALITY, 85])[1].tobytes()
        return self._jpg

    def vis_jpg(self, max_mm: int = DEFAULT_VIS_MAX_MM) -> bytes:
        if max_mm not in self._vis:
            self._vis[max_mm] = cv2.imencode(".jpg", depth_vis(self.depth, max_mm), [cv2.IMWRITE_JPEG_QUALITY, 60])[1].tobytes()
        return self._vis[max_mm]

    def png(self) -> bytes:
        return cv2.imencode(".png", self.depth)[1].tobytes()


class Camera:
    """Owns the device. One worker thread; the HTTP threads only read snapshots."""

    def __init__(self, rotation: int, fps: float, mxid: str | None):
        self.rotation = rotation
        self.fps_target = fps
        self.mxid_wanted = mxid
        self.lock = threading.Lock()
        self.latest: Snapshot | None = None
        self.recent: "collections.OrderedDict[str, Snapshot]" = collections.OrderedDict()
        self.pinned: "collections.OrderedDict[str, tuple[Snapshot, float]]" = collections.OrderedDict()
        self.seq = 0
        self.state = "starting"
        self.error = None
        self.info = {}
        self.intr_raw = None
        self.intr = None
        self.chip_temp = None
        self.fps = 0.0
        self.reconnects = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._run, name="oakd-worker", daemon=True)

    def start(self):
        self.thread.start()

    # ---------------- device loop ----------------
    def _pipeline(self):
        p = dai.Pipeline()
        rgb = p.create(dai.node.ColorCamera)
        rgb.setBoardSocket(dai.CameraBoardSocket.CAM_A)
        rgb.setResolution(dai.ColorCameraProperties.SensorResolution.THE_1080_P)
        rgb.setPreviewSize(WIDTH, HEIGHT)
        rgb.setInterleaved(False)
        rgb.setFps(self.fps_target)
        ml, mr = p.create(dai.node.MonoCamera), p.create(dai.node.MonoCamera)
        ml.setBoardSocket(dai.CameraBoardSocket.CAM_B)
        mr.setBoardSocket(dai.CameraBoardSocket.CAM_C)
        for m in (ml, mr):
            m.setResolution(dai.MonoCameraProperties.SensorResolution.THE_400_P)
            m.setFps(self.fps_target)
        st = p.create(dai.node.StereoDepth)
        with warnings.catch_warnings():  # HIGH_DENSITY is deprecated in 2.3x but is what we measured
            warnings.simplefilter("ignore", DeprecationWarning)
            st.setDefaultProfilePreset(dai.node.StereoDepth.PresetMode.HIGH_DENSITY)
        st.setDepthAlign(dai.CameraBoardSocket.CAM_A)
        st.setOutputSize(WIDTH, HEIGHT)
        st.setLeftRightCheck(True)
        st.setSubpixel(True)
        ml.out.link(st.left)
        mr.out.link(st.right)
        # Sync colour and depth on the device so each pair shares one timestamp.
        sync = p.create(dai.node.Sync)
        sync.setSyncThreshold(timedelta(milliseconds=int(500 / max(1.0, self.fps_target))))
        rgb.preview.link(sync.inputs["rgb"])
        st.depth.link(sync.inputs["depth"])
        xo = p.create(dai.node.XLinkOut)
        xo.setStreamName("pair")
        sync.out.link(xo.input)
        return p

    def _run(self):
        backoff = 2.0
        while not self.stop.is_set():
            try:
                self._session()
                backoff = 2.0
            except Exception as exc:  # device gone, busy, or not plugged in
                with self.lock:
                    self.state = "disconnected"
                    self.error = f"{type(exc).__name__}: {exc}"
                LOG.warning("OAK-D session ended: %s; retrying in %.0f s", self.error, backoff)
            self.reconnects += 1
            self.stop.wait(backoff)
            backoff = min(30.0, backoff * 2)

    def _session(self):
        if dai is None:
            raise RuntimeError("depthai is not installed in this Python")
        pipeline = self._pipeline()
        dev_info = None
        if self.mxid_wanted:
            dev_info = dai.DeviceInfo(self.mxid_wanted)
        with self.lock:
            self.state = "connecting"
        dev = dai.Device(pipeline, dev_info, dai.UsbSpeed.SUPER) if dev_info else dai.Device(pipeline)
        with dev:
            calib = dev.readCalibration()
            k = np.array(calib.getCameraIntrinsics(dai.CameraBoardSocket.CAM_A, WIDTH, HEIGHT))
            raw = {"fx": float(k[0][0]), "fy": float(k[1][1]), "cx": float(k[0][2]), "cy": float(k[1][2])}
            info = {
                "device": dev.getDeviceName() if hasattr(dev, "getDeviceName") else "OAK-D",
                "mxid": dev.getMxId(),
                "usb_speed": str(dev.getUsbSpeed()).split(".")[-1],
                "cameras": [str(c).split(".")[-1] for c in dev.getConnectedCameras()],
            }
            try:
                info["baseline_cm"] = round(float(calib.getBaselineDistance()), 2)
            except Exception:
                pass
            with self.lock:
                self.info = info
                self.intr_raw = raw
                self.intr = rotate_intrinsics(raw, self.rotation, WIDTH, HEIGHT)
                self.state = "streaming"
                self.error = None
            LOG.info("OAK-D %s streaming over %s", info["mxid"], info["usb_speed"])
            q = dev.getOutputQueue("pair", maxSize=2, blocking=False)
            times = collections.deque(maxlen=20)
            last_temp = 0.0
            last_frame = time.time()
            while not self.stop.is_set():
                msg = q.tryGet()
                if msg is None:
                    if time.time() - last_frame > 5.0:
                        raise RuntimeError("no frames for 5 s")
                    time.sleep(0.01)
                    continue
                last_frame = time.time()
                color = msg["rgb"].getCvFrame()
                depth = msg["depth"].getFrame()
                if color.shape[:2] != (HEIGHT, WIDTH):
                    color = cv2.resize(color, (WIDTH, HEIGHT))
                color = rotate_image(color, self.rotation)
                depth = np.ascontiguousarray(rotate_image(depth, self.rotation))
                valid_pct = round(100.0 * np.count_nonzero(depth) / depth.size, 1)
                now = time.time()
                times.append(now)
                with self.lock:
                    self.seq += 1
                    self.latest = Snapshot(f"s{self.seq}", now, color, depth, valid_pct)
                    if len(times) > 1:
                        self.fps = round((len(times) - 1) / (times[-1] - times[0]), 1)
                if now - last_temp > 5.0:
                    last_temp = now
                    try:
                        self.chip_temp = round(dev.getChipTemperature().average, 1)
                    except Exception:
                        pass

    # ---------------- snapshot store ----------------
    def snapshot(self, sid: str | None):
        """Latest pair, or a held one by id. Returns (snap, error)."""
        with self.lock:
            self._expire_pins()
            if not sid or sid == "latest":
                if self.latest is None:
                    return None, self._no_frame_reason()
                return self.latest, None
            if sid in self.pinned:
                return self.pinned[sid][0], None
            if sid in self.recent:
                return self.recent[sid], None
            if self.latest is not None and self.latest.id == sid:
                return self.latest, None
        return None, f"snapshot {sid} is no longer held (pairs are kept for the last {RECENT_MAX} requests, or 2 h when pinned)"

    def hold(self, pin: bool):
        """Register the latest pair under its id so /measure can use it later."""
        with self.lock:
            self._expire_pins()
            snap = self.latest
            if snap is None:
                return None, self._no_frame_reason()
            self.recent[snap.id] = snap
            self.recent.move_to_end(snap.id)
            while len(self.recent) > RECENT_MAX:
                self.recent.popitem(last=False)
            if pin:
                self._pin(snap)
            return snap, None

    def pin(self, sid: str):
        snap, err = self.snapshot(sid)
        if snap is None:
            return None, err
        with self.lock:
            self._pin(snap)
        return snap, None

    def _pin(self, snap):
        self.pinned[snap.id] = (snap, time.time() + PIN_TTL_S)
        self.pinned.move_to_end(snap.id)
        while len(self.pinned) > PINNED_MAX:
            self.pinned.popitem(last=False)

    def _expire_pins(self):
        now = time.time()
        for k in [k for k, (_, exp) in self.pinned.items() if exp < now]:
            del self.pinned[k]

    def _no_frame_reason(self):
        if self.state == "streaming":
            return "no frame yet"
        return f"OAK-D not streaming ({self.state}{': ' + self.error if self.error else ''})"

    def health(self):
        with self.lock:
            snap = self.latest
            age = round(time.time() - snap.ts, 2) if snap else None
            ok = self.state == "streaming" and snap is not None and age is not None and age < 3.0
            return {
                "ok": ok,
                "state": self.state,
                "error": self.error,
                **self.info,
                "fps": self.fps if ok else 0.0,
                "fps_target": self.fps_target,
                "chip_temp_c": self.chip_temp,
                "rotation_deg": self.rotation,
                "frame_size": [self.intr["width"], self.intr["height"]] if self.intr else None,
                "intrinsics": self.intr,
                "intrinsics_unrotated_640x360": self.intr_raw,
                "depth_valid_pct": snap.valid_pct if snap else None,
                "last_frame_at": iso(snap.ts) if snap else None,
                "last_frame_age_s": age,
                "snapshots_held": len(self.recent),
                "snapshots_pinned": len(self.pinned),
                "reconnects": self.reconnects,
                "notice": "Passive stereo depth estimates, information only. Never a gate bound; 0 PL/SIL.",
            }


def make_handler(cam: Camera):
    class Handler(BaseHTTPRequestHandler):
        server_version = "oakd-depth/0.1"

        def log_message(self, fmt, *args):  # quiet; systemd journal gets warnings only
            LOG.debug("%s " + fmt, self.address_string(), *args)

        def _send(self, code, body: bytes, ctype: str, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for k, v in (extra or {}).items():
                self.send_header(k, str(v))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _snap_headers(self, snap):
            return {
                "X-Snapshot-Id": snap.id,
                "X-Captured-At": iso(snap.ts),
                "X-Rotation": cam.rotation,
                "X-Camera-Device": "OAK-D Lite",
                "X-Camera-Connected": "true",
            }

        def do_GET(self):
            u = urlparse(self.path)
            qs = {k: v[-1] for k, v in parse_qs(u.query).items()}
            if u.path == "/health":
                h = cam.health()
                return self._json(200 if h["ok"] else 503, h)
            if u.path in ("/frame.jpg", "/depth.png", "/depth_vis.jpg"):
                sid = qs.get("snapshot")
                # A plain /frame.jpg also holds its pair so a later /measure can name it.
                snap, err = cam.snapshot(sid) if sid else cam.hold(pin=False)
                if snap is None:
                    return self._json(503 if not sid else 404, {"ok": False, "error": err})
                if u.path == "/frame.jpg":
                    return self._send(200, snap.jpg(), "image/jpeg", self._snap_headers(snap))
                if u.path == "/depth.png":
                    return self._send(200, snap.png(), "image/png", self._snap_headers(snap))
                max_mm = int(float(qs.get("max_mm", DEFAULT_VIS_MAX_MM)))
                return self._send(200, snap.vis_jpg(max_mm), "image/jpeg", self._snap_headers(snap))
            if u.path == "/pair":
                snap, err = cam.hold(pin=qs.get("pin") in ("1", "true"))
                if snap is None:
                    return self._json(503, {"ok": False, "error": err})
                out = {
                    "ok": True,
                    "snapshot": snap.id,
                    "captured_at": iso(snap.ts),
                    "rotation_deg": cam.rotation,
                    "width": int(snap.color.shape[1]),
                    "height": int(snap.color.shape[0]),
                    "depth_valid_pct": snap.valid_pct,
                    "color_jpeg_b64": base64.b64encode(snap.jpg()).decode(),
                }
                if qs.get("vis", "1") not in ("0", "false"):
                    out["depth_vis_jpeg_b64"] = base64.b64encode(
                        snap.vis_jpg(int(float(qs.get("max_mm", DEFAULT_VIS_MAX_MM))))
                    ).decode()
                if qs.get("detect") in ("1", "true"):
                    max_obj = max(1, min(16, int(qs.get("max_objects", 8))))
                    if max_obj not in snap._detect:
                        with cam.lock:
                            intr = dict(cam.intr)
                        snap._detect[max_obj] = detect_scene(snap.color, snap.depth, intr, max_objects=max_obj)
                    out["detection"] = snap._detect[max_obj]
                return self._json(200, out)
            if u.path == "/detect":
                sid = qs.get("snapshot")
                snap, err = cam.snapshot(sid) if sid else cam.hold(pin=False)
                if snap is None:
                    return self._json(404 if sid else 503, {"ok": False, "error": err})
                max_obj = max(1, min(16, int(qs.get("max_objects", 8))))
                if max_obj not in snap._detect:
                    with cam.lock:
                        intr = dict(cam.intr)
                    snap._detect[max_obj] = detect_scene(snap.color, snap.depth, intr, max_objects=max_obj)
                res = dict(snap._detect[max_obj])
                res.update({"ok": True, "snapshot": snap.id, "captured_at": iso(snap.ts), "rotation_deg": cam.rotation})
                return self._json(200, res)
            return self._json(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            u = urlparse(self.path)
            try:
                n = int(self.headers.get("Content-Length") or 0)
                if n > 65536:
                    return self._json(413, {"ok": False, "error": "body too large"})
                body = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(body, dict):
                    raise ValueError("body must be a JSON object")
            except Exception as exc:
                return self._json(400, {"ok": False, "error": f"bad JSON: {exc}"})
            if u.path == "/pin":
                snap, err = cam.pin(str(body.get("snapshot") or ""))
                if snap is None:
                    return self._json(404, {"ok": False, "error": err})
                return self._json(200, {"ok": True, "snapshot": snap.id, "captured_at": iso(snap.ts), "ttl_s": PIN_TTL_S})
            if u.path == "/detect":
                sid = body.get("snapshot")
                snap, err = cam.snapshot(str(sid) if sid else None) if sid else cam.hold(pin=False)
                if snap is None:
                    return self._json(404 if sid else 503, {"ok": False, "error": err})
                max_obj = max(1, min(16, int(body.get("max_objects", 8))))
                if max_obj not in snap._detect:
                    with cam.lock:
                        intr = dict(cam.intr)
                    snap._detect[max_obj] = detect_scene(snap.color, snap.depth, intr, max_objects=max_obj)
                res = dict(snap._detect[max_obj])
                res.update({"ok": True, "snapshot": snap.id, "captured_at": iso(snap.ts), "rotation_deg": cam.rotation})
                return self._json(200, res)
            if u.path == "/measure":
                sid = body.get("snapshot")
                snap, err = cam.snapshot(str(sid) if sid else None)
                if snap is None:
                    return self._json(404 if sid else 503, {"ok": False, "error": err, "depth": None, "reason": err})
                try:
                    with cam.lock:
                        intr = dict(cam.intr)
                    m = measure_region(snap.depth, intr, body)
                except ValueError as exc:
                    return self._json(400, {"ok": False, "error": str(exc)})
                m.update(
                    {
                        "ok": True,
                        "snapshot": snap.id,
                        "captured_at": iso(snap.ts),
                        "measured_at": iso(time.time()),
                        "rotation_deg": cam.rotation,
                        "frame": "camera optical frame of the served image: x right, y down, z forward (m)",
                        "source": "oakd-lite",
                        "notice": "Passive stereo estimate, information only; never a gate bound.",
                    }
                )
                return self._json(200, m)
            return self._json(404, {"ok": False, "error": "not found"})

    return Handler


def main():
    ap = argparse.ArgumentParser(description="OAK-D Lite depth sidecar (loopback HTTP).")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--rotate", type=int, default=0, choices=[0, 90, 180, 270], help="clockwise degrees, applied to colour and depth")
    ap.add_argument("--fps", type=float, default=10.0)
    ap.add_argument("--mxid", default=None, help="open this device only (default: first found)")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cam = Camera(a.rotate, a.fps, a.mxid)
    srv = ThreadingHTTPServer((a.host, a.port), make_handler(cam))  # bind first: a busy port never opens the camera
    srv.daemon_threads = True
    cam.start()
    LOG.info("listening on http://%s:%d (rotation %d)", a.host, a.port, a.rotate)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        cam.stop.set()
        srv.server_close()


if __name__ == "__main__":
    main()
