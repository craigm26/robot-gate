#!/usr/bin/env python3
"""Preview Google DeepMind's SO-101 "Hello World" wave through robot-gate.

Google's robotics plugin for Antigravity (google-deepmind/robotics-antigravity-plugin,
Apache-2.0) ships skills/so101-bringup/scripts/wave.py. It plans a wave in joint
degrees and then writes straight to the serial bus. This script imports Google's
planner unchanged, builds the same plan from the arm's live pose and limits (as
wave.py does), and sends keyframes of that plan to robot-gate as preview-only
`bob.move` dry runs. Nothing moves: every call is POST /v1/plan/dry-run.

The gate, not this script, decides. Each keyframe comes back ALLOW or DENY with a
reason and an audit hash. A live run is a separate step a person approves on the
phone with the E-stop in reach; this script never asks for one.

Usage:
  python3 wave_through_gate.py --plugin ~/.gemini/config/plugins/robotics \
      [--gate http://127.0.0.1:8785] [--keyframes 24] [--cycles 3] [--json out.json]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import math
import pathlib
import sys
import time
import urllib.error
import urllib.request
from typing import Any

BODY = ("shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex", "wrist_roll")


def _http(method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={"content-type": "application/json"})
    for attempt in range(8):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < 7:
                time.sleep(float(exc.headers.get("retry-after") or 2 ** attempt))
                continue
            if exc.code < 500:
                return json.loads(exc.read() or b"{}")
            raise
    raise RuntimeError("unreachable")


def load_google_wave(plugin_dir: pathlib.Path) -> Any:
    path = plugin_dir / "skills" / "so101-bringup" / "scripts" / "wave.py"
    spec = importlib.util.spec_from_file_location("google_so101_wave", path)
    if spec is None or spec.loader is None:
        raise SystemExit(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def gripper_deg_to_pct(deg: float, lo: float, hi: float) -> float:
    return max(0.0, min(100.0, 100.0 * (deg - lo) / (hi - lo)))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--plugin", type=pathlib.Path, default=pathlib.Path.home() / ".gemini/config/plugins/robotics")
    ap.add_argument("--gate", default="http://127.0.0.1:8785")
    ap.add_argument("--keyframes", type=int, default=24)
    ap.add_argument("--cycles", type=float, default=3.0)
    ap.add_argument("--pace", type=float, default=1.0, help="seconds between dry runs (the gate rate-limits)")
    ap.add_argument("--json", type=pathlib.Path, default=None)
    args = ap.parse_args()

    wave = load_google_wave(args.plugin)
    status = _http("GET", f"{args.gate}/v1/bob/status")
    joints = {j["name"]: j for j in status["joints"]}

    # Same inputs wave.py takes on hardware: the live pose and the calibrated bounds.
    g_lo, g_hi = joints["gripper"]["limit_deg"]
    rest = {n: float(joints[n]["position_deg"]) for n in BODY}
    rest["gripper"] = gripper_deg_to_pct(float(joints["gripper"]["position_deg"]), g_lo, g_hi)
    bounds = {n: tuple(joints[n]["limit_deg"]) for n in BODY}
    bounds["gripper"] = (0.0, 100.0)

    hz = 30.0
    plan = wave.build_cute_wave_plan(rest, bounds, args.cycles, wave.DEFAULT_MAX_SPEED_RAD_S * 180 / math.pi, hz)
    step = max(1, len(plan) // args.keyframes)
    picks = list(range(0, len(plan), step))
    if picks[-1] != len(plan) - 1:
        picks.append(len(plan) - 1)

    print(f"Google wave plan: {len(plan)} waypoints ({len(plan) / hz:.1f} s at {hz:.0f} Hz); previewing {len(picks)} keyframes")
    print(f"rest pose from the gate: { {k: round(v, 1) for k, v in rest.items()} }")
    results = []
    for i in picks:
        wp = plan[i]
        body = {
            "kind": "bob.move",
            "args": {"joints_deg": {n: round(wp[n], 2) for n in BODY}, "gripper_pct": round(wp["gripper"], 1)},
            "actor_id": "google-so101-wave",
        }
        res = _http("POST", f"{args.gate}/v1/plan/dry-run", body)
        time.sleep(args.pace)
        v = res.get("verdict") or {}
        reason = v.get("reason") or "; ".join(res.get("failures") or []) or ""
        results.append({"index": i, "t_s": round(i / hz, 2), "target": body["args"], "decision": res.get("decision"),
                        "reason": reason, "plan_hash": res.get("plan_hash"), "audit_hash": v.get("audit_hash")})
        print(f"  t={i / hz:5.2f}s  {res.get('decision', '?'):5}  {reason[:110]}")

    allowed = sum(r["decision"] == "ALLOW" for r in results)
    print(f"\n{allowed} of {len(results)} keyframes ALLOW, {len(results) - allowed} DENY. Nothing moved.")
    if args.json:
        args.json.write_text(json.dumps({"gate": args.gate, "tier": status.get("tier"), "keyframes": results}, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
