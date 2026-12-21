#!/usr/bin/env python3
"""Propose SO-101 moves to robot-gate instead of writing the serial bus.

For agents using Google DeepMind's robotics plugin (so101-bringup, pick-and-place,
workspace-calibration) on a cell where robot-gate owns the bus. The agent plans as
usual; each move goes to the gate as a proposal. The gate checks it against the
cell's signed ROBOT.md limits. If it passes, a person approves that exact move on
their phone (Face ID) and the gate runs it. The agent never holds the approval and
never opens the serial port.

  python3 gated_so101.py status
  python3 gated_so101.py propose --xyz 0.20 0.00 0.12 [--gripper 60] [--wait 120]
  python3 gated_so101.py propose --joints shoulder_pan=0 shoulder_lift=-15 elbow_flex=60 wrist_flex=-30 wrist_roll=0
  python3 gated_so101.py gripper 20 [--wait 120]

Exit codes: 0 ran (or previewed ALLOW at L0), 2 refused by the gate, 3 not approved in time, 4 HOLD on.
Apache-2.0. Software check only, no PL/SIL credit; a hardwired E-stop stays in reach.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from typing import Any

BODY = ("shoulder_pan", "shoulder_lift", "elbow_flex", "wrist_flex", "wrist_roll")


class GateRefused(RuntimeError):
    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


class GatedSO101:
    """Same shape as wave.py's drivers (read_pose, bounds), but every move is a proposal."""

    def __init__(self, gate: str = "http://127.0.0.1:8785", actor_id: str = "gemini-antigravity") -> None:
        self.gate = gate.rstrip("/")
        self.actor_id = actor_id

    def _http(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.gate + path, data=data, method=method, headers={"content-type": "application/json"})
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

    def ready(self) -> dict[str, Any]:
        return self._http("GET", "/v1/ready")

    def read_pose(self) -> dict[str, float]:
        st = self._http("GET", "/v1/bob/status")
        return {j["name"]: float(j["position_deg"]) for j in st["joints"]}

    @property
    def bounds(self) -> dict[str, tuple[float, float]]:
        st = self._http("GET", "/v1/bob/status")
        return {j["name"]: tuple(j["limit_deg"]) for j in st["joints"]}

    def propose(self, args: dict[str, Any], kind: str = "bob.move") -> dict[str, Any]:
        ready = self.ready()
        if ready.get("hold_latched"):
            raise GateRefused("HOLD", "a HOLD is on; only a person can release it")
        res = self._http("POST", "/v1/plan/dry-run", {"kind": kind, "args": args, "actor_id": self.actor_id})
        if res.get("decision") != "ALLOW" and not res.get("approved"):
            v = res.get("verdict") or {}
            reason = v.get("reason") or "; ".join(res.get("failures") or []) or res.get("detail") or json.dumps(res)[:300]
            raise GateRefused(str(reason).split(":", 1)[0].split(" ", 1)[0], str(reason))
        res["tier"] = ready.get("tier")
        return res

    def wait_done(self, plan_hash: str, timeout_s: float) -> dict[str, Any]:
        """Wait for a person to approve on the phone and the gate to run the move."""
        deadline = time.monotonic() + timeout_s
        seen = False
        while time.monotonic() < deadline:
            act = self._http("GET", "/v1/activity")
            if act.get("plan_hash") == plan_hash:
                seen = True
            if seen and act.get("state") in ("done", "idle", "failed", "refused"):
                return act
            if self.ready().get("hold_latched"):
                raise GateRefused("HOLD", "a HOLD was engaged while waiting")
            time.sleep(1.0)
        return {"state": "not_approved", "plan_hash": plan_hash}


def _main() -> int:
    ap = argparse.ArgumentParser(description="Propose SO-101 moves to robot-gate")
    ap.add_argument("--gate", default="http://127.0.0.1:8785")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    p = sub.add_parser("propose")
    p.add_argument("--xyz", nargs=3, type=float, metavar=("X", "Y", "Z"), help="target in metres, base frame")
    p.add_argument("--joints", nargs="+", metavar="NAME=DEG")
    p.add_argument("--gripper", type=float, help="gripper opening, 0 to 100 percent")
    p.add_argument("--speed", type=float, help="speed percent (the gate caps it)")
    p.add_argument("--wait", type=float, default=0, help="seconds to wait for phone approval and the run")
    g = sub.add_parser("gripper")
    g.add_argument("pct", type=float)
    g.add_argument("--wait", type=float, default=0)
    a = ap.parse_args()
    arm = GatedSO101(a.gate)

    if a.cmd == "status":
        r = arm.ready()
        print(json.dumps({"tier": r.get("tier"), "mode": r.get("mode"), "hold": r.get("hold_latched"),
                          "pose_deg": {k: round(v, 1) for k, v in arm.read_pose().items()},
                          "limits_deg": arm.bounds}, indent=1))
        return 4 if r.get("hold_latched") else 0

    if a.cmd == "gripper":
        args, kind = {"gripper_pct": a.pct}, "bob.move"
    else:
        args, kind = {}, "bob.move"
        if a.xyz:
            args["xyz_m"] = list(a.xyz)
        if a.joints:
            args["joints_deg"] = {k: float(v) for k, v in (s.split("=", 1) for s in a.joints)}
        if a.gripper is not None:
            args["gripper_pct"] = a.gripper
        if a.speed is not None:
            args["speed_pct"] = a.speed
        if not args:
            ap.error("give --xyz, --joints or --gripper")
    try:
        res = arm.propose(args, kind)
    except GateRefused as exc:
        print(json.dumps({"decision": "DENY", "code": exc.code, "reason": exc.reason}))
        return 4 if exc.code == "HOLD" else 2
    out = {"decision": "ALLOW", "tier": res.get("tier"), "plan_hash": res.get("plan_hash"),
           "next": "A person approves this exact move on the phone; the gate runs it. Nothing has moved yet."}
    if res.get("tier") == "L0_OBSERVE":
        out["next"] = "Preview only: the cell is in L0_OBSERVE (motors locked). Nothing moved."
    print(json.dumps(out))
    if a.wait and res.get("tier") != "L0_OBSERVE":
        act = arm.wait_done(str(res.get("plan_hash")), a.wait)
        print(json.dumps({"activity": act.get("state"), "last_result": act.get("last_result")})[:600])
        return 0 if act.get("state") in ("done", "idle") else 3
    return 0


if __name__ == "__main__":
    sys.exit(_main())
