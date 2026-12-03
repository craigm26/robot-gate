"""Graft Bench: run a robot from a web page, film it from any camera, and sign
one record of what was checked and what ran.

Two modes:

- **Demo** (default): a simulated arm. Each planned move goes through
  robot-gate's swept-path check first (the Rust kernel when installed); moves
  that leave the workspace or enter a keep-out zone are denied and never run.
  Nothing talks to hardware.
- **Command** (``--check`` / ``--run``): wraps your own scripts for real
  hardware. When the run script asks for a typed confirmation (``Type 'YES'``),
  the page shows the question and forwards exactly what the person types. The
  server never answers for them.

Cameras: any browser that opens the page can record its own camera (a laptop
webcam on localhost, or a phone with ``--lan``), and ``--camera /dev/videoN``
records a camera attached to this machine.
"""

from __future__ import annotations

import errno
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import segno

from robot_gate import __version__
from robot_gate.bench import events as bench_events
from robot_gate.bench.record import RECORD_NAME, verify_dir, write_record
from robot_gate.bounded_bridge import check_swept_path_fast

MAX_CHUNK = 32 * 1024 * 1024
MAX_CAMERA_BYTES = 4 * 1024 * 1024 * 1024
DEFAULT_CONFIRM = r"Type '([A-Za-z]+)'"

# ---------------------------------------------------------------- demo cell (metres)
DEMO_CELL: dict[str, Any] = {
    "name": "Demo desk arm (simulated)",
    "workspace": {"min": [-0.25, -0.25, 0.0], "max": [0.25, 0.25, 0.35]},
    "keep_out": [
        {"name": "parts_tray", "min": [0.08, 0.10, 0.0], "max": [0.24, 0.24, 0.12]}
    ],
    "home": [0.0, -0.12, 0.20],
}
DEMO_MOVES: list[tuple[str, list[float]]] = [
    ("Reach down to the pick point", [-0.15, 0.05, 0.05]),
    ("Lift the part", [-0.15, 0.05, 0.24]),
    ("Carry it low, straight through the parts tray", [0.16, 0.17, 0.06]),
    ("Carry it high, over the parts tray", [0.16, 0.17, 0.24]),
    ("Reach past the edge of the workspace", [0.33, 0.17, 0.24]),
    ("Return home", [0.0, -0.12, 0.20]),
]
MOVE_SECONDS = 1.6
HOLD_SECONDS = 1.0
CAMERA_WAIT_SECONDS = 20.0


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


@dataclass
class BenchConfig:
    out_root: Path = Path("graft-bench")
    check_cmd: str | None = None
    run_cmd: str | None = None
    confirm_pattern: str = DEFAULT_CONFIRM
    pause_services: list[str] = field(default_factory=list)
    device_cameras: list[str] = field(default_factory=list)
    key_path: Path | None = None
    robot: str = ""
    cwd: Path | None = None

    @property
    def demo(self) -> bool:
        return self.run_cmd is None


ROTATE_FILTERS = {0: "", 90: ",transpose=1", 180: ",hflip,vflip", 270: ",transpose=2"}


def parse_camera_spec(spec: str) -> tuple[str, str, int]:
    """'/dev/video0', '/dev/video0=Wrist camera' or '/dev/video0=Wrist camera@180' -> (device, label, rotate)."""
    dev, _, label = spec.partition("=")
    rotate = 0
    for part in (label, dev):
        head, sep, tail = part.rpartition("@")
        if sep and tail.strip() in ("0", "90", "180", "270"):
            rotate = int(tail)
            if part is label:
                label = head
            else:
                dev = head
            break
    return dev.strip(), label.strip(), rotate


class Camera:
    def __init__(self, cam_id: str, name: str, source: str):
        self.id, self.name, self.source = cam_id, name, source
        self.recording = False
        self.bytes = 0
        self.seq = -1
        self.file: Path | None = None
        self.started_at: str | None = None
        self.stopped_at: str | None = None
        self.client_clock: str | None = None
        self.done = threading.Event()
        self.proc: subprocess.Popen | None = None
        self.device: str | None = None
        self.rotate = 0  # degrees clockwise to turn the picture upright

    def public(self) -> dict[str, Any]:
        if self.source == "device" and self.file is not None:
            try:  # ffmpeg writes the file directly, so its size is the live count
                self.bytes = self.file.stat().st_size
            except OSError:
                pass
        return {
            "id": self.id,
            "name": self.name,
            "source": self.source,
            "recording": self.recording,
            "mb": round(self.bytes / 1e6, 1),
            "file": self.file.name if self.file else None,
        }


class Bench:
    def __init__(self, cfg: BenchConfig):
        self.cfg = cfg
        self.join_url: str | None = (
            None  # the address a phone should open (set by serve)
        )
        self.lock = threading.RLock()
        self.confirm_re = re.compile(cfg.confirm_pattern)
        self.reset()
        self.state = "idle"
        self.message = (
            "Press Start. This is a simulated arm: nothing here talks to hardware."
            if cfg.demo
            else "Press Start to run the read-only check."
        )

    def reset(self) -> None:
        self.state, self.message = "idle", ""
        self.out: Path | None = None
        self.log: list[str] = []
        self.events: list[dict[str, Any]] = []
        self.moves: list[dict[str, Any]] = []
        self.cell: dict[str, Any] | None = None
        self.telemetry: dict[str, Any] = {}
        self.summary: dict[str, Any] = {}
        self.position = list(DEMO_CELL["home"])
        self.cams: dict[str, Camera] = {}
        self.record_want = False
        self.proc: subprocess.Popen | None = None
        self.confirm: dict[str, Any] | None = None
        self.confirmations: list[dict[str, Any]] = []
        self.commands: dict[str, Any] = {}
        self.stop_flag = threading.Event()
        self.paused: list[str] = []
        self.result: dict[str, Any] = {}
        self.record_summary: dict[str, Any] | None = None
        self.check_info: dict[str, Any] = {}
        self.finished = True

    # ------------------------------------------------------------ helpers
    def say(self, line: str) -> None:
        with self.lock:
            self.log.append(line.rstrip("\n"))
            del self.log[:-500]

    def event(self, name: str, **extra: Any) -> None:
        with self.lock:
            self.events.append({"t": now(), "event": name, **extra})

    def set(self, state: str, message: str) -> None:
        with self.lock:
            self.state, self.message = state, message
        self.say(f"== {message}")
        self.event("state", state=state)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "version": __version__,
                "mode": "demo" if self.cfg.demo else "command",
                "robot": self.cfg.robot
                or (DEMO_CELL["name"] if self.cfg.demo else "Robot"),
                "state": self.state,
                "message": self.message,
                "log": self.log[-200:],
                "cell": DEMO_CELL if self.cfg.demo else self.cell,
                "telemetry": self.telemetry,
                "summary": self.summary,
                "moves": self.moves,
                "position": self.position,
                "cameras": [c.public() for c in self.cams.values()],
                "record_want": self.record_want,
                "confirm": self.confirm,
                "check": self.check_info,
                "result": self.result,
                "record": self.record_summary,
                "out": str(self.out or ""),
                "device_cameras": [
                    parse_camera_spec(c)[1] or parse_camera_spec(c)[0]
                    for c in self.cfg.device_cameras
                ],
                "join": self.join_url.split("/?")[0] if self.join_url else None,
            }

    def _cmd(self, template: str) -> list[str]:
        return [part.replace("{out}", str(self.out)) for part in shlex.split(template)]

    # ------------------------------------------------------------ services
    def pause_services(self) -> None:
        for unit in self.cfg.pause_services:
            subprocess.run(["systemctl", "--user", "stop", unit], check=False)
            self.paused.append(unit)
            self.say(f"Paused {unit}")
            self.event("service_paused", unit=unit)
        if self.paused:
            time.sleep(2)

    def resume_services(self) -> None:
        while self.paused:
            unit = self.paused.pop()
            subprocess.run(["systemctl", "--user", "start", unit], check=False)
            self.say(f"Restarted {unit}")
            self.event("service_resumed", unit=unit)

    # ------------------------------------------------------------ step 1: start + check
    def start(self) -> str | None:
        with self.lock:
            if self.state not in ("idle", "done", "failed"):
                return "A run is already in progress."
            browser_cams = {k: c for k, c in self.cams.items() if c.source == "browser"}
            self.reset()
            for c in browser_cams.values():  # cameras stay connected between runs
                c.__init__(c.id, c.name, c.source)
                self.cams[c.id] = c
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            self.out = (
                self.cfg.out_root / f"{'demo' if self.cfg.demo else 'run'}-{stamp}"
            ).resolve()
            self.out.mkdir(parents=True, exist_ok=False)
            self.finished = False
            self.state = "checking"
        threading.Thread(target=self._check, daemon=True).start()
        return None

    def _check(self) -> None:
        try:
            if self.cfg.demo:
                self.set("checking", "Checking the cell limits and the planned moves.")
                ws, ko = DEMO_CELL["workspace"], DEMO_CELL["keep_out"]
                t0 = time.perf_counter()
                ok, margin, why, _, kernel = check_swept_path_fast(
                    [DEMO_CELL["home"], DEMO_CELL["home"]],
                    ws["min"],
                    ws["max"],
                    [(k["name"], k["min"], k["max"]) for k in ko],
                )
                us = (time.perf_counter() - t0) * 1e6
                (self.out / "cell.json").write_text(
                    json.dumps(DEMO_CELL, indent=2) + "\n"
                )
                self.check_info = {
                    "kernel": kernel,
                    "home_allowed": ok,
                    "home_margin_m": round(margin, 4),
                    "check_us": round(us, 1),
                    "planned_moves": len(DEMO_MOVES),
                }
                self.say(
                    f"Kernel: {kernel}. Home position inside limits: {ok} (margin {margin:.3f} m)."
                )
                if not ok:
                    return self.fail(
                        f"The home position is outside the limits ({why})."
                    )
                time.sleep(0.6)
            else:
                self.pause_services()
                if self.cfg.check_cmd:
                    self.set("checking", "Running the read-only check.")
                    rc = self._run_process(
                        "check", self.cfg.check_cmd, interactive=False
                    )
                    if rc != 0:
                        return self.fail(
                            f"The check exited with code {rc}. Nothing moved."
                        )
            self.set("ready", "Check passed. Look over the bench, then type GO.")
        except Exception as exc:  # noqa: BLE001  # pragma: no cover - any failure is shown on the page
            self.fail(f"Check failed: {exc}")

    # ------------------------------------------------------------ step 2: GO
    def go(self, typed: str) -> str | None:
        with self.lock:
            if self.state != "ready":
                return "Not ready for GO."
            if typed.strip() != "GO":
                self.state = "stopping"
                threading.Thread(
                    target=self.fail,
                    args=("GO was not typed. Stopped before any motion.",),
                    daemon=True,
                ).start()
                return "GO was not typed. Stopped before any motion."
            self.state = "starting"
        self.event("go_typed")
        threading.Thread(target=self._record_then_run, daemon=True).start()
        return None

    def _record_then_run(self) -> None:
        try:
            self.set("starting", "Starting the cameras.")
            for i, spec in enumerate(self.cfg.device_cameras):
                dev, label, rotate = parse_camera_spec(spec)
                cam = Camera(
                    f"dev{i}", label or f"Camera {i + 1} on this machine", "device"
                )
                cam.device, cam.rotate = dev, rotate
                cam.file = self.out / f"camera-dev{i}.mkv"
                cam.proc = subprocess.Popen(
                    [
                        "ffmpeg",
                        "-nostdin",
                        "-loglevel",
                        "error",
                        "-f",
                        "v4l2",
                        "-input_format",
                        "mjpeg",
                        "-video_size",
                        "1920x1080",
                        "-framerate",
                        "30",
                        "-i",
                        dev,
                        "-c",
                        "copy",
                        str(cam.file),
                    ],
                    stdin=subprocess.DEVNULL,
                )
                cam.started_at, cam.recording = now(), True
                with self.lock:
                    self.cams[cam.id] = cam
            if self.cfg.device_cameras:
                time.sleep(2)
                for cam in self.cams.values():
                    if cam.proc and cam.proc.poll() is not None:
                        return self.fail(f"{cam.name} did not start. Nothing moved.")
            with self.lock:
                self.record_want = True
                browser = [c for c in self.cams.values() if c.source == "browser"]
            if browser:
                self.say(
                    f"Waiting for {len(browser)} browser camera(s) to start recording."
                )
                deadline = time.time() + CAMERA_WAIT_SECONDS
                while time.time() < deadline and not all(c.recording for c in browser):
                    time.sleep(0.2)
                late = [c.name for c in browser if not c.recording]
                if late:
                    return self.fail(
                        f"Not recording: {', '.join(late)}. Nothing moved."
                    )
            elif not self.cfg.device_cameras:
                self.say(
                    "No cameras connected. The run is recorded in the log and the signed record only."
                )
            time.sleep(1.5)
            if self.cfg.demo:
                self._run_demo()
            else:
                self.set(
                    "running", "Live run. Answer the script's question when it appears."
                )
                rc = self._run_process("run", self.cfg.run_cmd or "", interactive=True)
                self.result = {"exit_code": rc}
            time.sleep(1.5)
            self._finish()
        except Exception as exc:  # noqa: BLE001  # pragma: no cover - any failure is shown on the page
            self.fail(f"Run failed: {exc}")

    # ------------------------------------------------------------ demo run
    def _run_demo(self) -> None:
        self.set(
            "running", "Running the planned moves. Each one is checked before it runs."
        )
        ws, ko = DEMO_CELL["workspace"], DEMO_CELL["keep_out"]
        exclusions = [(k["name"], k["min"], k["max"]) for k in ko]
        for i, (label, target) in enumerate(DEMO_MOVES):
            if self.stop_flag.is_set():
                self.say("Stopped: the remaining moves were not run.")
                break
            start = list(self.position)
            t0 = time.perf_counter()
            ok, margin, why, samples, kernel = check_swept_path_fast(
                [start, target], ws["min"], ws["max"], exclusions
            )
            us = (time.perf_counter() - t0) * 1e6
            move = {
                "index": i + 1,
                "label": label,
                "from": start,
                "to": target,
                "allowed": ok,
                "reason": None if ok else why,
                "margin_m": round(margin, 4),
                "samples": samples,
                "kernel": kernel,
                "check_us": round(us, 1),
                "status": "moving" if ok else "denied",
                "checked_at": now(),
                "duration_ms": int((MOVE_SECONDS if ok else HOLD_SECONDS) * 1000),
            }
            with self.lock:
                self.moves.append(move)
            verdict = "ALLOW" if ok else f"DENY {why}"
            self.say(
                f"Move {i + 1}: {label}: {verdict} (margin {margin:+.3f} m, {us:.0f} us, {kernel})"
            )
            self.event("move_checked", index=i + 1, allowed=ok, reason=move["reason"])
            time.sleep(MOVE_SECONDS if ok else HOLD_SECONDS)
            with self.lock:
                if ok:
                    self.position = list(target)
                    move["status"] = "done"
                else:
                    move["status"] = "held"
        allowed = sum(1 for m in self.moves if m["allowed"])
        self.result = {
            "moves_checked": len(self.moves),
            "allowed": allowed,
            "denied": len(self.moves) - allowed,
            "kernel": self.moves[0]["kernel"] if self.moves else None,
        }

    # ------------------------------------------------------------ command processes
    def _run_process(self, step: str, template: str, interactive: bool) -> int:
        cmd = self._cmd(template)
        self.say("$ " + " ".join(shlex.quote(c) for c in cmd))
        logf = (self.out / f"{step}.log").open("wb")
        env = {**os.environ, "PYTHONUNBUFFERED": "1", "GRAFT_BENCH": "1"}
        proc = subprocess.Popen(
            cmd,
            cwd=self.cfg.cwd,
            stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=env,
        )
        with self.lock:
            self.proc = proc
        self.event(f"{step}_start", argv=cmd)
        buf = b""
        asked = False
        while True:
            chunk = os.read(proc.stdout.fileno(), 4096)
            if not chunk:
                break
            logf.write(chunk)
            logf.flush()
            buf += chunk
            *lines, buf = buf.split(b"\n")
            for line in lines:
                self._line(step, line.decode(errors="replace"))
            if interactive and not asked:
                m = self.confirm_re.search(buf.decode(errors="replace"))
                if m:
                    asked = True
                    with self.lock:
                        self.confirm = {
                            "prompt": buf.decode(errors="replace").strip()[-400:],
                            "expected": m.group(1),
                        }
                    self.event("confirmation_asked", expected=m.group(1))
        if buf:
            self._line(step, buf.decode(errors="replace"))
        rc = proc.wait()
        logf.close()
        with self.lock:
            self.proc = None
            self.confirm = None
        self.commands[step] = {"argv": cmd, "exit_code": rc}
        self.event(f"{step}_exit", exit_code=rc)
        self.say(f"{step} exited with code {rc}")
        return rc

    def _line(self, step: str, text: str) -> None:
        """One line of script output: show it, or apply the Graft Bench event it carries."""
        at = text.find(bench_events.PREFIX)
        if at < 0:
            self.say(text)
            return
        if text[:at].strip():
            self.say(text[:at])
        event = bench_events.parse(text[at:])
        if event is None:
            self.say(text[at:])
            return
        try:
            self.apply_event(step, event)
        except Exception as exc:  # noqa: BLE001 - a bad event must never stop a run
            self.say(f"(ignored a malformed bench event: {exc.__class__.__name__})")

    def apply_event(self, step: str, ev: dict[str, Any]) -> None:
        kind = ev.get("type")
        with self.lock:
            if kind == "cell":
                ws = ev.get("workspace") or {}
                if ws.get("min") and ws.get("max"):
                    self.cell = {
                        "name": ev.get("name") or self.cfg.robot or "Robot",
                        "workspace": {"min": ws["min"], "max": ws["max"]},
                        "keep_out": [
                            k
                            for k in ev.get("keep_out") or []
                            if k.get("min") and k.get("max")
                        ],
                        "home": ev.get("home") or [0.0, 0.0, 0.0],
                    }
                    self.position = list(self.cell["home"])
            elif kind == "telemetry":
                self.telemetry = {k: v for k, v in ev.items() if k != "type"}
                self.telemetry["step"] = step
            elif kind == "move":
                move = {
                    "index": ev.get("index"),
                    "label": str(ev.get("label") or f"Move {ev.get('index')}"),
                    "from": ev.get("from"),
                    "to": ev.get("to"),
                    "allowed": bool(ev.get("allowed")),
                    "reason": ev.get("reason"),
                    "kernel": ev.get("kernel"),
                    "moves_hardware": bool(ev.get("moves_hardware")),
                    "status": "moving" if ev.get("allowed") else "denied",
                    "checked_at": now(),
                    "duration_ms": 1200 if ev.get("allowed") else 900,
                    "total": ev.get("total"),
                }
                self.moves = [
                    m for m in self.moves if m.get("index") != move["index"]
                ] + [move]
            elif kind == "move_done":
                for m in self.moves:
                    if m.get("index") == ev.get("index"):
                        m["status"] = ev.get("status") or (
                            "done" if m["allowed"] else "held"
                        )
                        m["max_delta_steps"] = ev.get("max_delta_steps")
                        m["done_at"] = now()
                        if m["allowed"] and isinstance(m.get("to"), list):
                            self.position = list(m["to"])
            elif kind == "summary":
                self.summary = {k: v for k, v in ev.items() if k != "type"}
        self.event(
            f"script_{kind}",
            data={k: v for k, v in ev.items() if k not in ("type", "from", "to")},
        )
        if kind == "move":
            verdict = "ALLOW" if ev.get("allowed") else f"DENY {ev.get('reason')}"
            self.say(f"Move {ev.get('index')}: {ev.get('label')}: {verdict}")

    def answer(self, typed: str) -> str | None:
        with self.lock:
            if not (self.confirm and self.proc and self.proc.stdin):
                return "Nothing is asking for a confirmation."
            expected = self.confirm["expected"]
            proc = self.proc
            self.confirm = None
        matches = typed.strip().upper() == expected.upper()
        self.confirmations.append(
            {"t": now(), "expected": expected, "typed_matches_expected": matches}
        )
        self.event("confirmation_forwarded", typed_matches_expected=matches)
        try:
            proc.stdin.write(typed.strip().encode()[:64] + b"\n")
            proc.stdin.flush()
            proc.stdin.close()
        except OSError:
            return "Could not reach the script."
        return None

    def stop(self) -> None:
        self.event("software_stop")
        self.stop_flag.set()
        with self.lock:
            proc = self.proc
            state = self.state
        if proc and proc.poll() is None:
            self.say("STOP: sending Ctrl+C to the running script.")
            os.killpg(proc.pid, signal.SIGINT)
        elif state in ("checking", "ready"):
            with self.lock:
                self.state = "stopping"
            threading.Thread(
                target=self.fail, args=("Stopped before any motion.",), daemon=True
            ).start()

    # ------------------------------------------------------------ cameras
    def camera_register(self, name: str) -> tuple[str | None, str | None]:
        with self.lock:
            if self.state not in ("idle", "checking", "ready", "done", "failed"):
                return None, "A run is recording. Join before the next run."
            cam_id = "cam" + secrets.token_hex(3)
            self.cams[cam_id] = Camera(
                cam_id, (name or "Browser camera")[:60], "browser"
            )
        return cam_id, None

    def camera_status(self, cam_id: str, recording: bool, clock: str) -> str | None:
        with self.lock:
            cam = self.cams.get(cam_id)
            if not cam:
                return "Unknown camera."
            cam.recording = recording
            if recording:
                cam.started_at, cam.client_clock = now(), clock[:40]
            else:
                cam.stopped_at = now()
        self.event(
            "camera_recording" if recording else "camera_stopped",
            camera=cam_id,
            client_clock=clock[:40],
        )
        return None

    def camera_chunk(self, cam_id: str, seq: int, mime: str, data: bytes) -> str | None:
        with self.lock:
            cam = self.cams.get(cam_id)
            if not cam or not self.out:
                return "Unknown camera."
            if self.state not in ("starting", "running", "finishing"):
                return "Not recording."
            if seq != cam.seq + 1:
                return f"Expected part {cam.seq + 1}, got {seq}."
            if cam.bytes + len(data) > MAX_CAMERA_BYTES:
                return "Recording too large."
            if cam.file is None:
                ext = "mp4" if "mp4" in mime else "webm"
                cam.file = self.out / f"camera-{cam_id}.{ext}"
            with cam.file.open("ab") as f:
                f.write(data)
            cam.seq, cam.bytes = seq, cam.bytes + len(data)
        return None

    def camera_done(self, cam_id: str) -> None:
        cam = self.cams.get(cam_id)
        if cam:
            cam.done.set()

    def stop_cameras(self) -> None:
        for cam in list(self.cams.values()):
            if cam.proc and cam.proc.poll() is None:
                cam.proc.send_signal(signal.SIGINT)
                try:
                    cam.proc.wait(10)
                except subprocess.TimeoutExpired:
                    cam.proc.kill()
                cam.recording, cam.stopped_at = False, now()
                if cam.file and cam.file.exists():
                    cam.bytes = cam.file.stat().st_size
        with self.lock:
            asked = self.record_want
            self.record_want = False
        if asked:
            waiting = [
                c for c in self.cams.values() if c.source == "browser" and c.started_at
            ]
            deadline = time.time() + 60
            for cam in waiting:
                cam.done.wait(max(0.0, deadline - time.time()))
                if not cam.done.is_set():
                    self.say(
                        f"{cam.name} did not finish uploading; keeping what arrived."
                    )

    # ------------------------------------------------------------ finish
    def _body(self) -> dict[str, Any]:
        cams = [
            {
                "id": c.id,
                "name": c.name,
                "source": c.source,
                "device": c.device,
                "rotate": c.rotate,
                "file": c.file.name if c.file else None,
                "started_at": c.started_at,
                "stopped_at": c.stopped_at,
                "client_clock_at_start": c.client_clock,
            }
            for c in self.cams.values()
            if c.started_at
        ]
        body: dict[str, Any] = {
            "created_at": now(),
            "robot_gate_version": __version__,
            "mode": "demo" if self.cfg.demo else "command",
            "simulated": self.cfg.demo,
            "robot": self.cfg.robot or (DEMO_CELL["name"] if self.cfg.demo else None),
            "result": self.result,
            "cameras": cams,
            "events": self.events,
        }
        if self.cfg.demo:
            body.update(
                {"cell": DEMO_CELL, "check": self.check_info, "moves": self.moves}
            )
        else:
            body.update(
                {
                    "commands": self.commands,
                    "confirmations": self.confirmations,
                    "paused_services": list(self.cfg.pause_services),
                    "cell": self.cell,
                    "moves": self.moves,
                    "telemetry": self.telemetry,
                    "summary": self.summary,
                }
            )
        return body

    def _sign(self) -> None:
        record = write_record(self.out, self._body(), self.cfg.key_path)
        ok, findings, _ = verify_dir(self.out)
        self.record_summary = {
            "path": str(self.out / RECORD_NAME),
            "key_id": record["signature"]["key_id"],
            "key_origin": record["signature"]["key_origin"],
            "files": len(record["files"]),
            "verified": ok,
            "findings": findings,
            "verify_cmd": f"robot-gate bench --verify {self.out}",
        }
        self.say(
            f"Signed {RECORD_NAME} (key {record['signature']['key_id']}), {len(record['files'])} files. "
            f"Re-checked: {'OK' if ok else 'FAILED'}"
        )

    def _finish(self) -> None:
        self.set("finishing", "Stopping the cameras and signing the record.")
        self.stop_cameras()
        self.resume_services()
        self._sign()
        self.finished = True
        rc = self.result.get("exit_code", 0)
        if rc == 0:
            self.set("done", "The signed record is ready.")
        else:
            self.set("failed", f"The run exited with code {rc}. The record says so.")

    def fail(self, message: str) -> None:
        with self.lock:
            if self.finished:
                return
            self.finished = True
        self.stop_flag.set()
        self.stop_cameras()
        self.resume_services()
        if self.out:
            self.result = {**self.result, "stopped": message}
            try:
                self._sign()
            except Exception as exc:  # noqa: BLE001  # pragma: no cover - signing failure is logged
                self.say(f"Could not sign the record: {exc}")
        self.set("failed", message)

    def shutdown(self) -> None:
        self.stop_flag.set()
        if self.proc and self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGINT)
        for cam in self.cams.values():
            if cam.proc and cam.proc.poll() is None:
                cam.proc.send_signal(signal.SIGINT)
        self.resume_services()


# ================================================================ HTTP
def page_bytes() -> bytes:
    return resources.files("robot_gate.bench").joinpath("bench.html").read_bytes()


FORBIDDEN_PAGE = (
    b'<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
    b'<title>Graft Bench</title><body style="font:17px/1.5 -apple-system,system-ui,sans-serif;'
    b'padding:24px;max-width:520px;margin:auto;background:#f5f2eb;color:#181715">'
    b'<h1 style="font-size:22px">Graft Bench</h1><p>This page needs the link the bench printed when it '
    b"started, or its QR code. The link carries a one-time key, so only people who can see the bench "
    b"terminal can open it.</p><p>If you restarted the bench, scan the new code.</p></body>"
)


def make_handler(bench: Bench, token: str, secure: bool):
    class Handler(BaseHTTPRequestHandler):
        server_version = "graft-bench"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def authed(self) -> bool:
            c = cookies.SimpleCookie(self.headers.get("Cookie", ""))
            got = (
                c["graft_bench"].value
                if "graft_bench" in c
                else self.headers.get("X-Bench-Token", "")
            )
            return secrets.compare_digest(got, token)

        def send(
            self,
            code: int,
            body: bytes,
            ctype: str = "application/json",
            extra: dict[str, str] | None = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def json_out(self, obj: Any, code: int = 200) -> None:
            self.send(code, json.dumps(obj).encode())

        def do_GET(self) -> None:
            u = urlparse(self.path)
            if u.path == "/":
                # A valid ?t= link gets the page straight away plus a cookie, no redirect:
                # phones opening the link from a QR scanner start a cross-site navigation,
                # and a cookie set during a redirect in it may not come back.
                t = parse_qs(u.query).get("t", [""])[0]
                if t and secrets.compare_digest(t, token):
                    flags = "Path=/; HttpOnly; SameSite=Lax; Max-Age=86400" + (
                        "; Secure" if secure else ""
                    )
                    return self.send(
                        200,
                        page_bytes(),
                        "text/html; charset=utf-8",
                        {"Set-Cookie": f"graft_bench={token}; {flags}"},
                    )
                if not self.authed():
                    return self.send(403, FORBIDDEN_PAGE, "text/html; charset=utf-8")
                return self.send(200, page_bytes(), "text/html; charset=utf-8")
            if not self.authed():
                return self.json_out({"error": "forbidden"}, 403)
            if u.path == "/api/join.svg":
                if not bench.join_url:
                    return self.json_out(
                        {"error": "start with --lan to join from a phone"}, 404
                    )
                svg = io.BytesIO()
                segno.make(bench.join_url, error="m").save(
                    svg, kind="svg", scale=6, border=2, dark="#181715", light="#fffdf9"
                )
                return self.send(200, svg.getvalue(), "image/svg+xml")
            if u.path == "/api/state":
                return self.json_out(bench.snapshot())
            if u.path == "/api/record":
                if not bench.out or not (bench.out / RECORD_NAME).exists():
                    return self.json_out({"error": "no record yet"}, 404)
                return self.send(
                    200,
                    (bench.out / RECORD_NAME).read_bytes(),
                    "application/json",
                    {"Content-Disposition": f'attachment; filename="{RECORD_NAME}"'},
                )
            m = re.fullmatch(r"/api/device/(\d+)\.jpg", u.path)
            if m:
                i = int(m.group(1))
                if i >= len(bench.cfg.device_cameras):
                    return self.json_out({"error": "no such camera"}, 404)
                if bench.state in ("starting", "running", "finishing"):
                    return self.json_out({"error": "recording"}, 409)
                try:
                    r = subprocess.run(
                        [
                            "ffmpeg",
                            "-nostdin",
                            "-loglevel",
                            "error",
                            "-f",
                            "v4l2",
                            "-input_format",
                            "mjpeg",
                            "-video_size",
                            "1280x720",
                            "-i",
                            parse_camera_spec(bench.cfg.device_cameras[i])[0],
                            "-vf",
                            r"select=gte(n\,14)"
                            + ROTATE_FILTERS[
                                parse_camera_spec(bench.cfg.device_cameras[i])[2]
                            ],
                            "-frames:v",
                            "1",
                            "-c:v",
                            "mjpeg",
                            "-f",
                            "image2",
                            "-",
                        ],
                        capture_output=True,
                        timeout=20,
                        check=False,
                    )
                except subprocess.TimeoutExpired:
                    return self.json_out(
                        {"error": "The camera did not answer in 20 s."}, 504
                    )
                if r.returncode or not r.stdout:
                    return self.json_out({"error": "no frame"}, 500)
                return self.send(200, r.stdout, "image/jpeg")
            self.json_out({"error": "not found"}, 404)

        def do_POST(self) -> None:
            u = urlparse(self.path)
            if not self.authed():
                return self.json_out({"error": "forbidden"}, 403)
            n = int(self.headers.get("Content-Length", "0") or 0)
            if n > MAX_CHUNK:
                return self.json_out({"error": "too large"}, 413)
            raw = self.rfile.read(n)
            q = parse_qs(u.query)
            if u.path == "/api/camera/chunk":
                err = bench.camera_chunk(
                    q.get("id", [""])[0],
                    int(q.get("seq", ["-1"])[0]),
                    self.headers.get("Content-Type", ""),
                    raw,
                )
                return self.json_out(
                    {"error": err} if err else {"ok": True}, 409 if err else 200
                )
            try:
                data = json.loads(raw or b"{}")
            except ValueError:
                return self.json_out({"error": "bad json"}, 400)
            err: str | None = None
            if u.path == "/api/start":
                err = bench.start()
            elif u.path == "/api/go":
                err = bench.go(str(data.get("typed", "")))
            elif u.path == "/api/answer":
                err = bench.answer(str(data.get("typed", "")))
            elif u.path == "/api/stop":
                bench.stop()
            elif u.path == "/api/camera/register":
                cam_id, err = bench.camera_register(str(data.get("name", "")))
                if not err:
                    return self.json_out({"ok": True, "id": cam_id})
            elif u.path == "/api/camera/status":
                err = bench.camera_status(
                    str(data.get("id", "")),
                    bool(data.get("recording")),
                    str(data.get("clock", "")),
                )
            elif u.path == "/api/camera/done":
                bench.camera_done(str(data.get("id", "")))
            else:
                return self.json_out({"error": "not found"}, 404)
            self.json_out({"error": err} if err else {"ok": True}, 409 if err else 200)

    return Handler


def _tls_context() -> ssl.SSLContext:
    d = (
        Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
        / "robot-gate"
        / "bench-tls"
    )
    d.mkdir(parents=True, exist_ok=True)
    crt, key = d / "bench.crt", d / "bench.key"
    if not crt.exists():
        names = ["DNS:localhost", "IP:127.0.0.1"] + [
            f"IP:{ip}" for ip in lan_addresses()
        ]
        host = socket.gethostname()
        names.append(f"DNS:{host}")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "825",
                "-subj",
                "/CN=Graft Bench (self-signed)",
                "-keyout",
                str(key),
                "-out",
                str(crt),
                "-addext",
                "subjectAltName=" + ",".join(names),
            ],
            check=True,
            capture_output=True,
        )
        key.chmod(0o600)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    return ctx


def lan_addresses() -> list[str]:
    found: list[str] = []
    try:
        out = subprocess.run(
            ["hostname", "-I"], check=False, capture_output=True, text=True, timeout=3
        ).stdout.split()
    except (OSError, subprocess.TimeoutExpired):
        out = []
    for a in out:
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            continue
        if ip.version == 4 and not ip.is_loopback:
            found.append(a)
    return found


def pick_join_url(urls: list[str]) -> str | None:
    """The address a phone on the same network is most likely to reach: home LAN first, then a tailnet."""

    def rank(u: str) -> int:
        host = urlparse(u).hostname or ""
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return 3
        if ip.is_loopback:
            return 9
        if ip in ipaddress.ip_network("100.64.0.0/10"):
            return 2  # Tailscale / CGNAT
        return 1 if ip.is_private else 4

    candidates = sorted((u for u in urls if rank(u) < 9), key=rank)
    return candidates[0] if candidates else None


def print_qr(url: str) -> None:
    try:
        segno.make(url, error="m").terminal(compact=True, border=2)
    except (
        OSError,
        UnicodeEncodeError,
    ):  # a terminal that cannot show block characters
        print("  (this terminal cannot show the QR code; open the link above instead)")


def serve(
    cfg: BenchConfig,
    host: str = "127.0.0.1",
    port: int = 8765,
    lan: bool = False,
    open_browser: bool = False,
    port_is_default: bool = False,
) -> int:
    bench = Bench(cfg)
    token = secrets.token_urlsafe(24)
    bind = "0.0.0.0" if lan and host == "127.0.0.1" else host
    handler = make_handler(bench, token, secure=lan)
    srv = None
    for candidate in range(port, port + (20 if port_is_default else 1)):
        try:
            srv = ThreadingHTTPServer((bind, candidate), handler)
            port = candidate
            break
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
    if srv is None:
        print(f"Port {port} is in use. Pick another with --port.", file=sys.stderr)
        return 2
    scheme = "http"
    if lan:
        srv.socket = _tls_context().wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    urls = (
        [f"{scheme}://127.0.0.1:{port}/?t={token}"]
        if bind in ("127.0.0.1", "0.0.0.0")
        else []
    )
    if lan:
        urls += [f"{scheme}://{ip}:{port}/?t={token}" for ip in lan_addresses()]
    elif bind not in ("127.0.0.1", "0.0.0.0"):
        urls.append(f"{scheme}://{bind}:{port}/?t={token}")
    banner = "Graft Bench " + (
        "(demo: simulated arm, nothing moves)" if cfg.demo else "(LIVE: real hardware)"
    )
    print(banner)
    print(
        "Open this page"
        + (
            " on any device on your network (accept the self-signed certificate once):"
            if lan
            else ":"
        )
    )
    for u in urls:
        print("  " + u)
    if lan:
        bench.join_url = pick_join_url(urls)
        if bench.join_url:
            print("Or scan this with your phone's camera:")
            print_qr(bench.join_url)
    print(
        f"Records are written to {cfg.out_root.resolve()}/. Ctrl+C stops the server.",
        flush=True,
    )
    if open_browser and urls:
        webbrowser.open(urls[0])
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        bench.shutdown()
        srv.server_close()
    return 0


def verify_cli(run_dir: Path, trusted_key: Path | None, *, require_pq: bool = False) -> int:
    from robot_gate.bench.record import record_profile
    from robot_gate.pqsig import describe

    ok, findings, record = verify_dir(run_dir, trusted_key, require_pq=require_pq)
    if record:
        sig = record.get("signature", {})
        print(f"Record: {run_dir / RECORD_NAME}")
        print(
            f"  mode {record.get('mode')}, robot-gate {record.get('robot_gate_version')}, "
            f"created {record.get('created_at')}, key {sig.get('key_id')} ({sig.get('key_origin')})"
        )
        print(
            f"  {len(record.get('files', {}))} files, {len(record.get('cameras', []))} camera recordings"
        )
        print(f"  signature: {describe(record_profile(record))}")
    if ok:
        print(
            "VERIFIED: the signature holds and every file matches its recorded SHA-256."
        )
        return 0
    print("NOT VERIFIED:")
    for f in findings:
        print("  - " + f)
    return 1


def main_from_args(args: Any) -> int:
    if getattr(args, "video", None):
        from robot_gate.bench.video import make_video

        res = make_video(
            Path(args.video),
            Path(args.video_out) if args.video_out else None,
            tuple(x.strip() for x in args.formats.split(",") if x.strip()),
            args.main_camera,
            story_kind=args.story,
        )
        print("Videos:\n  " + "\n  ".join(res["videos"]))
        print("Stills:\n  " + "\n  ".join(res["stills"]))
        return 0
    if getattr(args, "verify", None):
        return verify_cli(
            Path(args.verify),
            Path(args.trusted_key) if args.trusted_key else None,
            require_pq=bool(getattr(args, "require_pq", False)),
        )
    if (args.check is not None) and (args.run is None):
        print("--check needs --run.", file=sys.stderr)
        return 2
    cfg = BenchConfig(
        out_root=Path(args.out),
        check_cmd=args.check,
        run_cmd=args.run,
        confirm_pattern=args.confirm_pattern,
        pause_services=list(args.pause_service or []),
        device_cameras=list(args.camera or []),
        key_path=Path(args.key) if args.key else None,
        robot=args.robot or "",
        cwd=Path(args.cwd).resolve() if args.cwd else None,
    )
    return serve(
        cfg,
        host=args.host,
        port=args.port or 8765,
        lan=args.lan,
        open_browser=args.open,
        port_is_default=args.port is None,
    )
