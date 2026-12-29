"""Stdlib-only client for the Pollen Robotics Microduck `robotd` and OpenCastor `microduck_bridge`.

Wire compatibility (verified against `opencastor-runtime/castor/microduck_bridge.py`
and `duckkit/Sources/DuckKit/DuckRPC.swift`):
  - Direct on-robot transport: Unix domain socket `/run/robotd.sock` (NDJSON JSON-RPC 2.0).
  - LAN transport: TCP `:7788` (`castor.microduck_bridge`) with first-line hello handshake:
      client -> `{"microduck":"v1","token":"<token>"}\\n`
      bridge -> `{"microduck":"v1","bridge":"microduck-bridge/1","deadman_ms":500,...}\\n`
  - Safety stop sequence: sends a zeroed `robot.move` followed immediately by `robot.stop`.
  - The walking envelope (vx, vy, vyaw) comes from `microduck_facts`, the one table of
    Microduck numbers, each with its source and a verified flag.
  - Software gates and bridges carry 0 PL/SIL credit and never replace a hardwired
    power cutoff or ISO 13850 emergency stop.
"""

from __future__ import annotations

import datetime
import json
import math
import os
import socket
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import microduck_facts

DEFAULT_BRIDGE_PORT: int = 7788
DEFAULT_ROBOTD_SOCKET: str = "/run/robotd.sock"
DEFAULT_DISCOVERY_HOSTS: tuple[str, ...] = ("127.0.0.1", "microduck.local", "duckling.local")
HELLO_VERSION: str = "v1"
PAIRING_FILENAME: str = "microduck_pairing.json"

MAX_VX_MPS: float = microduck_facts.MAX_VX_MPS
MAX_VY_MPS: float = microduck_facts.MAX_VY_MPS
MAX_VYAW_RPS: float = microduck_facts.MAX_VYAW_RPS
MAX_MICRODUCK_DURATION_S: float = 5.0
DEFAULT_DRIVE_CADENCE_S: float = 0.05


def clamp_microduck_twist(
    vx: float = 0.0,
    vy: float = 0.0,
    vyaw: float = 0.0,
    duration_s: float = 0.0,
    *,
    max_duration_s: float = MAX_MICRODUCK_DURATION_S,
) -> dict[str, float]:
    """Validate finite numeric inputs and monotonically clamp MicroDuck velocity and duration."""
    for name, val in (("vx", vx), ("vy", vy), ("vyaw", vyaw), ("duration_s", duration_s)):
        if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
            raise ValueError(f"{name} must be a finite number (got {val!r})")
    dur = float(duration_s)
    if dur < 0.0:
        raise ValueError(f"duration_s must be >= 0 (got {duration_s!r})")
    cap_dur = float(max_duration_s)
    if not math.isfinite(cap_dur) or cap_dur <= 0.0:
        cap_dur = MAX_MICRODUCK_DURATION_S
    return {
        "vx": max(-MAX_VX_MPS, min(MAX_VX_MPS, float(vx))),
        "vy": max(-MAX_VY_MPS, min(MAX_VY_MPS, float(vy))),
        "vyaw": max(-MAX_VYAW_RPS, min(MAX_VYAW_RPS, float(vyaw))),
        "duration_s": min(dur, cap_dur),
    }


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_hello_line(token: str) -> bytes:
    payload = json.dumps({"microduck": HELLO_VERSION, "token": str(token)}, separators=(",", ":"))
    return (payload + "\n").encode("utf-8")


@dataclass(frozen=True)
class MicroDuckEndpoint:
    transport: str  # "unix" | "tcp"
    host: str | None = None
    port: int = DEFAULT_BRIDGE_PORT
    socket_path: str = DEFAULT_ROBOTD_SOCKET

    def to_dict(self) -> dict[str, Any]:
        return {
            "transport": self.transport,
            "host": self.host,
            "port": self.port,
            "socket_path": self.socket_path,
        }


class MicroDuckBridgeError(RuntimeError):
    """Raised when pairing, token handshake, or robotd RPC fails closed."""


class MicroDuckBridgeClient:
    """Short-lived, fail-closed JSON-RPC 2.0 NDJSON client for MicroDuck `robotd`."""

    def __init__(
        self,
        *,
        transport: str = "tcp",
        host: str = "microduck.local",
        port: int = DEFAULT_BRIDGE_PORT,
        socket_path: str = DEFAULT_ROBOTD_SOCKET,
        token: str | None = None,
        timeout_s: float = 2.0,
    ) -> None:
        self.transport = str(transport or "tcp").strip().lower()
        if self.transport not in ("tcp", "unix"):
            raise ValueError(f"Unsupported transport '{transport}' (expected 'tcp' or 'unix')")
        self.host = host
        self.port = int(port)
        self.socket_path = str(socket_path)
        self.token = token
        self.timeout_s = float(timeout_s)
        self._sock: socket.socket | None = None
        self._buf: bytes = b""
        self._req_id: int = 0
        self.greeting: dict[str, Any] | None = None

    def __enter__(self) -> MicroDuckBridgeClient:
        self.connect()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def connect(self) -> dict[str, Any] | None:
        if self.transport == "unix":
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(self.timeout_s)
            try:
                sock.connect(self.socket_path)
            except OSError as exc:
                sock.close()
                raise MicroDuckBridgeError(
                    f"Could not connect to robotd Unix socket {self.socket_path}: {exc}"
                ) from exc
            self._sock = sock
            self.greeting = {"transport": "unix", "socket": self.socket_path}
            return self.greeting

        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout_s)
            sock.settimeout(self.timeout_s)
        except OSError as exc:
            raise MicroDuckBridgeError(
                f"Could not connect to microduck-bridge at {self.host}:{self.port}: {exc}"
            ) from exc

        self._sock = sock
        tok = self.token if self.token is not None else os.environ.get("GRAFT_MICRODUCK_TOKEN", "")
        if not tok:
            self.close()
            raise MicroDuckBridgeError(
                "Missing microduck-bridge token (pass --token, --token-file, or set GRAFT_MICRODUCK_TOKEN)"
            )
        try:
            sock.sendall(_build_hello_line(tok))
            greeting = self._read_json_line()
        except Exception as exc:
            self.close()
            if isinstance(exc, MicroDuckBridgeError):
                raise
            raise MicroDuckBridgeError(f"microduck-bridge handshake failed: {exc}") from exc

        if not isinstance(greeting, dict) or greeting.get("error"):
            err = greeting.get("error") if isinstance(greeting, dict) else repr(greeting)
            self.close()
            raise MicroDuckBridgeError(f"microduck-bridge refused handshake: {err}")

        self.greeting = greeting
        return greeting

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._buf = b""

    @property
    def is_connected(self) -> bool:
        return self._sock is not None

    def _read_json_line(self) -> dict[str, Any]:
        if self._sock is None:
            raise MicroDuckBridgeError("Client is not connected")
        max_bytes = 262144
        while b"\n" not in self._buf:
            chunk = self._sock.recv(4096)
            if not chunk:
                raise MicroDuckBridgeError("Connection closed before newline terminator")
            self._buf += chunk
            if len(self._buf) > max_bytes:
                raise MicroDuckBridgeError("Oversized NDJSON frame (>256 KB) refused")
        line, self._buf = self._buf.split(b"\n", 1)
        try:
            obj = json.loads(line.decode("utf-8"))
        except Exception as exc:
            raise MicroDuckBridgeError(f"Invalid JSON line from robotd/bridge: {exc}") from exc
        if not isinstance(obj, dict):
            raise MicroDuckBridgeError("Expected JSON object line from robotd/bridge")
        return obj

    def _send_json(self, obj: dict[str, Any]) -> None:
        if self._sock is None:
            raise MicroDuckBridgeError("Client is not connected")
        raw = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self._sock.sendall(raw)

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        self._req_id += 1
        req_id = self._req_id
        self._send_json(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params if params is not None else {},
            }
        )
        # Skip interleaved notifications (e.g. 50 Hz robot.state) until our response id arrives
        for _ in range(128):
            msg = self._read_json_line()
            if msg.get("id") == req_id:
                if "error" in msg and msg["error"] is not None:
                    raise MicroDuckBridgeError(f"robotd refused '{method}': {msg['error']}")
                return msg.get("result")
        raise MicroDuckBridgeError(f"Timed out waiting for response to '{method}'")

    def health(self) -> dict[str, Any]:
        res = self.call("robot.health", {})
        if not isinstance(res, dict):
            return {"ok": False, "raw": res}
        return res

    def move(self, vx: float, vy: float = 0.0, vyaw: float = 0.0) -> None:
        for name, val in (("vx", vx), ("vy", vy), ("vyaw", vyaw)):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
                raise ValueError(f"{name} must be finite (got {val!r})")
        clamped_vx = max(-MAX_VX_MPS, min(MAX_VX_MPS, float(vx)))
        clamped_vy = max(-MAX_VY_MPS, min(MAX_VY_MPS, float(vy)))
        clamped_vyaw = max(-MAX_VYAW_RPS, min(MAX_VYAW_RPS, float(vyaw)))
        self._send_json(
            {
                "jsonrpc": "2.0",
                "method": "robot.move",
                "params": {"vx": clamped_vx, "vy": clamped_vy, "vyaw": clamped_vyaw},
            }
        )

    def stop(self) -> Any:
        # Exact stop sequence: zeroed robot.move notification, then robot.stop RPC
        self._send_json(
            {
                "jsonrpc": "2.0",
                "method": "robot.move",
                "params": {"vx": 0.0, "vy": 0.0, "vyaw": 0.0},
            }
        )
        return self.call("robot.stop", {})

    def drive(
        self,
        vx: float,
        vy: float = 0.0,
        vyaw: float = 0.0,
        duration_s: float = 0.0,
        *,
        cadence_s: float = DEFAULT_DRIVE_CADENCE_S,
        should_abort: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        """Drive a bounded clamped twist for ``duration_s`` seconds, always ending with ``stop()``."""
        clamped = clamp_microduck_twist(vx, vy, vyaw, duration_s)
        step_s = max(0.01, float(cadence_s))
        ticks = max(1, int(round(clamped["duration_s"] / step_s))) if clamped["duration_s"] > 0.0 else 1
        aborted = False
        sent_ticks = 0
        try:
            for idx in range(ticks):
                if should_abort is not None and should_abort():
                    aborted = True
                    break
                self.move(clamped["vx"], clamped["vy"], clamped["vyaw"])
                sent_ticks += 1
                if clamped["duration_s"] > 0.0 and idx + 1 < ticks:
                    time.sleep(step_s)
        finally:
            self.stop()
        return {
            "ok": not aborted,
            "aborted": aborted,
            "ticks": sent_ticks,
            "clamped": clamped,
            "software_pl_sil_credit": 0,
            "is_hardware_estop": False,
        }


class MockMicroDuckBridgeClient:
    """Injectable offline MicroDuck bridge client for deterministic testing (0 PL/SIL)."""

    #: Nothing real moves: the gate asks for no person's approval (server.microduck_execute).
    simulated = True

    def __init__(
        self,
        *,
        connected: bool = True,
        battery_volts: float = 7.6,
        battery_percent: int = 82,
        loop_hz: float = 50.0,
        fail_health: bool = False,
        fail_move: bool = False,
        simulate_sleep: bool = False,
    ) -> None:
        self._connected = bool(connected)
        self.battery_volts = float(battery_volts)
        self.battery_percent = int(battery_percent)
        self.loop_hz = float(loop_hz)
        self.fail_health = bool(fail_health)
        self.fail_move = bool(fail_move)
        self.simulate_sleep = bool(simulate_sleep)
        self.calls: list[dict[str, Any]] = []
        self.greeting: dict[str, Any] | None = {"transport": "mock", "bridge": "mock-microduck/1"}

    @property
    def is_connected(self) -> bool:
        return self._connected

    def connect(self) -> dict[str, Any]:
        self._connected = True
        return dict(self.greeting or {})

    def close(self) -> None:
        self._connected = False

    def health(self) -> dict[str, Any]:
        self.calls.append({"method": "robot.health"})
        if not self._connected or self.fail_health:
            raise MicroDuckBridgeError("mock microduck bridge unreachable")
        return {
            "ok": True,
            "loop_hz": self.loop_hz,
            "missed_ticks": 0,
            "battery": {"volts": self.battery_volts, "percent": self.battery_percent},
            "sensors": {"imu": "ready", "bus": "ok"},
            "envelope": {
                "max_vx_mps": MAX_VX_MPS,
                "max_vy_mps": MAX_VY_MPS,
                "max_vyaw_rps": MAX_VYAW_RPS,
            },
            "software_pl_sil_credit": 0,
            "is_hardware_estop": False,
        }

    def move(self, vx: float, vy: float = 0.0, vyaw: float = 0.0) -> None:
        if not self._connected or self.fail_move:
            raise MicroDuckBridgeError("mock microduck bridge move failed")
        clamped = clamp_microduck_twist(vx, vy, vyaw, 0.0)
        self.calls.append(
            {
                "method": "robot.move",
                "vx": clamped["vx"],
                "vy": clamped["vy"],
                "vyaw": clamped["vyaw"],
            }
        )

    def stop(self) -> dict[str, Any]:
        self.calls.append({"method": "robot.stop"})
        if not self._connected:
            raise MicroDuckBridgeError("mock microduck bridge disconnected")
        return {"ok": True, "stopped": True, "software_pl_sil_credit": 0, "is_hardware_estop": False}

    def drive(
        self,
        vx: float,
        vy: float = 0.0,
        vyaw: float = 0.0,
        duration_s: float = 0.0,
        *,
        cadence_s: float = DEFAULT_DRIVE_CADENCE_S,
        should_abort: Callable[[], bool] | None = None,
    ) -> dict[str, Any]:
        clamped = clamp_microduck_twist(vx, vy, vyaw, duration_s)
        aborted = False
        sent_ticks = 0
        try:
            if should_abort is not None and should_abort():
                aborted = True
            else:
                self.move(clamped["vx"], clamped["vy"], clamped["vyaw"])
                sent_ticks = 1
                if self.simulate_sleep and clamped["duration_s"] > 0.0:
                    time.sleep(min(clamped["duration_s"], float(cadence_s)))
        finally:
            if self._connected:
                self.stop()
        return {
            "ok": not aborted,
            "aborted": aborted,
            "ticks": sent_ticks,
            "clamped": clamped,
            "software_pl_sil_credit": 0,
            "is_hardware_estop": False,
        }


def resolve_token(token: str | None = None, token_file: str | Path | None = None) -> str | None:
    if token and str(token).strip():
        return str(token).strip()
    if token_file:
        p = Path(token_file).expanduser()
        if p.is_file():
            txt = p.read_text(encoding="utf-8").strip()
            if txt:
                return txt
    env_tok = os.environ.get("GRAFT_MICRODUCK_TOKEN", "").strip()
    return env_tok or None


def probe_microduck_endpoints(
    *,
    hosts: tuple[str, ...] = DEFAULT_DISCOVERY_HOSTS,
    port: int = DEFAULT_BRIDGE_PORT,
    socket_path: str = DEFAULT_ROBOTD_SOCKET,
    timeout_s: float = 0.3,
) -> list[dict[str, Any]]:
    """Read-only probe for local robotd Unix socket and LAN microduck-bridge TCP ports."""
    found: list[dict[str, Any]] = []
    sock_p = Path(socket_path)
    if sock_p.exists():
        reachable = False
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(timeout_s)
            s.connect(str(sock_p))
            s.close()
            reachable = True
        except OSError:
            reachable = False
        found.append(
            {
                "transport": "unix",
                "socket_path": str(sock_p),
                "reachable": reachable,
                "label": f"Local robotd ({sock_p})",
            }
        )

    for host in hosts:
        try:
            s = socket.create_connection((host, int(port)), timeout=timeout_s)
            s.close()
            found.append(
                {
                    "transport": "tcp",
                    "host": host,
                    "port": int(port),
                    "reachable": True,
                    "label": f"microduck-bridge ({host}:{port})",
                }
            )
        except OSError:
            continue
    return found


def save_pairing_metadata(
    workspace_dir: Path,
    *,
    transport: str,
    host: str | None,
    port: int,
    socket_path: str,
    token_file: str | None,
    greeting: dict[str, Any] | None,
    health: dict[str, Any] | None,
) -> Path:
    """Persist non-secret MicroDuck pairing metadata under .robot-gate/microduck_pairing.json."""
    out_path = workspace_dir / ".robot-gate" / PAIRING_FILENAME
    out_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "schema": "graft.microduck_pairing/0.1",
        "paired_at": _utc_now(),
        "transport": transport,
        "host": host,
        "port": int(port),
        "socket_path": socket_path,
        "token_file": str(Path(token_file).expanduser()) if token_file else None,
        "token_env_var": "GRAFT_MICRODUCK_TOKEN",
        "token_stored_in_file": False,
        "greeting": greeting,
        "last_health": health,
        "software_pl_sil_credit": 0,
        "replaces_iso_13850_estop": False,
    }
    out_path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return out_path


def load_pairing_metadata(workspace_dir: Path) -> dict[str, Any] | None:
    p = workspace_dir / ".robot-gate" / PAIRING_FILENAME
    if not p.is_file():
        return None
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None
