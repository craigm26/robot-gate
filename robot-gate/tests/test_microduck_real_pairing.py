"""End-to-end tests for real-MicroDuck pairing (robotd Unix socket, :7788 bridge, castor duck import, Workbench probe)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_ROOT = Path(__file__).resolve().parents[1]
WORKBENCH_MCP = REPO_ROOT / "scripts" / "workbench-mcp.mjs"
RG_BIN = PKG_ROOT / ".venv" / "bin" / "robot-gate"
OPENCASTOR_ROOT = Path("/home/craigm26/projects/opencastor-runtime")


def _rg_cmd(*args: str) -> list[str]:
    if RG_BIN.is_file():
        return [str(RG_BIN), *args]
    return [sys.executable, "-m", "robot_gate.cli", *args]


class _MockRobotd:
    """Minimal mock Pollen Robotics MicroDuck `robotd` Unix domain socket server."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.received: list[str] = []
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(sock_path))
        self._srv.listen(4)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(0.2)
                buf = b""
                while not self._stop.is_set():
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        msg = json.loads(line.decode("utf-8"))
                        method = str(msg.get("method") or "")
                        self.received.append(method)
                        mid = msg.get("id")
                        if method == "robot.health":
                            resp = {
                                "jsonrpc": "2.0",
                                "id": mid,
                                "result": {
                                    "ok": True,
                                    "loop_hz": 50.0,
                                    "missed_ticks": 0,
                                    "battery": {"volts": 7.4, "percent": 68},
                                    "sensors": {"imu": "ready", "bus": "ok"},
                                    "policies": {
                                        "walk": "alpha_walking.onnx",
                                        "stand": "alpha_stand.onnx",
                                    },
                                    "skills": ["kick_left", "kick_right", "roulade"],
                                    "envelope": {"max_vx_mps": 0.20, "max_vyaw_rps": 1.0},
                                },
                            }
                            conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
                        elif mid is not None:
                            conn.sendall(
                                (json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"ok": True}}) + "\n").encode("utf-8")
                            )


class _MockTcpBridge:
    """Minimal loopback microduck-bridge/1 TCP relay speaking the exact hello handshake."""

    def __init__(self, sock_path: Path, token: str) -> None:
        self.sock_path = sock_path
        self.token = token
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self.port = self._srv.getsockname()[1]
        self._srv.listen(4)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                cli, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(cli,), daemon=True).start()

    def _handle_client(self, cli: socket.socket) -> None:
        with cli:
            cli.settimeout(1.0)
            buf = b""
            while b"\n" not in buf:
                try:
                    chunk = cli.recv(4096)
                except OSError:
                    return
                if not chunk:
                    return
                buf += chunk
            line, rest = buf.split(b"\n", 1)
            try:
                hello = json.loads(line.decode("utf-8"))
            except Exception:
                cli.sendall(b'{"error":"microduck-bridge: malformed hello"}\n')
                return
            if hello.get("token") != self.token:
                cli.sendall(b'{"error":"microduck-bridge: wrong or missing token"}\n')
                return
            cli.sendall(
                b'{"microduck":"v1","bridge":"microduck-bridge/1","deadman_ms":500,"policy_install":false}\n'
            )
            up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            up.settimeout(1.0)
            up.connect(str(self.sock_path))
            with up:
                if rest:
                    up.sendall(rest)
                while not self._stop.is_set():
                    try:
                        data = cli.recv(4096)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not data:
                        break
                    up.sendall(data)
                    # Relay response if request carried an id
                    for raw_line in data.splitlines():
                        try:
                            parsed = json.loads(raw_line.decode("utf-8"))
                        except Exception:
                            continue
                        if "id" in parsed:
                            resp = up.recv(4096)
                            if resp:
                                cli.sendall(resp)


def test_microduck_unix_socket_pair_health_stop(tmp_path: Path) -> None:
    """RP-2: Direct Unix socket pairing (on-robot RK3566 / Armbian) scaffolds signed L0 cell and stops cleanly."""
    sock_path = tmp_path / "robotd.sock"
    cell_dir = tmp_path / "duck-unix-cell"
    rd = _MockRobotd(sock_path)
    rd.start()
    try:
        p_probe = subprocess.run(
            _rg_cmd("microduck", "probe", "--socket", str(sock_path), "--port", "19999", "--json"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_probe.returncode == 0, p_probe.stderr
        probe_data = json.loads(p_probe.stdout)
        assert any(ep["transport"] == "unix" and ep["reachable"] for ep in probe_data["endpoints"])

        p_pair = subprocess.run(
            _rg_cmd("microduck", "pair", "--dir", str(cell_dir), "--socket", str(sock_path), "--json"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_pair.returncode == 0, p_pair.stderr
        pair_data = json.loads(p_pair.stdout)
        assert pair_data["ok"] is True
        assert pair_data["trust_tier"] == "L0_OBSERVE"
        assert pair_data["health"]["loop_hz"] == 50.0
        assert pair_data["software_pl_sil_credit"] == 0

        p_ver = subprocess.run(_rg_cmd("verify", "--dir", str(cell_dir)), capture_output=True, text=True, check=False)
        assert p_ver.returncode == 0, p_ver.stdout + p_ver.stderr

        p_health = subprocess.run(
            _rg_cmd("microduck", "health", "--dir", str(cell_dir), "--json"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_health.returncode == 0, p_health.stderr
        assert json.loads(p_health.stdout)["health"]["battery"]["volts"] == 7.4

        p_stop = subprocess.run(
            _rg_cmd("microduck", "stop", "--dir", str(cell_dir), "--json"),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_stop.returncode == 0, p_stop.stderr
        assert "robot.move" in rd.received and "robot.stop" in rd.received
    finally:
        rd.stop()


def test_microduck_tcp_bridge_token_auth_and_workbench_probe(tmp_path: Path) -> None:
    """RP-2: TCP :7788 bridge rejects wrong token, pairs with valid token without leaking secret, and Workbench detects it."""
    sock_path = tmp_path / "robotd.sock"
    tok_path = tmp_path / "bridge.token"
    token = "microduck-test-secret-token-abcdef123456"
    tok_path.write_text(token + "\n", encoding="utf-8")
    tok_path.chmod(0o600)

    rd = _MockRobotd(sock_path)
    rd.start()
    br = _MockTcpBridge(sock_path, token)
    br.start()
    try:
        cell_dir = tmp_path / "duck-tcp-cell"
        # 1. Wrong token MUST fail closed
        p_bad = subprocess.run(
            _rg_cmd(
                "microduck",
                "pair",
                "--dir",
                str(cell_dir),
                "--host",
                "127.0.0.1",
                "--port",
                str(br.port),
                "--token",
                "wrong-token",
                "--json",
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_bad.returncode != 0
        assert not (cell_dir / "ROBOT.md").exists()

        # 2. Valid token pairs cleanly and never stores raw secret on disk
        p_ok = subprocess.run(
            _rg_cmd(
                "microduck",
                "pair",
                "--dir",
                str(cell_dir),
                "--host",
                "127.0.0.1",
                "--port",
                str(br.port),
                "--token-file",
                str(tok_path),
                "--json",
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_ok.returncode == 0, p_ok.stderr
        pairing_text = (cell_dir / ".robot-gate" / "microduck_pairing.json").read_text(encoding="utf-8")
        assert token not in pairing_text
        assert '"token_stored_in_file": false' in pairing_text

        # 3. Workbench app_probe_hardware discovers the live TCP bridge automatically
        env = dict(os.environ)
        env["GRAFT_MICRODUCK_PORT"] = str(br.port)
        proc = subprocess.Popen(
            ["node", str(WORKBENCH_MCP)],
            cwd=REPO_ROOT,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        msgs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-md-probe", "version": "1.0"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "app_probe_hardware",
                    "arguments": {"workspaceDir": str(cell_dir), "includeNetwork": False},
                },
            },
        ]
        out, _ = proc.communicate("\n".join(json.dumps(m) for m in msgs) + "\n", timeout=20)
        probe_resp = next(json.loads(l) for l in out.splitlines() if '"id":2' in l)
        sc = probe_resp["result"]["structuredContent"]
        assert any(ep["transport"] == "tcp" and ep["port"] == br.port for ep in sc["microduckEndpoints"])
        assert any(d["id"] == "microduck" for d in sc["recommendedDrivers"])
    finally:
        br.stop()
        rd.stop()


def test_castor_duck_manifest_compat_and_import(tmp_path: Path) -> None:
    """RP-3 & RP-4: OpenCastor `castor duck` ROBOT.md parses cleanly and imports into a signed Graft cell (0.20 m/s)."""
    castor_md = tmp_path / "duck.ROBOT.md"
    castor_md.write_text(
        "---\n"
        "robot_name: duck\n"
        "driver: microduck\n"
        "microduck:\n"
        "  transport: tcp\n"
        "  host: microduck.local\n"
        "  port: 7788\n"
        "rcan_version: '3.2'\n"
        "---\n\n"
        "# duck\n\n"
        "A Pollen Robotics Microduck configured by castor duck.\n",
        encoding="utf-8",
    )

    from robot_gate.manifest import load_manifest

    manifest = load_manifest(castor_md)
    emb = manifest.get_embodiment("duck")
    assert emb.dof == 14
    from robot_gate import microduck_facts

    assert emb.max_tcp_velocity_mps == pytest.approx(microduck_facts.MAX_VX_MPS)
    assert emb.min_bus_voltage_v == pytest.approx(microduck_facts.MIN_BATTERY_V)
    assert "biped.walk_waypoint_bounded" in emb.allowed_tools

    out_dir = tmp_path / "imported-duck"
    p_imp = subprocess.run(
        _rg_cmd("microduck", "import-castor", "--from", str(castor_md), "--dir", str(out_dir), "--json"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_imp.returncode == 0, p_imp.stderr
    p_ver = subprocess.run(_rg_cmd("verify", "--dir", str(out_dir)), capture_output=True, text=True, check=False)
    assert p_ver.returncode == 0, p_ver.stdout + p_ver.stderr
    pairing = json.loads((out_dir / ".robot-gate" / "microduck_pairing.json").read_text(encoding="utf-8"))
    assert pairing["host"] == "microduck.local" and pairing["port"] == 7788
