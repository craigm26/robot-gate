"""A gate that is on the network (it has GRAFT_API_TOKEN) can still be released at the robot.

* The network token never releases a HOLD. The clear token is its own secret, always written for
  the person at this computer (unless GRAFT_CLEAR_TOKEN gives one).
* The clear token works only from this computer, and only for the console's own steps.
* ``serve --host <one address>`` listens on 127.0.0.1 too, so HearAura's link, go-live and
  ``hold release`` reach the gate. If 127.0.0.1 is taken there, the gate does not start: a HOLD
  must never arrive at another gate.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Iterator

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

sys.path.insert(0, str(Path(__file__).parent))
from hold_support import LOOPBACK, RELEASE, build_cell  # noqa: E402

from robot_gate import phone_cli as pc  # noqa: E402
from robot_gate import phone_link as pl  # noqa: E402
from robot_gate.device_auth import clear_token_paths  # noqa: E402
from robot_gate.server import create_app  # noqa: E402

API = "made-up-network-token-0123456789"
LAN = ("192.168.7.20", 50001)
SRC = Path(__file__).resolve().parents[1] / "src"


def _folder(path: Path) -> Path:
    path.mkdir()
    return path


@pytest.fixture()
def gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    """A cell whose serving gate was given a network token."""
    cell = build_cell(_folder(tmp_path / "c"), monkeypatch)
    rt = tmp_path / "rt"
    rt.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
    monkeypatch.setenv("GRAFT_API_TOKEN", API)
    cell.runtime.shutdown()
    app = create_app(cell.root, cell.cfg, bind_host="192.168.7.5", serving=True)
    out = SimpleNamespace(root=cell.root, app=app, runtime=app.state.runtime, lan=TestClient(app, client=LAN),
                          local=TestClient(app, client=LOOPBACK), bearer={"Authorization": f"Bearer {API}"})
    yield out
    app.state.runtime.shutdown()


def _file_token() -> str:
    return clear_token_paths()[0].read_text(encoding="utf-8").strip()


def test_a_hold_is_released_at_the_robot_with_the_clear_token_alone(gate: SimpleNamespace) -> None:
    assert gate.lan.post("/v1/hold", json={"reason": "glasses"}).json()["hold_latched"] is True
    token = _file_token()
    assert token and token != API
    r = gate.local.post("/v1/release", json=RELEASE, headers={"X-Graft-Clear-Token": token})
    assert r.status_code == 200, r.text
    assert gate.runtime.estop_latched is False


def test_the_network_token_never_releases_a_hold(gate: SimpleNamespace) -> None:
    gate.local.post("/v1/hold", json={"reason": "x"})
    for client in (gate.local, gate.lan):
        for path in ("/v1/release", "/v1/estop/clear"):
            for headers in (gate.bearer, {"X-Graft-Clear-Token": API}, {**gate.bearer, "X-Graft-Clear-Token": API}, {}):
                assert client.post(path, json=RELEASE, headers=headers).status_code in (401, 403), (path, headers)
    assert gate.runtime.estop_latched is True


def test_the_clear_token_does_nothing_from_another_machine(gate: SimpleNamespace) -> None:
    gate.local.post("/v1/hold", json={"reason": "x"})
    clear = {"X-Graft-Clear-Token": _file_token()}
    assert gate.lan.post("/v1/release", json=RELEASE, headers=clear).status_code == 401
    assert gate.lan.post("/v1/release", json=RELEASE, headers={**gate.bearer, **clear}).status_code == 403
    assert gate.runtime.estop_latched is True


def test_the_clear_token_opens_only_the_console_steps(gate: SimpleNamespace) -> None:
    clear = {"X-Graft-Clear-Token": _file_token()}
    assert gate.local.post("/v1/pair/begin", json={}, headers=clear).status_code == 200
    # Everything else that changes something still needs the network token.
    for path in ("/v1/plan/dry-run", "/v1/propose", "/api/memory/recall"):
        assert gate.local.post(path, json={}, headers=clear).status_code == 401, path


def test_a_web_page_from_elsewhere_cannot_use_the_console_steps(gate: SimpleNamespace) -> None:
    gate.local.post("/v1/hold", json={"reason": "x"})
    clear = {"X-Graft-Clear-Token": _file_token(), "Origin": "http://192.168.7.5:8785"}
    assert gate.local.post("/v1/release", json=RELEASE, headers=clear).status_code == 403
    assert gate.runtime.estop_latched is True


def test_a_clear_token_from_the_environment_is_used_and_not_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cell = build_cell(tmp_path, monkeypatch)
    cell.runtime.shutdown()
    (tmp_path / "rt").mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "rt"))
    monkeypatch.setenv("GRAFT_API_TOKEN", API)
    monkeypatch.setenv("GRAFT_CLEAR_TOKEN", "made-up-clear-token")
    app = create_app(cell.root, cell.cfg, bind_host="192.168.7.5", serving=True)
    try:
        local = TestClient(app, client=LOOPBACK)
        local.post("/v1/hold", json={"reason": "x"})
        assert not clear_token_paths()[0].exists()
        assert local.post("/v1/release", json=RELEASE, headers={"X-Graft-Clear-Token": API}).status_code == 401
        assert local.post(
            "/v1/release", json=RELEASE, headers={"X-Graft-Clear-Token": "made-up-clear-token"}
        ).status_code == 200
    finally:
        app.state.runtime.shutdown()


# --- a real `serve --host <one address>` ---------------------------------------------------------
# 127.0.0.2 stands for the network address: `serve` does not count it as loopback.

NET = "127.0.0.2"


def _free_port() -> int:
    with socket.socket() as a:
        a.bind(("0.0.0.0", 0))
        return int(a.getsockname()[1])


def _serve(root: Path, rt: Path, port: int, *extra: str) -> subprocess.Popen:
    env = {**os.environ, "PYTHONPATH": str(SRC), "XDG_RUNTIME_DIR": str(rt), "GRAFT_API_TOKEN": API}
    return subprocess.Popen(
        [sys.executable, "-m", "robot_gate.cli", "serve", "--dir", str(root), "--host", NET, "--port", str(port), *extra],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def _health(host: str, port: int, *, tls: bool) -> dict[str, Any]:
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        c: Any = http.client.HTTPSConnection(host, port, timeout=5, context=ctx)
    else:
        c = http.client.HTTPConnection(host, port, timeout=5)
    try:
        c.request("GET", "/v1/health")
        return json.loads(c.getresponse().read())
    finally:
        c.close()


def _wait(proc: subprocess.Popen, host: str, port: int, *, tls: bool) -> dict[str, Any]:
    end = time.monotonic() + 60
    while True:
        try:
            return _health(host, port, tls=tls)
        except (OSError, http.client.HTTPException):
            assert proc.poll() is None, proc.stdout.read() if proc.stdout else ""
            assert time.monotonic() < end, "the gate did not start"
            time.sleep(0.2)


@pytest.fixture()
def served_cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[SimpleNamespace]:
    cell = build_cell(_folder(tmp_path / "c"), monkeypatch)
    cell.runtime.shutdown()
    rt = tmp_path / "rt"
    rt.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(rt))
    yield SimpleNamespace(root=cell.root, rt=rt)


@pytest.mark.parametrize("tls", [False, True])
def test_a_gate_on_one_address_is_reached_and_released_on_this_computer(served_cell: SimpleNamespace, tls: bool) -> None:
    port = _free_port()
    proc = _serve(served_cell.root, served_cell.rt, port, *(["--tls"] if tls else []))
    try:
        assert _wait(proc, NET, port, tls=tls)["ok"] is True
        # The commands and HearAura's link speak plain HTTP to 127.0.0.1, with TLS on the network too.
        assert _health("127.0.0.1", port, tls=False)["ok"] is True
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        c.request("POST", "/v1/hold", body=b'{"reason":"phone"}', headers={"Content-Type": "application/json"})
        assert json.loads(c.getresponse().read())["hold_latched"] is True
        c.close()
        token, _status, why = pc.find_clear_token(lambda t: pc.prove_clear_token(port, t))
        assert token, why
        status, doc = pl.post_with_clear_token("/v1/release", json.dumps(RELEASE).encode(), token, port, timeout=10.0)
        assert status == 200, doc
    finally:
        proc.terminate()
        out, _ = proc.communicate(timeout=30)
    assert f"http://127.0.0.1:{port}/" in out, out
    assert "Traceback" not in out, out


def test_a_gate_does_not_start_when_another_gate_has_this_computers_address(served_cell: SimpleNamespace) -> None:
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen(1)
        port = int(other.getsockname()[1])
        proc = _serve(served_cell.root, served_cell.rt, port)
        out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 3, out
    assert f"127.0.0.1:{port}" in out and "Nothing was changed." in out
    assert not (served_cell.rt / "graft-clear.token").exists()
