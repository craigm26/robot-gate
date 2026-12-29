"""``serve --network-token``: the network token in a file only the gate's account reads."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("rcan.hitl")

import uvicorn  # noqa: E402
from robot_gate import cli, golive, network_token as nt  # noqa: E402
from robot_gate.device_auth import gate_secret_paths  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)
    return make_cell(tmp_path, monkeypatch)


@pytest.fixture()
def serve(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch):
    seen: list = []
    monkeypatch.setattr(uvicorn.Server, "run", lambda self, sockets=None: seen.append(self.config.app))

    def run(*args: str, host: str = "0.0.0.0") -> tuple[int, object]:
        seen.clear()
        rc = cli.main(["serve", "--dir", str(cell.root), "--host", host, "--port", "0", *args])
        return rc, (seen[0] if seen else None)

    return run


def _status(app: object, token: str | None) -> int:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    client = TestClient(app, base_url="http://192.0.2.1", client=("192.0.2.9", 5000))  # another computer
    return client.get("/v1/ready", headers=headers).status_code


def test_it_is_made_once_kept_and_asked_from_other_computers(cell, serve, capsys) -> None:
    rc, app = serve("--network-token")
    assert rc == 0
    path = cell.root / nt.NETWORK_TOKEN_REL
    token = nt.read(cell.root)
    assert token and stat.S_IMODE(path.stat().st_mode) == 0o600
    out = capsys.readouterr()
    assert token not in out.out + out.err, "never in a log: this is not a terminal"
    assert _status(app, token) == 200
    assert _status(app, None) == _status(app, "x" * 43) == 401
    assert "GRAFT_API_TOKEN" not in os.environ, "programs the gate starts do not inherit it"

    assert serve("--network-token")[0] == 0 and nt.read(cell.root) == token
    rc, app = serve("--network-token", "new")
    assert rc == 0 and nt.read(cell.root) != token and _status(app, token) == 401


def test_it_cannot_release_a_hold(cell, serve) -> None:
    _rc, app = serve("--network-token")
    token = nt.read(cell.root)
    headers = {"Authorization": f"Bearer {token}"}
    for peer in ("192.0.2.9", "127.0.0.1"):
        client = TestClient(app, base_url="http://127.0.0.1", client=(peer, 5000))
        client.post("/v1/hold", json={"reason": "test"})
        for extra in ({}, {"X-Graft-Clear-Token": token}):
            assert client.post("/v1/release", json={}, headers={**headers, **extra}).status_code in (401, 403)
        assert client.get("/v1/ready", headers=headers).json()["hold"]["latched"] is True


def test_a_new_token_is_shown_to_a_person_and_not_to_an_agent(monkeypatch, capsys, tmp_path) -> None:
    from robot_gate import phone_cli

    while name := phone_cli.agent_marker():
        monkeypatch.delenv(name)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    cli._print_network_token("the-token", made=True, path=tmp_path)
    assert "the-token" in capsys.readouterr().out
    cli._print_network_token("the-token", made=False, path=tmp_path)
    monkeypatch.setenv("CLAUDECODE", "1")
    cli._print_network_token("the-token", made=True, path=tmp_path)
    assert "the-token" not in capsys.readouterr().out


def test_it_refuses_what_makes_no_sense(cell, serve, monkeypatch, capsys) -> None:
    assert serve("--network-token", host="127.0.0.1")[0] == 2
    assert "Add --host" in capsys.readouterr().err
    assert serve()[0] == 2
    assert "--network-token" in capsys.readouterr().out
    monkeypatch.setenv("GRAFT_API_TOKEN", "made-up")
    assert serve("--network-token")[0] == 2
    assert "Use one of them" in capsys.readouterr().err
    assert not (cell.root / nt.NETWORK_TOKEN_REL).exists()


@pytest.mark.parametrize("bad", ["open", "link", "text", "fifo"])
def test_a_file_that_is_not_the_gates_own_secret_stops_the_start(cell, serve, tmp_path, bad) -> None:
    path = cell.root / nt.NETWORK_TOKEN_REL
    good = nt.make(cell.root)
    if bad == "open":
        path.chmod(0o644)
    elif bad == "text":
        path.write_text("not a token")
    else:
        path.unlink()
        if bad == "link":
            other = tmp_path / "other"
            other.write_text(good)
            other.chmod(0o600)
            path.symlink_to(other)
        else:
            os.mkfifo(path, 0o600)
    with pytest.raises(nt.NetworkTokenError) as err:
        nt.read(cell.root)
    assert good not in str(err.value)
    assert serve("--network-token") == (2, None)
    if bad != "open":  # an open secret file stops every start until its mode is right
        assert serve("--network-token", "new")[0] == 0 and nt.read(cell.root) != good


def test_go_live_reads_it_and_the_environment_comes_first(cell) -> None:
    assert nt.make(cell.root) and cell.root / nt.NETWORK_TOKEN_REL in gate_secret_paths(cell.root, cell.cfg)
    gate = golive.Gate(8785, {})
    assert gate.api_token() == ""
    gate.cell = cell.root
    assert gate.api_token() == nt.read(cell.root)
    gate = golive.Gate(8785, {"GRAFT_API_TOKEN": "from-env"})
    gate.cell = cell.root
    assert gate.api_token() == "from-env"
