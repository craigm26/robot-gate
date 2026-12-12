"""One serving gate per cell (FIXLIST-gate-2 D: RS1-01, RS1-V02, RS4-05).

Only the gate that ``robot-gate serve`` runs does start-of-gate work: it writes the clear token
file, revokes provisional devices left from an earlier run, retires a full-auto lease and writes
the rows that say so. ``serve`` takes ``.robot-gate/serve.lock`` before it builds anything and
binds its port before any of that work; a second ``serve`` on the cell is refused and changes
nothing. Any other runtime on the cell (the MCP server's, a test's, a command's) changes none of
those files. The bearer store reads its file again when it changed and never loses a revoke.

Temp cells, throwaway keys, mock servos and a temporary runtime folder only. No real gate.
"""

from __future__ import annotations

import json
import os
import socket
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone  # noqa: E402
from robot_gate import cli  # noqa: E402
from robot_gate import server as server_mod  # noqa: E402
from robot_gate.device_auth import DEVICE_BEARERS_REL, DeviceBearerStore, clear_token_paths  # noqa: E402
from robot_gate.mcp_server import RobotGateMCPServer  # noqa: E402
from robot_gate.server import RobotGateRuntime  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_ready import pair_phone  # noqa: E402

LEASE_REL = ".robot-gate/autonomy_lease.json"


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _watched(cell: SimpleNamespace) -> dict[str, Path]:
    return {
        "bearer file": cell.root / DEVICE_BEARERS_REL,
        "audit log": cell.root / cell.cfg.audit_path,
        "token file": clear_token_paths()[0],
        "trust file": cell.root / ".robot-gate" / "trust_ladder.json",
        "ROBOT.md": cell.root / cell.cfg.manifest_path,
    }


def _snapshot(paths: dict[str, Path]) -> dict[str, bytes | None]:
    return {name: (p.read_bytes() if p.exists() else None) for name, p in paths.items()}


def _changed(before: dict[str, bytes | None], paths: dict[str, Path]) -> list[str]:
    after = _snapshot(paths)
    return [name for name in before if before[name] != after[name]]


def _tree(root: Path) -> dict[str, bytes]:
    """Every file under the cell, by its bytes (the second runtime must change none)."""
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def _waiting_phone(cell: SimpleNamespace) -> dict[str, Any]:
    got = pair_phone(cell, Phone("approver-waiting"), confirm=False)
    rec = cell.runtime.device_bearers.get(got["device_id"])
    assert rec is not None and rec.provisional and not rec.revoked
    return got


def _full_auto_lease(cell: SimpleNamespace) -> dict[str, Any]:
    """A lease file as full auto leaves it (only the members retire_stale_lease reads)."""
    from robot_gate.full_auto import FULL_AUTO_AUTH_FACTOR

    doc = {"leaseId": "lease-test-1", "authFactor": FULL_AUTO_AUTH_FACTOR, "revoked": False}
    path = cell.root / LEASE_REL
    path.write_text(json.dumps(doc), encoding="utf-8")
    return doc


# --- a runtime that is not the serving one ---------------------------------------------------


@pytest.mark.parametrize("who", ["mcp_server", "plain_runtime"])
def test_a_second_runtime_on_a_served_cell_changes_nothing(cell: SimpleNamespace, who: str) -> None:
    got = _waiting_phone(cell)
    _full_auto_lease(cell)
    paths = {**_watched(cell), "lease file": cell.root / LEASE_REL}
    before = _snapshot(paths)
    tree_before = _tree(cell.root)
    assert before["token file"] is not None, "the serving gate writes the clear token file"

    if who == "mcp_server":
        other = RobotGateMCPServer(cell.root, cell.cfg).runtime
    else:
        other = RobotGateRuntime(cell.root, cell.cfg)
    try:
        assert _changed(before, paths) == []
        assert _tree(cell.root) == tree_before
        assert other.serving is False
        # The waiting phone is still live and provisional for the serving gate and on disk.
        rec = cell.runtime.device_bearers.verify(got["bearer"])
        assert rec is not None and rec.provisional
        disk = DeviceBearerStore(cell.root / DEVICE_BEARERS_REL, read_only=True)
        assert disk.verify(got["bearer"]) is not None
        # The serving gate still answers its own clear token from the file.
        token = clear_token_paths()[0].read_text(encoding="utf-8").strip()
        assert token == cell.runtime.clear_token
    finally:
        other.shutdown()


def test_a_non_serving_runtime_never_writes_the_bearer_file(cell: SimpleNamespace) -> None:
    other = RobotGateRuntime(cell.root, cell.cfg)
    try:
        with pytest.raises(PermissionError):
            other.device_bearers.issue(label="x", kind="phone")
        assert other.revoke_provisional_devices("test") == []
    finally:
        other.shutdown()


def test_the_serving_runtime_still_does_its_start_of_gate_work(cell: SimpleNamespace) -> None:
    got = _waiting_phone(cell)
    _full_auto_lease(cell)
    token_before = clear_token_paths()[0].read_bytes()
    restarted = RobotGateRuntime(cell.root, cell.cfg, serving=True)
    try:
        dev = restarted.device_bearers.get(got["device_id"])
        assert dev is not None and dev.revoked and dev.revoke_reason == "gate_restarted"
        assert clear_token_paths()[0].read_bytes() != token_before
        lease = json.loads((cell.root / LEASE_REL).read_text(encoding="utf-8"))
        assert lease.get("revoked") is True
    finally:
        restarted.shutdown()


# --- the bearer store reads its file again and keeps every revoke ---------------------------------


def test_the_bearer_store_reads_a_revoke_written_by_another_process(tmp_path: Path) -> None:
    path = tmp_path / ".robot-gate" / "device_bearers.json"
    gate = DeviceBearerStore(path)
    rec, token = gate.issue(label="phone 1", kind="phone")
    assert gate.verify(token) is not None

    other = DeviceBearerStore(path)  # another writer of the same file
    other.revoke(rec.device_id, reason="revoked_elsewhere")

    assert gate.verify(token) is None, "a revoke written to the file holds from the next request"
    # The gate's next save keeps that revoke.
    _rec2, token2 = gate.issue(label="phone 2", kind="phone")
    on_disk = DeviceBearerStore(path, read_only=True)
    assert on_disk.verify(token) is None
    assert on_disk.get(rec.device_id).revoked is True
    assert on_disk.verify(token2) is not None


def test_a_revoke_in_memory_is_never_undone_by_an_older_file(tmp_path: Path) -> None:
    path = tmp_path / ".robot-gate" / "device_bearers.json"
    gate = DeviceBearerStore(path)
    rec, token = gate.issue(label="phone 1", kind="phone")
    old_bytes = path.read_bytes()
    gate.revoke(rec.device_id, reason="revoked_at_console")
    # Something writes back an older copy of the file (the device live again).
    path.write_bytes(old_bytes)
    assert gate.verify(token) is None
    gate.issue(label="phone 2", kind="phone")
    assert DeviceBearerStore(path, read_only=True).get(rec.device_id).revoked is True


def test_a_confirm_after_a_reload_makes_the_device_full(tmp_path: Path) -> None:
    path = tmp_path / ".robot-gate" / "device_bearers.json"
    gate = DeviceBearerStore(path)
    rec, token = gate.issue(label="phone", kind="phone", provisional=True)
    DeviceBearerStore(path).issue(label="another", kind="watch")  # the file changes
    assert gate.confirm(rec.device_id, "approver-x") is not None
    got = gate.verify(token)
    assert got is not None and got.provisional is False
    assert DeviceBearerStore(path, read_only=True).get(rec.device_id).provisional is False


# --- serve: the lock first, the port before the runtime ---------------------------------------------


class _NoUvicorn:
    """Stands in for uvicorn.Server.run: records the call and serves nothing."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import uvicorn

        calls = self.calls

        def fake_run(server_self: Any, sockets: Any = None) -> None:
            calls.append({"sockets": sockets, "config": server_self.config})

        monkeypatch.setattr(uvicorn.Server, "run", fake_run)

        def refuse(*_a: Any, **_k: Any) -> None:
            raise AssertionError("serve must run uvicorn on the socket it bound itself")

        monkeypatch.setattr(uvicorn, "run", refuse)


def _serve_args(root: Path, port: int) -> Any:
    return cli.build_parser().parse_args(["serve", "--dir", str(root), "--host", "127.0.0.1", "--port", str(port)])


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_a_second_serve_on_a_served_cell_is_refused_and_changes_nothing(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _waiting_phone(cell)
    held = server_mod.acquire_serve_lock(cell.root)
    held.write_info(host="127.0.0.1", port=43123)
    fake = _NoUvicorn()
    fake.install(monkeypatch)
    built: list[Any] = []
    monkeypatch.setattr(server_mod, "create_app", lambda *a, **k: built.append(1))
    paths = _watched(cell)
    before = _snapshot(paths)
    try:
        rc = cli._cmd_serve(_serve_args(cell.root, _free_port()))
    finally:
        held.release()
    out = capsys.readouterr()
    assert rc == 2
    assert "GATE_ALREADY_SERVING" in out.err and "43123" in out.err
    assert built == [] and fake.calls == []
    assert _changed(before, paths) == []


def test_a_serve_whose_port_is_taken_changes_nothing_and_lets_go_of_the_lock(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _waiting_phone(cell)
    fake = _NoUvicorn()
    fake.install(monkeypatch)
    taken = socket.socket()
    taken.bind(("127.0.0.1", 0))
    taken.listen(1)
    port = taken.getsockname()[1]
    paths = _watched(cell)
    before = _snapshot(paths)
    try:
        rc = cli._cmd_serve(_serve_args(cell.root, port))
    finally:
        taken.close()
    out = capsys.readouterr()
    assert rc == 3, out
    assert fake.calls == []
    assert _changed(before, paths) == []
    # The lock was let go: nothing serves this cell.
    assert server_mod.serving_gate_info(cell.root) is None


@pytest.mark.parametrize("tls", [False, True])
def test_serve_holds_the_lock_and_binds_its_port_before_it_builds_the_runtime(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, tls: bool
) -> None:
    fake = _NoUvicorn()
    fake.install(monkeypatch)
    port = _free_port()
    seen: dict[str, Any] = {}
    real_create_app = server_mod.create_app

    def spy(*a: Any, **k: Any) -> Any:
        probe = socket.socket()
        try:
            probe.settimeout(2)
            probe.connect(("127.0.0.1", port))
            seen["port_bound"] = True
        except OSError:
            seen["port_bound"] = False
        finally:
            probe.close()
        seen["serving_info"] = server_mod.serving_gate_info(cell.root)
        seen["serving_kw"] = k.get("serving")
        return real_create_app(*a, **k)

    monkeypatch.setattr(server_mod, "create_app", spy)
    serve_args = _serve_args(cell.root, port)
    serve_args.tls = tls
    rc = cli._cmd_serve(serve_args)
    assert rc == 0
    assert seen["port_bound"] is True
    assert seen["serving_kw"] is True
    info = seen["serving_info"]
    assert info is not None and info.get("port") == port and isinstance(info.get("pid"), int)
    assert info.get("tls") is tls  # serve records the scheme it serves: plain http, or TLS with --tls
    assert len(fake.calls) == 1 and fake.calls[0]["sockets"]
    # After serve returns, the lock is free again.
    assert server_mod.serving_gate_info(cell.root) is None


def test_the_serve_lock_records_whether_the_gate_serves_tls(cell: SimpleNamespace) -> None:
    """serve records its scheme, so the agent's stop knows which one to try first. A lock written
    without it (the field is new) reads as before."""
    from robot_gate.gate import serving_gate_info

    held = server_mod.acquire_serve_lock(cell.root)
    try:
        held.write_info(host="127.0.0.1", port=43123)
        assert serving_gate_info(cell.root) == {"pid": os.getpid(), "host": "127.0.0.1", "port": 43123}
        for tls in (True, False):
            held.write_info(host="127.0.0.1", port=43123, tls=tls)
            assert serving_gate_info(cell.root) == {"pid": os.getpid(), "host": "127.0.0.1", "port": 43123, "tls": tls}
    finally:
        held.release()
    assert serving_gate_info(cell.root) is None
