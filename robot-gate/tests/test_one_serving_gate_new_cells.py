"""Commands that write a new cell never write under a serving gate (FV2-04, FV4-10).

`packs install` (with and without --sign), `onboard`, `handover`'s scaffold and the MCP
`scaffold_robot_cell` write a new ROBOT.md and a new cell key. Into a folder whose gate holds the
serve lock they now refuse first: one plain sentence, exit 2, `GATE_ALREADY_SERVING` in JSON
(the MCP tool: the same words in its existing reply), and nothing in the folder changes.
Elsewhere they write and sign ROBOT.md under the manifest lock, like every other writer of it.

Temp folders and throwaway keys only; the serve lock is taken by the test itself, no gate runs.
robot-gate is a software check (0 PL/SIL).
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from robot_gate.cli import main
from robot_gate.gate import SERVE_LOCK_REL, acquire_serve_lock
from robot_gate.manifest import manifest_lock

#: How long another holder keeps the manifest lock in the lock tests.
HOLD_S = 1.5


def _tree(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not root.exists():
        return out
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _sentence(root: Path) -> str:
    return (
        f"No files were written, because a gate serves {root} now (it holds {root / SERVE_LOCK_REL}). "
        "Use another folder, or stop that gate first."
    )


class _Served:
    """Hold ``root``'s serve lock the way a serving gate does, with what it records."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.lock: Any = None

    def __enter__(self) -> "_Served":
        self.root.mkdir(parents=True, exist_ok=True)
        self.lock = acquire_serve_lock(self.root)
        self.lock.write_info(host="127.0.0.1", port=1)
        return self

    def __exit__(self, *exc: Any) -> None:
        self.lock.release()


def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request

    def refuse(*_a: object, **_k: object) -> None:
        raise AssertionError("no outbound network in these tests")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)


COMMANDS: dict[str, Callable[[Path], list[str]]] = {
    "packs-sign": lambda d: ["packs", "install", "benchtop-kitting-and-qc-soarm101", "--dir", str(d), "--sign"],
    "packs": lambda d: ["packs", "install", "benchtop-kitting-and-qc-soarm101", "--dir", str(d)],
    "onboard": lambda d: ["onboard", "--persona", "benchtop", "--quick", "--out", str(d), "--non-interactive"],
    "handover": lambda d: ["handover", "--dir", str(d), "--preset", "ur5e", "--integrator", "Acme",
                           "--engineer", "Jane Doe", "--lang", "en", "--out", str(d.parent / "handover-out")],
}


@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_a_command_that_writes_a_new_cell_refuses_a_served_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], name: str, as_json: bool
) -> None:
    _no_network(monkeypatch)
    root = (tmp_path / "cell").resolve()
    with _Served(root):
        before = _tree(root)
        argv = COMMANDS[name](root) + (["--json"] if as_json else [])
        rc = main(argv)
        out = capsys.readouterr()
        after = _tree(root)
    assert rc == 2, (out.out, out.err)
    assert after == before
    assert not (tmp_path / "handover-out").exists()
    if as_json:
        doc = json.loads(out.out)
        assert doc == {"ok": False, "code": "GATE_ALREADY_SERVING", "error": _sentence(root)}
    else:
        assert out.err.strip() == _sentence(root), out.err
        assert "Traceback" not in out.err


@pytest.mark.parametrize("overwrite", [False, True])
def test_the_mcp_scaffold_refuses_a_served_folder_in_its_reply(tmp_path: Path, overwrite: bool) -> None:
    from robot_gate.mcp_server import _scaffold_robot_cell

    root = (tmp_path / "cell").resolve()
    with _Served(root):
        before = _tree(root)
        res = _scaffold_robot_cell(root, robot_name="Bench Arm", overwrite=overwrite)
        after = _tree(root)
    assert after == before
    assert res["ok"] is False and res["initialized"] is False
    assert res["error"] == _sentence(root)
    assert set(res) == {"ok", "initialized", "error", "existing_files", "hint"}


def _held_while(root: Path, fn: Callable[[], Any]) -> tuple[bool, Any]:
    """Run ``fn`` while another thread holds ``root``'s manifest lock for HOLD_S. Returns
    (ROBOT.md changed while the lock was held, fn's result)."""
    entered = threading.Event()
    seen: dict[str, Any] = {}
    md = root / "ROBOT.md"

    def snap() -> str | None:
        return hashlib.sha256(md.read_bytes()).hexdigest() if md.exists() else None

    def holder() -> None:
        with manifest_lock(root):
            first = snap()
            entered.set()
            time.sleep(HOLD_S)
            seen["changed"] = snap() != first

    root.mkdir(parents=True, exist_ok=True)
    t = threading.Thread(target=holder)
    t.start()
    assert entered.wait(5)
    try:
        result = fn()
    finally:
        t.join(30)
    return bool(seen["changed"]), result


@pytest.mark.parametrize("sign", [True, False])
def test_packs_install_writes_robot_md_under_the_manifest_lock(tmp_path: Path, sign: bool) -> None:
    from robot_gate.skillpacks import install_skill_pack

    root = (tmp_path / "cell").resolve()
    changed, res = _held_while(root, lambda: install_skill_pack("benchtop-kitting-and-qc-soarm101", root, sign=sign))
    assert changed is False
    assert (root / "ROBOT.md").exists() and res["pack_id"] == "benchtop-kitting-and-qc-soarm101"


def test_onboard_writes_robot_md_under_the_manifest_lock(tmp_path: Path) -> None:
    from robot_gate.onboard import run_onboard_cli

    root = (tmp_path / "cell").resolve()
    lines: list[str] = []
    changed, rc = _held_while(
        root,
        lambda: run_onboard_cli(persona="benchtop", mode="quick", out_dir=root, non_interactive=True,
                                output_fn=lines.append),
    )
    assert changed is False and rc == 0
    assert (root / "ROBOT.md").exists()


def test_the_handover_scaffold_writes_robot_md_under_the_manifest_lock(tmp_path: Path) -> None:
    from robot_gate.handover_wizard import _auto_initialize_workspace

    root = (tmp_path / "cell").resolve()
    changed, (cfg, _emb) = _held_while(
        root, lambda: _auto_initialize_workspace(root, preset="ur5e", organization="Acme", kid="acme-1")
    )
    assert changed is False
    assert (root / "ROBOT.md").exists() and cfg.signing_kid == "acme-1"


def test_the_mcp_scaffold_writes_robot_md_under_the_manifest_lock(tmp_path: Path) -> None:
    from robot_gate.mcp_server import _scaffold_robot_cell

    root = (tmp_path / "cell").resolve()
    changed, res = _held_while(root, lambda: _scaffold_robot_cell(root, robot_name="Bench Arm"))
    assert changed is False
    assert res["ok"] is True and (root / "ROBOT.md").exists()


def test_a_folder_no_gate_serves_is_written_as_before(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = (tmp_path / "cell").resolve()
    assert main(COMMANDS["packs-sign"](root) + ["--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["pack_id"] == "benchtop-kitting-and-qc-soarm101"
    assert (root / "ROBOT.md").exists() and (root / ".robot-gate" / "manifest.lock").exists()
