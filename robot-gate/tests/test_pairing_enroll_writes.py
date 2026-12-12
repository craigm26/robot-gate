"""An enrollment that pins a key says so truthfully, and one that cannot finish changes nothing
(FV1 F7, FV2-08, FV2-09 second half).

* The phone's record store cannot be opened or locked: refused first, "ROBOT.md was not changed".
* The phone's record cannot be saved after ROBOT.md was replaced: no 500. The reply says the key
  is pinned, the phone's record was not saved, and the phone must pair again; an audit row says so.
* A ROBOT.md that cannot be read as YAML for the edit (a duplicate key, with ruamel): refused
  ``ENROLLMENT_REFUSED`` "ROBOT.md could not be read as YAML. ROBOT.md was not changed.", with an
  audit row, before the cell is made safe.
* ROBOT.md changed by another writer while it was being signed: refused, "ROBOT.md changed while
  it was being signed. ROBOT.md was not changed.", and the other writer's change stays.

Temp cells, throwaway keys, in-process gates. robot-gate is a software check (0 PL/SIL).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone  # noqa: E402
from robot_gate import server as rg_server  # noqa: E402
from robot_gate.manifest import _strip_sig_footer, sign_manifest, verify_manifest_signature  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _begin, _enroll  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _md(cell: SimpleNamespace) -> Path:
    return cell.root / cell.cfg.manifest_path


def _sig_ok(cell: SimpleNamespace) -> bool:
    return verify_manifest_signature(
        _md(cell), cell.root / cell.cfg.public_key_path, expected_kid=cell.cfg.signing_kid
    ).valid


def _pair(cell: SimpleNamespace, principal: str = "approver-new") -> dict[str, Any]:
    got = Phone(principal).pair_with_link(cell.client, _begin(cell)["link"])
    assert got["status"] == 200, got
    return got


def _rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    path = cell.root / cell.cfg.audit_path
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()]


def _last_enroll_row(cell: SimpleNamespace) -> dict[str, Any]:
    return next(r for r in reversed(_rows(cell)) if r.get("event") == "approvers.enroll")


def test_a_record_store_that_cannot_be_locked_is_refused_before_robot_md_changes(cell: SimpleNamespace) -> None:
    got = _pair(cell)
    lock_path = cell.runtime.device_bearers.path.with_name("device_bearers.lock")
    if lock_path.exists():
        lock_path.unlink()
    lock_path.mkdir()
    before = _md(cell).read_bytes()
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 409, r.text
    body = r.json()
    assert body["code"] == "ENROLLMENT_REFUSED"
    assert "ROBOT.md was not changed" in body["reason"]
    assert str(cell.root) not in body["reason"]
    assert _md(cell).read_bytes() == before
    row = _last_enroll_row(cell)
    assert row["decision"] == "DENY" and row["details"]["code"] == "ENROLLMENT_REFUSED"
    # Nothing was used up: once the store can be locked again, the same code enrolls.
    lock_path.rmdir()
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200, r.text
    assert cell.runtime.device_bearers.get(got["device_id"]).provisional is False


def test_a_record_that_cannot_be_saved_after_robot_md_changed_is_said_plainly(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    got = _pair(cell)
    store = cell.runtime.device_bearers

    def no_space(*_a: Any, **_k: Any) -> Any:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(store, "confirm", no_space)
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200, r.text  # never a 500
    body = r.json()
    assert body["manifest_resigned"] is True
    note = body["note"]
    assert "pinned" in note and "record" in note and "pair the phone again" in note
    assert "approver-new" in _md(cell).read_text(encoding="utf-8") and _sig_ok(cell)
    row = _last_enroll_row(cell)
    assert row["decision"] == "ALLOW"
    assert row["details"]["device_record_saved"] is False
    assert row["details"]["device_record_error"] == "OSError"
    monkeypatch.undo()
    dev = cell.runtime.device_bearers.get(got["device_id"])
    assert dev is not None and dev.provisional is True  # not an approver's phone until it pairs again


def test_a_manifest_ruamel_cannot_read_is_refused_before_the_cell_is_made_safe(cell: SimpleNamespace) -> None:
    pytest.importorskip("ruamel.yaml")
    md = _md(cell)
    body = _strip_sig_footer(md.read_text(encoding="utf-8"))[0]
    first = body.splitlines()[0]
    md.write_text(body.replace(first + "\n", first + "\n" + first + "\n", 1), encoding="utf-8")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    assert _sig_ok(cell)
    got = _pair(cell)
    before = md.read_bytes()
    rid = cell.runtime._active_robot_id()
    tier_before = cell.runtime.trust_ladder.get(rid).level
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "ENROLLMENT_REFUSED"
    assert r.json()["reason"].endswith("ROBOT.md could not be read as YAML. ROBOT.md was not changed.")
    assert md.read_bytes() == before
    assert cell.runtime.trust_ladder.get(rid).level == tier_before
    row = _last_enroll_row(cell)
    assert row["decision"] == "DENY" and row["details"]["code"] == "ENROLLMENT_REFUSED"


def test_a_change_made_while_robot_md_was_being_signed_is_never_overwritten(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch
) -> None:
    got = _pair(cell)
    md = _md(cell)
    real = rg_server.sign_manifest_text

    def another_writer(text: str, *a: Any, **k: Any) -> Any:
        md.write_text(md.read_text(encoding="utf-8").replace("organization:", "# edited elsewhere\norganization:", 1),
                      encoding="utf-8")
        return real(text, *a, **k)

    monkeypatch.setattr(rg_server, "sign_manifest_text", another_writer)
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "ENROLLMENT_REFUSED"
    assert "ROBOT.md changed while it was being signed. ROBOT.md was not changed." in r.json()["reason"]
    text = md.read_text(encoding="utf-8")
    assert "# edited elsewhere" in text and "approver-new" not in text
    assert not list(md.parent.glob(".ROBOT.md.tmp-*"))
