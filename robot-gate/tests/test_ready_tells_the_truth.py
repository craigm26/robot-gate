"""/v1/ready tells a phone the truth about itself (RS2-03, RS1-04, RS1-06, RS2-12, RS2-19).

- ``phone.approver`` is true only when the key the gate confirmed for that device is pinned in
  the signed ROBOT.md. A device from a session without match codes gets its principal only when
  its enrollment is confirmed.
- A request that carries a device bearer the gate does not know, or has revoked, gets 401
  ``DEVICE_BEARER_INVALID``, not the no-bearer view; the poll that expires its own enrollment
  too.
- For callers without a bearer, ``pair`` counts only phones that are not provisional.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Phone, rh  # noqa: E402
from robot_gate.device_auth import DEVICE_BEARERS_REL  # noqa: E402
from robot_gate.server import create_app  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _clear, _enroll  # noqa: E402
from test_ready import bearer, console, pair_phone, ready, steps_done  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _restart(cell: SimpleNamespace) -> None:
    cell.runtime.shutdown()
    cell.runtime.full_auto.stop_watchdog()
    cell.app = create_app(cell.root, cell.cfg)
    cell.runtime = cell.app.state.runtime
    cell.client = TestClient(cell.app)


def _ready_status(cell: SimpleNamespace, token: str) -> Any:
    return cell.client.get("/v1/ready", headers=bearer(token))


def _pending_for(cell: SimpleNamespace, device_id: str) -> Any:
    return next(e for e in cell.runtime.pairing.pending_enrollments() if e.device_id == device_id)


def _expire_enrollments(cell: SimpleNamespace) -> None:
    clock = cell.runtime.pairing.clock
    cell.runtime.pairing.clock = lambda: clock() + 601


def test_a_legacy_claim_of_a_pinned_principal_is_never_an_approver(cell: SimpleNamespace) -> None:
    """Reviewer case: a phone without match codes claims ``approver-phone-1`` (pinned) with a new
    key. Its enrollment cannot be confirmed and runs out; it must never read as an approver."""
    impostor = Phone("approver-phone-1", key=rh.HybridKey.generate())
    got = pair_phone(cell, impostor, send_client=False)
    dev = next(d for d in cell.runtime.device_bearers.devices() if d["device_id"] == got["device_id"])
    assert dev["principal_id"] is None
    pe = _pending_for(cell, got["device_id"])
    r = _enroll(cell.app, pe.pairing_id, fingerprint=pe.fingerprint)
    assert r.status_code == 409, r.text
    _expire_enrollments(cell)
    doc = ready(cell, got["bearer"])
    assert doc["phone"]["approver"] is False
    assert steps_done(doc)["enroll"] is False
    _restart(cell)
    doc = ready(cell, got["bearer"])
    assert doc["phone"]["approver"] is False and steps_done(doc)["enroll"] is False


def test_a_confirmed_phone_is_an_approver_and_its_key_is_recorded(cell: SimpleNamespace) -> None:
    phone = Phone("approver-new-1")
    got = pair_phone(cell, phone)
    dev = next(d for d in cell.runtime.device_bearers.devices() if d["device_id"] == got["device_id"])
    assert dev["approver_fingerprint"] == phone.fingerprint()
    assert ready(cell, got["bearer"])["phone"]["approver"] is True
    _restart(cell)
    assert ready(cell, got["bearer"])["phone"]["approver"] is True


def test_a_legacy_phone_confirmed_by_fingerprint_is_an_approver(cell: SimpleNamespace) -> None:
    phone = Phone("approver-legacy-7")
    got = pair_phone(cell, phone, send_client=False)
    assert ready(cell, got["bearer"])["phone"]["approver"] is False
    pe = _pending_for(cell, got["device_id"])
    r = _enroll(cell.app, pe.pairing_id, fingerprint=pe.fingerprint)
    assert r.status_code == 200, r.text
    doc = ready(cell, got["bearer"])
    assert doc["phone"]["approver"] is True and steps_done(doc)["enroll"] is True


def test_an_approver_removed_from_robot_md_is_no_longer_an_approver(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, cell.phone)
    assert ready(cell, got["bearer"])["phone"]["approver"] is True
    from robot_gate import pairing
    from robot_gate.manifest import sign_manifest

    md = cell.root / cell.cfg.manifest_path

    def drop(safety: dict[str, Any]) -> None:
        safety["hitl_approvers"] = [a for a in safety["hitl_approvers"] if a["principal_id"] != cell.phone.principal_id]

    md.write_text(pairing.edit_manifest_safety_text(md.read_text(encoding="utf-8"), drop), encoding="utf-8")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    assert ready(cell, got["bearer"])["phone"]["approver"] is False


def test_an_unknown_bearer_gets_401(cell: SimpleNamespace) -> None:
    r = _ready_status(cell, "rgd_" + "x" * 43)
    assert r.status_code == 401, r.text
    assert r.json()["code"] == "DEVICE_BEARER_INVALID"
    assert "phone" not in r.json() and "steps" not in r.json()


def test_a_revoked_bearer_gets_401(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, Phone("approver-new-3"), confirm=False)
    console(cell).post("/v1/pair/revoke", json={"device_id": got["device_id"]}, headers=_clear(cell.app))
    r = _ready_status(cell, got["bearer"])
    assert r.status_code == 401 and r.json()["code"] == "DEVICE_BEARER_INVALID"


def test_the_poll_that_expires_its_own_enrollment_gets_401(cell: SimpleNamespace) -> None:
    """Reviewer case RS2-12: the expiring poll answered with the no-bearer steps."""
    pair_phone(cell, cell.backup)  # another device and pinned approvers exist
    got = pair_phone(cell, Phone("approver-new-2"), confirm=False)
    _expire_enrollments(cell)
    r = _ready_status(cell, got["bearer"])
    assert r.status_code == 401, r.text
    assert r.json()["code"] == "DEVICE_BEARER_INVALID"
    assert "ran out" in r.json()["reason"]
    dev = next(d for d in cell.runtime.device_bearers.devices() if d["device_id"] == got["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "enrollment_expired"


def test_pair_counts_only_phones_for_callers_without_a_bearer(cell: SimpleNamespace) -> None:
    store = cell.runtime.device_bearers
    store.issue(label="watch", kind="watch")
    store.issue(label="agent", kind="agent")
    assert steps_done(ready(cell))["pair"] is False
    got = pair_phone(cell, Phone("approver-new-4"), confirm=False)  # provisional phone
    assert steps_done(ready(cell))["pair"] is False
    r = _enroll(cell.app, got["pairing_id"], code=got["match_code"])
    assert r.status_code == 200, r.text
    assert steps_done(ready(cell))["pair"] is True


def test_a_device_paired_under_080_is_not_an_approvers_phone(cell: SimpleNamespace) -> None:
    """Upgrade (FV2-01): a 0.8.0 record (no pairing id, no recorded key) is never read as an
    approver's phone, even when its principal is pinned: this gate never saw its key confirmed.
    It keeps its bearer for reads, it does not count as paired for callers without a bearer, and
    nothing about it is revoked or rewritten at the start."""
    store = cell.runtime.device_bearers
    rec, token = store.issue(label="iPhone", kind="phone", principal_id=cell.phone.principal_id)
    path = cell.root / DEVICE_BEARERS_REL
    doc = json.loads(path.read_text(encoding="utf-8"))
    for d in doc["devices"]:
        for k in ("pairing_id", "provisional", "approver_fingerprint"):
            d.pop(k, None)
    path.write_text(json.dumps(doc), encoding="utf-8")
    _restart(cell)
    assert json.loads(path.read_text(encoding="utf-8")) == doc
    got = ready(cell, token)
    assert got["phone"]["approver"] is False and steps_done(got)["enroll"] is False
    assert steps_done(ready(cell))["pair"] is False
    assert cell.runtime.device_is_approver(cell.runtime.device_bearers.verify(token)) is False
