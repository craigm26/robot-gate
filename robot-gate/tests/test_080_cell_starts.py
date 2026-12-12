"""A cell made by 0.8.0 starts and works under this gate with no manual step.

Such a cell has a bearer file (records without a pairing id, a provisional flag or a recorded
key), a trust file, a signed ROBOT.md, receipts and an audit log, but no HOLD file and no lock
files. The gate starts unlatched, revokes and rewrites nothing, and leaves ROBOT.md and the trust
file as they are. A live check, a HOLD and its release, and a new enrollment all work.

A phone record made by 0.8.0 is not an approver's phone (FV2-01): this gate never saw its key
confirmed. It keeps its bearer for reads and for HOLD; ``phone.approver`` is false, a live check
from it is refused (403 ``DEVICE_SCOPE_DENIED``), and for callers without a bearer it does not
count as paired. When that phone pairs again with the same key, the enrollment takes the
already-pinned path (ROBOT.md unchanged), the new record is an approver's phone, and the old one
is revoked ``replaced_by_new_pairing``.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Phone  # noqa: E402
from robot_gate.device_auth import DEVICE_BEARERS_REL  # noqa: E402
from robot_gate.server import HOLD_FILE_REL, create_app  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK, _begin, _clear, _enroll  # noqa: E402
from test_ready import bearer, ready, steps_done  # noqa: E402

NEW_FILES = (HOLD_FILE_REL, ".robot-gate/serve.lock", ".robot-gate/manifest.lock", ".robot-gate/check.lock")


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _make_it_080(cell: SimpleNamespace) -> str:
    """Leave the cell the way 0.8.0 left it, with one phone paired and enrolled under 0.8.0."""
    console = TestClient(cell.app, client=LOOPBACK)
    assert console.post("/v1/check", json={"live": True}).json()["passed"] is True  # a receipt
    _rec, token = cell.runtime.device_bearers.issue(label="iPhone", kind="phone", principal_id=cell.phone.principal_id)
    cell.runtime.shutdown()
    cell.runtime.full_auto.stop_watchdog()
    path = cell.root / DEVICE_BEARERS_REL
    doc = json.loads(path.read_text(encoding="utf-8"))
    for d in doc["devices"]:
        for k in ("pairing_id", "provisional", "approver_fingerprint"):
            d.pop(k, None)
    path.write_text(json.dumps(doc), encoding="utf-8")
    for rel in NEW_FILES:
        (cell.root / rel).unlink(missing_ok=True)
    return token


def test_a_080_cell_starts_and_works(cell: SimpleNamespace) -> None:
    token = _make_it_080(cell)
    md = cell.root / cell.cfg.manifest_path
    trust = cell.root / ".robot-gate" / "trust_ladder.json"
    md_before = md.read_bytes()
    trust_before = trust.read_bytes() if trust.exists() else None
    audit_before = (cell.root / cell.cfg.audit_path).read_bytes()

    app = create_app(cell.root, cell.cfg)
    cell.app, cell.runtime, cell.client = app, app.state.runtime, TestClient(app)
    console = TestClient(app, client=LOOPBACK)

    # Started unlatched, revoked nothing, changed neither ROBOT.md nor the trust file, and
    # only added to the audit log.
    assert cell.runtime.estop_latched is False
    assert not (cell.root / HOLD_FILE_REL).exists()
    assert all(not d["revoked"] for d in cell.runtime.device_bearers.devices())
    assert md.read_bytes() == md_before
    assert (trust.read_bytes() if trust.exists() else None) == trust_before
    assert (cell.root / cell.cfg.audit_path).read_bytes().startswith(audit_before)

    # The 0.8.0 phone keeps its reads, but it is not an approver's phone, it may not ask for a
    # live check, and for callers without a bearer it does not count as paired. Nothing about it
    # was rewritten at the start.
    doc = ready(cell, token)
    assert doc["phone"]["approver"] is False and doc["phone"]["provisional"] is False
    assert doc["next"] != "manifest_invalid"
    assert steps_done(ready(cell))["pair"] is False
    r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(token))
    assert r.status_code == 403 and r.json()["code"] == "DEVICE_SCOPE_DENIED", r.text
    assert console.post("/v1/check", json={"live": True}).json()["passed"] is True
    old = json.loads((cell.root / DEVICE_BEARERS_REL).read_text(encoding="utf-8"))["devices"]
    assert all("approver_fingerprint" not in d and "pairing_id" not in d for d in old)

    # A HOLD from the 0.8.0 phone is written to its file and the console release removes it.
    h = cell.client.post("/v1/hold", json={"reason": "from the 0.8.0 phone"}, headers=bearer(token))
    assert h.status_code == 200 and h.json()["hold_latched"] is True, h.text
    assert (cell.root / HOLD_FILE_REL).exists()
    rel = console.post(
        "/v1/release",
        json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
        headers=_clear(app),
    )
    assert rel.status_code == 200, rel.text
    assert not (cell.root / HOLD_FILE_REL).exists() and cell.runtime.estop_latched is False

    # A new phone pairs and is enrolled: ROBOT.md is re-signed under the new manifest lock.
    got = Phone("approver-after-upgrade").pair_with_link(cell.client, _begin(cell)["link"])
    e = _enroll(app, got["pairing_id"], code=got["match_code"])
    assert e.status_code == 200 and e.json()["manifest_resigned"] is True, e.text
    assert (cell.root / ".robot-gate" / "manifest.lock").exists()
    # The 0.8.0 phone of another principal is left alone: still not revoked, still not an approver.
    assert ready(cell, token)["phone"]["approver"] is False


def test_a_080_phone_that_pairs_again_with_its_key_is_an_approver_and_its_old_record_retires(
    cell: SimpleNamespace,
) -> None:
    token = _make_it_080(cell)
    app = create_app(cell.root, cell.cfg)
    cell.app, cell.runtime, cell.client = app, app.state.runtime, TestClient(app)
    old_id = cell.runtime.device_bearers.verify(token).device_id
    md = cell.root / cell.cfg.manifest_path
    md_before = md.read_bytes()
    assert ready(cell, token)["phone"]["approver"] is False

    got = cell.phone.pair_with_link(cell.client, _begin(cell)["link"])  # the same key
    assert got["status"] == 200, got
    e = _enroll(app, got["pairing_id"], code=got["match_code"])
    assert e.status_code == 200, e.text
    assert e.json()["already_pinned"] is True and e.json()["manifest_resigned"] is False
    assert md.read_bytes() == md_before
    assert ready(cell, got["bearer"])["phone"]["approver"] is True
    assert steps_done(ready(cell))["pair"] is True
    old = next(d for d in cell.runtime.device_bearers.devices() if d["device_id"] == old_id)
    assert old["revoked"] is True and old["revoke_reason"] == "replaced_by_new_pairing"
