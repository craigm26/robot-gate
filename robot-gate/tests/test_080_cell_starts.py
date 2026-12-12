"""A cell made by 0.8.0 starts and works under this gate with no manual step.

Such a cell has a bearer file (records without a pairing id, a provisional flag or a recorded
key), a trust file, a signed ROBOT.md, receipts and an audit log, but no HOLD file and no lock
files. The gate starts unlatched, revokes nothing, leaves ROBOT.md and the trust file as they
are, keeps the 0.8.0 phone an approver, and a live check, a HOLD and its release, and a new
enrollment all work.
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
from test_ready import bearer, ready  # noqa: E402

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

    # The 0.8.0 phone still reads as an approver and may ask for a live check.
    doc = ready(cell, token)
    assert doc["phone"]["approver"] is True and doc["next"] != "manifest_invalid"
    r = cell.client.post("/v1/check", json={"live": True}, headers=bearer(token))
    assert r.status_code == 200 and r.json()["passed"] is True, r.text

    # A HOLD is written to its file and the console release removes it.
    assert console.post("/v1/hold", json={}).status_code == 200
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
    # The 0.8.0 phone of another principal is left alone.
    assert ready(cell, token)["phone"]["approver"] is True
