"""POST /v1/pair/cancel (RS3-13, the gate half).

Console only (loopback and the clear token). It ends the open pairing session, so its one-time
code no longer completes, and revokes the session's provisional device. Full devices are never
touched. An optional ``pairing_id`` names the session; another open session is left alone.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Phone  # noqa: E402
from robot_gate.server import create_app  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK, _audit_rows, _begin, _clear, _device, _enroll  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _cancel(cell: SimpleNamespace, body: dict[str, Any] | None = None, *, headers: dict[str, str] | None = None) -> Any:
    c = TestClient(cell.app, client=LOOPBACK)
    return c.post("/v1/pair/cancel", json=body or {}, headers=_clear(cell.app) if headers is None else headers)


def _complete_with_code(cell: SimpleNamespace, code: str) -> Any:
    return cell.client.post("/v1/pair/complete", json={"one_time_code": code, "device_label": "x"})


def test_cancel_ends_the_session_and_revokes_its_provisional_device(cell: SimpleNamespace) -> None:
    begun = _begin(cell)
    res = Phone("approver-c1").pair_with_link(cell.client, begun["link"])
    before = len(_audit_rows(cell.root, cell.cfg))
    r = _cancel(cell, {"pairing_id": begun["pairing_id"]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["cancelled"] is True and body["pairing_id"] == begun["pairing_id"]
    assert body["revoked"] == [res["device_id"]]
    dev = _device(cell, res["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "pairing_cancelled"
    assert cell.client.get("/v1/pair/enrollments").json()["enrollments"] == []
    rows = _audit_rows(cell.root, cell.cfg)[before:]
    assert any(x["event"] == "pair.cancel" and x["decision"] == "ALLOW" for x in rows)
    assert begun["secret"] not in json.dumps(rows)


def test_after_cancel_the_one_time_code_no_longer_completes(cell: SimpleNamespace) -> None:
    begun = _begin(cell, require=False)
    assert _cancel(cell).json()["cancelled"] is True
    r = _complete_with_code(cell, begun["qr"]["one_time_code"])
    assert r.status_code == 401 and r.json()["code"] == "PAIRING_CODE_INVALID", r.text


def test_cancel_never_touches_a_full_device(cell: SimpleNamespace) -> None:
    begun = _begin(cell)
    res = Phone("approver-c2").pair_with_link(cell.client, begun["link"])
    assert _enroll(cell.app, res["pairing_id"], code=res["match_code"]).status_code == 200
    r = _cancel(cell, {"pairing_id": begun["pairing_id"]})
    assert r.status_code == 200 and r.json()["revoked"] == []
    assert _device(cell, res["device_id"])["revoked"] is False


def test_cancel_with_no_open_session_says_so(cell: SimpleNamespace) -> None:
    r = _cancel(cell)
    assert r.status_code == 200 and r.json() == {"cancelled": False, "pairing_id": None, "revoked": []}


def test_cancel_naming_another_session_leaves_the_open_one(cell: SimpleNamespace) -> None:
    begun = _begin(cell, require=False)
    r = _cancel(cell, {"pairing_id": "pair-000000000000"})
    assert r.status_code == 200 and r.json()["cancelled"] is False
    assert _complete_with_code(cell, begun["qr"]["one_time_code"]).status_code == 200


def test_cancel_is_console_only(cell: SimpleNamespace) -> None:
    begun = _begin(cell, require=False)
    # Loopback without the clear token.
    r = _cancel(cell, headers={})
    assert r.status_code in (401, 403), r.text
    # Another machine, even with the API token.
    token = "T" * 32
    app = create_app(cell.root, cell.cfg, bind_host="0.0.0.0", api_token=token)
    remote = TestClient(app, client=("192.168.1.50", 50123))
    r = remote.post("/v1/pair/cancel", json={}, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code in (401, 403), r.text
    app.state.runtime.shutdown()
    # The session is still open.
    assert _complete_with_code(cell, begun["qr"]["one_time_code"]).status_code == 200


def test_a_bad_pairing_id_is_refused(cell: SimpleNamespace) -> None:
    r = _cancel(cell, {"pairing_id": 7})
    assert r.status_code == 422 and r.json()["code"] == "PAIRING_BAD_REQUEST"
