"""More of the gate's real replies for the phone build: the states and refusals of fix round 2
(SPEC-PAIRING v2 sections 4, 9 and 10).

Each case drives an in-process gate (``create_app`` on a temporary cell with throwaway keys and
a mock servo bus) into one state, checks the reply, and with ``ROBOT_GATE_READY_FIXTURES_DIR``
set writes it as one JSON file into that folder, in the format of
``tests/test_ready_fixtures.py``::

    ROBOT_GATE_READY_FIXTURES_DIR=<folder> pytest tests/test_ready_fixtures_more.py

Files: ``ready-manifest_invalid.json``, ``ready-l3_not_offered.json`` and ``refusal-<CODE>.json``
for ``DEVICE_BEARER_INVALID``, ``DEVICE_SCOPE_DENIED``, ``CHECK_LOCK_UNAVAILABLE``,
``WATCHDOG_BLOCKED``, ``APPROVALS_UNAVAILABLE``, ``MANIFEST_SIGNATURE_INVALID`` and
``SNAPSHOT_INCOMPLETE``. Device ids, keys, hashes and times come from a temporary gate and mean
nothing outside it.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Cockpit, Phone  # noqa: E402
from robot_gate.gate import CHECK_LOCK_REL  # noqa: E402
from robot_gate.server import FeetechSTS3215Bus  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import _healthy_servos, make_cell  # noqa: E402
from test_pairing_v2 import LOOPBACK, _clear  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone  # noqa: E402

SOURCE = (
    "robot-gate 0.9.0 (feat/phone-link), tests/test_ready_fixtures_more.py: real replies of an "
    "in-process gate (create_app on a temporary cell, throwaway keys, mock servo bus)."
)
DEV = "device bearer"
CONSOLE = "loopback console, no bearer"
CONSOLE_CLEAR = "loopback console with the clear token"

@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    c = make_cell(tmp_path, monkeypatch)
    # The fixtures never show this machine's serial devices: the by-id list is read from an
    # empty folder made for the test.
    from robot_gate.serial_port import choose_servo_port

    by_id = tmp_path / "serial-by-id"
    by_id.mkdir()
    c.runtime.servo_port_choice = choose_servo_port(None, by_id_dir=by_id, dev_dir=by_id)
    return c


def _record(
    cell: SimpleNamespace, name: str, method: str, path: str, body: Any, resp: Any, *,
    auth: str, status: int, code: str | None = None, secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Check one reply and, with the variable set, write it as ``<name>.json``."""
    doc = resp.json()
    assert resp.status_code == status, (name, resp.status_code, doc)
    if code is not None:
        assert doc.get("code") == code, (name, doc)
    out = {
        "_source": SOURCE,
        "request": {"method": method, "path": path, "body": body, "auth": auth},
        "status": resp.status_code,
        "body": doc,
    }
    # No file carries a bearer, a clear token or a path of this machine.
    blob = json.dumps(out)
    assert "rgd_" not in blob and str(cell.root) not in blob, name
    for s in secrets:
        assert s not in blob, name
    folder = os.environ.get("ROBOT_GATE_READY_FIXTURES_DIR")
    if folder:
        dest = Path(folder)
        dest.mkdir(parents=True, exist_ok=True)
        (dest / f"{name}.json").write_text(json.dumps(out, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return doc


def _get_ready(cell: SimpleNamespace, name: str, token: str, *, status: int = 200, code: str | None = None) -> dict[str, Any]:
    r = cell.client.get("/v1/ready", headers=bearer(token))
    return _record(cell, name, "GET", "/v1/ready", None, r, auth=DEV, status=status, code=code)


def _tamper(cell: SimpleNamespace) -> None:
    """Edit a bound after signing, so ROBOT.md no longer verifies."""
    md = cell.root / cell.cfg.manifest_path
    text = md.read_text(encoding="utf-8")
    assert "max_contact_force_n: 25.0" in text
    md.write_text(text.replace("max_contact_force_n: 25.0", "max_contact_force_n: 999.0", 1), encoding="utf-8")
    cell.runtime._ready_cache.clear()


def _to_ready(cell: SimpleNamespace) -> str:
    """Pair the approver's phone and do every step before arming. Returns its bearer."""
    tok = pair_phone(cell, cell.phone)["bearer"]
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    assert console(cell).post("/v1/check", json={"live": True}).json()["passed"] is True
    Cockpit(cell.client, cell.phone).attest()
    r = console(cell).post(
        "/v1/plan/dry-run",
        json={**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False},
    )
    assert r.status_code == 200, r.text
    return tok


def test_ready_manifest_invalid(cell: SimpleNamespace) -> None:
    tok = pair_phone(cell, cell.phone)["bearer"]
    _tamper(cell)
    doc = _get_ready(cell, "ready-manifest_invalid", tok)
    assert doc["next"] == "manifest_invalid" and doc["blocked_by"] == "manifest_signature", doc


def test_ready_l3_not_offered(cell: SimpleNamespace) -> None:
    tok = _to_ready(cell)
    rec = cell.runtime.trust_ladder.get(cell.runtime.hitl.cell_id())
    rec.level = TrustLevel.L3_AUTONOMOUS_FROZEN
    cell.runtime._ready_cache.clear()
    doc = _get_ready(cell, "ready-l3_not_offered", tok)
    assert doc["mode"] == "sim"
    assert doc["next"] == "l3_not_offered" and doc["blocked_by"] == "l3_not_offered", doc
    assert all(s["done"] for s in doc["steps"] if s["id"] != "arm"), doc["steps"]


def test_refusal_device_bearer_invalid(cell: SimpleNamespace) -> None:
    pair_phone(cell, cell.phone)
    r = cell.client.get("/v1/ready", headers=bearer("rgd_" + "x" * 43))
    doc = _record(
        cell, "refusal-DEVICE_BEARER_INVALID", "GET", "/v1/ready", None, r,
        auth="device bearer the gate does not know", status=401, code="DEVICE_BEARER_INVALID",
    )
    assert "phone" not in doc and "steps" not in doc


def test_refusal_device_scope_denied(cell: SimpleNamespace) -> None:
    """A full device whose confirmed key is no longer pinned in ROBOT.md asks for a live check."""
    from robot_gate import pairing
    from robot_gate.manifest import sign_manifest

    tok = pair_phone(cell, cell.phone)["bearer"]
    md = cell.root / cell.cfg.manifest_path

    def drop(safety: dict[str, Any]) -> None:
        safety["hitl_approvers"] = [a for a in safety["hitl_approvers"] if a["principal_id"] != cell.phone.principal_id]

    md.write_text(pairing.edit_manifest_safety_text(md.read_text(encoding="utf-8"), drop), encoding="utf-8")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    cell.runtime._ready_cache.clear()
    assert cell.client.get("/v1/ready", headers=bearer(tok)).json()["phone"]["approver"] is False
    body = {"live": True}
    _record(
        cell, "refusal-DEVICE_SCOPE_DENIED", "POST", "/v1/check", body,
        cell.client.post("/v1/check", json=body, headers=bearer(tok)),
        auth="device bearer whose confirmed key is not pinned", status=403, code="DEVICE_SCOPE_DENIED",
    )


def test_refusal_check_lock_unavailable(cell: SimpleNamespace) -> None:
    """The check lock path is something the gate cannot open as a file."""
    lock = cell.root / CHECK_LOCK_REL
    lock.parent.mkdir(exist_ok=True)
    lock.mkdir()
    body = {"live": True}
    client = TestClient(cell.app, client=LOOPBACK, raise_server_exceptions=False)
    doc = _record(
        cell, "refusal-CHECK_LOCK_UNAVAILABLE", "POST", "/v1/check", body,
        client.post("/v1/check", json=body), auth=CONSOLE, status=503, code="CHECK_LOCK_UNAVAILABLE",
    )
    assert "check.lock" not in json.dumps(doc) and "Errno" not in json.dumps(doc)


def test_refusal_watchdog_blocked(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    tok = _to_ready(cell)
    rt = cell.runtime
    rt.watchdog_url = "http://127.0.0.1:9"  # configured; the probe below never connects
    monkeypatch.setattr(rt, "_watchdog_blocks_motion", lambda: (True, "WATCHDOG_UNREACHABLE (http://127.0.0.1:9): x", {}))
    rt._ready_cache.clear()
    body = {"arm": True, "to_level": 1, "auth_qr_session_id": "qr-test-1"}
    doc = _record(
        cell, "refusal-WATCHDOG_BLOCKED", "POST", "/v1/trust/request-promotion", body,
        cell.client.post("/v1/trust/request-promotion", json=body, headers=bearer(tok)),
        auth=DEV, status=412, code="WATCHDOG_BLOCKED",
    )
    assert "127.0.0.1" not in json.dumps(doc)
    assert not cell.client.get("/v1/pending").json().get("pending")


def test_refusal_approvals_unavailable(cell: SimpleNamespace) -> None:
    """ROBOT.md changed after signing, so the gate cannot read its approvers."""
    tok = _to_ready(cell)
    md = cell.root / cell.cfg.manifest_path
    text = md.read_text(encoding="utf-8")
    md.write_text(text.replace("max_contact_force_n:", "max_contact_force_n:  ", 1), encoding="utf-8")
    cell.runtime._ready_cache.clear()
    body = {"arm": True, "to_level": 1, "auth_qr_session_id": "qr-test-1"}
    _record(
        cell, "refusal-APPROVALS_UNAVAILABLE", "POST", "/v1/trust/request-promotion", body,
        cell.client.post("/v1/trust/request-promotion", json=body, headers=bearer(tok)),
        auth=DEV, status=412, code="APPROVALS_UNAVAILABLE",
    )
    assert not cell.client.get("/v1/pending").json().get("pending")


def test_refusal_manifest_signature_invalid(cell: SimpleNamespace) -> None:
    got = pair_phone(cell, Phone("approver-new-phone"), confirm=False)
    _tamper(cell)
    before = (cell.root / cell.cfg.manifest_path).read_bytes()
    body = {"pairing_id": got["pairing_id"], "match_code": got["match_code"], "tier": "commission", "operator": "phone pair"}
    clear = _clear(cell.app)
    r = TestClient(cell.app, client=LOOPBACK).post("/v1/approvers/enroll", json=body, headers=clear)
    _record(
        cell, "refusal-MANIFEST_SIGNATURE_INVALID", "POST", "/v1/approvers/enroll", body, r,
        auth=CONSOLE_CLEAR, status=409, code="MANIFEST_SIGNATURE_INVALID", secrets=tuple(clear.values()),
    )
    assert (cell.root / cell.cfg.manifest_path).read_bytes() == before


def test_refusal_snapshot_incomplete(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """The tests' mock servo bus, with the last servo not answering."""

    def one_missing(self: Any, **_kw: Any) -> dict[str, Any]:
        res = _healthy_servos()
        servos = [dict(s) for s in res["servos"]]
        servos[-1].update(online=False, status="OFFLINE", voltage_v=0.0, temp_c=0.0, load_ratio=0.0)
        res.update(servos=servos, online_servos=len(servos) - 1, all_healthy=False)
        return res

    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", one_missing)
    profile = cell.root / cell.cfg.hardware_profile_path
    before = profile.read_bytes()
    body = {"live": True}
    doc = _record(
        cell, "refusal-SNAPSHOT_INCOMPLETE", "POST", "/v1/snapshot", body,
        console(cell).post("/v1/snapshot", json=body), auth=CONSOLE, status=409, code="SNAPSHOT_INCOMPLETE",
    )
    assert "answered" in doc["reason"]
    assert profile.read_bytes() == before
