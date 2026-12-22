"""The small ones on the route (RS2-13, RS2-18, RS2-10, RS2-17, RS2-20, RS2-15).

- Request-time refusal reasons are fixed words: no paths, no exception text.
- Every request-time refusal writes an audit row (coalesced per source, as other refusals).
- The walk over the watched folders is part of the 2 s /v1/ready cache.
- A provisional device's /v1/ready carries only the steps, its own state and the robot's name.
- /v1/ready writes nothing (an enrollment that ran out is revoked: the documented exception).
- draw_card, expect_tier and expect_no_card are accepted only from a loopback caller without a
  device bearer.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Cockpit, Phone  # noqa: E402
from robot_gate.server import create_app  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone, ready  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _audit_rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    p = cell.root / cell.cfg.audit_path
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def _request_arm(cell: SimpleNamespace, token: str | None = None) -> Any:
    return cell.client.post(
        "/v1/trust/request-promotion",
        json={"arm": True, "to_level": 1, "auth_qr_session_id": "q"},
        headers=bearer(token) if token else {},
    )


def _ready_to_request(cell: SimpleNamespace) -> str:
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


# --- RS2-13 and RS2-18 -----------------------------------------------------------------------


@pytest.mark.parametrize("damage", ["receipt_garbage", "public_key_gone"])
def test_request_time_reasons_are_fixed_words_and_are_audited(cell: SimpleNamespace, damage: str) -> None:
    """Reviewer case RS2-13: the 412 reason carried an absolute path or a JSON parser message."""
    tok = _ready_to_request(cell)
    if damage == "receipt_garbage":
        (cell.root / cell.cfg.receipt_path).write_text("{not json", encoding="utf-8")
    else:
        pub = cell.root / cell.cfg.public_key_path
        pub.rename(pub.with_name(pub.name + ".away"))
    cell.runtime._ready_cache.clear()
    before = len(_audit_rows(cell))
    r = _request_arm(cell, tok)
    assert r.status_code == 412, r.text
    body = r.json()
    assert body["code"] in ("LIVE_CHECK_INVALID", "APPROVALS_UNAVAILABLE")
    for text in (body["reason"], body.get("detail") or ""):
        assert str(cell.root) not in text and "/tmp" not in text
        assert "Expecting" not in text and "Error" not in text
    rows = _audit_rows(cell)[before:]
    refused = [x for x in rows if x.get("event") == "trust.request_promotion" and x.get("decision") == "DENY"]
    assert refused and refused[-1]["details"]["code"] == body["code"]


def test_a_hold_refusal_at_request_time_is_fixed_words(cell: SimpleNamespace) -> None:
    tok = _ready_to_request(cell)
    assert cell.client.post("/v1/hold", json={"reason": "operator saw a fault"}).status_code == 200
    r = _request_arm(cell, tok)
    assert r.status_code == 412 and r.json()["code"] == "SOFTWARE_HOLD_LATCHED"
    assert "operator saw a fault" not in r.json()["reason"]


def test_a_statement_request_refusal_is_audited(cell: SimpleNamespace) -> None:
    pair_phone(cell, cell.phone)
    cell.runtime.hitl.spent = None
    before = len(_audit_rows(cell))
    r = cell.client.post("/v1/hitl/estop-attest/request", json={"auth_qr_session_id": "q"})
    assert r.status_code == 412
    rows = _audit_rows(cell)[before:]
    assert any(x.get("event") == "hitl.estop_attest_request" and x.get("decision") == "DENY" for x in rows)


# --- RS2-10 ------------------------------------------------------------------------------------


def test_the_watched_folder_walk_is_cached(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    skills = cell.root / "skills"
    skills.mkdir(exist_ok=True)
    for i in range(300):
        (skills / f"s{i}.yaml").write_text("x: 1\n", encoding="utf-8")
    cell.runtime._ready_cache.clear()
    walks: list[Path] = []
    real = Path.rglob

    def counting(self: Path, pattern: str, *a: Any, **k: Any) -> Any:
        if self == skills:
            walks.append(self)
        return real(self, pattern, *a, **k)

    monkeypatch.setattr(Path, "rglob", counting)
    for _ in range(5):
        ready(cell)
    assert len(walks) == 1


# --- RS2-17 ------------------------------------------------------------------------------------


def test_a_provisional_device_gets_the_short_reply(cell: SimpleNamespace) -> None:
    pair_phone(cell, cell.phone)
    got = pair_phone(cell, Phone("approver-new-5"), confirm=False)
    doc = ready(cell, got["bearer"])
    assert set(doc) == {"schema", "ts_ms", "robot", "phone", "steps", "next", "glance"}, sorted(doc)
    # The glance says only what the rest of this reply says: nothing about HOLD, motors or trust.
    glance = doc["glance"]
    assert (glance["code"], glance["hold"], glance["moving"], glance["stop_kind"]) == ("enroll", None, None, None)
    assert glance["trust"]["tier"] is None and glance["trust"]["motors"] is None
    assert doc["phone"] == {"device_id": got["device_id"], "provisional": True, "approver": False}
    assert set(doc["robot"]) == {"ruri", "cell_id"}
    assert [s["id"] for s in doc["steps"]][:2] == ["pair", "enroll"]
    full = ready(cell)
    assert "approvers" in full and "live_check" in full


# --- RS2-20 ------------------------------------------------------------------------------------


def _tree(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and not p.is_symlink():
            out[str(p.relative_to(root))] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def test_ready_writes_nothing(cell: SimpleNamespace) -> None:
    tok = pair_phone(cell, cell.phone)["bearer"]
    trust = cell.root / ".robot-gate" / "trust_ladder.json"
    # A fresh gate on a cell with no trust file yet: reading /v1/ready creates none.
    cell.runtime.shutdown()
    if trust.exists():
        trust.unlink()
    app = create_app(cell.root, cell.cfg)
    c = TestClient(app)
    before = _tree(cell.root)
    for headers in ({}, bearer(tok)):
        for _ in range(3):
            assert c.get("/v1/ready", headers=headers).status_code == 200
    assert _tree(cell.root) == before
    app.state.runtime.shutdown()


def test_ready_shows_a_lower_tier_on_disk_without_writing(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    rid = rt.hitl.cell_id()
    rec = rt.trust_ladder.get(rid)
    from robot_gate.trust import TrustLevel

    with rt._lock:
        rec.level = TrustLevel.L1_ATOMIC_ASSIST
        rt.trust_ladder._save()
    trust = rt.trust_ladder.state_path
    doc = json.loads(trust.read_text(encoding="utf-8"))
    doc["robots"][rid]["level"] = "L0_OBSERVE"
    if "level" in doc:
        doc["level"] = "L0_OBSERVE"
    trust.write_text(json.dumps(doc), encoding="utf-8")
    before = trust.read_bytes()
    assert ready(cell)["tier"] == "L0_OBSERVE"
    assert trust.read_bytes() == before


# --- RS2-15 ------------------------------------------------------------------------------------


@pytest.mark.parametrize("member", ["draw_card", "expect_tier", "expect_no_card"])
def test_evidence_members_are_refused_from_a_device_bearer(cell: SimpleNamespace, member: str) -> None:
    tok = _ready_to_request(cell)
    body = {**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False}
    body = {k: v for k, v in body.items() if k not in ("draw_card", "expect_tier", "expect_no_card") or k == member}
    if member == "draw_card":
        body["expect_tier"] = "L0_OBSERVE"  # draw_card false needs it; the device may send neither
    r = cell.client.post("/v1/plan/dry-run", json=body, headers=bearer(tok))
    assert r.status_code == 422, r.text
    assert r.json()["code"] == "BODY_INVALID"


def test_evidence_members_are_refused_from_another_machine(cell: SimpleNamespace) -> None:
    token = "T" * 32
    app = create_app(cell.root, cell.cfg, bind_host="0.0.0.0", api_token=token)
    remote = TestClient(app, client=("192.168.1.50", 50123))
    body = {**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "expect_no_card": True, "draw_card": False}
    r = remote.post("/v1/plan/dry-run", json=body, headers=bearer(token))
    assert r.status_code == 422, r.text
    app.state.runtime.shutdown()


def test_evidence_members_are_taken_from_the_console(cell: SimpleNamespace) -> None:
    _ready_to_request(cell)  # its evidence dry run is a loopback caller without a bearer
