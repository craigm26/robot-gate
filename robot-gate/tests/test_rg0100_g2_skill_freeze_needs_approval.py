"""G2 (R7a): freezing a skill needs a person's signed ``skill.freeze`` approval.

Before: ``POST /v1/skills/freeze`` wrote ``skills/<name>.yaml`` for anything holding the master
token, and the L3 lease trusts a frozen skill file. Now a freeze needs an RCAN AUTHORIZE from a
pinned approver for a ``skill.freeze`` card (``POST /v1/skills/freeze/request``), bound to the
skill's name, the digest of the exact file and the verified plan, used once. The MCP tool
``robot_freeze_skill`` carries no approval and is refused with the same code.

In process: mock servo bus, throwaway keys, nothing moves (the plans run in simulation).
"""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hold_support import build_cell

from robot_gate.bounded_bridge import sha256_canonical
from robot_gate.mcp_server import RobotGateMCPServer

PLAN = {"goal": "hover over the mat", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.12]}]}
CODE = "SKILL_FREEZE_APPROVAL_REQUIRED"


def frozen_skill_digest(file_name: str, content: str) -> str:
    """How the gate names a frozen skill (server._discover_frozen_skills, the L3 lease)."""
    return sha256_canonical({"file": file_name, "content": content})


def _verified(c: Any) -> None:
    """A verified passing plan in this gate (simulation; nothing moves)."""
    assert c.client.post("/v1/plan/dry-run", json=PLAN).json()["approved"] is True
    ex = c.client.post("/v1/plan/execute", json=PLAN).json()
    assert ex["succeeded"] is True, ex


def _skills(c: Any) -> list[str]:
    return c.client.get("/v1/skills").json()["skills"]


def _request(c: Any, name: str) -> dict[str, Any]:
    r = c.client.post("/v1/skills/freeze/request", json={"skill_name": name})
    assert r.status_code == 200, r.text
    return r.json()


def test_a_freeze_without_an_approval_is_refused(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    _verified(c)
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "agent_made"})
    assert r.status_code == 403, r.text
    assert r.json()["code"] == CODE and r.json()["decision"] == "DENY"
    assert _skills(c) == []
    # An empty or made-up approval is refused too.
    for bad in ({}, {"message_id": "x"}):
        r = c.client.post("/v1/skills/freeze", json={"skill_name": "agent_made", "authorization": bad})
        assert r.status_code in (403, 409) and r.json()["decision"] == "DENY", r.text
    assert _skills(c) == []


def test_a_valid_approval_freezes_exactly_the_file_shown(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    _verified(c)
    view = _request(c, "hover_a")
    assert view["tool_name"] == "skill.freeze" and view["pending_auth"]
    assert view["skill_sha256"] == frozen_skill_digest("hover_a.yaml", view["skill_yaml"])
    auth = c.phone.sign(view)
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "hover_a", "authorization": auth})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["principal"] == "approver-phone-1"
    path = c.root / "skills" / "hover_a.yaml"
    assert path.read_text(encoding="utf-8") == view["skill_yaml"]
    # The digest the person approved is the one the gate (and an L3 lease) knows the skill by.
    found = {s["name"]: s["sha256"] for s in c.runtime._discover_frozen_skills()}
    assert found["hover_a"] == view["skill_sha256"] == body["skill_sha256"]
    rows = [json.loads(ln) for ln in (c.root / c.cfg.audit_path).read_text().splitlines() if ln.strip()]
    frozen = [r for r in rows if r["event"] == "skill.frozen"]
    assert frozen[-1]["details"]["principal"] == "approver-phone-1"


def test_an_approval_for_skill_a_cannot_freeze_skill_b(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    _verified(c)
    auth_a = c.phone.sign(_request(c, "skill_a"))
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "skill_b", "authorization": auth_a})
    assert r.status_code in (403, 409) and r.json()["decision"] == "DENY", r.text
    assert r.json()["code"] == "SKILL_FREEZE_MISMATCH"
    # With a card for B waiting, A's approval still cannot freeze B.
    _request(c, "skill_b")
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "skill_b", "authorization": auth_a})
    assert r.status_code == 403 and r.json()["decision"] == "DENY", r.text
    assert _skills(c) == []


def test_an_approval_is_used_once(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    _verified(c)
    view = _request(c, "once")
    auth = c.phone.sign(view)
    assert c.client.post("/v1/skills/freeze", json={"skill_name": "once", "authorization": auth}).status_code == 200
    (c.root / "skills" / "once.yaml").unlink()
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "once", "authorization": auth})
    assert r.status_code == 403 and r.json()["code"] == "HITL_AUTHORIZATION_REPLAYED", r.text
    # Replayed onto a new card for the same name: still refused.
    _request(c, "once")
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "once", "authorization": auth})
    assert r.status_code == 403 and r.json()["code"] == "HITL_AUTHORIZATION_REPLAYED", r.text
    assert _skills(c) == []


def test_a_new_verified_plan_voids_the_approval(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    _verified(c)
    auth = c.phone.sign(_request(c, "moving_target"))
    other = {"goal": "hover a bit higher", "steps": [{"name": "s1", "target_xyz_m": [0.10, 0.0, 0.14]}]}
    assert c.client.post("/v1/plan/dry-run", json=other).json()["approved"] is True
    assert c.client.post("/v1/plan/execute", json=other).json()["succeeded"] is True
    r = c.client.post("/v1/skills/freeze", json={"skill_name": "moving_target", "authorization": auth})
    assert r.status_code in (403, 409) and r.json()["decision"] == "DENY", r.text
    assert _skills(c) == []


def test_frozen_skills_already_on_disk_still_load(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    sdir = c.root / "skills"
    sdir.mkdir()
    text = "schema_version: '1.0'\nskill_name: chess_e2e4\nsteps: []\n"
    (sdir / "chess_e2e4.yaml").write_text(text, encoding="utf-8")
    assert _skills(c) == ["chess_e2e4.yaml"]
    found = c.runtime._discover_frozen_skills()
    assert found == [{"name": "chess_e2e4", "file": "chess_e2e4.yaml",
                      "sha256": frozen_skill_digest("chess_e2e4.yaml", text)}]


def test_the_mcp_freeze_tool_is_refused_with_the_code(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    srv = RobotGateMCPServer(c.root, c.cfg)
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "robot_dry_run_plan", "arguments": PLAN}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "robot_execute_plan", "arguments": PLAN}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "robot_freeze_skill", "arguments": {"skill_name": "mcp_made"}}},
    ]
    out = io.StringIO()
    srv.serve_stdio(inp=io.StringIO("\n".join(json.dumps(r) for r in reqs) + "\n"), out=out)
    by_id = {r["id"]: r for r in (json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip())}
    payload = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert payload["ok"] is False and payload["code"] == CODE, payload
    assert not (c.root / "skills" / "mcp_made.yaml").exists()
