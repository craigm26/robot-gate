"""The replies the Cell Console page reads, recorded from an in-process gate.

``scripts/tests/console-page.test.mjs`` runs the page's own script on these replies, so the page is
never tested against a made-up one. To record them again::

    ROBOT_GATE_CONSOLE_REPLIES=<file> pytest tests/test_console_replies.py

Keys, hashes, device ids and times come from a temporary gate and mean nothing outside it.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402
from hitl_support import Cockpit  # noqa: E402
from test_cell_console import DEMO_KID, _make_workspace  # noqa: E402
from test_glance import _no_serial  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_ready import EVIDENCE_PLAN, bearer, console, pair_phone, set_estop_location  # noqa: E402
from test_stop_means import set_kind  # noqa: E402

from robot_gate import server as server_mod  # noqa: E402

REPLIES = Path(__file__).parent / "fixtures" / "console" / "replies.json"
FIRST_SCREEN = {
    "ready": "/v1/ready",
    "pending": "/v1/pending",
    "moves": "/v1/audit/receipts?event_prefix=bob.&limit=1",
}
DETAILS = {
    "state": "/v1/console/state",
    "audit": "/v1/audit/receipts?limit=40",
    "camera": "/v1/camera/status",
    "enrollments": "/v1/pair/enrollments",
    "full_auto": "/v1/autonomy/full-auto",
    "interop": "/v1/interop/status",
    "fabric": "/v1/sensors/fabric",
    "vault": "/v1/vault/status",
}
#: Kept with everything the Details groups read (the others keep the first screen's replies).
FULL = {"live_check", "ready", "motors_on", "torn_log", "practice"}


def _clean(value: Any, root: Path) -> Any:
    """The same reply without this machine's folder names."""
    return json.loads(json.dumps(value).replace(str(root), "/home/shop/cell"))


class Recorder:
    def __init__(self) -> None:
        self.states: dict[str, dict[str, Any]] = {}
        self.posts: dict[str, dict[str, Any]] = {}
        self.all = os.environ.get("ROBOT_GATE_CONSOLE_REPLIES_ALL") == "1"

    def state(self, c: SimpleNamespace, name: str) -> dict[str, Any]:
        c.runtime._ready_cache.clear()
        out = {}
        for key, path in {**FIRST_SCREEN, **(DETAILS if name in FULL or self.all else {})}.items():
            r = console(c).get(path)
            assert r.status_code == 200, (path, r.text)
            out[key] = _clean(r.json(), c.root)
        self.states[name] = out
        return out

    def post(self, c: SimpleNamespace, name: str, path: str, body: dict[str, Any]) -> dict[str, Any]:
        r = console(c).post(path, json=body)
        self.posts[name] = {"path": path, "status": r.status_code, "body": _clean(r.json(), c.root)}
        return self.posts[name]


def _walk(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rec: Recorder) -> None:
    root = tmp_path / "real"
    root.mkdir()
    c = _no_serial(make_cell(root, monkeypatch), tmp_path)
    rt = c.runtime
    rec.state(c, "pair")
    mine = pair_phone(c, c.phone)
    set_estop_location(c, "bench edge")
    refused = rec.post(c, "ask_motors_refused", "/v1/trust/request-promotion", {"arm": True, "to_level": "L1"})
    assert refused["status"] == 412 and refused["body"]["reason"]
    assert console(c).post("/v1/snapshot", json={"live": True}).status_code == 200
    rec.state(c, "live_check")
    assert rec.post(c, "check_ok", "/v1/check", {"live": True})["body"]["passed"] is True
    Cockpit(c.client, c.phone).attest()
    # What the page sends at L0: the run is recorded and no card is left waiting on the phone.
    dry = rec.post(c, "dry_run_ok", "/v1/plan/dry-run", {**EVIDENCE_PLAN, "expect_tier": "L0_OBSERVE", "draw_card": False})
    assert dry["body"]["approved"] is True and dry["body"]["pending_auth"] is None
    assert rec.state(c, "arm")["ready"]["glance"]["code"] == "arm"
    asked = rec.post(c, "ask_motors_ok", "/v1/trust/request-promotion", {"arm": True, "to_level": "L1"})
    assert asked["status"] == 200 and asked["body"]["decision"] == "PENDING"
    assert rec.state(c, "card_motors")["ready"]["glance"]["code"] == "card_waiting"
    assert rt.mode != "armed"  # asking changed nothing
    rt.hitl._pending.clear()
    assert Cockpit(c.client, c.phone).promote(arm=True).json()["armed"] is True

    rec.post(c, "pose_checked", "/v1/bob/move", {"pose": "inspect_mat", "live_hardware": False})
    rec.state(c, "ready_checked_only")
    ck = Cockpit(c.client, c.phone)
    moved = ck.live_move({"pose": "inspect_mat"})
    assert moved.json()["executed_on_hardware"] is True, moved.json()
    done = rec.state(c, "ready")
    assert done["ready"]["glance"]["code"] == "ready"
    assert done["moves"]["receipts"][-1]["details"]["executed_on_hardware"] is True
    drawn = c.client.post("/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "home"}, "proposer_id": "agent:claude"})
    assert drawn.json()["approved"] is True, drawn.json()
    assert rec.state(c, "card_move")["ready"]["card"]["plan_kind"] == "bob.move"
    rt.hitl._pending.clear()
    assert rec.post(c, "check_refused", "/v1/check", {"live": True})["status"] == 409
    real = time.time
    with monkeypatch.context() as m:
        m.setattr(server_mod.time, "time", lambda: real() + c.cfg.receipt_ttl_s + 5)
        assert rec.state(c, "motors_on")["ready"]["glance"]["code"] == "motors_on"
    assert rec.post(c, "disarm_ok", "/v1/disarm", {})["body"]["armed"] is False
    assert rec.post(c, "demote_ok", "/v1/trust/demote", {"operator": "Operator", "target_level": 0})["body"]["ok"] is True
    held = rec.post(c, "hold_ok", "/v1/hold", {"reason": "console_operator_hold"})
    assert held["body"]["hold_latched"] is True and held["body"]["hold_complete"] is True
    assert rec.state(c, "hold")["ready"]["glance"]["code"] == "hold_latched"
    rt.watchdog_url = "http://127.0.0.1:9"
    assert rec.post(c, "hold_incomplete", "/v1/hold", {"reason": "console_operator_hold"})["body"]["hold_complete"] is False
    rec.state(c, "hold_incomplete")
    rt.watchdog_url = None
    log = c.root / c.cfg.audit_path
    whole = log.read_bytes()
    log.write_bytes(whole + b'{"event": "bob.mo')  # a power cut in the middle of a line
    assert "audit repair" in rec.state(c, "torn_log")["state"]["audit_note"]
    log.write_bytes(whole)
    assert bearer(mine["bearer"])

    none = tmp_path / "none"
    none.mkdir()
    n = _no_serial(make_cell(none, monkeypatch), tmp_path)
    set_kind(n, "none")
    assert console(n).post("/v1/hold", json={"reason": "console_operator_hold"}).status_code == 200
    assert rec.state(n, "hold_no_stop_device")["ready"]["stop_means"]["kind"] == "none"

    demo = tmp_path / "demo"
    demo.mkdir()
    monkeypatch.setenv("BOB_SERIAL_PORT", "/dev/no-servo-port-here")
    app = server_mod.create_app(demo, _make_workspace(demo, DEMO_KID))
    p = SimpleNamespace(root=demo, app=app, client=TestClient(app), runtime=app.state.runtime)
    assert rec.state(p, "practice")["ready"]["robot"]["kind"] == "practice"


def test_the_recorded_replies_are_still_what_the_gate_sends(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rec = Recorder()
    _walk(tmp_path, monkeypatch, rec)
    out = os.environ.get("ROBOT_GATE_CONSOLE_REPLIES")
    if out:
        doc = {"_source": "robot-gate tests/test_console_replies.py: real replies of an in-process gate. "
                          "Never edited by hand.", "states": rec.states, "posts": rec.posts}
        Path(out).write_text(json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
        return
    kept = json.loads(REPLIES.read_text(encoding="utf-8"))
    for name, state in rec.states.items():
        for key, reply in state.items():
            assert sorted(reply) == sorted(kept["states"][name][key]), (name, key)
        assert state["ready"]["glance"]["code"] == kept["states"][name]["ready"]["glance"]["code"], name
        assert state["ready"]["now"] == kept["states"][name]["ready"]["now"], name
    for name, post in rec.posts.items():
        assert (post["status"], sorted(post["body"])) == (
            kept["posts"][name]["status"], sorted(kept["posts"][name]["body"])), name
