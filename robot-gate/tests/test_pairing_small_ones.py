"""The small ones in pairing (RS1-07, RS1-08, RS1-09, RS1-10, RS1-11, RS1-13).

- A completion or an enrollment that races a new ``pair/begin`` ends in a true reply and leaves
  no live provisional device from the old session.
- Every refusal after a valid one-time code is audited.
- The one-time code is not kept in clear on the session and does not show in ``repr``.
- Uppercasing the one-time code is ASCII only.
- Confirming a key revokes older devices of the same key.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from hitl_support import Phone, rh  # noqa: E402
from robot_gate import pairing as pg  # noqa: E402
from robot_gate import server  # noqa: E402
from robot_gate.pairing import PairingError, PairingManager  # noqa: E402
from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import _audit_rows, _begin, _device, _enroll  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _begin_in_thread(cell: SimpleNamespace, out: dict[str, Any]) -> threading.Thread:
    t = threading.Thread(target=lambda: out.setdefault("begin", _begin(cell)))
    t.start()
    return t


# --- RS1-07 ----------------------------------------------------------------------------------


def test_a_completion_racing_a_new_begin_leaves_no_live_device(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reviewer case: a begin between take() and issue() missed the device it was meant to revoke."""
    first = _begin(cell)
    store = cell.runtime.device_bearers
    real_issue = store.issue
    started = threading.Event()

    def slow_issue(**kw: Any) -> Any:
        started.set()
        time.sleep(0.4)
        return real_issue(**kw)

    monkeypatch.setattr(store, "issue", slow_issue)
    out: dict[str, Any] = {}
    phone_t = threading.Thread(target=lambda: out.setdefault("res", Phone("approver-race").pair_with_link(cell.client, first["link"])))
    phone_t.start()
    assert started.wait(5)
    begin_t = _begin_in_thread(cell, out)
    phone_t.join(20)
    begin_t.join(20)
    res = out["res"]
    dev = _device(cell, res["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "new_pairing_begun", dev
    waiting = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert all(e["pairing_id"] != first["pairing_id"] for e in waiting)


# --- RS1-08 ----------------------------------------------------------------------------------


def test_an_enrollment_racing_a_new_begin_tells_the_truth(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    res = Phone("approver-j2").pair_with_link(cell.client, _begin(cell)["link"])
    real = server.add_approver_to_manifest_text
    entered = threading.Event()

    def slow(text: str, entry: Any) -> str:
        entered.set()
        time.sleep(0.4)
        return real(text, entry)

    monkeypatch.setattr(server, "add_approver_to_manifest_text", slow)
    out: dict[str, Any] = {}
    t = threading.Thread(target=lambda: out.setdefault("r", _enroll(cell.app, res["pairing_id"], code=res["match_code"])))
    t.start()
    assert entered.wait(5)
    begin_t = _begin_in_thread(cell, out)
    t.join(20)
    begin_t.join(20)
    r = out["r"]
    assert r.status_code == 200 and r.json()["enrolled"] is True, r.text
    dev = _device(cell, res["device_id"])
    # The reply says enrolled: the device is confirmed and live, not revoked behind its back.
    assert dev["revoked"] is False and dev["provisional"] is False and dev["principal_id"] == "approver-j2"


def test_an_already_pinned_enrollment_racing_a_new_begin_tells_the_truth(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    res = cell.phone.pair_with_link(cell.client, _begin(cell)["link"])
    assert res["reply"]["enrollment"]["already_pinned"] is True
    store = cell.runtime.device_bearers
    real = store.confirm
    entered = threading.Event()

    def slow_confirm(device_id: str, principal_id: str, **kw: Any) -> Any:
        entered.set()
        time.sleep(0.3)
        return real(device_id, principal_id, **kw)

    monkeypatch.setattr(store, "confirm", slow_confirm)
    out: dict[str, Any] = {}
    t = threading.Thread(target=lambda: out.setdefault("r", _enroll(cell.app, res["pairing_id"], code=res["match_code"])))
    t.start()
    assert entered.wait(5)
    begin_t = _begin_in_thread(cell, out)
    t.join(20)
    begin_t.join(20)
    r = out["r"]
    dev = _device(cell, res["device_id"])
    if r.status_code == 200:
        assert dev["revoked"] is False and dev["provisional"] is False, (r.json(), dev)
    else:
        assert r.json()["code"] == "ENROLLMENT_NOT_FOUND" and dev["revoked"] is True


def test_an_enrollment_whose_device_was_revoked_meanwhile_does_not_claim_full_access(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    res = cell.phone.pair_with_link(cell.client, _begin(cell)["link"])
    store = cell.runtime.device_bearers
    monkeypatch.setattr(store, "confirm", lambda *a, **k: None)  # revoked between the checks
    r = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert r.status_code == 404 and r.json()["code"] == "ENROLLMENT_NOT_FOUND", r.text


# --- RS1-09 ----------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", ["enrollment", "kind"])
def test_every_refusal_after_a_valid_code_is_audited(cell: SimpleNamespace, bad: str) -> None:
    begun = _begin(cell, require=False)
    body: dict[str, Any] = {"one_time_code": begun["qr"]["one_time_code"], "device_label": "x"}
    if bad == "enrollment":
        body["enrollment"] = {"schema": "nope"}
        want = "ENROLLMENT_INVALID"
    else:
        body["kind"] = "toaster"
        want = "PAIRING_BAD_REQUEST"
    before = len(_audit_rows(cell.root, cell.cfg))
    r = cell.client.post("/v1/pair/complete", json=body)
    assert r.status_code == 422 and r.json()["code"] == want, r.text
    rows = _audit_rows(cell.root, cell.cfg)[before:]
    assert any(
        x["event"] == "pair.complete" and x["decision"] == "DENY" and x["details"].get("code") == want for x in rows
    ), rows


# --- RS1-10 ----------------------------------------------------------------------------------


def test_the_one_time_code_is_not_kept_in_clear(cell: SimpleNamespace) -> None:
    begun = _begin(cell)
    code = begun["qr"]["one_time_code"]
    assert isinstance(code, str) and len(code) == 16  # the reply still carries it, once
    sess = next(iter(cell.runtime.pairing._sessions.values()))
    assert code not in repr(sess)
    assert code not in repr(vars(sess))
    assert "one_time_code" not in sess.qr


# --- RS1-11 ----------------------------------------------------------------------------------


def test_uppercasing_is_ascii_only() -> None:
    real = "SSSSIIIISSSSIIII"
    assert pg.normalize_one_time_code(real.lower()) == real
    assert pg.one_time_code_sha256(real.lower()) == pg.one_time_code_sha256(real)
    folded = "ſ" * 4 + "ı" * 4 + "SSSSIIII"  # long s and dotless i: str.upper() gives S and I
    assert pg.one_time_code_sha256(folded) != pg.one_time_code_sha256(real)
    mgr = PairingManager()
    sess, _code, _secret = mgr.begin(gate_url="http://127.0.0.1:8785", tls_sha256=None, ruri="rcan://x", cell_key=None)
    sess.code_sha256 = pg.one_time_code_sha256(real)
    with pytest.raises(PairingError) as err:
        mgr.take(folded)
    assert err.value.code == "PAIRING_CODE_INVALID"
    assert mgr.take(real.lower()) is sess


# --- RS1-13 ----------------------------------------------------------------------------------


def test_confirming_a_key_revokes_older_devices_of_the_same_key(cell: SimpleNamespace) -> None:
    phone = Phone("approver-again", key=rh.HybridKey.generate())
    one = phone.pair_with_link(cell.client, _begin(cell)["link"])
    assert _enroll(cell.app, one["pairing_id"], code=one["match_code"]).status_code == 200
    assert _device(cell, one["device_id"])["revoked"] is False
    other = Phone("approver-other").pair_with_link(cell.client, _begin(cell)["link"])
    assert _enroll(cell.app, other["pairing_id"], code=other["match_code"]).status_code == 200
    # The same phone pairs again (its key is pinned now): confirming it retires the old bearer.
    two = phone.pair_with_link(cell.client, _begin(cell)["link"])
    r = _enroll(cell.app, two["pairing_id"], code=two["match_code"])
    assert r.status_code == 200 and r.json().get("already_pinned") is True, r.text
    old = _device(cell, one["device_id"])
    assert old["revoked"] is True and old["revoke_reason"] == "replaced_by_new_pairing"
    assert _device(cell, two["device_id"])["revoked"] is False
    assert _device(cell, other["device_id"])["revoked"] is False  # another key is not touched
