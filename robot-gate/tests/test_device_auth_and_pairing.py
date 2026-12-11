"""RG-4 (TLS, per-device bearers, stop routes) and RG-5 (console pairing and approver enrollment).

In-process gates, throwaway keys and a temporary workspace only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

rh = pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Cockpit, Phone  # noqa: E402
from robot_gate.device_auth import (  # noqa: E402
    DeviceBearerStore,
    HoldRateLimiter,
    ensure_self_signed_cert,
    gate_secret_paths,
    required_scope,
    secret_file_problems,
)
from robot_gate.manifest import load_manifest, verify_manifest_signature  # noqa: E402
from robot_gate.pairing import approver_fingerprint, ed25519_jwk_thumbprint  # noqa: E402
from robot_gate.server import _resolve_clear_token, create_app  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import _go_live, make_cell  # noqa: E402

LOOPBACK = ("127.0.0.1", 50001)


def _console(cell: SimpleNamespace) -> TestClient:
    return TestClient(cell.app, client=LOOPBACK)


def _clear(cell: SimpleNamespace) -> dict[str, str]:
    return {"X-Graft-Clear-Token": _resolve_clear_token(cell.app.state)}


def _enrollment(phone: Phone, label: str = "Test phone") -> dict[str, Any]:
    entry = phone.entry()
    ed = base64.b64decode(entry["ed25519_pub"])
    return {
        "schema": "rcan-hitl-approver-enrollment/0.1",
        "principal_id": phone.principal_id,
        "ed25519_pub": entry["ed25519_pub"],
        "pq_pub_sha256": entry["pq_pub_sha256"],
        "fingerprint": approver_fingerprint(ed, entry["pq_pub_sha256"]),
        "purpose": "hitl_approver",
        "key_storage": "keychain-biometric-current-set",
        "device_label": label,
    }


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


# --- RG-4: stop routes --------------------------------------------------------


def test_hold_with_no_token_latches_even_when_a_token_is_configured(cell: SimpleNamespace) -> None:
    app = create_app(cell.root, cell.cfg, api_token="master-token-for-test")
    c = TestClient(app)
    assert c.post("/v1/arm", json={}).status_code == 401  # everything else still needs the bearer
    r = c.post("/v1/hold", json={"reason": "watch_crown"})
    assert r.status_code == 200 and r.json()["hold_latched"] is True
    assert app.state.runtime.estop_latched is True
    r = c.post("/v1/estop", json={"reason": "glasses"})
    assert r.status_code == 200 and r.json()["estop_latched"] is True


def test_a_burst_is_rate_limited_but_the_first_stop_is_always_honoured(cell: SimpleNamespace) -> None:
    c = cell.client
    first = c.post("/v1/hold", json={"reason": "burst"}).json()
    assert first["hold_latched"] is True and first["rate_limited"] is False
    bodies = [c.post("/v1/hold", json={"reason": "burst"}).json() for _ in range(12)]
    limited = [b for b in bodies if b.get("rate_limited")]
    assert limited, "a burst must be rate-limited"
    assert all(b["hold_latched"] is True for b in bodies)  # never refused
    # After the latch is cleared, the next stop from the same source is honoured at once.
    cell.runtime.estop_latched = False
    again = c.post("/v1/hold", json={"reason": "after_clear"}).json()
    assert again["rate_limited"] is False and cell.runtime.estop_latched is True


def test_hold_rate_limiter_unit() -> None:
    lim = HoldRateLimiter(max_events=2, window_s=10.0)
    assert lim.admit("a", latch_clear=False, now_s=0.0) == (True, 0)
    assert lim.admit("a", latch_clear=False, now_s=1.0) == (True, 0)
    assert lim.admit("a", latch_clear=False, now_s=2.0) == (False, 0)
    assert lim.admit("a", latch_clear=True, now_s=3.0) == (True, 1)  # latch clear: always honoured
    assert lim.admit("b", latch_clear=False, now_s=3.0)[0] is True  # per source
    assert lim.admit("a", latch_clear=False, now_s=20.0)[0] is True  # window passed


# --- RG-4: per-device bearers -------------------------------------------------


def test_device_bearer_store_keeps_hashes_only(tmp_path: Path) -> None:
    store = DeviceBearerStore(tmp_path / "bearers.json")
    rec, token = store.issue(label="phone", kind="phone")
    raw = (tmp_path / "bearers.json").read_text()
    assert token not in raw and hashlib.sha256(token.encode()).hexdigest() in raw
    assert stat.S_IMODE((tmp_path / "bearers.json").stat().st_mode) == 0o600
    assert store.verify(token).device_id == rec.device_id
    assert DeviceBearerStore(tmp_path / "bearers.json").verify(token) is not None
    store.revoke(rec.device_id)
    assert store.verify(token) is None
    with pytest.raises(ValueError):
        store.issue(label="g", kind="glasses", scopes=["authorize"])


def test_scope_table() -> None:
    assert required_scope("POST", "/v1/arm") == "authorize"
    assert required_scope("POST", "/v1/plan/dry-run") == "propose"
    assert required_scope("POST", "/v1/autonomy/full-auto/heartbeat") == "heartbeat"
    assert required_scope("POST", "/v1/release") is None
    assert required_scope("POST", "/v1/approvers/enroll") is None
    assert required_scope("POST", "/v1/some/unlisted/route") is None


def test_a_scoped_bearer_cannot_call_arm(cell: SimpleNamespace) -> None:
    _, glasses = cell.runtime.device_bearers.issue(label="glasses", kind="glasses")
    _, agent = cell.runtime.device_bearers.issue(label="agent host", kind="agent")
    rec, phone = cell.runtime.device_bearers.issue(label="phone", kind="phone")
    c = cell.client
    for tok in (glasses, agent):
        r = c.post("/v1/arm", json={}, headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 403 and r.json()["code"] == "DEVICE_SCOPE_DENIED"
        r = c.post("/v1/autonomy/full-auto/activate", json={}, headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 403
    # Glasses can always HOLD (no bearer needed, and theirs is not refused either).
    assert c.post("/v1/hold", json={}, headers={"Authorization": f"Bearer {glasses}"}).json()["hold_latched"] is True
    cell.runtime.estop_latched = False
    # The phone bearer reaches /v1/arm, where the AUTHORIZE (not the bearer) decides: still DENY.
    r = c.post("/v1/arm", json={}, headers={"Authorization": f"Bearer {phone}"})
    assert r.json()["decision"] == "DENY" and r.json()["code"] != "DEVICE_SCOPE_DENIED"
    # No device bearer may call a console route, and a revoked one is refused outright.
    r = c.post("/v1/release", json={}, headers={"Authorization": f"Bearer {phone}"})
    assert r.status_code == 403 and r.json()["code"] == "DEVICE_SCOPE_DENIED"
    cell.runtime.device_bearers.revoke(rec.device_id)
    r = c.post("/v1/plan/dry-run", json={}, headers={"Authorization": f"Bearer {phone}"})
    assert r.status_code == 401 and r.json()["code"] == "DEVICE_BEARER_INVALID"


def test_device_bearer_works_on_a_token_protected_gate(cell: SimpleNamespace) -> None:
    app = create_app(cell.root, cell.cfg, api_token="master-token-for-test")
    _, phone = app.state.runtime.device_bearers.issue(label="phone", kind="phone")
    c = TestClient(app)
    r = c.post("/v1/plan/dry-run", json={"kind": "bob.move", "args": {"pose": "ready"}}, headers={"Authorization": f"Bearer {phone}"})
    assert r.status_code == 200, r.json()


# --- RG-4: TLS and key modes --------------------------------------------------


def test_self_signed_cert_made_once_with_a_private_key(tmp_path: Path) -> None:
    cert, key, fp, created = ensure_self_signed_cert(tmp_path / "tls", hostnames=["localhost", "cell.local"], ip_addresses=["127.0.0.1"])
    assert created and len(fp) == 64
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    cert2, key2, fp2, created2 = ensure_self_signed_cert(tmp_path / "tls")
    assert (cert2, key2, fp2, created2) == (cert, key, fp, False)


def test_tls_fingerprint_is_console_only(cell: SimpleNamespace) -> None:
    app = create_app(cell.root, cell.cfg, tls_sha256="ab" * 32)
    assert TestClient(app).get("/v1/console/tls").status_code == 403  # not loopback
    con = TestClient(app, client=LOOPBACK)
    assert con.get("/v1/console/tls").status_code == 401  # no clear token
    r = con.get("/v1/console/tls", headers={"X-Graft-Clear-Token": _resolve_clear_token(app.state)})
    assert r.status_code == 200 and r.json()["sha256"] == "ab" * 32


def test_secret_file_modes_are_checked(cell: SimpleNamespace) -> None:
    key = cell.root / cell.cfg.private_key_path
    assert secret_file_problems(gate_secret_paths(cell.root, cell.cfg)) == []
    os.chmod(key, 0o644)
    problems = secret_file_problems(gate_secret_paths(cell.root, cell.cfg))
    assert problems and key.name in problems[0]


def test_serve_refuses_group_readable_keys(cell: SimpleNamespace, capsys: pytest.CaptureFixture[str]) -> None:
    from robot_gate import cli

    os.chmod(cell.root / cell.cfg.private_key_path, 0o640)
    args = argparse.Namespace(dir=str(cell.root), host="127.0.0.1", port=0, tls=False, tls_san=None, open=False,
                              watchdog_url=None, no_watchdog_pusher=True)
    assert cli._cmd_serve(args) == 2
    assert "group- or world-readable" in capsys.readouterr().err


# --- RG-5: pairing and enrollment ---------------------------------------------


def test_enrollment_is_refused_without_the_clear_token(cell: SimpleNamespace) -> None:
    con = _console(cell)
    assert con.post("/v1/approvers/enroll", json={"tier": "commission"}).status_code == 401
    assert con.post("/v1/pair/begin", json={}).status_code == 401
    # Not at the console (not loopback), even with the token.
    r = cell.client.post("/v1/pair/begin", json={}, headers=_clear(cell))
    assert r.status_code == 403


def test_pair_enroll_flow_pins_the_key_and_resigns(cell: SimpleNamespace) -> None:
    con = _console(cell)
    _go_live(cell)
    assert cell.runtime.trust_ladder.get("so_arm101").level == TrustLevel.L1_ATOMIC_ASSIST
    begin = con.post("/v1/pair/begin", json={}, headers=_clear(cell))
    assert begin.status_code == 200, begin.json()
    qr = begin.json()["qr"]
    assert qr["schema"] == "robot-gate.pairing/0.1" and qr["ruri"].startswith("rcan://")
    assert qr["cell_ed25519_pub"] and qr["one_time_code"]
    assert begin.json()["qr_svg_data_uri"].startswith("data:image/svg+xml")

    new_phone = Phone("approver-phone-new")
    done = cell.client.post(
        "/v1/pair/complete",
        json={"one_time_code": qr["one_time_code"], "device_label": "New phone", "enrollment": _enrollment(new_phone)},
    )
    assert done.status_code == 200, done.json()
    body = done.json()
    assert body["bearer"].startswith("rgd_") and "authorize" in body["scopes"]
    fp = body["enrollment"]["fingerprint"]
    # Single use.
    again = cell.client.post("/v1/pair/complete", json={"one_time_code": qr["one_time_code"]})
    assert again.status_code == 401 and again.json()["code"] == "PAIRING_CODE_USED"
    # Nothing is pinned before the console confirms.
    assert "approver-phone-new" not in (cell.root / "ROBOT.md").read_text()
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert listed[0]["fingerprint"] == fp

    pid = body["enrollment"]["pairing_id"]
    bad = con.post("/v1/approvers/enroll", json={"pairing_id": pid, "fingerprint": "00" * 32, "tier": "commission"}, headers=_clear(cell))
    assert bad.status_code == 409 and bad.json()["code"] == "FINGERPRINT_MISMATCH"
    no_tier = con.post("/v1/approvers/enroll", json={"pairing_id": pid, "fingerprint": fp}, headers=_clear(cell))
    assert no_tier.status_code == 403
    ok = con.post("/v1/approvers/enroll", json={"pairing_id": pid, "fingerprint": fp, "tier": "commission"}, headers=_clear(cell))
    assert ok.status_code == 200, ok.json()
    assert ok.json()["trust_level"] == "L0_OBSERVE" and ok.json()["mode"] != "armed"

    md = cell.root / "ROBOT.md"
    assert verify_manifest_signature(md, cell.root / cell.cfg.public_key_path, expected_kid=cell.cfg.signing_kid).valid
    entries = load_manifest(md).data["safety"]["hitl_approvers"]
    assert any(e["principal_id"] == "approver-phone-new" and e["key_storage"] == "keychain-biometric-current-set" for e in entries)
    pinned = {a.principal_id for a in cell.runtime.hitl.approvers()}
    assert {"approver-phone-1", "approver-laptop-backup", "approver-phone-new"} <= pinned
    # The new approver can now sign approvals the gate accepts.
    cock = Cockpit(cell.client, new_phone)
    cock.attest()
    # The phone's bearer was tied to its principal.
    devs = cell.client.get("/v1/pair/devices").json()["devices"]
    assert any(d["principal_id"] == "approver-phone-new" for d in devs)


def test_enrollment_rejects_a_tampered_payload(cell: SimpleNamespace) -> None:
    con = _console(cell)
    code = con.post("/v1/pair/begin", json={}, headers=_clear(cell)).json()["qr"]["one_time_code"]
    payload = _enrollment(Phone("p2"))
    payload["fingerprint"] = "11" * 32
    r = cell.client.post("/v1/pair/complete", json={"one_time_code": code, "enrollment": payload})
    assert r.status_code == 422 and r.json()["code"] == "ENROLLMENT_INVALID"


def test_principal_defaults_to_the_jwk_thumbprint() -> None:
    from robot_gate.pairing import entry_from_enrollment

    phone = Phone("x")
    payload = _enrollment(phone)
    payload.pop("principal_id")
    entry, _ = entry_from_enrollment(payload)
    assert entry["principal_id"] == ed25519_jwk_thumbprint(base64.b64decode(payload["ed25519_pub"]))


def test_revoked_device_and_console_revoke(cell: SimpleNamespace) -> None:
    rec, tok = cell.runtime.device_bearers.issue(label="old phone", kind="phone")
    con = _console(cell)
    assert cell.client.post("/v1/pair/revoke", json={"device_id": rec.device_id}, headers=_clear(cell)).status_code == 403
    r = con.post("/v1/pair/revoke", json={"device_id": rec.device_id}, headers=_clear(cell))
    assert r.status_code == 200 and r.json()["revoked"] is True
    assert cell.runtime.device_bearers.verify(tok) is None


# --- shared enrollment vectors (copied from robot-md cli/tests/vectors) ---------------

_ENROLL_VECTORS = json.loads(
    (Path(__file__).parent / "fixtures" / "robot_md" / "approver-enrollment-v0.1.json").read_text(encoding="utf-8")
)


@pytest.fixture(params=["robot_md", "builtin"])
def enrollment_impl(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> Any:
    """Run each vector through robot-md's implementation (when installed) and robot-gate's own."""
    import sys

    from robot_gate import pairing

    if request.param == "builtin":
        monkeypatch.setitem(sys.modules, "robot_md.approval", None)
    else:
        pytest.importorskip("robot_md.approval")
    return pairing


def test_enrollment_vectors_fingerprint_and_thumbprint() -> None:
    keys = _ENROLL_VECTORS["keys"]
    ed = base64.b64decode(keys["ed25519_pub_base64"])
    assert approver_fingerprint(ed, keys["pq_pub_sha256"]) == _ENROLL_VECTORS["fingerprint"]["hex"]
    assert ed25519_jwk_thumbprint(ed) == _ENROLL_VECTORS["ed25519_jwk_thumbprint"]["value"]


@pytest.mark.parametrize("case", _ENROLL_VECTORS["accepted"], ids=lambda c: c["name"])
def test_enrollment_vectors_accepted(case: dict, enrollment_impl: Any) -> None:
    entry, fp = enrollment_impl.entry_from_enrollment(case["payload"])
    assert entry == case["expect_entry"] and fp == _ENROLL_VECTORS["fingerprint"]["hex"]


@pytest.mark.parametrize("case", _ENROLL_VECTORS["refused"], ids=lambda c: c["name"])
def test_enrollment_vectors_refused(case: dict, enrollment_impl: Any) -> None:
    with pytest.raises(ValueError):
        enrollment_impl.entry_from_enrollment(case["payload"])
