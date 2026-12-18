"""Pairing 0.2 (robot-gate 0.9.0, SPEC-PAIRING v2 sections 3.1 to 3.3) on the gate side.

The contract's vectors and its example pair-complete body are checked byte for byte (they live
in ``tests/fixtures/pairing/``, the same text the HearAura kit tests against). The flow tests
drive an in-process gate with ``hitl_support.Phone`` acting as the HearAura 1.8.1 phone: it
derives the one-time code and the match key from the link and computes the match code from its
own key. Temporary folders and throwaway keys only.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

rh = pytest.importorskip("rcan.hitl")

from fastapi.testclient import TestClient  # noqa: E402

from hitl_support import Cockpit, Phone, parse_pairing_link, phone_match_code  # noqa: E402
from robot_gate import pairing  # noqa: E402
from robot_gate.manifest import load_manifest, sign_manifest, verify_manifest_signature  # noqa: E402
from robot_gate.server import _resolve_clear_token, create_app  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import _go_live, make_cell  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures" / "pairing"
_HAS_RUAMEL = (
    importlib.util.find_spec("ruamel") is not None
    and importlib.util.find_spec("ruamel.yaml") is not None
)
LINK_VEC = json.loads((FIXTURES / "link-v2-vectors.json").read_text(encoding="utf-8"))
MATCH_VEC = json.loads((FIXTURES / "match-code-vectors.json").read_text(encoding="utf-8"))
EXAMPLE_BODY = (FIXTURES / "pair-complete-request.json").read_bytes().rstrip(b"\n")
EXAMPLE = json.loads(EXAMPLE_BODY)

LOOPBACK = ("127.0.0.1", 50001)
LINK_URL = "https://robot.local:8795"
LINK_TLS = LINK_VEC["tls_sha256"]
VEC_SECRET = bytes.fromhex(LINK_VEC["secret_hex"])
VEC_PAIRING_ID = MATCH_VEC["pairing_id"]
VEC_NONCE = MATCH_VEC["cases"][0]["match_nonce"]


# --- helpers ----------------------------------------------------------------------------------


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _console(cell: SimpleNamespace) -> TestClient:
    return TestClient(cell.app, client=LOOPBACK)


def _clear(app: Any) -> dict[str, str]:
    return {"X-Graft-Clear-Token": _resolve_clear_token(app.state)}


def _fix_sources(runtime: Any) -> None:
    """Make the next sessions use the contract's secret, pairing id and nonce."""
    runtime.pairing.secret_source = lambda: VEC_SECRET
    runtime.pairing.pairing_id_source = lambda: VEC_PAIRING_ID
    runtime.pairing.nonce_source = lambda: VEC_NONCE


def _begin(cell: SimpleNamespace, *, require: bool = True, gate_url: str = LINK_URL, tls: str | None = LINK_TLS) -> dict[str, Any]:
    body: dict[str, Any] = {"gate_url": gate_url}
    if tls is not None:
        body["tls_sha256"] = tls
    if require:
        body["require_match_code"] = True
    r = _console(cell).post("/v1/pair/begin", json=body, headers=_clear(cell.app))
    assert r.status_code == 200, r.json()
    return r.json()


def _enroll(app: Any, pairing_id: str, *, code: str | None = None, fingerprint: str | None = None) -> Any:
    body: dict[str, Any] = {"pairing_id": pairing_id, "tier": "commission", "operator": "phone pair"}
    if code is not None:
        body["match_code"] = code
    if fingerprint is not None:
        body["fingerprint"] = fingerprint
    return TestClient(app, client=LOOPBACK).post("/v1/approvers/enroll", json=body, headers=_clear(app))


def _wrong(code: str) -> str:
    return f"{(int(code) + 1) % 1_000_000:06d}"


def _device(cell_or_runtime: Any, device_id: str) -> dict[str, Any]:
    runtime = getattr(cell_or_runtime, "runtime", cell_or_runtime)
    return next(d for d in runtime.device_bearers.devices() if d["device_id"] == device_id)


def _audit_rows(root: Path, cfg: Any) -> list[dict[str, Any]]:
    path = root / cfg.audit_path
    return [json.loads(ln) for ln in path.read_text().splitlines() if ln.strip()]


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _cell_pin_text(cell: SimpleNamespace) -> str:
    return pairing.cell_pin_text(cell.runtime.hitl.cell_public(), cell.runtime.hitl.ruri())


# --- 3.1 and 3.3 vectors ----------------------------------------------------------------------


def test_link_vector_byte_for_byte() -> None:
    v = LINK_VEC
    secret = bytes.fromhex(v["secret_hex"])
    assert secret == bytes(range(0x10, 0x20))
    assert pairing.secret_text(secret) == v["SECRET"]
    code = pairing.derive_one_time_code(secret)
    assert code == v["one_time_code"]
    assert hashlib.sha256(code.encode()).hexdigest() == v["one_time_code_sha256"]
    assert pairing.one_time_code_sha256(code.lower()) == v["one_time_code_sha256"]  # uppercased first
    assert pairing.derive_match_key(secret).hex() == v["match_key_hex"]
    ed = base64.b64decode(v["cell_ed25519_pub_base64"])
    assert ed == bytes(range(32))
    pin = pairing.cell_pin(v["ruri"], ed, bytes.fromhex(v["cell_ml_dsa_pub_sha256"]))
    assert pin.hex() == v["cell_pin_sha256"]
    cell_key = {"ed25519_pub": v["cell_ed25519_pub_base64"], "ml_dsa_pub_sha256": v["cell_ml_dsa_pub_sha256"]}
    assert pairing.cell_pin_text(cell_key, v["ruri"]) == v["CELL"]
    tls = hashlib.sha256(v["certificate_der_ascii"].encode("ascii")).hexdigest()
    assert tls == v["tls_sha256"]
    assert pairing.tls_pin_text(tls) == v["TLS"]
    assert pairing.link_host_port("https://robot.local:8795") == v["host_port"]
    link = pairing.pairing_link(host_port=v["host_port"], secret=secret, tls_sha256_hex=tls, cell=v["CELL"])
    assert link == v["link"]
    # The test phone's independent parser reads it back.
    parsed = parse_pairing_link(link)
    assert parsed["one_time_code"] == v["one_time_code"] and parsed["match_key"].hex() == v["match_key_hex"]
    assert parsed["host"] == "robot.local" and parsed["port"] == 8795
    assert link.startswith("hearaura://robot/pair/") and re.fullmatch(r"[0-9A-Z.:/-]+", link[22:])


@pytest.mark.parametrize("case", MATCH_VEC["cases"], ids=lambda c: c["match_code"])
def test_match_code_vectors(case: dict[str, str]) -> None:
    key = bytes.fromhex(MATCH_VEC["match_key_hex"])
    got = pairing.match_code(key, MATCH_VEC["pairing_id"], case["match_nonce"], case["fingerprint"])
    assert got == case["match_code"]
    assert phone_match_code(key, MATCH_VEC["pairing_id"], case["match_nonce"], case["fingerprint"]) == got


def test_match_code_typing_rules() -> None:
    assert pairing.normalize_match_code("263 653") == "263653"
    assert pairing.normalize_match_code(" 263653 ") == "263653"
    assert pairing.normalize_match_code("003468") == "003468"
    for bad in ("26365", "2636530", "26365a", "", None, 263653):
        assert pairing.normalize_match_code(bad) is None


@pytest.mark.parametrize(
    "url,expected",
    [
        ("https://robot.local:8795", "ROBOT.LOCAL:8795"),
        ("https://192.168.1.20:8795", "192.168.1.20:8795"),
        ("https://bob-arm.local:1", "BOB-ARM.LOCAL:1"),
        ("https://robot.local", "ROBOT.LOCAL:443"),
        ("http://robot.local:8795", None),  # not https
        ("https://1.2.3:8795", None),  # not an address, and no letter in the last label
        ("https://2130706433:8795", None),
        ("https://192.168.068.94:8795", None),  # leading zero
        ("https://256.1.1.1:8795", None),
        ("https://-robot.local:8795", None),
        ("https://robot_arm.local:8795", None),
        ("https://[::1]:8795", None),
        ("https://robot.local:8795/path", None),
        ("https://" + "a" * 60 + ".local:8795", None),  # over 63 characters
    ],
)
def test_link_host_rules(url: str, expected: str | None) -> None:
    assert pairing.link_host_port(url) == expected


# --- pair/begin ---------------------------------------------------------------------------------


def test_begin_returns_secret_and_link_once_and_never_audits_them(cell: SimpleNamespace) -> None:
    _fix_sources(cell.runtime)
    body = _begin(cell)
    assert body["pairing_id"] == VEC_PAIRING_ID
    assert body["secret"] == LINK_VEC["SECRET"]
    expected = f"hearaura://robot/pair/2/ROBOT.LOCAL:8795/{LINK_VEC['SECRET']}/{LINK_VEC['TLS']}/{_cell_pin_text(cell)}"
    assert body["link"] == expected
    # The 0.1 payload stays, with the same derived code and the link's pin.
    assert body["qr"]["schema"] == "robot-gate.pairing/0.1"
    assert body["qr"]["one_time_code"] == LINK_VEC["one_time_code"]
    assert body["qr"]["tls_sha256"] == LINK_TLS and body["qr"]["gate_url"] == LINK_URL
    # In memory: the hash and the match key, never the secret.
    sess = next(iter(cell.runtime.pairing._sessions.values()))
    assert sess.code_sha256 == LINK_VEC["one_time_code_sha256"]
    assert sess.match_key.hex() == LINK_VEC["match_key_hex"]
    assert sess.require_match_code is True
    assert LINK_VEC["SECRET"] not in repr(vars(sess))
    raw = (cell.root / cell.cfg.audit_path).read_text()
    for secret_text in (LINK_VEC["SECRET"], LINK_VEC["one_time_code"], LINK_VEC["match_key_hex"], body["link"]):
        assert secret_text not in raw
    row = [r for r in _audit_rows(cell.root, cell.cfg) if r["event"] == "pair.begin"][-1]
    assert row["details"]["require_match_code"] is True and row["details"]["link"] is True


def test_begin_without_https_or_pin_gives_no_link_and_checks_its_members(cell: SimpleNamespace) -> None:
    plain = _begin(cell, require=False, gate_url="http://127.0.0.1:8785", tls=None)
    assert plain["link"] is None and len(plain["secret"]) == 26
    no_pin = _begin(cell, require=False, tls=None)  # https, but this gate has no TLS of its own
    assert no_pin["link"] is None
    con = _console(cell)
    bad = con.post("/v1/pair/begin", json={"tls_sha256": "zz"}, headers=_clear(cell.app))
    assert bad.status_code == 422 and bad.json()["code"] == "PAIRING_BAD_REQUEST"
    bad = con.post("/v1/pair/begin", json={"require_match_code": "yes"}, headers=_clear(cell.app))
    assert bad.status_code == 422 and bad.json()["code"] == "PAIRING_BAD_REQUEST"
    # Still console only.
    assert cell.client.post("/v1/pair/begin", json={}, headers=_clear(cell.app)).status_code == 403


def test_the_gate_uppercases_the_one_time_code(cell: SimpleNamespace) -> None:
    _fix_sources(cell.runtime)
    _begin(cell, require=False)
    phone = Phone("approver-lower")
    r = cell.client.post(
        "/v1/pair/complete",
        json={"one_time_code": LINK_VEC["one_time_code"].lower(), "kind": "phone", "enrollment": phone.enrollment()},
    )
    assert r.status_code == 200, r.json()


# --- pair/complete ------------------------------------------------------------------------------


def test_example_body_byte_for_byte_then_wrong_twice_then_right(cell: SimpleNamespace) -> None:
    _fix_sources(cell.runtime)
    _begin(cell)
    r = cell.client.post("/v1/pair/complete", content=EXAMPLE_BODY, headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.json()
    body = r.json()
    assert body["provisional"] is True and body["pairing_id"] == VEC_PAIRING_ID
    assert body["tls_sha256"] == LINK_TLS
    assert body["bearer"].startswith("rgd_") and body["device_id"].startswith("dev-")
    cell_view = body["cell"]
    assert cell_view["ruri"] == cell.runtime.hitl.ruri() and cell_view["cell_id"] == cell.runtime.hitl.cell_id()
    assert pairing.b32_nopad(
        pairing.cell_pin(
            cell_view["ruri"],
            base64.b64decode(cell_view["cell_ed25519_pub"]),
            bytes.fromhex(cell_view["cell_ml_dsa_pub_sha256"]),
        )[:16]
    ) == _cell_pin_text(cell)
    enr = body["enrollment"]
    assert enr["status"] == "waiting" and enr["already_pinned"] is False
    assert enr["fingerprint"] == EXAMPLE["enrollment"]["fingerprint"]
    assert enr["match_nonce"] == VEC_NONCE and enr["match_digits"] == 6 and enr["expires_in_s"] == 600
    # The phone's own computation gives the contract's code.
    key = bytes.fromhex(LINK_VEC["match_key_hex"])
    code = phone_match_code(key, body["pairing_id"], enr["match_nonce"], enr["fingerprint"])
    assert code == "263653"

    dev = _device(cell, body["device_id"])
    assert dev["provisional"] is True and dev["pairing_id"] == VEC_PAIRING_ID and dev["principal_id"] is None
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert listed[0]["match_code_supported"] is True and listed[0]["attempts_left"] == 3
    assert "match_nonce" not in listed[0] and VEC_NONCE not in json.dumps(listed)

    first = _enroll(cell.app, VEC_PAIRING_ID, code=_wrong(code))
    assert first.status_code == 409 and first.json()["code"] == "MATCH_CODE_MISMATCH"
    assert first.json()["attempts_left"] == 2
    second = _enroll(cell.app, VEC_PAIRING_ID, code="000 000" if code != "000000" else "111111")
    assert second.status_code == 409 and second.json()["attempts_left"] == 1
    ok = _enroll(cell.app, VEC_PAIRING_ID, code="263 653")
    assert ok.status_code == 200, ok.json()
    assert ok.json()["enrolled"] is True and ok.json()["already_pinned"] is False
    assert ok.json()["manifest_resigned"] is True and ok.json()["trust_level"] == "L0_OBSERVE"
    thumb = pairing.ed25519_jwk_thumbprint(base64.b64decode(EXAMPLE["enrollment"]["ed25519_pub"]))
    md = cell.root / "ROBOT.md"
    assert verify_manifest_signature(md, cell.root / cell.cfg.public_key_path, expected_kid=cell.cfg.signing_kid).valid
    assert thumb in {a.principal_id for a in cell.runtime.hitl.approvers()}
    dev = _device(cell, body["device_id"])
    assert dev["provisional"] is False and dev["principal_id"] == thumb
    # Done: a second confirm finds nothing.
    again = _enroll(cell.app, VEC_PAIRING_ID, code="263653")
    assert again.status_code == 404 and again.json()["code"] == "ENROLLMENT_NOT_FOUND"


def test_provisional_bearer_is_refused_then_full_after_the_match_code(cell: SimpleNamespace) -> None:
    link = _begin(cell)["link"]
    phone = Phone("approver-phone-new")
    res = phone.pair_with_link(cell.client, link, tls_seen_sha256=LINK_TLS)
    assert res["status"] == 200, res["reply"]
    tok = res["bearer"]
    for path, payload in (
        ("/v1/plan/dry-run", {"goal": "x", "steps": [{"name": "s1", "target_xyz_m": [0.1, 0.0, 0.12]}]}),
        ("/v1/check", {"live": True}),
        ("/v1/trust/demote", {"target_level": 0}),
        ("/v1/disarm", {}),
        ("/v1/hitl/estop-attest/request", {}),
        ("/v1/autonomy/full-auto/end", {}),
    ):
        r = cell.client.post(path, json=payload, headers=_bearer(tok))
        assert r.status_code == 403 and r.json()["code"] == "DEVICE_PROVISIONAL", (path, r.json())

    ok = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert ok.status_code == 200, ok.json()
    dev = _device(cell, res["device_id"])
    assert dev["provisional"] is False and dev["principal_id"] == "approver-phone-new"
    r = cell.client.post(
        "/v1/plan/dry-run",
        json={"goal": "hover", "steps": [{"name": "s1", "target_xyz_m": [0.1, 0.0, 0.12]}]},
        headers=_bearer(tok),
    )
    assert r.status_code == 200, r.json()
    # The new approver signs approvals the gate accepts.
    Cockpit(cell.client, phone).attest()


def test_a_provisional_bearer_does_not_stand_in_the_way_of_a_stop(cell: SimpleNamespace) -> None:
    res = Phone("approver-stop").pair_with_link(cell.client, _begin(cell)["link"])
    hold = cell.client.post("/v1/hold", json={"reason": "test"}, headers=_bearer(res["bearer"]))
    assert hold.status_code == 200 and hold.json()["hold_latched"] is True
    estop = cell.client.post("/v1/estop", json={"reason": "test"}, headers=_bearer(res["bearer"]))
    assert estop.status_code == 200


def test_old_app_body_is_refused_by_a_match_code_session(cell: SimpleNamespace) -> None:
    _fix_sources(cell.runtime)
    _begin(cell)
    old = {k: v for k, v in EXAMPLE.items() if k != "client"}
    r = cell.client.post("/v1/pair/complete", json=old)
    assert r.status_code == 422 and r.json()["code"] == "MATCH_CODE_CLIENT_REQUIRED"
    assert "Update HearAura" in r.json()["reason"]
    assert cell.runtime.device_bearers.devices() == []
    for bad_client in ({"app": "hearaura", "match_code": True}, {"app": "hearaura", "match_code": 2}, "x"):
        _begin(cell)
        r = cell.client.post("/v1/pair/complete", json={**old, "client": bad_client})
        assert r.status_code == 422 and r.json()["code"] == "MATCH_CODE_CLIENT_REQUIRED", bad_client


def test_match_code_client_needs_an_enrollment(cell: SimpleNamespace) -> None:
    _fix_sources(cell.runtime)
    _begin(cell, require=False)
    body = {k: v for k, v in EXAMPLE.items() if k != "enrollment"}
    r = cell.client.post("/v1/pair/complete", json=body)
    assert r.status_code == 422 and r.json()["code"] == "ENROLLMENT_REQUIRED"
    assert cell.runtime.device_bearers.devices() == []


def test_without_client_it_is_the_080_reply(cell: SimpleNamespace) -> None:
    _fix_sources(cell.runtime)
    _begin(cell, require=False)
    phone = Phone("approver-legacy")
    r = cell.client.post(
        "/v1/pair/complete",
        json={"one_time_code": LINK_VEC["one_time_code"], "device_label": "Old phone", "enrollment": phone.enrollment("Old phone")},
    )
    assert r.status_code == 200, r.json()
    body = r.json()
    assert set(body) == {"device_id", "bearer", "scopes", "auth_qr_session_id", "enrollment", "note"}
    assert set(body["enrollment"]) == {
        "pairing_id", "device_id", "principal_id", "device_label", "key_storage",
        "fingerprint", "fingerprint_display", "expires_in_s",
    }
    dev = _device(cell, body["device_id"])
    # Full at once, as in 0.8.0, but with no principal until its enrollment is confirmed (RS1-04).
    assert dev["provisional"] is False and dev["principal_id"] is None
    # Its bearer is full at once (0.8.0): a dry run with it is let in.
    r = cell.client.post(
        "/v1/plan/dry-run",
        json={"goal": "hover", "steps": [{"name": "s1", "target_xyz_m": [0.1, 0.0, 0.12]}]},
        headers=_bearer(body["bearer"]),
    )
    assert r.status_code == 200
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert listed[0]["match_code_supported"] is False and listed[0]["attempts_left"] == 3
    # A match code is not accepted for it; the fingerprint is.
    r = _enroll(cell.app, VEC_PAIRING_ID, code="263653")
    assert r.status_code == 409 and r.json()["code"] == "MATCH_CODE_NOT_SUPPORTED"
    ok = _enroll(cell.app, VEC_PAIRING_ID, fingerprint=phone.fingerprint())
    assert ok.status_code == 200 and "already_pinned" not in ok.json()
    dev = _device(cell, body["device_id"])
    assert dev["principal_id"] == "approver-legacy" and dev["approver_fingerprint"] == phone.fingerprint()


# --- approvers/enroll ---------------------------------------------------------------------------


def test_third_wrong_code_locks_and_revokes_the_device(cell: SimpleNamespace) -> None:
    res = Phone("approver-x").pair_with_link(cell.client, _begin(cell)["link"])
    pid, right = res["pairing_id"], res["match_code"]
    codes = []
    for _ in range(3):
        r = _enroll(cell.app, pid, code=_wrong(right))
        codes.append((r.status_code, r.json()["code"]))
    assert codes == [(409, "MATCH_CODE_MISMATCH"), (409, "MATCH_CODE_MISMATCH"), (409, "ENROLLMENT_LOCKED")]
    dev = _device(cell, res["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "match_code_locked"
    rows = _audit_rows(cell.root, cell.cfg)
    revokes = [r for r in rows if r["event"] == "pair.revoke"]
    assert revokes[-1]["details"] == {"device_id": res["device_id"], "pairing_id": pid, "reason": "match_code_locked"}
    denies = [r["details"]["code"] for r in rows if r["event"] == "approvers.enroll" and r["decision"] == "DENY"]
    assert denies[-3:] == ["MATCH_CODE_MISMATCH", "MATCH_CODE_MISMATCH", "ENROLLMENT_LOCKED"]
    # Gone: even the right code now finds nothing, and the bearer is refused.
    late = _enroll(cell.app, pid, code=right)
    assert late.status_code == 404 and late.json()["code"] == "ENROLLMENT_NOT_FOUND"
    r = cell.client.post("/v1/plan/dry-run", json={"goal": "x", "steps": []}, headers=_bearer(res["bearer"]))
    assert r.status_code == 401 and r.json()["code"] == "DEVICE_BEARER_INVALID"
    assert "approver-x" not in (cell.root / "ROBOT.md").read_text()


def test_fingerprint_form_is_refused_for_a_match_code_phone_without_using_a_try(cell: SimpleNamespace) -> None:
    phone = Phone("approver-y")
    res = phone.pair_with_link(cell.client, _begin(cell)["link"])
    r = _enroll(cell.app, res["pairing_id"], fingerprint=phone.fingerprint())
    assert r.status_code == 409 and r.json()["code"] == "MATCH_CODE_REQUIRED"
    r = _enroll(cell.app, res["pairing_id"])
    assert r.status_code == 409 and r.json()["code"] == "MATCH_CODE_REQUIRED"
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert listed[0]["attempts_left"] == 3


def test_fingerprint_form_shares_the_three_tries(cell: SimpleNamespace) -> None:
    code = _begin(cell, require=False)["qr"]["one_time_code"]
    phone = Phone("approver-old-app")
    r = cell.client.post("/v1/pair/complete", json={"one_time_code": code, "enrollment": phone.enrollment()})
    body = r.json()
    pid = body["enrollment"]["pairing_id"]
    a = _enroll(cell.app, pid, fingerprint="00" * 32)
    b = _enroll(cell.app, pid, fingerprint="11" * 32)
    c = _enroll(cell.app, pid, fingerprint="22" * 32)
    assert [x.json()["code"] for x in (a, b, c)] == ["FINGERPRINT_MISMATCH", "FINGERPRINT_MISMATCH", "ENROLLMENT_LOCKED"]
    assert a.json()["attempts_left"] == 2 and b.json()["attempts_left"] == 1
    assert _device(cell, body["device_id"])["revoke_reason"] == "match_code_locked"
    assert _enroll(cell.app, pid, fingerprint=phone.fingerprint()).status_code == 404


def test_already_pinned_key_needs_the_code_and_keeps_robot_md(cell: SimpleNamespace) -> None:
    _go_live(cell)  # armed at L1 with a live check and an E-stop statement
    assert cell.runtime.mode == "armed"
    att = cell.runtime.hitl.current_attestation()
    assert att is not None
    md = cell.root / "ROBOT.md"
    before = md.read_bytes()
    res = cell.phone.pair_with_link(cell.client, _begin(cell)["link"])  # approver-phone-1, pinned
    assert res["status"] == 200, res["reply"]
    assert res["reply"]["enrollment"]["already_pinned"] is True
    assert res["reply"]["provisional"] is True
    r = cell.client.post("/v1/plan/dry-run", json={"goal": "x", "steps": []}, headers=_bearer(res["bearer"]))
    assert r.status_code == 403 and r.json()["code"] == "DEVICE_PROVISIONAL"
    # The code is still required.
    assert _enroll(cell.app, res["pairing_id"], fingerprint=cell.phone.fingerprint()).json()["code"] == "MATCH_CODE_REQUIRED"
    assert _enroll(cell.app, res["pairing_id"], code=_wrong(res["match_code"])).json()["code"] == "MATCH_CODE_MISMATCH"
    ok = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert ok.status_code == 200, ok.json()
    assert ok.json()["enrolled"] is True and ok.json()["already_pinned"] is True
    assert ok.json()["manifest_resigned"] is False
    # ROBOT.md not rewritten or re-signed: the live check and the E-stop statement survive.
    assert md.read_bytes() == before
    latch_ok, latch_msg, _ = cell.runtime.validate_latch()
    assert latch_ok, latch_msg
    assert cell.runtime.hitl.current_attestation() is att
    assert cell.runtime.mode == "armed"
    assert cell.runtime.trust_ladder.get("so_arm101").level == TrustLevel.L1_ATOMIC_ASSIST
    dev = _device(cell, res["device_id"])
    assert dev["provisional"] is False and dev["principal_id"] == "approver-phone-1"
    row = [r for r in _audit_rows(cell.root, cell.cfg) if r["event"] == "approvers.enroll"][-1]
    assert row["decision"] == "ALLOW" and row["details"]["already_pinned"] is True
    assert row["details"]["manifest_resigned"] is False


def test_a_new_key_enrollment_voids_the_live_check_and_the_statement(cell: SimpleNamespace) -> None:
    """The contrast to the already-pinned case: a new key re-signs ROBOT.md."""
    _go_live(cell)
    res = Phone("approver-new").pair_with_link(cell.client, _begin(cell)["link"])
    ok = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert ok.status_code == 200 and ok.json()["already_pinned"] is False
    assert cell.runtime.hitl.current_attestation() is None
    assert cell.runtime.mode != "armed"
    assert cell.runtime.trust_ladder.get("so_arm101").level == TrustLevel.L0_OBSERVE


def test_already_pinned_is_decided_by_both_keys(cell: SimpleNamespace) -> None:
    """Same Ed25519 key with another ML-DSA hash is not "already pinned"."""
    entry = cell.phone.enrollment()
    assert cell.runtime._pinned_approver_for(entry) is not None
    other = dict(entry, pq_pub_sha256="ab" * 32)
    assert cell.runtime._pinned_approver_for(other) is None
    # The principal the phone claims plays no part.
    renamed = dict(entry, principal_id="someone-else")
    assert cell.runtime._pinned_approver_for(renamed).principal_id == "approver-phone-1"


def test_enrollment_is_done_only_after_the_manifest_write(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    from robot_gate import server

    res = Phone("approver-z").pair_with_link(cell.client, _begin(cell)["link"])

    def refuse(text: str, entry: dict[str, str]) -> str:
        raise ValueError("refused for the test")

    monkeypatch.setattr(server, "add_approver_to_manifest_text", refuse)
    r = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert r.status_code == 409 and r.json()["code"] == "ENROLLMENT_REFUSED"
    listed = cell.client.get("/v1/pair/enrollments").json()["enrollments"]
    assert listed and listed[0]["attempts_left"] == 3
    assert _device(cell, res["device_id"])["provisional"] is True
    monkeypatch.undo()
    ok = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert ok.status_code == 200, ok.json()


# --- the gate revokes provisional devices -------------------------------------------------------


def test_expiry_revokes_the_provisional_device(cell: SimpleNamespace) -> None:
    res = Phone("approver-late").pair_with_link(cell.client, _begin(cell)["link"])
    t0 = cell.runtime.pairing.clock()
    cell.runtime.pairing.clock = lambda: t0 + 601
    devs = cell.client.get("/v1/pair/devices").json()["devices"]
    dev = next(d for d in devs if d["device_id"] == res["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "enrollment_expired"
    r = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert r.status_code == 404 and r.json()["code"] == "ENROLLMENT_NOT_FOUND"
    assert any(
        r["event"] == "pair.revoke" and r["details"].get("reason") == "enrollment_expired"
        for r in _audit_rows(cell.root, cell.cfg)
    )


def test_expiry_is_also_noticed_on_the_bearer_itself(cell: SimpleNamespace) -> None:
    res = Phone("approver-late2").pair_with_link(cell.client, _begin(cell)["link"])
    t0 = cell.runtime.pairing.clock()
    cell.runtime.pairing.clock = lambda: t0 + 601
    r = cell.client.post("/v1/check", json={"live": True}, headers=_bearer(res["bearer"]))
    assert r.status_code == 401 and r.json()["code"] == "DEVICE_BEARER_INVALID"


def test_a_new_begin_revokes_the_old_provisional_device(cell: SimpleNamespace) -> None:
    old = Phone("approver-a").pair_with_link(cell.client, _begin(cell)["link"])
    legacy_code = _begin(cell, require=False)["qr"]["one_time_code"]
    legacy = cell.client.post("/v1/pair/complete", json={"one_time_code": legacy_code}).json()
    _begin(cell)
    assert _device(cell, old["device_id"])["revoke_reason"] == "new_pairing_begun"
    # Full devices are never revoked by a new pairing.
    assert _device(cell, legacy["device_id"])["revoked"] is False
    r = _enroll(cell.app, old["pairing_id"], code=old["match_code"])
    assert r.status_code == 404


def test_a_gate_restart_between_complete_and_enroll(cell: SimpleNamespace) -> None:
    res = Phone("approver-r").pair_with_link(cell.client, _begin(cell)["link"])
    restarted = create_app(cell.root, cell.cfg)
    dev = _device(restarted.state.runtime, res["device_id"])
    assert dev["revoked"] is True and dev["revoke_reason"] == "gate_restarted"
    r = _enroll(restarted, res["pairing_id"], code=res["match_code"])
    assert r.status_code == 404 and r.json()["code"] == "ENROLLMENT_NOT_FOUND"
    r = TestClient(restarted).post("/v1/plan/dry-run", json={"goal": "x", "steps": []}, headers=_bearer(res["bearer"]))
    assert r.status_code == 401


def test_console_revoke_drops_the_waiting_enrollment(cell: SimpleNamespace) -> None:
    res = Phone("approver-rv").pair_with_link(cell.client, _begin(cell)["link"])
    r = _console(cell).post("/v1/pair/revoke", json={"device_id": res["device_id"]}, headers=_clear(cell.app))
    assert r.status_code == 200 and r.json()["pairing_id"] == res["pairing_id"]
    assert cell.client.get("/v1/pair/enrollments").json()["enrollments"] == []
    assert _enroll(cell.app, res["pairing_id"], code=res["match_code"]).status_code == 404


# --- nothing secret is written anywhere ---------------------------------------------------------


def _contains_code(text: str, code: str) -> bool:
    """``code`` as a whole token, not as part of a hex hash."""
    return re.search(rf"(?<![0-9A-Za-z]){re.escape(code)}(?![0-9A-Za-z])", text) is not None


def test_no_secret_in_audit_logs_or_error_texts(
    cell: SimpleNamespace, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    import logging

    caplog.set_level(logging.DEBUG)
    _fix_sources(cell.runtime)
    begin = _begin(cell)
    replies: list[str] = []
    r = cell.client.post("/v1/pair/complete", content=EXAMPLE_BODY, headers={"Content-Type": "application/json"})
    assert r.status_code == 200
    # Refusals after the code was used, and wrong codes, then the lock.
    replies.append(cell.client.post("/v1/pair/complete", content=EXAMPLE_BODY, headers={"Content-Type": "application/json"}).text)
    replies.append(_enroll(cell.app, VEC_PAIRING_ID, fingerprint=EXAMPLE["enrollment"]["fingerprint"]).text)
    for wrong in ("263654", "000001", "999999"):
        replies.append(_enroll(cell.app, VEC_PAIRING_ID, code=wrong).text)
    replies.append(_enroll(cell.app, VEC_PAIRING_ID, code="263653").text)
    replies.append(cell.client.get("/v1/pair/enrollments").text)
    replies.append(cell.client.get("/v1/pair/devices").text)
    audit = (cell.root / cell.cfg.audit_path).read_text()
    out = capsys.readouterr()
    logs = caplog.text + out.out + out.err
    everything = "\n".join([audit, logs, *replies])
    for secret in (
        begin["secret"],
        LINK_VEC["one_time_code"],
        LINK_VEC["one_time_code"].lower(),
        LINK_VEC["match_key_hex"],
        VEC_NONCE,
        begin["link"],
    ):
        assert secret not in everything, secret
    for code in ("263653", "263 653", "263654", "000001", "999999"):
        assert not _contains_code(everything, code), code


# --- item 6: the manifest writer on both shapes, with and without robot-md ----------------------


def _block_robot_md(monkeypatch: pytest.MonkeyPatch, *, ruamel_too: bool = False) -> None:
    monkeypatch.setitem(sys.modules, "robot_md", None)
    monkeypatch.setitem(sys.modules, "robot_md.approval", None)
    if ruamel_too:
        monkeypatch.setitem(sys.modules, "ruamel", None)
        monkeypatch.setitem(sys.modules, "ruamel.yaml", None)


def _to_frontmatter(cell: SimpleNamespace) -> None:
    md = cell.root / "ROBOT.md"
    from robot_gate.manifest import _strip_sig_footer

    body, _, _ = _strip_sig_footer(md.read_text())
    md.write_text("---\n" + body.rstrip("\n") + "\n---\n\n# The test cell\n\nNotes for people.\n")
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)


def _add_comment(cell: SimpleNamespace) -> None:
    md = cell.root / "ROBOT.md"
    from robot_gate.manifest import _strip_sig_footer

    body, _, _ = _strip_sig_footer(md.read_text())
    body = body.replace("organization: Graft Robotics", "organization: Graft Robotics  # kept comment", 1)
    md.write_text(body)
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)


@pytest.mark.parametrize("shape", ["plain", "frontmatter"])
@pytest.mark.parametrize("robot_md", ["installed", "absent", "absent-no-ruamel"])
def test_enroll_on_both_manifest_shapes_with_and_without_robot_md(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, shape: str, robot_md: str
) -> None:
    if robot_md == "installed":
        pytest.importorskip("robot_md.approval")
    elif robot_md == "absent":
        pytest.importorskip("ruamel.yaml")
        _block_robot_md(monkeypatch, ruamel_too=False)
    else:
        _block_robot_md(monkeypatch, ruamel_too=True)
    _add_comment(cell)
    if shape == "frontmatter":
        _to_frontmatter(cell)
    md = cell.root / "ROBOT.md"
    data_before = load_manifest(md).data
    res = Phone("approver-shape").pair_with_link(cell.client, _begin(cell)["link"])
    ok = _enroll(cell.app, res["pairing_id"], code=res["match_code"])
    assert ok.status_code == 200, ok.json()
    text = md.read_text()
    assert text.startswith("---") is (shape == "frontmatter")
    if shape == "frontmatter":
        assert "# The test cell\n\nNotes for people." in text
    if robot_md != "absent-no-ruamel":
        assert "# kept comment" in text
    assert verify_manifest_signature(md, cell.root / cell.cfg.public_key_path, expected_kid=cell.cfg.signing_kid).valid
    assert "approver-shape" in {a.principal_id for a in cell.runtime.hitl.approvers()}
    data_after = load_manifest(md).data
    for key in data_before:
        if key != "safety":
            assert data_after[key] == data_before[key], key
    assert data_after["safety"]["estop"] == data_before["safety"]["estop"]


@pytest.mark.parametrize("shape", ["plain", "frontmatter"])
@pytest.mark.parametrize("robot_md", ["installed", "absent", "absent-no-ruamel"])
def test_estop_device_writer_on_both_shapes(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, shape: str, robot_md: str
) -> None:
    if robot_md == "installed":
        pytest.importorskip("robot_md.approval")
    elif robot_md == "absent":
        pytest.importorskip("ruamel.yaml")
        _block_robot_md(monkeypatch, ruamel_too=False)
    else:
        _block_robot_md(monkeypatch, ruamel_too=True)
    _add_comment(cell)
    if shape == "frontmatter":
        _to_frontmatter(cell)
    md = cell.root / "ROBOT.md"
    before = load_manifest(md).data["safety"]
    text, new_id = pairing.add_estop_device_to_manifest_text(md.read_text(), label="Second red button", location="by the door")
    assert new_id == "estop-2"  # the cell already declares estop-1
    assert "ROBOT-MD-SIG" not in text  # the caller re-signs
    assert text.startswith("---") is (shape == "frontmatter")
    if robot_md != "absent-no-ruamel":
        assert "# kept comment" in text
    md.write_text(text)
    sign_manifest(md, cell.root / cell.cfg.private_key_path, cell.cfg.signing_kid)
    after = load_manifest(md).data["safety"]
    assert after["estop"]["devices"][-1] == {"id": "estop-2", "label": "Second red button", "location": "by the door"}
    for key, value in before["estop"].items():
        if key != "devices":
            assert after["estop"][key] == value
    assert after["hitl_approvers"] == before["hitl_approvers"]
    assert cell.runtime.hitl.estop_device_ids() == ["estop-1", "estop-2"]


def test_estop_device_writer_ids_and_refusals() -> None:
    plain = "robot_name: r\nsafety:\n  estop:\n    software: true  # note\n    devices:\n    - id: estop-1\n      label: a\n      location: b\n    - id: estop-3\n      label: c\n      location: d\n"
    text, new_id = pairing.add_estop_device_to_manifest_text(plain, label="e", location="f")
    assert new_id == "estop-2" and "software: true" in text
    if _HAS_RUAMEL:
        assert "software: true  # note" in text
    with pytest.raises(ValueError, match="already declared"):
        pairing.add_estop_device_to_manifest_text(plain, label="x", location="y", device_id="estop-3")
    _, given = pairing.add_estop_device_to_manifest_text(plain, label="x", location="y", device_id="estop-9")
    assert given == "estop-9"
    for bad in ({"label": "", "location": "y"}, {"label": "x", "location": " "}, {"label": "x\n", "location": "y\x1b[0m"}):
        with pytest.raises(ValueError):
            pairing.add_estop_device_to_manifest_text(plain, **bad)
    with pytest.raises(ValueError, match="estop-1"):
        pairing.add_estop_device_to_manifest_text(plain, label="x", location="y", device_id="red")
    # No safety at all: created. A safety.estop that is not a mapping: refused.
    text, new_id = pairing.add_estop_device_to_manifest_text("robot_name: r\n", label="x", location="y")
    assert new_id == "estop-1" and "estop-1" in text
    with pytest.raises(ValueError, match="mapping"):
        pairing.add_estop_device_to_manifest_text("safety:\n  estop: true\n", label="x", location="y")
    assert pairing.next_estop_id([]) == "estop-1"
    assert pairing.next_estop_id(["estop-1", "estop-2"]) == "estop-3"


def test_approver_writer_refuses_a_listed_key_or_principal_on_every_path(monkeypatch: pytest.MonkeyPatch) -> None:
    phone = Phone("dup")
    entry = phone.entry()
    plain = "robot_name: r\nsafety:\n  hitl_approvers: []\n"
    once = pairing.add_approver_to_manifest_text(plain, entry)
    with pytest.raises(ValueError):
        pairing.add_approver_to_manifest_text(once, entry)
    with pytest.raises(ValueError):
        pairing.add_approver_to_manifest_text(once, dict(Phone("dup").entry()))
    fm = "---\n" + once.rstrip("\n") + "\n---\n# notes\n"
    with pytest.raises(ValueError):
        pairing.add_approver_to_manifest_text(fm, entry)
    _block_robot_md(monkeypatch)
    with pytest.raises(ValueError):
        pairing.add_approver_to_manifest_text(fm, entry)
    out = pairing.add_approver_to_manifest_text("---\nrobot_name: r\n---\n# notes\n", entry)
    assert out.startswith("---\n") and out.endswith("\n---\n# notes\n")
