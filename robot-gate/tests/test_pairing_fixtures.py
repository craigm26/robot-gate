"""The gate's real pairing 0.2 replies, for the phone build (SPEC-PAIRING v2 section 9).

Every case drives an in-process gate (``create_app`` on a temporary cell with throwaway keys)
with the contract's fixed secret, pairing id and nonce (``PairingManager.secret_source``,
``pairing_id_source``, ``nonce_source``) and the contract's example pair-complete body, so the
replies carry the vector values (one-time code ``Z3UNQZTDGHDGQKB4``, ``pair-0123456789ab``,
nonce ``ffeeddccbbaa99887766554433221100``, match code ``263653``).

The test always runs and checks each status and code. With ``ROBOT_GATE_PAIRING_FIXTURES_DIR``
set it also writes one JSON file per reply into that folder::

    ROBOT_GATE_PAIRING_FIXTURES_DIR=<folder> pytest tests/test_pairing_fixtures.py

Bearers, device ids, keys and hashes in the files come from a temporary gate and mean nothing
outside it.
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

from test_hitl_authorize import make_cell  # noqa: E402
from test_pairing_v2 import (  # noqa: E402
    EXAMPLE,
    EXAMPLE_BODY,
    LINK_TLS,
    LINK_URL,
    LOOPBACK,
    VEC_PAIRING_ID,
    _clear,
    _fix_sources,
)

SOURCE = (
    "robot-gate 0.9.0 (feat/phone-link), tests/test_pairing_fixtures.py: real replies of an in-process "
    "gate (create_app on a temporary cell, throwaway keys) for the SPEC-PAIRING v2 3.1 vector secret, "
    "pairing id pair-0123456789ab, nonce ffeeddccbbaa99887766554433221100 and the 3.2 example body."
)


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def test_pairing_reply_fixtures(cell: SimpleNamespace) -> None:
    runtime = cell.runtime
    _fix_sources(runtime)
    phone = cell.client
    console = TestClient(cell.app, client=LOOPBACK)
    out: dict[str, dict[str, Any]] = {}

    def record(name: str, method: str, path: str, body: Any, resp: Any, *, status: int, code: str | None = None) -> dict[str, Any]:
        doc = resp.json()
        assert resp.status_code == status, (name, resp.status_code, doc)
        if code is not None:
            assert doc.get("code") == code, (name, doc)
        out[name] = {
            "_source": SOURCE,
            "request": {"method": method, "path": path, "body": body},
            "status": resp.status_code,
            "body": doc,
        }
        return doc

    def begin(require: bool = True) -> Any:
        body = {"gate_url": LINK_URL, "tls_sha256": LINK_TLS}
        if require:
            body["require_match_code"] = True
        return body, console.post("/v1/pair/begin", json=body, headers=_clear(cell.app))

    def complete(body_bytes: bytes) -> Any:
        return phone.post("/v1/pair/complete", content=body_bytes, headers={"Content-Type": "application/json"})

    def enroll(body: dict[str, Any]) -> Any:
        return console.post("/v1/approvers/enroll", json=body, headers=_clear(cell.app))

    example_text = EXAMPLE_BODY.decode("utf-8")

    # 1. begin (console), complete (phone), read-only views.
    body, r = begin()
    record("pair-begin", "POST", "/v1/pair/begin", body, r, status=200)
    waiting = record("pair-complete-waiting", "POST", "/v1/pair/complete", example_text, complete(EXAMPLE_BODY), status=200)
    assert waiting["enrollment"]["already_pinned"] is False and waiting["provisional"] is True
    record("pair-enrollments", "GET", "/v1/pair/enrollments", None, phone.get("/v1/pair/enrollments"), status=200)
    record("pair-devices-provisional", "GET", "/v1/pair/devices", None, phone.get("/v1/pair/devices"), status=200)
    bearer = {"Authorization": f"Bearer {waiting['bearer']}"}
    record(
        "refusal-DEVICE_PROVISIONAL", "POST", "/v1/check", {"live": True},
        phone.post("/v1/check", json={"live": True}, headers=bearer), status=403, code="DEVICE_PROVISIONAL",
    )
    record(
        "refusal-PAIRING_CODE_USED", "POST", "/v1/pair/complete", example_text, complete(EXAMPLE_BODY),
        status=401, code="PAIRING_CODE_USED",
    )

    # 2. enroll by match code: fingerprint form refused, a wrong code, the right code.
    fp_body = {"pairing_id": VEC_PAIRING_ID, "fingerprint": EXAMPLE["enrollment"]["fingerprint"], "tier": "commission", "operator": "phone pair"}
    record("refusal-MATCH_CODE_REQUIRED", "POST", "/v1/approvers/enroll", fp_body, enroll(fp_body), status=409, code="MATCH_CODE_REQUIRED")
    wrong = {"pairing_id": VEC_PAIRING_ID, "match_code": "263654", "tier": "commission", "operator": "phone pair"}
    record("refusal-MATCH_CODE_MISMATCH", "POST", "/v1/approvers/enroll", wrong, enroll(wrong), status=409, code="MATCH_CODE_MISMATCH")
    right = {"pairing_id": VEC_PAIRING_ID, "match_code": "263 653", "tier": "commission", "operator": "phone pair"}
    done = record("enroll-enrolled", "POST", "/v1/approvers/enroll", right, enroll(right), status=200)
    assert done["enrolled"] is True and done["already_pinned"] is False
    record(
        "refusal-ENROLLMENT_NOT_FOUND", "POST", "/v1/approvers/enroll", right, enroll(right),
        status=404, code="ENROLLMENT_NOT_FOUND",
    )

    # 3. the same key again: already pinned, the code still required.
    body, r = begin()
    assert r.status_code == 200
    pinned = record("pair-complete-already-pinned", "POST", "/v1/pair/complete", example_text, complete(EXAMPLE_BODY), status=200)
    assert pinned["enrollment"]["already_pinned"] is True
    again = record("enroll-already-pinned", "POST", "/v1/approvers/enroll", right, enroll(right), status=200)
    assert again["already_pinned"] is True and again["manifest_resigned"] is False

    # 4. three wrong codes lock the enrollment and revoke the device.
    begin()
    complete(EXAMPLE_BODY)
    for _ in range(2):
        assert enroll(wrong).status_code == 409
    record("refusal-ENROLLMENT_LOCKED", "POST", "/v1/approvers/enroll", wrong, enroll(wrong), status=409, code="ENROLLMENT_LOCKED")
    record("pair-devices-after-lock", "GET", "/v1/pair/devices", None, phone.get("/v1/pair/devices"), status=200)

    # 5. pair/complete refusals.
    begin()
    old_app = {k: v for k, v in EXAMPLE.items() if k != "client"}
    record(
        "refusal-MATCH_CODE_CLIENT_REQUIRED", "POST", "/v1/pair/complete", old_app,
        phone.post("/v1/pair/complete", json=old_app), status=422, code="MATCH_CODE_CLIENT_REQUIRED",
    )
    begin(require=False)
    no_enrollment = {k: v for k, v in EXAMPLE.items() if k != "enrollment"}
    record(
        "refusal-ENROLLMENT_REQUIRED", "POST", "/v1/pair/complete", no_enrollment,
        phone.post("/v1/pair/complete", json=no_enrollment), status=422, code="ENROLLMENT_REQUIRED",
    )
    begin()
    bad = json.loads(example_text)
    bad["enrollment"]["fingerprint"] = "11" * 32
    record(
        "refusal-ENROLLMENT_INVALID", "POST", "/v1/pair/complete", bad,
        phone.post("/v1/pair/complete", json=bad), status=422, code="ENROLLMENT_INVALID",
    )
    unknown = dict(EXAMPLE, one_time_code="AAAAAAAAAAAAAAAA")
    record(
        "refusal-PAIRING_CODE_INVALID", "POST", "/v1/pair/complete", unknown,
        phone.post("/v1/pair/complete", json=unknown), status=401, code="PAIRING_CODE_INVALID",
    )
    no_code = {k: v for k, v in EXAMPLE.items() if k != "one_time_code"}
    record(
        "refusal-PAIRING_CODE_REQUIRED", "POST", "/v1/pair/complete", no_code,
        phone.post("/v1/pair/complete", json=no_code), status=401, code="PAIRING_CODE_REQUIRED",
    )
    begin()
    t0 = runtime.pairing.clock()
    runtime.pairing.clock = lambda: t0 + 121
    record(
        "refusal-PAIRING_CODE_EXPIRED", "POST", "/v1/pair/complete", example_text, complete(EXAMPLE_BODY),
        status=401, code="PAIRING_CODE_EXPIRED",
    )
    runtime.pairing.clock = lambda: t0

    # 6. an older app (no client) in a session without require_match_code: the 0.8.0 reply.
    begin(require=False)
    legacy = record("pair-complete-legacy-0.8", "POST", "/v1/pair/complete", old_app, phone.post("/v1/pair/complete", json=old_app), status=200)
    assert "provisional" not in legacy
    record(
        "refusal-MATCH_CODE_NOT_SUPPORTED", "POST", "/v1/approvers/enroll", right, enroll(right),
        status=409, code="MATCH_CODE_NOT_SUPPORTED",
    )

    target = os.environ.get("ROBOT_GATE_PAIRING_FIXTURES_DIR", "").strip()
    if target:
        folder = Path(target)
        folder.mkdir(parents=True, exist_ok=True)
        for name, doc in out.items():
            (folder / f"{name}.json").write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")
