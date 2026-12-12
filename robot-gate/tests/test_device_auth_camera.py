"""The camera bearer scope (robot-gate 0.9.1): given to the phone kind only, required for
GET /v1/camera/frame.jpg, and granted when the bearer file is read to a phone record robot-gate
0.9.0 wrote (so no phone pairs again). Temporary files only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from robot_gate import device_auth as da

SCOPES_090_PHONE = ["read", "propose", "authorize", "heartbeat", "hold"]


def _write(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"schema": da.DEVICE_BEARERS_SCHEMA, "devices": records}), encoding="utf-8")
    path.chmod(0o600)


def _record(device_id: str, kind: str, scopes: list[str], token: str) -> dict:
    return {"device_id": device_id, "label": device_id, "kind": kind, "scopes": scopes,
            "token_sha256": da._token_hash(token), "issued_at_utc": "2026-12-11T00:00:00Z", "revoked": False}


def test_scope_and_kinds() -> None:
    assert da.SCOPE_CAMERA == "camera"
    assert da.SCOPE_CAMERA in da.ALL_DEVICE_SCOPES
    assert da.SCOPE_CAMERA in da.DEVICE_KIND_SCOPES["phone"]
    for kind in ("glasses", "watch", "agent"):
        assert da.SCOPE_CAMERA not in da.DEVICE_KIND_SCOPES[kind]


def test_required_scope_for_the_frame_route() -> None:
    assert da.required_scope("GET", "/v1/camera/frame.jpg") == "camera"
    assert da.required_scope("get", "/v1/camera/frame.jpg") == "camera"
    assert da.required_scope("GET", "/v1/ready") == "read"
    # FIXLIST-091 C1: every camera route needs the camera scope, the stream and status included.
    assert da.required_scope("GET", "/v1/camera/status") == "camera"
    assert da.required_scope("GET", "/v1/camera/stream.mjpg") == "camera"
    assert da.required_scope("POST", "/v1/plan/dry-run") == "propose"


def test_new_phone_gets_camera_others_cannot(tmp_path: Path) -> None:
    store = da.DeviceBearerStore(tmp_path / da.DEVICE_BEARERS_REL)
    rec, _tok = store.issue(label="p", kind="phone")
    assert "camera" in rec.scopes
    w, _ = store.issue(label="w", kind="watch")
    assert "camera" not in w.scopes
    with pytest.raises(ValueError):
        store.issue(label="w2", kind="watch", scopes=["read", "camera"])


def test_phone_written_by_090_gets_camera_when_read(tmp_path: Path) -> None:
    path = tmp_path / da.DEVICE_BEARERS_REL
    toks = {k: da.TOKEN_PREFIX + k * 20 for k in ("p", "n", "w", "g")}
    _write(path, [
        _record("dev-p", "phone", SCOPES_090_PHONE, toks["p"]),
        _record("dev-n", "phone", ["read", "hold"], toks["n"]),
        _record("dev-w", "watch", ["read", "hold"], toks["w"]),
        _record("dev-g", "glasses", SCOPES_090_PHONE, toks["g"]),
    ])
    store = da.DeviceBearerStore(path, read_only=True)
    assert "camera" in store.verify(toks["p"]).scopes
    assert "camera" not in store.verify(toks["n"]).scopes, "a narrowed phone is not widened"
    assert "camera" not in store.verify(toks["w"]).scopes
    assert "camera" not in store.verify(toks["g"]).scopes, "only the phone kind"
