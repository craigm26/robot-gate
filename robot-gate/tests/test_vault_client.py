"""Tests for opt-in Hosted Fleet Receipt Vault client (`robot_gate.vault_client`)."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Any

import pytest

from robot_gate.vault_client import (
    DEFAULT_VAULT_URL,
    MAX_VAULT_PAYLOAD_BYTES,
    VaultDriftAlert,
    build_vault_receipt_payload,
    fetch_vault_status,
    push_receipt_to_vault,
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any] | str, status: int = 200) -> None:
        self.status = status
        self._body = (
            payload.encode("utf-8")
            if isinstance(payload, str)
            else json.dumps(payload).encode("utf-8")
        )

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _make_workspace(tmp_path: Path, *, passed: bool = True, include_stage_metrics: bool = True) -> Path:
    rg = tmp_path / ".robot-gate"
    rg.mkdir(parents=True, exist_ok=True)

    drift_metrics: dict[str, Any] = (
        {
            "min_voltage_v": 10.5,
            "max_temp_c": 61.2,
            "tcp_drift_mm": 1.85,
            "online_actuators": "6/6",
        }
        if include_stage_metrics
        else {}
    )
    receipt = {
        "version": "0.2.0",
        "passed": passed,
        "ts_utc": "2026-11-26T18:00:00Z",
        "epoch_s": 1795716000.0,
        "embodiment": "ur5e_cell_01",
        "fingerprint": "a" * 64,
        "watched_files": {"ROBOT.md": "b" * 64},
        "fingerprint_diff": {},
        "stages": [
            {"name": "manifest_provenance", "passed": True, "summary": "ok", "failures": [], "metrics": {}},
            {"name": "hardware_drift", "passed": passed, "summary": "checked", "failures": [], "metrics": drift_metrics},
        ],
        "signature_alg": "ed25519",
        "signature_b64": "ZmFrZXNpZw==",
    }
    (rg / "gate_receipt.json").write_text(json.dumps(receipt), encoding="utf-8")

    hw_profile = {
        "embodiment": "ur5e_cell_01",
        "source": "live_rtde",
        "captured_at": "2026-11-26T17:59:00Z",
        "actuators": [
            {"name": "j1", "online": True, "position_rad": 0.0, "voltage_v": 11.4, "temp_c": 41.0},
            {"name": "j2", "online": True, "position_rad": 0.1, "voltage_v": 10.6, "temp_c": 59.5},
        ],
    }
    (tmp_path / "hardware_profile.json").write_text(json.dumps(hw_profile), encoding="utf-8")

    compliance_manifest = {
        "canonical_sha256": "c" * 64,
        "cell_name": "bay-north-welding",
        "trust_level": "L2_SUPERVISED_CHAIN",
        "compliance_standard": "ISO-10218:2025,EU-2023/1230",
    }
    (rg / "compliance_manifest.json").write_text(json.dumps(compliance_manifest), encoding="utf-8")
    return tmp_path


def test_offline_zero_network_calls_when_api_key_unset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)

    def _forbid_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network call attempted while GRAFT_VAULT_API_KEY is unset!")

    monkeypatch.setattr("urllib.request.urlopen", _forbid_network)

    push_res = push_receipt_to_vault(ws)
    assert push_res.ok is False
    assert push_res.offline is True
    assert push_res.status == "offline"
    assert push_res.http_status is None
    assert "zero network calls" in (push_res.error or "").lower()

    status_res = fetch_vault_status()
    assert status_res.ok is False
    assert status_res.offline is True
    assert status_res.status == "offline"
    assert status_res.http_status is None


def test_offline_zero_network_calls_when_api_key_blank_whitespace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "   ")

    def _forbid_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Network call attempted with blank API key!")

    monkeypatch.setattr("urllib.request.urlopen", _forbid_network)

    assert push_receipt_to_vault(ws).offline is True
    assert fetch_vault_status().offline is True


def test_payload_extraction_from_workspace_and_hw_fallback(tmp_path: Path) -> None:
    ws = _make_workspace(tmp_path)
    payload = build_vault_receipt_payload(ws)

    assert payload["robot_id"] == "ur5e_cell_01"
    assert payload["cell_name"] == "bay-north-welding"
    assert payload["trust_level"] == "L2_SUPERVISED_CHAIN"
    assert payload["manifest_sha256"] == "c" * 64
    assert len(payload["receipt_sha256"]) == 64
    assert payload["passed"] is True
    assert payload["bus_voltage_v"] == pytest.approx(10.5)
    assert payload["max_temp_c"] == pytest.approx(61.2)
    assert payload["tcp_drift_mm"] == pytest.approx(1.85)
    assert payload["compliance_standard"] == "ISO-10218:2025,EU-2023/1230"

    # When hardware_drift stage omits voltage/temp metrics, fall back to hardware_profile.json actuators.
    ws_fallback = tmp_path / "fallback"
    _make_workspace(ws_fallback, include_stage_metrics=False)
    fb_payload = build_vault_receipt_payload(ws_fallback)
    assert fb_payload["bus_voltage_v"] == pytest.approx(10.6)
    assert fb_payload["max_temp_c"] == pytest.approx(59.5)
    assert fb_payload["tcp_drift_mm"] is None


def test_valid_push_parses_retention_and_drift_alerts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = _make_workspace(tmp_path, passed=False)
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "grv_0123456789abcdef0123456789abcdef")
    monkeypatch.delenv("GRAFT_VAULT_URL", raising=False)

    captured: dict[str, Any] = {}

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeHTTPResponse:
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        captured["auth"] = req.get_header("Authorization")
        captured["body"] = json.loads(req.data.decode("utf-8"))
        captured["timeout"] = timeout
        return _FakeHTTPResponse(
            status=201,
            payload={
                "ok": True,
                "id": "vr_aabbccddeeff",
                "deduplicated": False,
                "retention_until": "2031-11-26 18:00:00",
                "alerts": [
                    {
                        "id": "va_111",
                        "robot_id": "ur5e_cell_01",
                        "severity": "warning",
                        "metric": "bus_voltage_v",
                        "observed_value": 10.5,
                        "threshold_value": 10.8,
                        "message": "Bus voltage sag detected",
                        "receipt_id": "vr_aabbccddeeff",
                        "created_at": "2026-11-26 18:00:00",
                    },
                    {
                        "id": "va_222",
                        "robot_id": "ur5e_cell_01",
                        "severity": "critical",
                        "metric": "gate_passed",
                        "observed_value": 0,
                        "threshold_value": 1,
                        "message": "Gate check FAILED",
                        "receipt_id": "vr_aabbccddeeff",
                        "created_at": "2026-11-26 18:00:00",
                    },
                ],
            },
        )

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    res = push_receipt_to_vault(ws, timeout_s=5.0)
    assert res.ok is True
    assert res.status == "pushed"
    assert res.offline is False
    assert res.http_status == 201
    assert res.receipt_id == "vr_aabbccddeeff"
    assert res.retention_until == "2031-11-26 18:00:00"
    assert len(res.alerts) == 2
    assert isinstance(res.alerts[0], VaultDriftAlert)
    assert res.alerts[0].metric == "bus_voltage_v"
    assert res.alerts[1].severity == "critical"

    assert captured["url"] == DEFAULT_VAULT_URL
    assert captured["method"] == "POST"
    assert captured["auth"] == "Bearer grv_0123456789abcdef0123456789abcdef"
    assert captured["body"]["robot_id"] == "ur5e_cell_01"
    assert captured["body"]["passed"] is False
    assert captured["timeout"] == 5.0
    assert res.to_dict()["receipt_id"] == "vr_aabbccddeeff"


def test_idempotent_deduplicated_push_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "grv_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(
            status=200,
            payload={
                "ok": True,
                "id": "vr_existing",
                "deduplicated": True,
                "retention_until": "2031-11-26 18:00:00",
                "alerts": [],
            },
        )

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)
    res = push_receipt_to_vault(ws)
    assert res.ok is True
    assert res.status == "deduplicated"
    assert res.http_status == 200
    assert res.receipt_id == "vr_existing"


@pytest.mark.parametrize(
    ("code", "server_error"),
    [
        (401, "Unauthorized — valid active Graft Vault API key (Bearer grv_...) required."),
        (403, "Plan 'team_compliance' robot seat cap reached (5/5)."),
        (413, "Payload exceeds maximum allowed size of 131072 bytes (128 KB)."),
        (500, "Failed to store vault receipt: D1 unavailable"),
    ],
)
def test_push_http_errors_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    code: int,
    server_error: str,
) -> None:
    ws = _make_workspace(tmp_path)
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "grv_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> None:
        raise urllib.error.HTTPError(
            url=req.full_url,
            code=code,
            msg="Error",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(json.dumps({"ok": False, "error": server_error}).encode("utf-8")),
        )

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)
    res = push_receipt_to_vault(ws)
    assert res.ok is False
    assert res.status == "error"
    assert res.offline is False
    assert res.http_status == code
    assert server_error in (res.error or "")


def test_push_rejects_oversized_payload_locally_and_invalid_url_scheme(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "grv_cccccccccccccccccccccccccccccccc")

    def _forbid_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Oversized payload or bad URL scheme must fail closed before network!")

    monkeypatch.setattr("urllib.request.urlopen", _forbid_network)

    oversized_receipt = {
        "passed": True,
        "embodiment": "ur10e",
        "blob": "x" * (MAX_VAULT_PAYLOAD_BYTES + 2048),
    }
    res_413 = push_receipt_to_vault(oversized_receipt)
    assert res_413.ok is False
    assert res_413.http_status == 413

    res_scheme = push_receipt_to_vault({"passed": True, "embodiment": "ur10e"}, vault_url="file:///etc/passwd")
    assert res_scheme.ok is False
    assert "http://" in (res_scheme.error or "")


def test_fetch_vault_status_success_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRAFT_VAULT_API_KEY", "grv_dddddddddddddddddddddddddddddddd")
    monkeypatch.setenv("GRAFT_VAULT_URL", "https://staging.graftrobotics.ai/api/vault/receipts")

    captured: dict[str, Any] = {}

    def _fake_urlopen(req: Any, timeout: float = 10.0) -> _FakeHTTPResponse:
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        captured["auth"] = req.get_header("Authorization")
        return _FakeHTTPResponse(
            status=200,
            payload={
                "ok": True,
                "org": {
                    "org_name": "Acme Automation",
                    "plan_tier": "team_compliance",
                    "key_prefix": "grv_dddddddd",
                    "max_robots": 5,
                },
                "pagination": {"limit": 10, "offset": 5, "total_receipts": 42},
                "summary": {
                    "total_receipts": 42,
                    "passed_receipts": 40,
                    "failed_receipts": 2,
                    "pass_rate": 0.9524,
                    "unique_robots": 3,
                    "max_robots": 5,
                    "active_alerts_count": 1,
                    "critical_alerts_count": 0,
                },
                "receipts": [{"id": "vr_1", "robot_id": "ur5e_cell_01", "passed": True}],
                "alerts": [
                    {
                        "id": "va_1",
                        "robot_id": "ur5e_cell_01",
                        "severity": "warning",
                        "metric": "tcp_drift_mm",
                        "observed_value": 1.8,
                        "threshold_value": 1.5,
                        "message": "TCP drift exceeded threshold",
                        "receipt_id": "vr_1",
                        "created_at": "2026-11-26 18:00:00",
                    }
                ],
            },
        )

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)

    st = fetch_vault_status(limit=10, offset=5, robot_id="ur5e_cell_01")
    assert st.ok is True
    assert st.status == "ok"
    assert st.offline is False
    assert st.http_status == 200
    assert st.org["org_name"] == "Acme Automation"
    assert st.summary["unique_robots"] == 3
    assert len(st.receipts) == 1
    assert len(st.alerts) == 1
    assert st.alerts[0].metric == "tcp_drift_mm"
    assert st.to_dict()["summary"]["total_receipts"] == 42

    parsed = urllib.parse.urlparse(captured["url"])
    qs = urllib.parse.parse_qs(parsed.query)
    assert captured["method"] == "GET"
    assert parsed.netloc == "staging.graftrobotics.ai"
    assert qs["limit"] == ["10"]
    assert qs["offset"] == ["5"]
    assert qs["robot_id"] == ["ur5e_cell_01"]

    # Verify HTTP 401 and network error fail closed
    def _fail_401(req: Any, timeout: float = 10.0) -> None:
        raise urllib.error.HTTPError(
            url=req.full_url,
            code=401,
            msg="Unauthorized",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(json.dumps({"ok": False, "error": "Revoked key"}).encode("utf-8")),
        )

    monkeypatch.setattr("urllib.request.urlopen", _fail_401)
    st_401 = fetch_vault_status()
    assert st_401.ok is False
    assert st_401.http_status == 401
    assert "Revoked key" in (st_401.error or "")

    def _fail_net(req: Any, timeout: float = 10.0) -> None:
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", _fail_net)
    st_net = fetch_vault_status()
    assert st_net.ok is False
    assert st_net.http_status is None
    assert "network error" in (st_net.error or "").lower()
