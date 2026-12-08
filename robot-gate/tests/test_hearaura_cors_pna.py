from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from robot_gate.gate import GateConfig
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.server import create_app
from robot_gate.telemetry import HardwareSnapshot, StaticBaselineProvider


def _make_client(tmp_path: Path) -> TestClient:
    m_path = tmp_path / "ROBOT.md"
    m_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid="srv-1")
    priv = tmp_path / cfg.private_key_path  # type: ignore[operator]
    pub = tmp_path / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(tmp_path / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    snap = StaticBaselineProvider().read_snapshot(emb)
    HardwareSnapshot(
        embodiment=snap.embodiment,
        source=snap.source,
        captured_at=snap.captured_at,
        actuators=snap.actuators,
        tcp_mm=(70.0, 0.0, 125.0),
        notes=snap.notes,
    ).save(tmp_path / cfg.hardware_profile_path)
    app = create_app(tmp_path, cfg)
    return TestClient(app)


def test_hearaura_origin_cors_and_private_network_access_allowed(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    for origin in ("https://hearaura.app", "https://hearauraapp.com", "https://graftrobotics.ai"):
        preflight = client.options(
            "/v1/status",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Private-Network": "true",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == origin
        assert preflight.headers.get("access-control-allow-private-network") == "true"

        status = client.get("/v1/status", headers={"Origin": origin})
        assert status.status_code == 200
        assert status.headers.get("access-control-allow-origin") == origin


def test_untrusted_origin_rejected_for_cors_and_pna(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    preflight = client.options(
        "/v1/status",
        headers={
            "Origin": "https://evil.example",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Private-Network": "true",
        },
    )
    assert preflight.status_code == 400
    assert preflight.headers.get("access-control-allow-origin") is None
    assert preflight.headers.get("access-control-allow-private-network") is None


def test_hearaura_cross_site_mutation_stays_csrf_blocked(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    resp = client.post(
        "/v1/arm",
        headers={
            "Origin": "https://hearaura.app",
            "Sec-Fetch-Site": "cross-site",
            "Content-Type": "application/json",
        },
        json={},
    )
    assert resp.status_code == 403
    assert "CSRF_BLOCKED" in resp.json()["detail"]
