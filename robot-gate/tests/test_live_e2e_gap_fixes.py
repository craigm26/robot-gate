"""Regression tests for multi-process CLI integration gaps & Bob EBUSY hint.

Covers:
  1. GAP-1: Stock `robot-gate serve` auto-enables `WatchdogHeartbeatPusher` when
     `GRAFT_WATCHDOG_URL` (or `--watchdog-url`) is set, reporting `watchdog.pusher_running: true`
     on `GET /v1/health` and `GET /v1/status`, while direct in-process `create_app()` stays
     opt-in (`enable_watchdog_pusher=False`).
  2. GAP-2: `latch_estop()` / `POST /v1/estop` immediately dispatches authenticated `POST /stop`
     to `graft-watchdog` both when the pusher is running AND when the pusher is disabled.
  3. GAP-3: Zero-wrapper multi-robot trusted peers via:
     - startup loading from `ROBOT.md` frontmatter `trusted_peers:` + `.robot-gate/trusted_peers.json`
       (strict Ed25519 validation, fail-closed on malformed entries),
     - authenticated `POST /v1/interop/peers` (constant-time `X-Graft-Clear-Token`, audit
       `interop.peer.registered` / `interop.peer.denied`, optional `persist: true`),
     - CLI `robot-gate interop add-peer` writing/updating `.robot-gate/trusted_peers.json`.
  4. Bob `EBUSY` operator diagnostic hint in `scripts/bob_real_test_suite.py`: strict fail-closed
     `exit 3` with 0 serial writes + actionable `fuser -v` / `pup-voice.service` hint.
"""

from __future__ import annotations

import errno
import importlib.util
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from robot_gate import cli
from robot_gate.audit import verify_audit_chain
from robot_gate.gate import GateConfig
from robot_gate.interop import (
    ERR_UNTRUSTED_PEER,
    TRUSTED_PEERS_FILENAME,
    IntentProposal,
    generate_ed25519_keypair_pem,
    sign_proposal,
    verify_causal_chain,
)
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.server import create_app
from robot_gate.sts3215 import MockSTS3215Transport
from robot_gate.telemetry import StaticBaselineProvider


def _make_workspace(
    root: Path,
    *,
    preset: str = "fairino-fr5",
    trusted_peers_in_manifest: list[dict[str, Any]] | None = None,
) -> GateConfig:
    root.mkdir(parents=True, exist_ok=True)
    emb_name = preset.replace("-", "_")
    raw_md = render_preset_manifest(preset)
    if trusted_peers_in_manifest is not None:
        doc = yaml.safe_load(raw_md)
        doc["trusted_peers"] = trusted_peers_in_manifest
        raw_md = yaml.safe_dump(doc, sort_keys=False)

    m_path = root / "ROBOT.md"
    m_path.write_text(raw_md, encoding="utf-8")

    cfg = GateConfig(
        embodiment=emb_name,
        require_signed_manifest=True,
        signing_kid=f"{emb_name}-key-1",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    return cfg


def _start_mock_watchdog(token: str) -> tuple[HTTPServer, str, dict[str, Any], threading.Lock]:
    lock = threading.Lock()
    state: dict[str, Any] = {
        "state": "ARMED",
        "heartbeat_calls": 0,
        "unauthorized_calls": 0,
        "stop_calls": 0,
        "stop_reasons": [],
        "stop_auth_headers": [],
    }

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                with lock:
                    st = state["state"]
                    stops = state["stop_calls"]
                self._send(
                    200,
                    {
                        "ok": True,
                        "state": st,
                        "heartbeat_age_ms": 12,
                        "timeout_ms": 3000,
                        "stop_count": stops,
                    },
                )
            else:
                self._send(404, {"ok": False})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            auth = self.headers.get("Authorization")
            if auth != f"Bearer {token}":
                with lock:
                    state["unauthorized_calls"] += 1
                self._send(401, {"ok": False, "error": "UNAUTHORIZED"})
                return

            if self.path == "/heartbeat":
                with lock:
                    state["heartbeat_calls"] += 1
                self._send(200, {"ok": True, "state": state["state"]})
            elif self.path == "/stop":
                try:
                    reason = json.loads(raw_body.decode("utf-8")).get("reason")
                except Exception:
                    reason = None
                with lock:
                    state["stop_calls"] += 1
                    state["stop_reasons"].append(reason)
                    state["stop_auth_headers"].append(auth)
                    state["state"] = "TRIPPED"
                self._send(200, {"ok": True, "state": "TRIPPED"})
            else:
                self._send(404, {"ok": False})

    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd, f"http://127.0.0.1:{port}", state, lock


# --------------------------------------------------------------------------- GAP-1
def test_gap1_cli_serve_auto_enables_watchdog_pusher_while_create_app_stays_opt_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    token = "gap1-watchdog-secret-token"
    httpd, wd_url, wd_state, lock = _start_mock_watchdog(token)

    try:
        cfg = _make_workspace(tmp_path)
        monkeypatch.setenv("GRAFT_WATCHDOG_URL", wd_url)
        monkeypatch.setenv("GRAFT_WATCHDOG_TOKEN", token)

        # 1a. Direct in-process create_app() remains safe/opt-in (no stray background thread)
        app_direct = create_app(tmp_path, cfg)
        assert app_direct.state.runtime.watchdog_pusher is None
        c_direct = TestClient(app_direct)
        h_direct = c_direct.get("/v1/health").json()
        s_direct = c_direct.get("/v1/status").json()
        assert h_direct["ok"] is True
        assert h_direct["watchdog"]["configured"] is True
        assert h_direct["watchdog"]["pusher_running"] is False
        assert s_direct["watchdog"]["pusher_running"] is False

        # 1b. Stock `robot-gate serve` auto-enables WatchdogHeartbeatPusher when GRAFT_WATCHDOG_URL is set
        captured: dict[str, Any] = {}

        def _fake_uvicorn_run(server: Any, sockets: Any = None) -> None:
            app = server.config.app
            captured["host"] = server.config.host
            captured["port"] = server.config.port
            try:
                client = TestClient(app)
                captured["health"] = client.get("/v1/health").json()
                captured["status"] = client.get("/v1/status").json()
                deadline = time.monotonic() + 1.5
                while time.monotonic() < deadline:
                    with lock:
                        if wd_state["heartbeat_calls"] >= 2:
                            break
                    time.sleep(0.02)
            finally:
                app.state.runtime.shutdown()

        import uvicorn

        monkeypatch.setattr(uvicorn.Server, "run", _fake_uvicorn_run)
        rc = cli.main(["serve", "--dir", str(tmp_path), "--port", "0"])
        assert rc == 0
        assert captured["health"]["watchdog"]["pusher_running"] is True
        assert captured["status"]["watchdog"]["pusher_running"] is True
        assert captured["health"]["watchdog"]["state"] == "ARMED"
        with lock:
            assert wd_state["heartbeat_calls"] >= 2
            assert wd_state["unauthorized_calls"] == 0

        # 1c. Explicit `--no-watchdog-pusher` disables pusher even with GRAFT_WATCHDOG_URL set
        captured_disabled: dict[str, Any] = {}

        def _fake_uvicorn_run_disabled(server: Any, sockets: Any = None) -> None:
            app = server.config.app
            try:
                client = TestClient(app)
                captured_disabled["health"] = client.get("/v1/health").json()
            finally:
                app.state.runtime.shutdown()

        monkeypatch.setattr(uvicorn.Server, "run", _fake_uvicorn_run_disabled)
        rc_dis = cli.main(["serve", "--dir", str(tmp_path), "--port", "0", "--no-watchdog-pusher"])
        assert rc_dis == 0
        assert captured_disabled["health"]["watchdog"]["pusher_running"] is False
    finally:
        httpd.shutdown()
        httpd.server_close()


# --------------------------------------------------------------------------- GAP-2
def test_gap2_latch_estop_fallback_notifies_watchdog_without_pusher_and_no_double_stop_on_hold(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    token = "gap2-watchdog-stop-token"
    httpd, wd_url, wd_state, lock = _start_mock_watchdog(token)

    try:
        cfg = _make_workspace(tmp_path)
        monkeypatch.setenv("GRAFT_WATCHDOG_URL", wd_url)
        monkeypatch.setenv("GRAFT_WATCHDOG_TOKEN", token)

        # 2a. Pusher DISABLED -> POST /v1/estop MUST still immediately trip ARMED watchdog
        app = create_app(tmp_path, cfg, enable_watchdog_pusher=False)
        assert app.state.runtime.watchdog_pusher is None
        client = TestClient(app)

        resp = client.post("/v1/estop", json={"reason": "gap2_fallback_estop"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["estop_latched"] is True
        assert body["watchdog_notified"] is True

        with lock:
            assert wd_state["state"] == "TRIPPED"
            assert wd_state["stop_calls"] == 1
            assert wd_state["stop_reasons"] == ["gap2_fallback_estop"]
            assert wd_state["stop_auth_headers"] == [f"Bearer {token}"]
            assert wd_state["unauthorized_calls"] == 0

        # 2b. Reset watchdog state and confirm POST /v1/hold sends exactly ONE /stop (no duplicate)
        with lock:
            wd_state["state"] = "ARMED"
            wd_state["stop_calls"] = 0
            wd_state["stop_reasons"].clear()

        resp_hold = client.post("/v1/hold", json={"reason": "gap2_single_hold"})
        assert resp_hold.status_code == 200
        hold_body = resp_hold.json()
        assert hold_body["watchdog"]["stop_dispatched"] is True
        with lock:
            assert wd_state["state"] == "TRIPPED"
            assert wd_state["stop_calls"] == 1
            assert wd_state["stop_reasons"] == ["gap2_single_hold"]
    finally:
        httpd.shutdown()
        httpd.server_close()


# --------------------------------------------------------------------------- GAP-3
def test_gap3_startup_trusted_peers_from_file_and_manifest_fail_closed_on_malformed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    md_priv, md_pub = generate_ed25519_keypair_pem()
    file_priv, file_pub = generate_ed25519_keypair_pem()

    # Manifest has 1 valid peer + 1 malformed peer (corrupt PEM)
    cfg = _make_workspace(
        tmp_path,
        preset="fairino-fr5",
        trusted_peers_in_manifest=[
            {
                "peer_id": "manifest_leader",
                "key_id": "md-k1",
                "role": "leader",
                "public_key_pem": md_pub,
                "allowed_actions": ["handoff.accept"],
            },
            {
                "peer_id": "bad_manifest_peer",
                "role": "leader",
                "public_key_pem": "-----BEGIN PUBLIC KEY-----\nNOT_VALID_BASE64\n-----END PUBLIC KEY-----",
                "allowed_actions": ["handoff.accept"],
            },
        ],
    )

    # .robot-gate/trusted_peers.json has 1 valid peer + 1 malformed peer (invalid role)
    peers_file = tmp_path / ".robot-gate" / TRUSTED_PEERS_FILENAME
    peers_file.parent.mkdir(parents=True, exist_ok=True)
    peers_file.write_text(
        json.dumps(
            {
                "schema": "graft.trusted_peers/0.3",
                "peers": [
                    {
                        "peer_id": "file_leader",
                        "key_id": "file-k1",
                        "role": "leader",
                        "public_key_pem": file_pub,
                        "allowed_actions": ["arm.move_bounded", "handoff.accept"],
                    },
                    {
                        "peer_id": "bad_role_peer",
                        "role": "superuser",
                        "public_key_pem": file_pub,
                        "allowed_actions": ["handoff.accept"],
                    },
                ],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    app = create_app(tmp_path, cfg)
    client = TestClient(app)

    st = client.get("/v1/interop/status").json()
    peer_ids = {p["peer_id"] for p in st["trusted_peers"]}
    assert peer_ids == {"manifest_leader", "file_leader"}
    assert "bad_manifest_peer" not in peer_ids
    assert "bad_role_peer" not in peer_ids
    assert len(st["trusted_peer_load_errors"]) == 2

    # Signed proposals from BOTH valid startup peers are ALLOWED
    for leader_id, key_id, priv_pem in (
        ("manifest_leader", "md-k1", md_priv),
        ("file_leader", "file-k1", file_priv),
    ):
        prop = sign_proposal(
            IntentProposal(
                proposal_id=f"prop-{leader_id}",
                leader_id=leader_id,
                leader_key_id=key_id,
                target_robot_id="fairino_fr5",
                action="handoff.accept",
                payload={"sku": "AL-6061"},
                leader_world_model_sha256="a" * 64,
                nonce=f"nonce-{leader_id}",
                ttl_ms=5000,
            ),
            priv_pem,
        )
        r = client.post("/v1/interop/propose", json=prop.to_dict())
        assert r.status_code == 200
        assert r.json()["decision"] == "ALLOW"

    # Malformed peer is strictly untrusted (fail closed)
    rogue_prop = sign_proposal(
        IntentProposal(
            proposal_id="prop-bad-role",
            leader_id="bad_role_peer",
            leader_key_id="",
            target_robot_id="fairino_fr5",
            action="handoff.accept",
            payload={},
            leader_world_model_sha256="b" * 64,
            nonce="nonce-bad-role",
            ttl_ms=5000,
        ),
        file_priv,
    )
    r_bad = client.post("/v1/interop/propose", json=rogue_prop.to_dict())
    assert r_bad.status_code == 403
    assert r_bad.json()["reason_code"] == ERR_UNTRUSTED_PEER

    # Verify startup denials were recorded in intact SHA-256 audit chain
    audit_path = tmp_path / cfg.audit_path
    assert verify_audit_chain(audit_path).valid is True
    records = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    load_denies = [r for r in records if r["event"] == "interop.peer.load_denied" and r["decision"] == "DENY"]
    assert len(load_denies) == 2


def test_gap3_authenticated_post_interop_peers_and_cli_add_peer_zero_wrapper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.setenv("GRAFT_CLEAR_TOKEN", "admin-clear-token-xyz")
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)

    cfg = _make_workspace(tmp_path, preset="fairino-fr5")
    leader_priv, leader_pub = generate_ed25519_keypair_pem()
    pub_file = tmp_path / "leader_pub.pem"
    pub_file.write_text(leader_pub, encoding="utf-8")

    # 3a. Authenticated POST /v1/interop/peers
    app = create_app(tmp_path, cfg)
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback

    peer_payload = {
        "peer_id": "ur5e_api_leader",
        "key_id": "ur5e-k1",
        "role": "leader",
        "public_key_pem": leader_pub,
        "scopes": ["arm.move_bounded", "handoff.accept"],
        "persist": True,
    }

    # Missing token -> 401 DENY + audited
    r_no_tok = client.post("/v1/interop/peers", json=peer_payload)
    assert r_no_tok.status_code == 401

    # Wrong token -> 401 DENY + audited
    r_wrong = client.post(
        "/v1/interop/peers",
        json=peer_payload,
        headers={"X-Graft-Clear-Token": "wrong-token"},
    )
    assert r_wrong.status_code == 401

    # Valid token + malformed PEM -> 422 DENY + audited
    r_bad_pem = client.post(
        "/v1/interop/peers",
        json={**peer_payload, "public_key_pem": "not-a-pem"},
        headers={"X-Graft-Clear-Token": "admin-clear-token-xyz"},
    )
    assert r_bad_pem.status_code == 422

    # Valid token + valid peer + persist=true -> 200 ALLOW, live + persisted to disk
    r_ok = client.post(
        "/v1/interop/peers",
        json=peer_payload,
        headers={"X-Graft-Clear-Token": "admin-clear-token-xyz"},
    )
    assert r_ok.status_code == 200
    ok_body = r_ok.json()
    assert ok_body["ok"] is True
    assert ok_body["persisted"] is True
    assert ok_body["peer"]["peer_id"] == "ur5e_api_leader"
    assert (tmp_path / ".robot-gate" / TRUSTED_PEERS_FILENAME).is_file()

    # Audit log has both interop.peer.denied and interop.peer.registered, and chain is valid
    audit_path = tmp_path / cfg.audit_path
    assert verify_audit_chain(audit_path).valid is True
    records = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert any(r["event"] == "interop.peer.denied" and r["decision"] == "DENY" for r in records)
    assert any(
        r["event"] == "interop.peer.registered"
        and r["decision"] == "ALLOW"
        and r["details"].get("peer_id") == "ur5e_api_leader"
        for r in records
    )

    # 3b. CLI `robot-gate interop add-peer` adds a second peer and preserves the first
    cli_priv, cli_pub = generate_ed25519_keypair_pem()
    cli_pub_file = tmp_path / "cli_leader_pub.pem"
    cli_pub_file.write_text(cli_pub, encoding="utf-8")

    rc_add = cli.main(
        [
            "interop",
            "add-peer",
            "--dir",
            str(tmp_path),
            "--peer-id",
            "ur5e_cli_leader",
            "--pubkey-file",
            str(cli_pub_file),
            "--role",
            "leader",
            "--scopes",
            "handoff.accept",
            "arm.move_bounded",
            "--json",
        ]
    )
    assert rc_add == 0
    add_out = json.loads(capsys.readouterr().out)
    assert add_out["ok"] is True
    assert add_out["trusted_peers_count"] == 2
    assert add_out["peer"]["peer_id"] == "ur5e_cli_leader"
    assert add_out["peer"]["role"] == "leader"

    # Malformed pubkey via CLI fails closed (exit 2)
    rc_bad = cli.main(
        [
            "interop",
            "add-peer",
            "--dir",
            str(tmp_path),
            "--peer-id",
            "corrupt_peer",
            "--pubkey-pem",
            "NOT_A_KEY",
            "--role",
            "leader",
        ]
    )
    assert rc_bad == 2
    capsys.readouterr()

    # Restart a fresh app (zero Python wrapper register_peer calls) -> both peers loaded & verified!
    app_restarted = create_app(tmp_path, cfg)
    c2 = TestClient(app_restarted)
    st2 = c2.get("/v1/interop/status").json()
    assert st2["trusted_peers_count"] == 2

    prop_cli = sign_proposal(
        IntentProposal(
            proposal_id="prop-cli-001",
            leader_id="ur5e_cli_leader",
            leader_key_id="any-kid-ok",
            target_robot_id="fairino_fr5",
            action="handoff.accept",
            payload={"part_sku": "STEEL-4140"},
            leader_world_model_sha256="c" * 64,
            nonce="nonce-cli-001",
            ttl_ms=5000,
        ),
        cli_priv,
    )
    r_prop = c2.post("/v1/interop/propose", json=prop_cli.to_dict())
    assert r_prop.status_code == 200
    rcpt = r_prop.json()
    assert rcpt["decision"] == "ALLOW"

    chain = verify_causal_chain(
        leader_proposals=[prop_cli.to_dict()],
        follower_receipts=[rcpt],
        peer_public_keys={
            "ur5e_cli_leader": cli_pub,
            "fairino_fr5": st2["follower_public_key_pem"],
        },
    )
    assert chain["valid"] is True, chain["errors"]


# --------------------------------------------------------------------------- Bob EBUSY Hint
def _load_bob_suite_module() -> Any:
    script_path = Path(__file__).resolve().parents[1] / "scripts" / "bob_real_test_suite.py"
    spec = importlib.util.spec_from_file_location("bob_real_test_suite_ebusy_test", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["bob_real_test_suite_ebusy_test"] = mod
    spec.loader.exec_module(mod)
    return mod


class _BusySerialTransport(MockSTS3215Transport):
    def open(self, port: str, baud: int) -> str:
        raise OSError(errno.EBUSY, "Device or resource busy", port)


def test_bob_real_test_suite_ebusy_aborts_exit3_zero_writes_with_operator_hint(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    suite_mod = _load_bob_suite_module()
    transport = _BusySerialTransport(port="/dev/ttyACM0", present=True)

    code, meta = suite_mod.run_bob_real_test_suite(
        port="/dev/ttyACM0",
        baud=1_000_000,
        workspace_dir=tmp_path / "ws",
        out_dir=tmp_path / "out",
        mode="dry-run",
        json_output=True,
        transport=transport,
    )
    err_out = capsys.readouterr().err

    assert code == 3
    assert meta is None
    assert len(transport.write_packets) == 0
    assert "ABORTED" in err_out
    assert "Device or resource busy" in err_out
    assert "fuser -v /dev/ttyACM0" in err_out
    assert "pup-voice.service" in err_out
