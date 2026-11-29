from __future__ import annotations

import io
import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from robot_gate.audit import verify_audit_chain
from robot_gate.gate import GateConfig
from robot_gate.interop import (
    ERR_INVALID_SIGNATURE,
    ERR_REPLAY_NONCE,
    ERR_UNTRUSTED_PEER,
    ERR_ZONE_LEASE_CONFLICT,
    IntentProposal,
    TrustedPeer,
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
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.server import create_app
from robot_gate.telemetry import StaticBaselineProvider


def _make_signed_workspace(root: Path, preset: str = "fairino-fr5") -> GateConfig:
    emb_map = {"ur5e": "ur5e", "so-arm101": "so_arm101", "fairino-fr5": "fairino_fr5"}
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest(preset), encoding="utf-8")
    cfg = GateConfig(
        embodiment=emb_map[preset],
        require_signed_manifest=True,
        signing_kid="interop-sensor-test-key",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    return cfg


def test_interop_status_and_propose_allow_forged_and_replay(tmp_path: Path) -> None:
    cfg = _make_signed_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)

    # 1. Baseline GET /v1/interop/status
    st0 = client.get("/v1/interop/status")
    assert st0.status_code == 200
    s0 = st0.json()
    assert s0["ok"] is True
    assert s0["follower_id"] == "fairino_fr5"
    assert s0["trusted_peers_count"] == 0
    assert s0["zone_leases"]["fail_closed_default"] == "KEEP_OUT"
    assert "0 PL/SIL" in s0["iso_13850_safety_boundary"]
    assert "ISO 13850" in s0["iso_13850_safety_boundary"]

    # Register a trusted leader peer on the follower runtime
    leader_priv, leader_pub = generate_ed25519_keypair_pem()
    app.state.runtime.delegation_gate.register_peer(
        TrustedPeer(
            peer_id="ur5e_leader",
            key_id="leader-k1",
            public_key_pem=leader_pub,
            allowed_actions=("arm.move_bounded", "handoff.accept"),
        )
    )

    # 2. Valid signed IntentProposal -> 200 ALLOW + follower-signed CausalReceipt
    valid_proposal = sign_proposal(
        IntentProposal(
            proposal_id="prop-001",
            leader_id="ur5e_leader",
            leader_key_id="leader-k1",
            target_robot_id="fairino_fr5",
            action="handoff.accept",
            payload={"part_sku": "AL-6061-B"},
            leader_world_model_sha256="a" * 64,
            nonce="nonce-allow-001",
            ttl_ms=5000,
        ),
        leader_priv,
    )
    r_ok = client.post("/v1/interop/propose", json=valid_proposal.to_dict())
    assert r_ok.status_code == 200
    rcpt_ok = r_ok.json()
    assert rcpt_ok["decision"] == "ALLOW"
    assert rcpt_ok["reason_code"] == "OK"
    assert rcpt_ok["parent_proposal_sha256"] == valid_proposal.proposal_sha256()
    assert rcpt_ok["follower_signature_b64"]
    assert "0 PL/SIL" in rcpt_ok["iso_13850_safety_boundary"]

    # Offline dual-signed chain of custody verification succeeds
    chain = verify_causal_chain(
        leader_proposals=[valid_proposal.to_dict()],
        follower_receipts=[rcpt_ok],
        peer_public_keys={
            "ur5e_leader": leader_pub,
            "fairino_fr5": s0["follower_public_key_pem"],
        },
    )
    assert chain["valid"] is True, chain["errors"]
    assert len(chain["verified_links"]) == 1

    # 3. Replay of identical nonce -> 403 ERR_REPLAY_NONCE
    r_replay = client.post("/v1/interop/propose", json=valid_proposal.to_dict())
    assert r_replay.status_code == 403
    rcpt_replay = r_replay.json()
    assert rcpt_replay["decision"] == "DENY"
    assert rcpt_replay["reason_code"] == ERR_REPLAY_NONCE
    assert rcpt_replay["parent_proposal_sha256"] == valid_proposal.proposal_sha256()

    # 4. Forged / tampered signature -> 403 ERR_INVALID_SIGNATURE with exact parent_proposal_sha256
    forged_dict = valid_proposal.to_dict()
    forged_dict["proposal_id"] = "prop-forged-002"
    forged_dict["nonce"] = "nonce-forged-002"
    forged_dict["payload"] = {"part_sku": "TAMPERED-SKU"}
    # signature_b64 is still from prop-001 -> invalid Ed25519 signature
    expected_forged_sha = IntentProposal.from_dict(forged_dict).proposal_sha256()
    r_forged = client.post("/v1/interop/propose", json=forged_dict)
    assert r_forged.status_code == 403
    rcpt_forged = r_forged.json()
    assert rcpt_forged["decision"] == "DENY"
    assert rcpt_forged["reason_code"] == ERR_INVALID_SIGNATURE
    assert rcpt_forged["parent_proposal_sha256"] == expected_forged_sha

    # 5. Untrusted peer -> 403 ERR_UNTRUSTED_PEER
    rogue_priv, _ = generate_ed25519_keypair_pem()
    rogue_prop = sign_proposal(
        IntentProposal(
            proposal_id="prop-rogue-003",
            leader_id="rogue_arm",
            leader_key_id="rogue-k1",
            target_robot_id="fairino_fr5",
            action="handoff.accept",
            payload={},
            leader_world_model_sha256="b" * 64,
            nonce="nonce-rogue-003",
            ttl_ms=5000,
        ),
        rogue_priv,
    )
    r_rogue = client.post("/v1/interop/propose", json=rogue_prop.to_dict())
    assert r_rogue.status_code == 403
    assert r_rogue.json()["reason_code"] == ERR_UNTRUSTED_PEER

    # 6. Status now reflects 1 trusted peer and 4 recent causal receipts; audit chain is valid
    st1 = client.get("/v1/interop/status").json()
    assert st1["trusted_peers_count"] == 1
    assert len(st1["recent_receipts"]) == 4
    audit_ver = verify_audit_chain(tmp_path / cfg.audit_path)
    assert audit_ver.valid is True, audit_ver.error


def test_interop_zone_lease_acquire_conflict_renew_and_release(tmp_path: Path) -> None:
    cfg = _make_signed_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)

    # 1. Acquire lease on shared handoff zone -> 200
    acq1 = client.post(
        "/v1/interop/lease",
        json={
            "action": "acquire",
            "zone_id": "cnc_fixture_handoff",
            "holder_robot_id": "ur5e_leader",
            "ttl_ms": 2500,
        },
    )
    assert acq1.status_code == 200
    body1 = acq1.json()
    assert body1["ok"] is True
    lease_id = body1["lease"]["lease_id"]
    assert body1["lease"]["zone_id"] == "cnc_fixture_handoff"
    assert body1["lease"]["holder_robot_id"] == "ur5e_leader"
    assert "0 PL/SIL" in body1["iso_13850_safety_boundary"]

    # 2. Second robot tries to acquire same zone -> 409 conflict
    conflict = client.post(
        "/v1/interop/lease",
        json={
            "action": "acquire",
            "zone_id": "cnc_fixture_handoff",
            "holder_robot_id": "fairino_fr5",
            "ttl_ms": 2000,
        },
    )
    assert conflict.status_code == 409
    assert conflict.json()["ok"] is False
    assert conflict.json()["reason_code"] == ERR_ZONE_LEASE_CONFLICT

    # 3. Holder renews lease -> 200
    renew = client.post(
        "/v1/interop/lease",
        json={
            "action": "renew",
            "zone_id": "cnc_fixture_handoff",
            "lease_id": lease_id,
            "holder_robot_id": "ur5e_leader",
            "ttl_ms": 3000,
        },
    )
    assert renew.status_code == 200
    assert renew.json()["ok"] is True
    assert renew.json()["lease"]["renew_count"] == 1

    # Status shows HELD zone
    st_held = client.get("/v1/interop/status").json()
    assert st_held["zone_leases"]["active_lease_count"] == 1
    assert st_held["zone_leases"]["zones"]["cnc_fixture_handoff"]["status"] == "HELD"

    # 4. Holder releases lease -> 200, zone returns to FREE_KEEPOUT, and second robot can now acquire
    rel = client.post(
        "/v1/interop/lease",
        json={
            "action": "release",
            "zone_id": "cnc_fixture_handoff",
            "lease_id": lease_id,
            "holder_robot_id": "ur5e_leader",
        },
    )
    assert rel.status_code == 200
    assert rel.json()["ok"] is True

    st_free = client.get("/v1/interop/status").json()
    assert st_free["zone_leases"]["active_lease_count"] == 0
    assert st_free["zone_leases"]["zones"]["cnc_fixture_handoff"]["status"] == "FREE_KEEPOUT"

    acq2 = client.post(
        "/v1/interop/lease",
        json={
            "action": "acquire",
            "zone_id": "cnc_fixture_handoff",
            "holder_robot_id": "fairino_fr5",
            "ttl_ms": 2000,
        },
    )
    assert acq2.status_code == 200
    assert acq2.json()["ok"] is True
    assert acq2.json()["lease"]["holder_robot_id"] == "fairino_fr5"


def test_sensors_register_ingest_fabric_stale_spindle_and_ai_context(tmp_path: Path) -> None:
    cfg = _make_signed_workspace(tmp_path)
    app = create_app(tmp_path, cfg)
    client = TestClient(app)

    # 1. Register CNC process_identity hard_gate sensor -> proposed ROBOT.md stanza + Art. 3(16) warning
    reg = client.post(
        "/v1/sensors/register",
        json={
            "sensor_id": "cnc_spindle_plc",
            "modality": "process_identity",
            "frame_id": "cnc_base",
            "freshness_ttl_ms": 1500,
            "criticality": "hard_gate",
            "calibration_sha256": "c" * 64,
            "drift_bounds": {
                "require_spindle_stopped": True,
                "expected_part_sku": "AL-6061-B",
            },
            "transport": "modbus_tcp",
        },
    )
    assert reg.status_code == 200
    reg_body = reg.json()
    assert reg_body["ok"] is True
    assert "sensors:" in reg_body["proposed_robot_md_stanza"]
    assert "cnc_spindle_plc" in reg_body["proposed_robot_md_stanza"]
    assert "Art. 3(16)" in reg_body["art_3_16_resign_warning"]
    assert "Ed25519" in reg_body["art_3_16_resign_warning"]

    # 2. Before any reading is ingested -> hard gate fails closed with ERR_SENSOR_STALE
    fab0 = client.get("/v1/sensors/fabric")
    assert fab0.status_code == 200
    f0 = fab0.json()
    assert f0["ok"] is False
    assert f0["hard_gates"]["passed"] is False
    assert "ERR_SENSOR_STALE" in f0["hard_gates"]["reason_codes"]
    assert f0["ai_context"]["hard_gate_ok"] is False

    # 3. Ingest running spindle -> fails closed with ERR_SPINDLE_INTERLOCK
    ing_spin = client.post(
        "/v1/sensors/ingest",
        json={
            "sensor_id": "cnc_spindle_plc",
            "payload": {
                "spindle_rpm": 6500,
                "part_sku": "AL-6061-B",
                "cnc_door": "closed",
            },
        },
    )
    assert ing_spin.status_code == 200
    s_spin = ing_spin.json()
    assert s_spin["ok"] is False
    assert s_spin["hard_gates"]["passed"] is False
    assert "ERR_SPINDLE_INTERLOCK" in s_spin["hard_gates"]["reason_codes"]
    assert s_spin["ai_context"]["hard_gate_ok"] is False
    assert s_spin["ai_context"]["sensors"]["cnc_spindle_plc"]["summary"]["spindle_rpm"] == 6500.0

    # 4. Ingest stopped spindle + matching part SKU -> hard gate passes + compact AI context
    ing_ok = client.post(
        "/v1/sensors/ingest",
        json={
            "sensor_id": "cnc_spindle_plc",
            "payload": {
                "spindle_rpm": 0,
                "part_sku": "AL-6061-B",
                "cnc_door": "open",
            },
        },
    )
    assert ing_ok.status_code == 200
    s_ok = ing_ok.json()
    assert s_ok["ok"] is True
    assert s_ok["hard_gates"]["passed"] is True
    assert s_ok["hard_gates"]["reason_codes"] == []
    assert s_ok["ai_context"]["hard_gate_ok"] is True
    assert s_ok["ai_context"]["sensors"]["cnc_spindle_plc"]["summary"]["interlock_ok"] is True
    encoded_ctx = json.dumps(s_ok["ai_context"], separators=(",", ":")).encode("utf-8")
    assert len(encoded_ctx) <= 4096

    # 5. Short-TTL hard-gate sensor expires via monotonic clock -> ERR_SENSOR_STALE
    reg_fast = client.post(
        "/v1/sensors/register",
        json={
            "sensor_id": "fast_vacuum",
            "modality": "force_tactile",
            "frame_id": "tool0",
            "freshness_ttl_ms": 40,
            "criticality": "hard_gate",
            "drift_bounds": {"min_vacuum_kpa": 55.0},
        },
    )
    assert reg_fast.status_code == 200
    ing_fast = client.post(
        "/v1/sensors/ingest",
        json={"sensor_id": "fast_vacuum", "payload": {"vacuum_kpa": 72.0}},
    )
    assert ing_fast.status_code == 200
    assert ing_fast.json()["hard_gates"]["passed"] is True

    time.sleep(0.065)
    fab_stale = client.get("/v1/sensors/fabric").json()
    assert fab_stale["hard_gates"]["passed"] is False
    assert "ERR_SENSOR_STALE" in fab_stale["hard_gates"]["reason_codes"]

    # 6. Error codes: unregistered ingest -> 404, invalid spec -> 422
    assert client.post("/v1/sensors/ingest", json={"sensor_id": "ghost", "payload": {}}).status_code == 404
    assert client.post("/v1/sensors/register", json={"sensor_id": "bad", "modality": "unknown_mod"}).status_code == 422


def test_interop_and_sensor_mutations_inherit_bearer_and_csrf_middleware(tmp_path: Path) -> None:
    cfg = _make_signed_workspace(tmp_path)
    app = create_app(tmp_path, cfg, api_token="secret-cell-token")
    client = TestClient(app)

    # Missing Bearer token -> 401 on mutating interop & sensor routes
    for path, body in (
        ("/v1/interop/propose", {"proposal_id": "p1"}),
        ("/v1/interop/lease", {"action": "acquire", "zone_id": "z1", "holder_robot_id": "r1"}),
        ("/v1/sensors/register", {"sensor_id": "s1", "modality": "thermal_power"}),
        ("/v1/sensors/ingest", {"sensor_id": "s1", "payload": {"temp_c": 32.0}}),
    ):
        resp = client.post(path, json=body)
        assert resp.status_code == 401, f"Expected 401 on {path}, got {resp.status_code}"

    # Forged cross-origin Origin header -> 403 even with valid Bearer token
    evil = client.post(
        "/v1/interop/lease",
        json={"action": "acquire", "zone_id": "z1", "holder_robot_id": "r1"},
        headers={
            "Authorization": "Bearer secret-cell-token",
            "Origin": "https://evil.example.com",
        },
    )
    assert evil.status_code == 403

    # Valid Bearer token on loopback -> 200
    ok = client.post(
        "/v1/interop/lease",
        json={"action": "acquire", "zone_id": "z1", "holder_robot_id": "r1", "ttl_ms": 1500},
        headers={"Authorization": "Bearer secret-cell-token"},
    )
    assert ok.status_code == 200
    assert ok.json()["ok"] is True


def test_mcp_exposes_sensor_context_resource_and_readonly_status_tools(tmp_path: Path) -> None:
    cfg = _make_signed_workspace(tmp_path)
    srv = RobotGateMCPServer(tmp_path, cfg)

    # Attach a LiDAR spatial_3d sensor with a large raw point cloud and acquire a zone lease
    srv.runtime.register_fabric_sensor(
        {
            "sensor_id": "overhead_lidar",
            "modality": "spatial_3d",
            "frame_id": "cell_world",
            "freshness_ttl_ms": 2000,
            "criticality": "hard_gate",
            "drift_bounds": {"min_clearance_m": 0.25},
        }
    )
    srv.runtime.ingest_fabric_sensor(
        {
            "sensor_id": "overhead_lidar",
            "payload": {
                "zone": "pick_bin",
                "points": [[0.8 + i * 0.001, 0.2, 0.4] for i in range(1500)],
            },
        }
    )
    srv.runtime.zone_lease_manager.acquire("handoff_bay", "ur5e_leader", ttl_ms=3000)

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "resources/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "resources/read",
            "params": {"uri": "graft://sensors/context"},
        },
        {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {"name": "sensor_fabric_status", "arguments": {"max_bytes": 4096}},
        },
        {
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "interop_lease_status", "arguments": {"recent_limit": 10}},
        },
    ]

    inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out = io.StringIO()
    srv.serve_stdio(inp=inp, out=out)
    by_id = {r["id"]: r for r in (json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip())}

    # 1. Capabilities include resources & tools
    assert "resources" in by_id[1]["result"]["capabilities"]
    assert "tools" in by_id[1]["result"]["capabilities"]

    # 2. resources/list includes graft://sensors/context
    uris = [r["uri"] for r in by_id[2]["result"]["resources"]]
    assert "graft://sensors/context" in uris

    # 3. resources/read returns compact bounded-token AI context (raw point cloud NEVER dumped)
    contents = by_id[3]["result"]["contents"]
    assert len(contents) == 1
    assert contents[0]["uri"] == "graft://sensors/context"
    assert contents[0]["mimeType"] == "application/json"
    ctx = json.loads(contents[0]["text"])
    assert ctx["hard_gate_ok"] is True
    assert "overhead_lidar" in ctx["sensors"]
    assert ctx["sensors"]["overhead_lidar"]["summary"]["obstacle_count"] == 1
    assert "points" not in contents[0]["text"]
    assert len(json.dumps(ctx, separators=(",", ":")).encode("utf-8")) <= 4096

    # 4. tools/list preserves all original tools and adds both new read-only tools
    tool_names = {t["name"] for t in by_id[4]["result"]["tools"]}
    for expected in (
        "robot_get_status",
        "robot_run_gate_check",
        "robot_dry_run_plan",
        "robot_execute_plan",
        "robot_freeze_skill",
        "robot_estop",
        "robot_verify_audit",
        "compliance_pack",
        "ros2_generate_bundle",
        "vault_status",
        "connect_agent",
        "sensor_fabric_status",
        "interop_lease_status",
    ):
        assert expected in tool_names

    # 5. sensor_fabric_status & interop_lease_status return clean read-only JSON
    sf_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert by_id[5]["result"]["isError"] is False
    assert sf_payload["ok"] is True
    assert sf_payload["registered_sensors_count"] == 1
    assert sf_payload["hard_gates"]["passed"] is True

    il_payload = json.loads(by_id[6]["result"]["content"][0]["text"])
    assert by_id[6]["result"]["isError"] is False
    assert il_payload["ok"] is True
    assert il_payload["zone_leases"]["active_lease_count"] == 1
    assert il_payload["zone_leases"]["zones"]["handoff_bay"]["holder_robot_id"] == "ur5e_leader"
    assert "0 PL/SIL" in il_payload["iso_13850_safety_boundary"]
