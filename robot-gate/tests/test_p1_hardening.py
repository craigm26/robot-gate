"""Regression tests for E3 P1 Core Code & Security Hardening.

Covers:
  1. server.py: Loopback-only CORS (no "null") + fail-closed loopback CSRF guard
     (Sec-Fetch-Site, Origin, Content-Type).
  2. server.py: Continuous swept-path anti-tunneling check on move_bob().
  3. ros2_adapter.py: Continuous swept-path anti-tunneling check on ROS2GateNode.on_pose_cmd().
  4. vault_client.py: Nested `.robot-gate/trust_ladder.json` active trust-level extraction.
  5. compliance_pack.py: Unconditional `pub_key_path` anti-downgrade verification +
     390px mobile-responsive compliance_dossier.html CSS & `.table-wrap` wrapping.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from robot_gate.compliance_pack import generate_compliance_pack, verify_compliance_pack
from hitl_support import Cockpit, Phone, enroll
from robot_gate.gate import GateConfig, _canonical_receipt_bytes, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.ros2_adapter import (
    DEFAULT_OUT_POSE_TOPIC,
    ROS2BoundaryGate,
    ROS2GateNode,
)
from robot_gate.server import create_app
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.trust import TrustLadder, TrustLevel
from robot_gate.vault_client import build_vault_receipt_payload


class _MockMeasuredLiveProvider:
    """Non-static live telemetry provider stub for tests that require a measured Stage 2 PASS receipt."""

    def __init__(self, snapshot: Any) -> None:
        self._snapshot = snapshot

    def read_snapshot(self, embodiment: Any) -> Any:
        return self._snapshot



# Live moves, arming and promotions need a signed RCAN AUTHORIZE; this throwaway approver is pinned
# in the test workspaces and the Cockpit helper drives the approval flows for it.
TEST_PHONE = Phone("test-approver-phone")

def _bootstrap_workspace(
    root: Path,
    *,
    preset: str = "so-arm101",
    require_signed: bool = True,
    extra_exclusion: dict[str, Any] | None = None,
    trust_level: TrustLevel = TrustLevel.L0_OBSERVE,
    run_check: bool = True,
) -> GateConfig:
    m_path = root / "ROBOT.md"
    raw_md = render_preset_manifest(preset)
    if extra_exclusion is not None:
        doc = yaml.safe_load(raw_md)
        emb_key = preset.replace("-", "_")
        emb_map = doc.get("embodiments", {})
        target_emb = emb_map.get(emb_key) or next(iter(emb_map.values()))
        target_emb.setdefault("exclusion_boxes_m", []).append(extra_exclusion)
        raw_md = yaml.safe_dump(doc, sort_keys=False)
    m_path.write_text(raw_md, encoding="utf-8")

    emb_key = preset.replace("-", "_")
    cfg = GateConfig(
        embodiment=emb_key,
        require_signed_manifest=require_signed,
        signing_kid="p1-test-key",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    enroll(m_path, [TEST_PHONE])
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    baseline_snap = StaticBaselineProvider().read_snapshot(emb)
    baseline_snap.save(root / cfg.hardware_profile_path)

    if trust_level > TrustLevel.L0_OBSERVE:
        ladder = TrustLadder(root / ".robot-gate" / "trust_ladder.json")
        while ladder.get(emb.name).level < trust_level:
            ok, res = ladder.promote(emb.name, operator="p1-test", force_demo=True)
            assert ok, res

    if run_check:
        rec = run_gate_check(
            root,
            cfg,
            telemetry_provider=_MockMeasuredLiveProvider(baseline_snap),
            sim_only=False,
        )
        assert rec.passed, f"Bootstrap gate check failed: {rec.stages}"
    return cfg


# --------------------------------------------------------------------------- 1. CORS & Loopback CSRF Guard
def test_server_drops_null_cors_and_enforces_loopback_csrf_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.delenv("GRAFT_API_TOKEN", raising=False)
    monkeypatch.delenv("GRAFT_CLEAR_TOKEN", raising=False)
    cfg = _bootstrap_workspace(tmp_path, preset="so-arm101")
    app = create_app(tmp_path, cfg)
    client = TestClient(app, client=("127.0.0.1", 50000))  # release and clear answer only on loopback
    ck = Cockpit(client, TEST_PHONE)

    # 1a. CORSMiddleware allows explicit loopback :8785 and :8788, rejects "null" & external origins
    for allowed_origin in (
        "http://127.0.0.1:8785",
        "http://localhost:8785",
        "http://127.0.0.1:8788",
        "http://localhost:8788",
    ):
        r = client.get("/v1/status", headers={"Origin": allowed_origin})
        assert r.status_code == 200
        assert r.headers.get("access-control-allow-origin") == allowed_origin

    for blocked_origin in ("null", "https://evil.example.com", "http://127.0.0.1.evil.com:8785"):
        r = client.get("/v1/status", headers={"Origin": blocked_origin})
        assert r.status_code == 200
        assert "access-control-allow-origin" not in r.headers

    # 1b. Cross-site Sec-Fetch-Site -> HTTP 403
    r_cross = client.post(
        "/v1/disarm",
        json={"reason": "csrf_cross_site"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert r_cross.status_code == 403
    assert "CSRF_BLOCKED" in r_cross.json()["detail"]

    # 1c. Origin: null and external Origin on mutating POST -> HTTP 403
    for bad_origin in ("null", "https://evil.example.com", "http://192.168.1.25:8785", "http://localhost"):
        r_bad = client.post(
            "/v1/disarm",
            json={"reason": "csrf_bad_origin"},
            headers={"Origin": bad_origin},
        )
        assert r_bad.status_code == 403, f"Expected 403 for Origin={bad_origin!r}, got {r_bad.status_code}"
        assert "CSRF_BLOCKED" in r_bad.json()["detail"]

    # 1d. Browser Origin without application/json (text/plain, form-urlencoded, missing CT) -> HTTP 403
    r_txt = client.post(
        "/v1/disarm",
        content='{"reason":"csrf_text_plain"}',
        headers={"Origin": "http://127.0.0.1:8785", "Content-Type": "text/plain"},
    )
    assert r_txt.status_code == 403
    assert "CSRF_BLOCKED" in r_txt.json()["detail"]

    r_form = client.post(
        "/v1/disarm",
        content="reason=csrf_form",
        headers={"Origin": "http://localhost:8785", "Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r_form.status_code == 403
    assert "CSRF_BLOCKED" in r_form.json()["detail"]

    r_no_ct = client.post(
        "/v1/check",
        headers={"Origin": "http://127.0.0.1:8785"},
    )
    assert r_no_ct.status_code == 403
    assert "CSRF_BLOCKED" in r_no_ct.json()["detail"]

    # Simple non-JSON Content-Type rejected even if Origin is omitted
    r_simple_no_origin = client.post(
        "/v1/disarm",
        content='{"reason":"simple_ct"}',
        headers={"Content-Type": "text/plain"},
    )
    assert r_simple_no_origin.status_code == 403

    # Stops are exempt from the CSRF guard: a forged stop can only stop the robot.
    r_stop = client.post(
        "/v1/hold",
        content='{"reason":"cross_site_stop"}',
        headers={"Origin": "https://evil.example.com", "Content-Type": "text/plain"},
    )
    assert r_stop.status_code == 200 and r_stop.json()["hold_latched"] is True

    # 1e. Legitimate browser same-origin loopback JSON POST -> HTTP 200
    r_ok_browser = client.post(
        "/v1/hold",
        json={"reason": "legit_browser"},
        headers={
            "Origin": "http://127.0.0.1:8785",
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        },
    )
    assert r_ok_browser.status_code == 200

    r_ok_8788 = client.post(
        "/v1/release",
        json={"tier": "commission", "operator": "craig", "physical_estop_verified": True},
        headers={
            "Origin": "http://localhost:8788",
            "Sec-Fetch-Site": "same-site",
            "Content-Type": "application/json",
            "X-Graft-Clear-Token": app.state.clear_token,
        },
    )
    assert r_ok_8788.status_code == 200

    # 1f. Non-browser CLI / TestClient without Origin/Sec-Fetch-Site still works cleanly
    assert client.post("/v1/check").status_code == 200
    assert client.post("/v1/hold", json={"reason": "cli_ok"}).status_code == 200


# --------------------------------------------------------------------------- 2. move_bob() Swept-Path Anti-Tunneling
def test_move_bob_swept_path_blocks_2mm_thin_wall_tunneling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    # Points Bob's IK reaches exactly (the gate refuses a point it misses by over 5 mm).
    thin_wall = {
        "name": "thin_2mm_acrylic_divider",
        "min": [0.327, -0.20, 0.02],
        "max": [0.329, 0.20, 0.25],
    }
    cfg = _bootstrap_workspace(
        tmp_path,
        preset="so-arm101",
        extra_exclusion=thin_wall,
        trust_level=TrustLevel.L1_ATOMIC_ASSIST,
    )
    app = create_app(tmp_path, cfg)
    runtime = app.state.runtime
    client = TestClient(app)
    ck = Cockpit(client, TEST_PHONE)

    assert runtime._last_bob_pose is None

    # 1. First move to left of the 2 mm wall (no previous pose -> endpoint check ALLOWs & records pose)
    r1 = client.post("/v1/bob/move", json={"xyz_m": [0.318, 0.0, 0.12], "live_hardware": False})
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["decision"] == "ALLOW"
    assert d1["swept_path_checked"] is False
    assert runtime._last_bob_pose == pytest.approx((0.318, 0.0, 0.12))

    # 2. Second move directly across the 2 mm wall to safe right endpoint [0.338, 0.0, 0.12] -> MUST DENY!
    r2 = client.post("/v1/bob/move", json={"xyz_m": [0.338, 0.0, 0.12], "live_hardware": False})
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["decision"] == "DENY"
    assert d2["allowed"] is False
    assert d2["executed_on_hardware"] is False
    assert "ENVELOPE_0_2_SWEPT_PATH_DENY" in d2["reason"]
    assert "thin_2mm_acrylic_divider" in d2["reason"]
    assert d2["margin_m"] < 0.0
    # Denied move MUST NOT overwrite _last_bob_pose
    assert runtime._last_bob_pose == pytest.approx((0.318, 0.0, 0.12))

    # 3. Safe move staying on the left side -> ALLOWs with swept_path_checked=True and updates pose
    r3 = client.post("/v1/bob/move", json={"xyz_m": [0.318, 0.04, 0.12], "live_hardware": False})
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["decision"] == "ALLOW"
    assert d3["swept_path_checked"] is True
    assert runtime._last_bob_pose == pytest.approx((0.318, 0.04, 0.12))

    # 4. Armed live_hardware=True move tunneling through the 2 mm wall -> DENY with ZERO serial writes!
    write_calls = 0

    def _forbid_serial_write(*_args: Any, **_kwargs: Any) -> Any:
        nonlocal write_calls
        write_calls += 1
        raise AssertionError("Serial write must NEVER occur when swept path crosses a keep-out wall!")

    monkeypatch.setattr(runtime.servo_bus, "write_arm_goal_positions", _forbid_serial_write)
    assert ck.arm().status_code == 200
    r_live_tunnel = ck.live_move({"xyz_m": [0.338, 0.04, 0.12], "live_hardware": True, "confirm_hardware_estop": True})
    assert r_live_tunnel.status_code == 200
    assert r_live_tunnel.json()["decision"] == "DENY"
    assert "ENVELOPE_0_2_SWEPT_PATH_DENY" in r_live_tunnel.json()["reason"]
    assert write_calls == 0


# --------------------------------------------------------------------------- 3. ROS2GateNode.on_pose_cmd() Swept-Path
@dataclass
class _FakePublisher:
    topic: str
    published: list[Any] = field(default_factory=list)

    def publish(self, msg: Any) -> None:
        self.published.append(msg)


class _FakeROS2Node:
    def __init__(self) -> None:
        self.publishers: dict[str, _FakePublisher] = {}
        self.subscriptions: dict[str, Any] = {}

    def create_publisher(self, msg_type: Any, topic: str, qos: int) -> _FakePublisher:
        pub = _FakePublisher(topic=topic)
        self.publishers[topic] = pub
        return pub

    def create_subscription(self, msg_type: Any, topic: str, cb: Any, qos: int) -> Any:
        self.subscriptions[topic] = cb
        return cb


def test_ros2_gate_node_on_pose_cmd_blocks_thin_barrier_swept_chord(tmp_path: Path) -> None:
    thin_wall = {
        "name": "thin_2mm_cell_partition",
        "min": [0.199, -0.50, 0.05],
        "max": [0.201, 0.50, 0.90],
    }
    _bootstrap_workspace(
        tmp_path,
        preset="fairino-fr5",
        extra_exclusion=thin_wall,
        trust_level=TrustLevel.L2_SUPERVISED_CHAIN,
    )
    gate = ROS2BoundaryGate(tmp_path)
    fake_node = _FakeROS2Node()
    ros_node = ROS2GateNode(gate, node=fake_node)

    def _pose(x: float, y: float, z: float, frame_id: str = "base_link") -> dict[str, Any]:
        return {
            "header": {"frame_id": frame_id},
            "pose": {
                "position": {"x": x, "y": y, "z": z},
                "orientation": {"x": 0.0, "y": 0.0, "z": 0.0, "w": 1.0},
            },
        }

    # 1. First pose (left of wall): no previous pose -> single-point check ALLOWs & republishes
    v1 = ros_node.on_pose_cmd(_pose(0.10, 0.0, 0.35))
    assert v1.decision == "ALLOW", v1.reason
    assert v1.republish_allowed is True
    assert len(fake_node.publishers[DEFAULT_OUT_POSE_TOPIC].published) == 1

    # 2. Second pose (right of wall): both endpoints valid, but chord tunnels through 2 mm wall -> DENY!
    v2 = ros_node.on_pose_cmd(_pose(0.30, 0.0, 0.35))
    assert v2.decision == "DENY"
    assert v2.republish_allowed is False
    assert v2.reason_code == "KEEPOUT_VIOLATION"
    assert v2.violator is not None and "thin_2mm_cell_partition" in v2.violator
    assert v2.min_margin_m is not None and v2.min_margin_m < 0.0
    assert len(fake_node.publishers[DEFAULT_OUT_POSE_TOPIC].published) == 1

    # 3. Safe pose on the same side of the wall -> ALLOWs & updates tracked pose
    v3 = ros_node.on_pose_cmd(_pose(0.14, 0.08, 0.35))
    assert v3.decision == "ALLOW", v3.reason
    assert v3.republish_allowed is True
    assert v3.checked_points >= 2
    assert len(fake_node.publishers[DEFAULT_OUT_POSE_TOPIC].published) == 2

    # 4. Separate frame does not cross-contaminate tracked pose from base_link
    v4 = ros_node.on_pose_cmd(_pose(0.30, 0.0, 0.35, frame_id="tool0"))
    assert v4.decision == "ALLOW", v4.reason
    assert len(fake_node.publishers[DEFAULT_OUT_POSE_TOPIC].published) == 3


# --------------------------------------------------------------------------- 4. vault_client.py Nested Trust Ladder Read
def test_vault_client_reads_nested_trust_ladder_schema(tmp_path: Path) -> None:
    _bootstrap_workspace(
        tmp_path,
        preset="ur5e",
        trust_level=TrustLevel.L2_SUPERVISED_CHAIN,
    )
    payload = build_vault_receipt_payload(tmp_path)
    assert payload["robot_id"] == "ur5e"
    assert payload["trust_level"] == "L2_SUPERVISED_CHAIN"

    # Also verify L3_AUTONOMOUS_FROZEN and hyphen/underscore robot_id normalization
    ws_l3 = tmp_path / "ws_l3"
    ws_l3.mkdir()
    _bootstrap_workspace(
        ws_l3,
        preset="so-arm101",
        trust_level=TrustLevel.L3_AUTONOMOUS_FROZEN,
    )
    payload_l3 = build_vault_receipt_payload(ws_l3, robot_id="so-arm101")
    assert payload_l3["trust_level"] == "L3_AUTONOMOUS_FROZEN"

    # Verify integer `current_level` and single-robot fallback also resolve cleanly
    ws_alt = tmp_path / "ws_alt"
    ws_alt.mkdir()
    _bootstrap_workspace(ws_alt, preset="ur5e", trust_level=TrustLevel.L0_OBSERVE)
    (ws_alt / ".robot-gate" / "trust_ladder.json").write_text(
        json.dumps({"robots": {"cell_arm_primary": {"current_level": 1}}}),
        encoding="utf-8",
    )
    payload_alt = build_vault_receipt_payload(ws_alt)
    assert payload_alt["trust_level"] == "L1_ATOMIC_ASSIST"


# --------------------------------------------------------------------------- 5. compliance_pack.py Unconditional Key + Mobile CSS
def test_compliance_pack_unconditional_pubkey_blocks_downgrade_and_renders_mobile_css(
    tmp_path: Path,
) -> None:
    cfg = _bootstrap_workspace(
        tmp_path,
        preset="ur5e",
        require_signed=True,
        trust_level=TrustLevel.L1_ATOMIC_ASSIST,
    )

    # 5a. Even if gate.yaml sets require_signed_manifest=False while pubkey exists on disk,
    # a downgraded sha256 receipt MUST FAIL verification (verify_key never dropped to None!).
    cfg_relaxed = replace(cfg, require_signed_manifest=False)
    cfg_relaxed.save(tmp_path / "gate.yaml")

    receipt_path = tmp_path / cfg.receipt_path
    rec_raw = json.loads(receipt_path.read_text(encoding="utf-8"))
    rec_raw["signature_alg"] = "sha256"
    body_for_hash = {k: v for k, v in rec_raw.items() if k != "signature_b64"}
    rec_raw["signature_b64"] = base64.b64encode(
        hashlib.sha256(_canonical_receipt_bytes(body_for_hash)).digest()
    ).decode("ascii")
    receipt_path.write_text(json.dumps(rec_raw, indent=2) + "\n", encoding="utf-8")

    res_downgraded = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack_downgraded")
    latch_ctrl = res_downgraded.manifest["clauses"]["iso_10218_2025_cybersecurity"]["controls"][
        "hard_receipt_latch"
    ]
    assert latch_ctrl["signature_verified"] is False
    assert "downgrade rejected" in latch_ctrl["signature_reason"]
    assert latch_ctrl["status"] == "FAIL"
    assert res_downgraded.overall_status != "READY"

    # 5b. Mobile-responsive 390px HTML dossier CSS & table wrappers (with zero CDN dependencies)
    html_text = res_downgraded.dossier_html_path.read_text(encoding="utf-8")
    assert "* { box-sizing: border-box; }" in html_text
    assert "overflow-x: hidden;" in html_text
    assert ".table-wrap {" in html_text
    assert "overflow-x: auto;" in html_text
    assert "overflow-wrap: anywhere;" in html_text
    assert "@media (max-width: 640px)" in html_text
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', html_text, re.IGNORECASE)

    # Every <table> in the compliance dossier MUST be wrapped inside <div class="table-wrap">
    table_count = html_text.count("<table>")
    wrap_count = html_text.count('<div class="table-wrap">')
    assert table_count == 5
    assert wrap_count == table_count

    # Offline ZIP verifier still passes cleanly on the generated pack
    ver = verify_compliance_pack(res_downgraded.zip_path)
    assert ver.valid is True, ver.errors
