"""Milestone 4a tests for robot-gate core governance upgrades (0 PL/SIL):
  1. P0 Audit Log O(1) Tail-Hash Caching & 50k-entry append + POST /v1/hold p99 < 20 ms benchmark.
  2. P1 Persistent Fail-Closed ZoneLease Journal (boot_id nonce; restart is NEVER resume -> KEEP_OUT).
  3. P1 MicroDuck Single-Bus-Owner Routes (GET /v1/microduck/status, POST /v1/microduck/propose,
     POST /v1/microduck/execute) gated by SensorFabric, ZoneLease, L0_OBSERVE, Remote-NOC 403,
     HOLD, battery floor, and injectable MockMicroDuckBridgeClient.
  4. P3 Signed Segment SPOC with RBAC (pqc-hybrid-v1 + Ed25519, viewer/teleoperator/
     commissioning_admin/safety_officer, supervisor preemption, dual-signed shift handoff,
     AI/MCP fail-closed DENY, tamper fail-closed, 100% backward compat with single-cell SPOC).
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from robot_gate import audit, pqsig
from robot_gate import device_auth as da
from robot_gate.audit import (
    GENESIS_HASH,
    append_audit_record,
    audit_io_stats,
    get_audit_tail_cache_entry,
    invalidate_audit_tail_cache,
    read_audit_tail_hash,
    read_audit_tail_records,
    verify_audit_chain,
)
from robot_gate.bounded_bridge import sha256_canonical
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.interop import (
    ERR_ZONE_LEASE_CONFLICT,
    ERR_ZONE_LEASE_DAEMON_RESTART,
    ZONE_LEASE_JOURNAL_FILENAME,
    ZONE_LEASE_JOURNAL_SCHEMA,
    ZoneLeaseManager,
)
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.microduck_bridge_client import (
    MAX_MICRODUCK_DURATION_S,
    MAX_VX_MPS,
    MAX_VY_MPS,
    MAX_VYAW_RPS,
    MockMicroDuckBridgeClient,
)
from robot_gate.server import create_app
from robot_gate.spoc import (
    SPOC_RBAC_ROLES,
    check_segment_spoc_authority,
    check_spoc_authority,
    claim_segment_spoc_lease,
    claim_spoc_lease,
    evaluate_segment_spoc_rule,
    handoff_segment_spoc_lease,
    preempt_segment_spoc_lease,
    release_segment_spoc_lease,
    release_spoc_lease,
    sign_segment_spoc_lease,
    verify_segment_spoc_signature,
)
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.trust import TrustLevel


def _make_signed_cell(root: Path, preset: str = "so-arm101") -> GateConfig:
    emb_map = {"ur5e": "ur5e", "so-arm101": "so_arm101", "fairino-fr5": "fairino_fr5"}
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest(preset), encoding="utf-8")
    cfg = GateConfig(
        embodiment=emb_map[preset],
        require_signed_manifest=True,
        signing_kid="m4a-test-key",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    rec = run_gate_check(root, cfg, sim_only=True)
    assert rec.sim_only_passed is True
    return cfg


def _p99_ms(samples_s: list[float]) -> float:
    ordered = sorted(samples_s)
    idx = min(len(ordered) - 1, max(0, int((len(ordered) - 1) * 0.99)))
    return ordered[idx] * 1000.0


def _write_bulk_valid_audit_log(path: Path, count: int) -> str:
    """Fast generator for a cryptographically valid N-entry SHA-256 hash-chained audit_log.jsonl."""
    path.parent.mkdir(parents=True, exist_ok=True)
    prev = GENESIS_HASH
    ts = "2026-12-14T18:00:00Z"
    lines: list[str] = []
    # Match audit._compute_record_hash exactly (sha256_canonical over sorted compact JSON)
    import hashlib

    for i in range(count):
        # Canonical RFC 8785 / compact sorted-key payload for {"details":{"i":i},"decision":"ALLOW","event":"bench.row","prev_hash":prev,"ts":ts}
        canon = (
            f'{{"decision":"ALLOW","details":{{"i":{i},"pad":"aaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},'
            f'"event":"bench.row","prev_hash":"{prev}","ts":"{ts}"}}'
        )
        rec_hash = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        lines.append(
            f'{{"decision":"ALLOW","details":{{"i":{i},"pad":"aaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},'
            f'"event":"bench.row","hash":"{rec_hash}","prev_hash":"{prev}","ts":"{ts}"}}\n'
        )
        prev = rec_hash
    path.write_bytes("".join(lines).encode("utf-8"))
    invalidate_audit_tail_cache(path)
    return prev


# ==============================================================================
# 1. P0 Audit Log O(1) Tail-Hash Caching & 50k-Entry Benchmark (< 20 ms p99)
# ==============================================================================


def test_p0_audit_tail_hash_cache_hits_external_modification_truncation_and_js_format(tmp_path: Path) -> None:
    p = tmp_path / "audit_log.jsonl"
    invalidate_audit_tail_cache(p)
    assert read_audit_tail_hash(p) == GENESIS_HASH

    r1 = append_audit_record(p, event="cell.init", decision="ALLOW", details={"n": 1})
    r2 = append_audit_record(p, event="cell.check", decision="ALLOW", details={"n": 2})

    # Repeated read_audit_tail_hash hits O(1) in-memory cache with 0 disk bytes read
    audit_io_stats.reset()
    for _ in range(10):
        assert read_audit_tail_hash(p) == r2["hash"]
    snap = audit_io_stats.snapshot()
    assert snap["tail_cache_hits"] == 10
    assert snap["tail_bytes_read"] == 0
    assert snap["tail_reads"] == 0
    entry = get_audit_tail_cache_entry(p)
    assert entry is not None and entry["tail_verified"] is True and entry["head_hash"] == r2["hash"]

    # External append by another process invalidates cache and re-verifies tail
    ext_payload = {
        "ts": "2026-12-14T18:01:00Z",
        "event": "ext.writer",
        "decision": "ALLOW",
        "prev_hash": r2["hash"],
        "details": {"ext": True},
    }
    ext_rec = {**ext_payload, "hash": sha256_canonical(ext_payload)}
    with p.open("ab") as fh:
        fh.write((json.dumps(ext_rec, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))

    audit_io_stats.reset()
    assert read_audit_tail_hash(p) == ext_rec["hash"]
    snap_ext = audit_io_stats.snapshot()
    assert snap_ext["tail_cache_invalidations"] == 1
    assert snap_ext["tail_reverified"] == 1
    assert get_audit_tail_cache_entry(p)["tail_verified"] is True  # type: ignore[index]

    r3 = append_audit_record(p, event="after.ext", decision="ALLOW", details={"n": 3})
    assert r3["prev_hash"] == ext_rec["hash"]
    assert verify_audit_chain(p).valid is True

    # External tampering of the last line invalidates cache and marks tail_verified=False
    raw = p.read_bytes()
    tampered = raw.replace(b'"n":3', b'"n":9')
    assert tampered != raw
    p.write_bytes(tampered)
    _ = read_audit_tail_hash(p)
    assert get_audit_tail_cache_entry(p)["tail_verified"] is False  # type: ignore[index]
    assert verify_audit_chain(p).valid is False

    # External truncation to 0 bytes invalidates cache back to GENESIS_HASH
    p.write_bytes(b"")
    assert read_audit_tail_hash(p) == GENESIS_HASH
    assert get_audit_tail_cache_entry(p) is None
    r_fresh = append_audit_record(p, event="fresh", decision="ALLOW", details={})
    assert r_fresh["prev_hash"] == GENESIS_HASH
    assert verify_audit_chain(p).valid is True

    # JS cell-scaffolder entryHash format chains cleanly into Python append
    js_path = tmp_path / "js_audit.jsonl"
    js_body = {"timestamp": "2026-12-14T18:00:00Z", "action": "scaffold", "prevHash": GENESIS_HASH}
    js_hash = sha256_canonical(js_body)
    js_rec = {**js_body, "entryHash": js_hash}
    js_path.write_text(json.dumps(js_rec, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    assert read_audit_tail_hash(js_path) == js_hash
    py_after_js = append_audit_record(js_path, event="py.followup", decision="ALLOW", details={"ok": True})
    assert py_after_js["prev_hash"] == js_hash
    assert verify_audit_chain(js_path).valid is True


def test_p0_50k_entry_audit_log_append_and_post_v1_hold_p99_under_20ms(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    audit_path = tmp_path / cfg.audit_path
    tail_50k = _write_bulk_valid_audit_log(audit_path, 50_000)
    assert audit_path.stat().st_size > 8_000_000

    # Cold tail read on 50k-entry file reads only <= 1 tail chunk (<= 64 KiB)
    audit_io_stats.reset()
    assert read_audit_tail_hash(audit_path) == tail_50k
    cold_stats = audit_io_stats.snapshot()
    assert cold_stats["tail_bytes_read"] <= audit._TAIL_CHUNK

    # 40 sequential appends on 50k-entry log: 0 bytes read, p99 well under 20 ms
    audit_io_stats.reset()
    append_latencies: list[float] = []
    last_hash = tail_50k
    for i in range(40):
        t0 = time.perf_counter()
        rec = append_audit_record(audit_path, event="bench.append", decision="ALLOW", details={"idx": i})
        append_latencies.append(time.perf_counter() - t0)
        assert rec["prev_hash"] == last_hash
        last_hash = rec["hash"]

    app_stats = audit_io_stats.snapshot()
    assert app_stats["append_bytes_read"] == 0
    assert app_stats["append_tail_scans"] == 0
    assert app_stats["tail_cache_hits"] == 40
    append_p99 = _p99_ms(append_latencies)
    assert append_p99 < 20.0, f"50k-entry audit append p99 {append_p99:.2f} ms exceeded 20 ms target"

    # 100 real POST /v1/hold calls against the 50k-entry audit log (each writes a real audit row)
    app = create_app(tmp_path, cfg, serving=True)
    runtime = app.state.runtime
    # Raise per-source limiter cap so EVERY single benchmark request writes a real audit row
    runtime.hold_limiter.max_events = 1000

    with TestClient(app) as client:
        # Warm one hold (primes gate_decisions.jsonl + hold.json + ASGI portal)
        w = client.post("/v1/hold", json={"reason": "warmup_hold"})
        assert w.status_code == 200 and w.json()["hold_latched"] is True

        audit_io_stats.reset()
        hold_latencies: list[float] = []
        hold_hashes: list[str] = []
        for i in range(100):
            t0 = time.perf_counter()
            resp = client.post("/v1/hold", json={"reason": f"bench_hold_{i}"})
            hold_latencies.append(time.perf_counter() - t0)
            assert resp.status_code == 200
            data = resp.json()
            assert data["hold_latched"] is True
            assert data["is_hardware_estop"] is False
            assert data["rate_limited"] is False
            assert isinstance(data.get("audit_hash"), str) and len(data["audit_hash"]) >= 64
            hold_hashes.append(data["audit_hash"])

    hold_stats = audit_io_stats.snapshot()
    assert hold_stats["append_tail_scans"] == 0
    assert hold_stats["append_bytes_read"] == 0
    hold_p99 = _p99_ms(hold_latencies)
    assert hold_p99 < 20.0, f"50k-entry POST /v1/hold p99 {hold_p99:.2f} ms exceeded 20 ms target"

    # Verify continuity of the newly appended tail records
    tail_recs = read_audit_tail_records(audit_path, limit=30)
    assert tail_recs[-1]["hash"] == hold_hashes[-1]
    for prev_r, next_r in zip(tail_recs, tail_recs[1:]):
        assert next_r["prev_hash"] == prev_r["hash"]


# ==============================================================================
# 2. P1 Persistent Fail-Closed ZoneLease Journal (Restart Is NEVER Resume)
# ==============================================================================


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, delta_s: float) -> None:
        self.t += float(delta_s)


def test_p1_zone_lease_journal_atomic_persistence_and_restart_never_resumes(tmp_path: Path) -> None:
    jp = tmp_path / ".robot-gate" / ZONE_LEASE_JOURNAL_FILENAME
    audit_path = tmp_path / ".robot-gate" / "audit_log.jsonl"
    clk = _FakeClock(500.0)

    # Boot 1: declare zones and acquire active leases
    mgr1 = ZoneLeaseManager(
        zones=["row3_hot_aisle", "row3_bay_a12"],
        monotonic_fn=clk,
        audit_chain=audit_path,
        journal_path=jp,
    )
    res_a = mgr1.acquire("row3_hot_aisle", "microduck_01", ttl_ms=4000)
    res_b = mgr1.acquire("row3_bay_a12", "heavy_arm_01", ttl_ms=3000)
    assert res_a.ok and res_a.lease is not None
    assert res_b.ok and res_b.lease is not None
    assert res_a.lease.boot_id == mgr1.boot_id
    assert mgr1.is_zone_keepout_for("row3_hot_aisle", "microduck_01") is False
    assert mgr1.is_zone_keepout_for("row3_bay_a12", "heavy_arm_01") is False

    # Inspect persisted atomic journal on disk
    assert jp.is_file()
    on_disk = json.loads(jp.read_text(encoding="utf-8"))
    assert on_disk["schema"] == ZONE_LEASE_JOURNAL_SCHEMA
    assert on_disk["boot_id"] == mgr1.boot_id
    assert on_disk["restart_is_never_resume"] is True
    assert on_disk["software_pl_sil_credit"] == 0
    assert on_disk["leases"]["row3_hot_aisle"]["revoked"] is False
    assert isinstance(on_disk["journal_sha256"], str) and on_disk["journal_sha256"].startswith("sha256:")
    assert len(on_disk["journal_sha256"]) == 71

    # Boot 2 (simulated daemon restart with fresh boot_id, even 1 ms later!):
    # Prior leases MUST NEVER resume -> immediately revoked to KEEP_OUT + audited!
    clk.advance(0.001)
    mgr2 = ZoneLeaseManager(
        monotonic_fn=clk,
        audit_chain=audit_path,
        journal_path=jp,
    )
    assert mgr2.boot_id != mgr1.boot_id
    assert mgr2.prior_boot_id == mgr1.boot_id
    assert mgr2.is_zone_keepout_for("row3_hot_aisle", "microduck_01") is True
    assert mgr2.is_zone_keepout_for("row3_bay_a12", "heavy_arm_01") is True

    snap2 = mgr2.snapshot()
    assert snap2["active_lease_count"] == 0
    assert snap2["restart_revoked_count"] == 2
    assert snap2["declared_zone_count"] == 2
    assert snap2["zones"]["row3_hot_aisle"]["status"] == "FREE_KEEPOUT"
    assert ERR_ZONE_LEASE_DAEMON_RESTART in str(snap2["zones"]["row3_hot_aisle"]["last_revocation_reason"])
    assert ERR_ZONE_LEASE_DAEMON_RESTART in str(snap2["zones"]["row3_bay_a12"]["last_revocation_reason"])

    # Renewing old lease_id from boot 1 fails closed (ERR_ZONE_LEASE_REVOKED)
    renew_old = mgr2.renew("row3_hot_aisle", res_a.lease.lease_id, "microduck_01", ttl_ms=2000)
    assert renew_old.ok is False

    # Audit log recorded explicit restart revocation rows and chain verifies cleanly
    rows = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    revoke_rows = [r for r in rows if r["event"] == "zone_lease.restart_revoke"]
    assert len(revoke_rows) == 2
    assert all(r["decision"] == "REVOKE" for r in revoke_rows)
    assert all(r["details"]["prior_boot_id"] == mgr1.boot_id for r in revoke_rows)
    assert all(r["details"]["boot_id"] == mgr2.boot_id for r in revoke_rows)
    assert any(r["event"] == "zone_lease.journal.reload" for r in rows)
    assert verify_audit_chain(audit_path).valid is True

    # Boot 3: fresh acquire works cleanly under mgr2, and even reloading with SAME boot_id never resumes
    acq2 = mgr2.acquire("row3_hot_aisle", "microduck_01", ttl_ms=2000)
    assert acq2.ok is True
    mgr3_same_boot = ZoneLeaseManager(
        monotonic_fn=clk,
        audit_chain=audit_path,
        journal_path=jp,
        boot_id=mgr2.boot_id,
    )
    assert mgr3_same_boot.is_zone_keepout_for("row3_hot_aisle", "microduck_01") is True

    # Corrupt and tampered journals on disk both fail closed to KEEP_OUT
    jp.write_text("{corrupt json", encoding="utf-8")
    mgr_corrupt = ZoneLeaseManager(monotonic_fn=clk, audit_chain=audit_path, journal_path=jp)
    assert mgr_corrupt.is_zone_keepout_for("row3_hot_aisle", "microduck_01") is True

    mgr_corrupt.acquire("row3_hot_aisle", "microduck_01", ttl_ms=2000)
    tampered = json.loads(jp.read_text(encoding="utf-8"))
    tampered["leases"]["row3_hot_aisle"]["holder_robot_id"] = "rogue_bot"
    jp.write_text(json.dumps(tampered), encoding="utf-8")
    mgr_tampered = ZoneLeaseManager(monotonic_fn=clk, audit_chain=audit_path, journal_path=jp)
    assert mgr_tampered.is_zone_keepout_for("row3_hot_aisle", "rogue_bot") is True
    assert verify_audit_chain(audit_path).valid is True


def test_p1_server_restart_revokes_persisted_zone_leases_to_keepout(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    app1 = create_app(tmp_path, cfg, serving=True)
    client1 = TestClient(app1)

    acq = client1.post(
        "/v1/interop/lease",
        json={"action": "acquire", "zone_id": "pod_a_row3", "holder_robot_id": "so_arm101", "ttl_ms": 4000},
    )
    assert acq.status_code == 200 and acq.json()["ok"] is True
    assert client1.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False, "zone_id": "pod_a_row3"}).json()["decision"] == "ALLOW"

    # Simulated server restart on the same workspace root: lease MUST NOT resume
    app2 = create_app(tmp_path, cfg, serving=True)
    client2 = TestClient(app2)
    assert app2.state.runtime.zone_lease_manager.boot_id != app1.state.runtime.zone_lease_manager.boot_id
    mv_after_restart = client2.post("/v1/bob/move", json={"pose": "ready", "live_hardware": False, "zone_id": "pod_a_row3"})
    assert mv_after_restart.json()["decision"] == "DENY"
    assert mv_after_restart.json()["code"] == ERR_ZONE_LEASE_CONFLICT


# ==============================================================================
# 3. P1 MicroDuck Single-Bus-Owner Routes (/v1/microduck/*)
# ==============================================================================


def test_p1_microduck_status_propose_execute_gates_hold_and_remote_noc(tmp_path: Path) -> None:
    cfg = _make_signed_cell(tmp_path)
    mock_duck = MockMicroDuckBridgeClient(connected=True, battery_volts=7.6, battery_percent=84)
    app = create_app(
        tmp_path,
        cfg,
        serving=True,
        cell_scope_uri="scope://campus-ia/hall-2/pod-a/row-3",
        microduck_client=mock_duck,
    )
    client = TestClient(app)
    runtime = app.state.runtime

    # 1. GET /v1/microduck/status (0 PL/SIL, L0_OBSERVE default, connected mock bridge)
    st = client.get("/v1/microduck/status")
    assert st.status_code == 200
    st_json = st.json()
    assert st_json["ok"] is True
    assert st_json["connected"] is True
    assert st_json["state"] == "idle"
    assert st_json["held"] is False
    assert st_json["trust_level"] == "L0_OBSERVE"
    assert st_json["limits"]["max_vx"] == MAX_VX_MPS
    assert st_json["limits"]["max_vy"] == MAX_VY_MPS
    assert st_json["limits"]["max_vyaw"] == MAX_VYAW_RPS
    assert st_json["limits"]["max_duration_s"] == MAX_MICRODUCK_DURATION_S
    assert st_json["software_pl_sil_credit"] == 0
    assert st_json["is_hardware_estop"] is False

    # 2. POST /v1/microduck/propose validates & monotonically clamps oversized twists (0 motion on bridge)
    prop_bad_action = client.post("/v1/microduck/propose", json={"action": "backflip"})
    assert prop_bad_action.status_code == 422
    assert prop_bad_action.json()["code"] == "ERR_INVALID_ACTION"

    prop_nan = client.post("/v1/microduck/propose", json={"action": "move", "vx": "not-a-number"})
    assert prop_nan.status_code == 422
    assert prop_nan.json()["code"] == "ERR_INVALID_NUMERIC"

    prop = client.post(
        "/v1/microduck/propose",
        json={"action": "move", "vx": 5.0, "vy": -3.0, "vyaw": 9.0, "duration_s": 42.0},
    )
    assert prop.status_code == 200
    p_json = prop.json()
    assert p_json["ok"] is True and p_json["decision"] == "ALLOW"
    assert p_json["proposal_id"].startswith("mdprop-")
    assert p_json["clamped"] == {
        "vx": MAX_VX_MPS,
        "vy": -MAX_VY_MPS,
        "vyaw": MAX_VYAW_RPS,
        "duration_s": MAX_MICRODUCK_DURATION_S,
    }
    assert p_json["software_pl_sil_credit"] == 0
    assert p_json["is_hardware_estop"] is False
    assert not any(c["method"] == "robot.move" for c in mock_duck.calls)

    # 3. At default L0_OBSERVE, live actuation on /v1/microduck/execute FAILS CLOSED (403 ERR_L0_OBSERVE_ONLY)
    ex_l0 = client.post("/v1/microduck/execute", json={"proposal_id": p_json["proposal_id"]})
    assert ex_l0.status_code == 403
    assert ex_l0.json()["ok"] is False
    assert ex_l0.json()["decision"] == "DENY"
    assert ex_l0.json()["executed"] is False
    assert ex_l0.json()["code"] == "ERR_L0_OBSERVE_ONLY"
    assert not any(c["method"] == "robot.move" for c in mock_duck.calls)

    # 4. Remote-NOC L0_OBSERVE header strictly denies BOTH propose and execute with 403 ERR_REMOTE_ACTUATION_DENIED
    remote_hdr = {da.SESSION_MODE_HEADER: da.SESSION_MODE_REMOTE_NOC_OBSERVE}
    for path, body in (
        ("/v1/microduck/propose", {"action": "move", "vx": 0.1, "duration_s": 0.5}),
        ("/v1/microduck/execute", {"proposal_id": p_json["proposal_id"]}),
    ):
        rem = client.post(path, json=body, headers=remote_hdr)
        assert rem.status_code == 403, f"expected 403 on {path}, got {rem.status_code}: {rem.text}"
        rd = rem.json()
        assert rd["ok"] is False
        assert rd["code"] == da.ERR_REMOTE_ACTUATION_DENIED
        assert rd["software_pl_sil_credit"] == 0
        assert rd["is_hardware_estop"] is False
    # Read-only status still succeeds in Remote-NOC mode
    assert client.get("/v1/microduck/status", headers=remote_hdr).status_code == 200

    # 5. Promote cell to L1_ATOMIC_ASSIST -> execute enforces proposal_id, monotonic bounds, single-use replay
    rid = runtime._active_robot_id()
    runtime.trust_ladder.get(rid).level = TrustLevel.L1_ATOMIC_ASSIST

    # Missing proposal_id for move -> 403 ERR_PROPOSAL_REQUIRED
    ex_no_prop = client.post("/v1/microduck/execute", json={"action": "move", "vx": 0.1})
    assert ex_no_prop.status_code == 403 and ex_no_prop.json()["code"] == "ERR_PROPOSAL_REQUIRED"

    # Attempt to widen proposed vx on execute -> 403 ERR_BOUNDS_WIDENING_FORBIDDEN
    prop_small = client.post("/v1/microduck/propose", json={"action": "move", "vx": 0.10, "duration_s": 0.5}).json()
    ex_widen = client.post(
        "/v1/microduck/execute",
        json={"proposal_id": prop_small["proposal_id"], "vx": 0.18, "duration_s": 0.5},
    )
    assert ex_widen.status_code == 403 and ex_widen.json()["code"] == "ERR_BOUNDS_WIDENING_FORBIDDEN"

    # Valid execute succeeds and drives MockMicroDuckBridgeClient through robot.move + robot.stop
    ex_ok = client.post("/v1/microduck/execute", json={"proposal_id": prop_small["proposal_id"]})
    assert ex_ok.status_code == 200
    ex_json = ex_ok.json()
    assert ex_json["ok"] is True
    assert ex_json["decision"] == "ALLOW"
    assert ex_json["executed"] is True
    assert ex_json["software_pl_sil_credit"] == 0
    assert ex_json["is_hardware_estop"] is False
    assert any(c["method"] == "robot.move" and c["vx"] == pytest.approx(0.10) for c in mock_duck.calls)
    assert mock_duck.calls[-1]["method"] == "robot.stop"

    # Replaying consumed proposal_id fails closed -> 403 ERR_PROPOSAL_REPLAYED
    ex_replay = client.post("/v1/microduck/execute", json={"proposal_id": prop_small["proposal_id"]})
    assert ex_replay.status_code == 403 and ex_replay.json()["code"] == "ERR_PROPOSAL_REPLAYED"

    # 6. SensorFabric hard gate blocks propose & TOCTOU execute
    prop_pre_fault = client.post("/v1/microduck/propose", json={"action": "move", "vx": 0.1, "duration_s": 0.5}).json()
    client.post(
        "/v1/sensors/register",
        json={
            "sensor_id": "hot_aisle_spindle_guard",
            "modality": "process_identity",
            "frame_id": "cell_base",
            "freshness_ttl_ms": 5000,
            "criticality": "hard_gate",
            "drift_bounds": {"require_spindle_stopped": True},
        },
    )
    assert client.post("/v1/microduck/propose", json={"action": "move", "vx": 0.1}).status_code == 403
    ex_stale = client.post("/v1/microduck/execute", json={"proposal_id": prop_pre_fault["proposal_id"]})
    assert ex_stale.status_code == 403 and ex_stale.json()["code"] == "ERR_SENSOR_STALE"

    # Recover SensorFabric to nominal
    client.post("/v1/sensors/ingest", json={"sensor_id": "hot_aisle_spindle_guard", "payload": {"spindle_rpm": 0}})

    # 7. ZoneLease keep-out blocks propose & TOCTOU execute when unheld or released mid-flight
    prop_unheld = client.post(
        "/v1/microduck/propose",
        json={"action": "move", "vx": 0.1, "zone_id": "hot_aisle_row3"},
    )
    assert prop_unheld.status_code == 409 and prop_unheld.json()["code"] == ERR_ZONE_LEASE_CONFLICT

    acq = client.post(
        "/v1/interop/lease",
        json={"action": "acquire", "zone_id": "hot_aisle_row3", "holder_robot_id": rid, "ttl_ms": 4000},
    ).json()
    prop_leased = client.post(
        "/v1/microduck/propose",
        json={"action": "move", "vx": 0.1, "zone_id": "hot_aisle_row3"},
    )
    assert prop_leased.status_code == 200
    # Release lease before execute -> TOCTOU guard MUST fail closed 409 ERR_ZONE_LEASE_CONFLICT
    client.post(
        "/v1/interop/lease",
        json={
            "action": "release",
            "zone_id": "hot_aisle_row3",
            "lease_id": acq["lease"]["lease_id"],
            "holder_robot_id": rid,
        },
    )
    ex_toctou = client.post("/v1/microduck/execute", json={"proposal_id": prop_leased.json()["proposal_id"]})
    assert ex_toctou.status_code == 409 and ex_toctou.json()["code"] == ERR_ZONE_LEASE_CONFLICT

    # 8. Low battery floor (< 7.0 V) fails closed 409 ERR_MICRODUCK_LOW_BATTERY
    mock_duck.battery_volts = 6.5
    prop_lowb = client.post("/v1/microduck/propose", json={"action": "move", "vx": 0.1}).json()
    ex_lowb = client.post("/v1/microduck/execute", json={"proposal_id": prop_lowb["proposal_id"]})
    assert ex_lowb.status_code == 409 and ex_lowb.json()["code"] == "ERR_MICRODUCK_LOW_BATTERY"
    mock_duck.battery_volts = 7.6

    # 9. POST /v1/hold stops the MicroDuck immediately and latches HOLD on status, propose & execute
    calls_before_hold = len(mock_duck.calls)
    h = client.post("/v1/hold", json={"reason": "pinched_fiber_hold"})
    assert h.status_code == 200 and h.json()["hold_latched"] is True
    assert any(c["method"] == "robot.stop" for c in mock_duck.calls[calls_before_hold:])

    st_held = client.get("/v1/microduck/status").json()
    assert st_held["held"] is True and st_held["state"] == "held"
    prop_held = client.post("/v1/microduck/propose", json={"action": "move", "vx": 0.1})
    assert prop_held.status_code == 409 and prop_held.json()["decision"] == "HOLD"
    ex_held = client.post("/v1/microduck/execute", json={"proposal_id": prop_lowb["proposal_id"]})
    assert ex_held.status_code == 409 and ex_held.json()["decision"] == "HOLD"

    # Direct action="stop" works cleanly even without proposal_id, and disconnected client fails closed 503
    stop_res = client.post("/v1/microduck/execute", json={"action": "stop"})
    assert stop_res.status_code == 200 and stop_res.json()["executed"] is True

    mock_duck.close()
    assert client.get("/v1/microduck/status").json()["connected"] is False
    assert client.post("/v1/microduck/execute", json={"action": "stop"}).status_code == 503

    assert verify_audit_chain(tmp_path / cfg.audit_path).valid is True


# ==============================================================================
# 4. P3 Signed Segment SPOC with RBAC (pqc-hybrid-v1 / Ed25519 + Rust Parity)
# ==============================================================================


def test_p3_signed_segment_spoc_pqc_hybrid_ed25519_rbac_preemption_and_handoff(tmp_path: Path) -> None:
    audit_path = tmp_path / ".robot-gate" / "audit_log.jsonl"
    row3 = "scope://campus-ia/hall-2/pod-a/row-3"
    row3_rack = "scope://campus-ia/hall-2/pod-a/row-3/rack-a12"
    row1 = "scope://campus-ia/hall-2/pod-a/row-1"

    # Mint hybrid pqc-hybrid-v1 keys (ML-DSA-65 + Ed25519) + classical Ed25519 key
    k_alice = pqsig.generate_signing_key()
    k_bob = pqsig.generate_signing_key()
    k_admin = pqsig.generate_signing_key()
    k_safety = pqsig.generate_signing_key()
    k_ed_only = Ed25519PrivateKey.generate()

    keyring = {
        "op:alice": k_alice.public,
        "op:bob": k_bob.public,
        "op:admin": k_admin.public,
        "op:chief": k_safety.public,
        "op:legacy_tech": pqsig.PublicKeys(k_ed_only.public_key()),
    }
    assert SPOC_RBAC_ROLES == {"viewer", "teleoperator", "commissioning_admin", "safety_officer"}

    # 1. AI/MCP requesters and read-only viewer cannot claim control Segment SPOC
    for bad_p, bad_r in (
        ("ai_planner", "teleoperator"),
        ("mcp_client", "safety_officer"),
        ("ai:duckops", "teleoperator"),
        ("mcp:workbench", "commissioning_admin"),
        ("op:alice", "ai_planner"),
    ):
        with pytest.raises(ValueError, match="SEGMENT_SPOC_AI_DENIED"):
            claim_segment_spoc_lease(
                tmp_path, principal_id=bad_p, role=bad_r, scope_uri=row3, signing_key=k_alice
            )

    with pytest.raises(ValueError, match="RBAC_PERMISSION_DENIED"):
        claim_segment_spoc_lease(
            tmp_path, principal_id="op:viewer1", role="viewer", scope_uri=row3, signing_key=k_alice
        )

    # 2. Alice (teleoperator) claims pqc-hybrid-v1 signed Segment SPOC on row-3
    lease_alice = claim_segment_spoc_lease(
        tmp_path,
        principal_id="op:alice",
        role="teleoperator",
        scope_uri=row3,
        signing_key=k_alice,
        ttl_s=1800,
        reason="Row 3 rear optical inspection",
        now_epoch=1000.0,
        audit_path=audit_path,
    )
    assert lease_alice["signature"]["alg"] == "pqc-hybrid-v1"
    assert lease_alice["software_pl_sil_credit"] == 0
    ok_sig, prof, _ = verify_segment_spoc_signature(lease_alice, keyring, require_pq=True)
    assert ok_sig is True and prof == "pqc-hybrid-v1"

    # Alice can actuate on row-3 AND child rack-a12; Bob is denied conflict on rack-a12
    chk_alice = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:alice",
        requester_role="teleoperator",
        target_scope=row3_rack,
        action="actuate",
        verifier_keys=keyring,
        require_pq=True,
        now_epoch=1010.0,
    )
    assert chk_alice.allowed is True
    assert chk_alice.code == "SEGMENT_SPOC_HELD_BY_REQUESTER"
    assert chk_alice.signature_valid is True and chk_alice.signature_profile == "pqc-hybrid-v1"
    assert chk_alice.software_pl_sil_credit == 0

    chk_bob = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:bob",
        requester_role="teleoperator",
        target_scope=row3_rack,
        action="actuate",
        verifier_keys=keyring,
        now_epoch=1010.0,
    )
    assert chk_bob.allowed is False and chk_bob.code == "SEGMENT_SPOC_CONFLICT"

    # Viewer can observe and issue HOLD on row-3, never actuate
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:viewer1",
            requester_role="viewer",
            target_scope=row3_rack,
            action="observe",
            verifier_keys=keyring,
            now_epoch=1010.0,
        ).allowed
        is True
    )
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:viewer1",
            requester_role="viewer",
            target_scope=row3_rack,
            action="hold",
            verifier_keys=keyring,
            now_epoch=1010.0,
        ).allowed
        is True
    )
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:viewer1",
            requester_role="viewer",
            target_scope=row3_rack,
            action="actuate",
            verifier_keys=keyring,
            now_epoch=1010.0,
        ).code
        == "RBAC_PERMISSION_DENIED"
    )

    # AI / MCP requesters ALWAYS fail closed with SEGMENT_SPOC_AI_DENIED
    for ai_p, ai_r in (("ai_planner", "teleoperator"), ("mcp_client", "safety_officer"), ("ai:agent1", "viewer")):
        chk_ai = check_segment_spoc_authority(
            tmp_path,
            requester_principal=ai_p,
            requester_role=ai_r,
            target_scope=row3,
            action="observe",
            verifier_keys=keyring,
            now_epoch=1010.0,
        )
        assert chk_ai.allowed is False and chk_ai.code == "SEGMENT_SPOC_AI_DENIED"

    # Sibling row-1 is completely unaffected by row-3 lease (Ed25519-only operator claims row-1!)
    lease_ed = claim_segment_spoc_lease(
        tmp_path,
        principal_id="op:legacy_tech",
        role="teleoperator",
        scope_uri=row1,
        signing_key=k_ed_only,
        ttl_s=600,
        now_epoch=1015.0,
        audit_path=audit_path,
    )
    assert lease_ed["signature"]["alg"] == "ed25519"
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:legacy_tech",
            requester_role="teleoperator",
            target_scope=row1,
            action="actuate",
            verifier_keys=keyring,
            require_pq=False,
            now_epoch=1020.0,
        ).allowed
        is True
    )
    # require_pq=True rejects Ed25519-only signature (fail-closed)
    chk_ed_pq = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:legacy_tech",
        requester_role="teleoperator",
        target_scope=row1,
        action="actuate",
        verifier_keys=keyring,
        require_pq=True,
        now_epoch=1020.0,
    )
    assert chk_ed_pq.allowed is False and chk_ed_pq.code == "SEGMENT_SPOC_INVALID_SIGNATURE"

    # 3. Dual-signed cryptographic Shift Handoff (Alice -> Bob)
    lease_bob = handoff_segment_spoc_lease(
        tmp_path,
        from_principal_id="op:alice",
        from_signing_key=k_alice,
        to_principal_id="op:bob",
        to_role="teleoperator",
        to_signing_key=k_bob,
        scope_uri=row3,
        verifier_keys=keyring,
        ttl_s=1800,
        reason="Shift A -> Shift B handoff",
        now_epoch=1100.0,
        audit_path=audit_path,
    )
    assert lease_bob["principal_id"] == "op:bob"
    assert lease_bob["handoff_from_principal_id"] == "op:alice"
    assert lease_bob["handoff_from_lease_id"] == lease_alice["lease_id"]
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:bob",
            requester_role="teleoperator",
            target_scope=row3_rack,
            action="actuate",
            verifier_keys=keyring,
            require_pq=True,
            now_epoch=1110.0,
        ).allowed
        is True
    )
    # Outgoing holder Alice is now denied
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:alice",
            requester_role="teleoperator",
            target_scope=row3_rack,
            action="actuate",
            verifier_keys=keyring,
            now_epoch=1110.0,
        ).code
        == "SEGMENT_SPOC_CONFLICT"
    )

    # 4. Supervisor Preemption hierarchy: commissioning_admin > teleoperator, safety_officer > commissioning_admin
    # Equal-rank teleoperator cannot preempt Bob
    with pytest.raises(PermissionError, match="RBAC_PERMISSION_DENIED"):
        preempt_segment_spoc_lease(
            tmp_path,
            supervisor_principal_id="op:alice",
            supervisor_role="teleoperator",
            scope_uri=row3,
            signing_key=k_alice,
            now_epoch=1120.0,
        )

    # commissioning_admin preempts teleoperator Bob
    lease_admin = preempt_segment_spoc_lease(
        tmp_path,
        supervisor_principal_id="op:admin",
        supervisor_role="commissioning_admin",
        scope_uri=row3,
        signing_key=k_admin,
        ttl_s=1200,
        reason="Commissioning calibration",
        now_epoch=1130.0,
        audit_path=audit_path,
    )
    assert lease_bob["lease_id"] in lease_admin["preempted_lease_ids"]

    # Another commissioning_admin (equal rank) cannot preempt op:admin
    with pytest.raises(PermissionError, match="SEGMENT_SPOC_PREEMPT_DENIED"):
        preempt_segment_spoc_lease(
            tmp_path,
            supervisor_principal_id="op:admin2",
            supervisor_role="commissioning_admin",
            scope_uri=row3,
            signing_key=k_bob,
            now_epoch=1135.0,
            audit_path=audit_path,
        )

    # safety_officer preempts commissioning_admin at pod-a ancestor scope!
    pod_a = "scope://campus-ia/hall-2/pod-a"
    lease_safety = preempt_segment_spoc_lease(
        tmp_path,
        supervisor_principal_id="op:chief",
        supervisor_role="safety_officer",
        scope_uri=pod_a,
        signing_key=k_safety,
        ttl_s=1200,
        reason="Coolant containment inspection lockout",
        now_epoch=1140.0,
        audit_path=audit_path,
    )
    assert lease_admin["lease_id"] in lease_safety["preempted_lease_ids"]
    assert (
        check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:chief",
            requester_role="safety_officer",
            target_scope=row3_rack,
            action="safety_lockout",
            verifier_keys=keyring,
            require_pq=True,
            now_epoch=1150.0,
        ).allowed
        is True
    )

    # Expired lease fails closed
    chk_exp = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:chief",
        requester_role="safety_officer",
        target_scope=row3_rack,
        action="actuate",
        verifier_keys=keyring,
        now_epoch=9999.0,
    )
    assert chk_exp.allowed is False and chk_exp.code == "SEGMENT_SPOC_LEASE_EXPIRED"

    # 5. Tampered signature on disk fails closed (while human HOLD still works!)
    reg_path = tmp_path / ".robot-gate" / "segment_spoc_leases.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    reg["leases"][pod_a]["reason"] = "TAMPERED_REASON"
    reg_path.write_text(json.dumps(reg), encoding="utf-8")

    chk_tampered = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:chief",
        requester_role="safety_officer",
        target_scope=row3_rack,
        action="actuate",
        verifier_keys=keyring,
        now_epoch=1150.0,
    )
    assert chk_tampered.allowed is False and chk_tampered.code == "SEGMENT_SPOC_INVALID_SIGNATURE"

    chk_hold_tampered = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:viewer1",
        requester_role="viewer",
        target_scope=row3_rack,
        action="hold",
        verifier_keys=keyring,
        now_epoch=1150.0,
    )
    assert chk_hold_tampered.allowed is True and chk_hold_tampered.code == "SEGMENT_SPOC_HOLD_ALLOWED"

    # Release and verify clean audit chain
    release_segment_spoc_lease(
        tmp_path, principal_id="op:chief", role="safety_officer", scope_uri=pod_a, now_epoch=1160.0, audit_path=audit_path
    )
    assert verify_audit_chain(audit_path).valid is True

    # 6. Existing single-cell SPOC APIs remain 100% backward compatible
    assert check_spoc_authority(tmp_path, requester="ai_planner").allowed is True
    claim_spoc_lease(tmp_path, "teach_pendant", actor="role:tech_shift_a", now_epoch=2000.0)
    assert check_spoc_authority(tmp_path, requester="ai_planner", now_epoch=2010.0).allowed is False
    assert check_spoc_authority(tmp_path, requester="teach_pendant", now_epoch=2010.0).allowed is True
    release_spoc_lease(tmp_path, actor="role:tech_shift_a", now_epoch=2020.0)
    assert check_spoc_authority(tmp_path, requester="ai_planner", now_epoch=2030.0).allowed is True


def test_p3_segment_spoc_rule_evaluator_parity_matrix() -> None:
    """Verify exact deterministic verdicts across the Python rule evaluator (and Rust binding if built)."""
    row3 = "scope://campus-ia/hall-2/pod-a/row-3"
    row3_bay = "scope://campus-ia/hall-2/pod-a/row-3/rack-a12"
    cases = [
        # (active_p, active_r, active_s, sig_ok, exp, req_p, req_r, target, action, expect_ok, expect_code)
        (None, None, None, True, False, "ai_planner", "teleoperator", row3, "observe", False, "SEGMENT_SPOC_AI_DENIED"),
        (None, None, None, True, False, "mcp:wb", "safety_officer", row3, "actuate", False, "SEGMENT_SPOC_AI_DENIED"),
        (None, None, None, True, False, "op:v", "viewer", row3, "observe", True, "NO_ACTIVE_SEGMENT_SPOC"),
        (None, None, None, True, False, "op:v", "viewer", row3, "actuate", False, "RBAC_PERMISSION_DENIED"),
        ("op:a", "teleoperator", row3, True, False, "op:a", "teleoperator", row3_bay, "actuate", True, "SEGMENT_SPOC_HELD_BY_REQUESTER"),
        ("op:a", "teleoperator", row3, True, False, "op:b", "teleoperator", row3_bay, "actuate", False, "SEGMENT_SPOC_CONFLICT"),
        ("op:a", "teleoperator", row3, False, False, "op:a", "teleoperator", row3_bay, "actuate", False, "SEGMENT_SPOC_INVALID_SIGNATURE"),
        ("op:a", "teleoperator", row3, True, True, "op:a", "teleoperator", row3, "actuate", False, "SEGMENT_SPOC_LEASE_EXPIRED"),
        ("op:a", "commissioning_admin", row3, True, False, "op:b", "commissioning_admin", row3, "preempt", False, "SEGMENT_SPOC_PREEMPT_DENIED"),
        ("op:a", "commissioning_admin", row3, True, False, "op:s", "safety_officer", row3, "preempt", True, "SEGMENT_SPOC_PREEMPT_ALLOWED"),
        # RBAC self-escalation on own lease MUST fail closed (signed lease role caps requester)
        ("op:a", "teleoperator", row3, True, False, "op:a", "safety_officer", row3_bay, "safety_lockout", False, "RBAC_PERMISSION_DENIED"),
        ("op:a", "teleoperator", row3, True, False, "op:a", "commissioning_admin", row3, "commission", False, "RBAC_PERMISSION_DENIED"),
        ("op:a", "teleoperator", row3, True, False, "op:a", "safety_officer", row3, "actuate", False, "RBAC_PERMISSION_DENIED"),
        ("op:a", "teleoperator", row3, True, False, "op:a", "viewer", row3_bay, "observe", True, "SEGMENT_SPOC_HELD_BY_REQUESTER"),
        (None, None, None, True, False, "op:a", "teleoperator", "scope://bad/../path", "observe", False, "INVALID_SCOPE_URI"),
    ]
    for ap, ar, asc, sok, exp, rp, rr, tgt, act, exp_ok, exp_code in cases:
        py_ok, py_code, _, _ = evaluate_segment_spoc_rule(
            active_principal=ap,
            active_role=ar,
            active_scope=asc,
            active_sig_valid=sok,
            active_expired=exp,
            requester_principal=rp,
            requester_role=rr,
            target_scope=tgt,
            action=act,
            force_python=True,
        )
        assert py_ok is exp_ok and py_code == exp_code
        # Also verify non-forced path (uses Rust if wheel exposes check_segment_spoc_authority)
        auto_ok, auto_code, _, _ = evaluate_segment_spoc_rule(
            active_principal=ap,
            active_role=ar,
            active_scope=asc,
            active_sig_valid=sok,
            active_expired=exp,
            requester_principal=rp,
            requester_role=rr,
            target_scope=tgt,
            action=act,
            force_python=False,
        )
        assert (auto_ok, auto_code) == (py_ok, py_code)


def test_p3_segment_spoc_rbac_escalation_handoff_splicing_and_multi_overlap_fail_closed(tmp_path: Path) -> None:
    """Regression tests for verifier-2 security findings on Segment SPOC."""
    row3 = "scope://campus-ia/hall-2/pod-a/row-3"
    row3_rack = "scope://campus-ia/hall-2/pod-a/row-3/rack-a12"
    hall2 = "scope://campus-ia/hall-2"

    k_alice = pqsig.generate_signing_key()
    k_bob = pqsig.generate_signing_key()
    k_eve = pqsig.generate_signing_key()
    keyring = {
        "op:alice": k_alice.public,
        "op:bob": k_bob.public,
        "op:eve": k_eve.public,
    }

    # 1. Self-escalation: Alice holds a signed teleoperator lease and claims safety_officer / commissioning_admin
    claim_segment_spoc_lease(
        tmp_path,
        principal_id="op:alice",
        role="teleoperator",
        scope_uri=row3,
        signing_key=k_alice,
        ttl_s=1800,
        now_epoch=1000.0,
    )
    for esc_role, esc_act in (
        ("safety_officer", "safety_lockout"),
        ("commissioning_admin", "commission"),
        ("safety_officer", "actuate"),
    ):
        chk_esc = check_segment_spoc_authority(
            tmp_path,
            requester_principal="op:alice",
            requester_role=esc_role,
            target_scope=row3_rack,
            action=esc_act,
            verifier_keys=keyring,
            now_epoch=1010.0,
        )
        assert chk_esc.allowed is False, f"expected deny for ({esc_role}, {esc_act})"
        assert chk_esc.code == "RBAC_PERMISSION_DENIED"

    # 2. Spliced handoff_receipt: legitimate handoff Alice -> Bob spliced into Eve's signed safety_officer lease
    bob_lease = handoff_segment_spoc_lease(
        tmp_path,
        from_principal_id="op:alice",
        from_signing_key=k_alice,
        to_principal_id="op:bob",
        to_role="teleoperator",
        to_signing_key=k_bob,
        scope_uri=row3,
        verifier_keys=keyring,
        ttl_s=1800,
        now_epoch=1020.0,
    )
    legit_handoff_receipt = bob_lease["handoff_receipt"]

    eve_spliced_body = {
        "schema_version": "graft.segment_spoc_lease/0.3",
        "lease_id": "spoc-eve-spliced01",
        "status": "active",
        "principal_id": "op:eve",
        "role": "safety_officer",
        "scope_uri": hall2,
        "reason": "spliced handoff escalation attempt",
        "handoff_from_lease_id": legit_handoff_receipt["from_lease_id"],
        "handoff_from_principal_id": "op:alice",
        "handoff_receipt": legit_handoff_receipt,
        "claimed_at_utc": "2026-12-14T18:20:00Z",
        "claimed_epoch_s": 1030.0,
        "expires_at_utc": "2026-12-14T19:20:00Z",
        "expires_epoch_s": 2830.0,
        "ttl_s": 1800,
        "software_pl_sil_credit": 0,
    }
    eve_spliced_signed = sign_segment_spoc_lease(eve_spliced_body, k_eve)
    ok_splice, _, why_splice = verify_segment_spoc_signature(eve_spliced_signed, keyring)
    assert ok_splice is False
    assert "binding mismatch" in why_splice

    # Stripping handoff_receipt while keeping handoff_from_* metadata also fails closed
    stripped_body = {k: v for k, v in eve_spliced_body.items() if k != "handoff_receipt"}
    stripped_signed = sign_segment_spoc_lease(stripped_body, k_eve)
    ok_strip, _, _ = verify_segment_spoc_signature(stripped_signed, keyring)
    assert ok_strip is False

    # 3. Multiple overlapping active leases where one overlapping lease is tampered -> MUST fail closed
    reg_path = tmp_path / ".robot-gate" / "segment_spoc_leases.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    # Inject a valid higher-rank safety_officer lease for Eve on hall2 AND a tampered child lease on row3_rack
    eve_clean_body = {
        "schema_version": "graft.segment_spoc_lease/0.3",
        "lease_id": "spoc-eve-clean01",
        "status": "active",
        "principal_id": "op:eve",
        "role": "safety_officer",
        "scope_uri": hall2,
        "reason": "valid parent lease",
        "claimed_at_utc": "2026-12-14T18:20:00Z",
        "claimed_epoch_s": 1030.0,
        "expires_at_utc": "2026-12-14T19:20:00Z",
        "expires_epoch_s": 2830.0,
        "ttl_s": 1800,
        "software_pl_sil_credit": 0,
    }
    eve_clean_signed = sign_segment_spoc_lease(eve_clean_body, k_eve)
    tampered_child = {**bob_lease, "scope_uri": row3_rack, "reason": "TAMPERED_CHILD_LEASE"}
    reg["leases"] = {
        hall2: eve_clean_signed,
        row3_rack: tampered_child,
    }
    reg_path.write_text(json.dumps(reg), encoding="utf-8")

    # Even though Eve holds a higher-rank valid lease on hall2, tampered overlapping child lease fails closed!
    chk_multi = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:eve",
        requester_role="safety_officer",
        target_scope=row3_rack,
        action="actuate",
        verifier_keys=keyring,
        now_epoch=1040.0,
    )
    assert chk_multi.allowed is False
    assert chk_multi.code == "SEGMENT_SPOC_INVALID_SIGNATURE"

    # Human HOLD still remains allowed (0 PL/SIL safety direction)
    chk_multi_hold = check_segment_spoc_authority(
        tmp_path,
        requester_principal="op:eve",
        requester_role="safety_officer",
        target_scope=row3_rack,
        action="hold",
        verifier_keys=keyring,
        now_epoch=1040.0,
    )
    assert chk_multi_hold.allowed is True
    assert chk_multi_hold.code == "SEGMENT_SPOC_HOLD_ALLOWED"


def test_a_real_microduck_does_not_move_without_a_persons_signed_approval(tmp_path: Path) -> None:
    """Every other real move needs a signed approval; a trust tier alone never moves a real MicroDuck.
    There is no approval card for it yet, so it is refused. A stop always goes through."""
    duck = MockMicroDuckBridgeClient(connected=True)
    duck.simulated = False  # type: ignore[misc]  # what the real client is: it has no such mark
    app = create_app(tmp_path, _make_signed_cell(tmp_path), serving=True, microduck_client=duck)
    client = TestClient(app)
    runtime = app.state.runtime
    runtime.trust_ladder.get(runtime._active_robot_id()).level = TrustLevel.L1_ATOMIC_ASSIST
    prop = client.post("/v1/microduck/propose", json={"action": "move", "vx": 0.1, "duration_s": 0.5}).json()
    r = client.post("/v1/microduck/execute", json={"proposal_id": prop["proposal_id"], "operator_signoff": True})
    assert r.status_code == 403
    assert r.json()["code"] == "HITL_AUTHORIZATION_REQUIRED" and r.json()["executed"] is False
    assert not any(c["method"] == "robot.move" for c in duck.calls)
    stop = client.post("/v1/microduck/execute", json={"action": "stop"})
    assert stop.status_code == 200 and duck.calls[-1]["method"] == "robot.stop"


def test_the_real_microduck_client_is_not_marked_simulated() -> None:
    from robot_gate.microduck_bridge_client import MicroDuckBridgeClient

    assert getattr(MicroDuckBridgeClient, "simulated", False) is False
