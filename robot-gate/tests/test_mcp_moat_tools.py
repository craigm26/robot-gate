"""Tests for P2-2 read-only MCP moat tools: `graft_passport_verify` and `graft_registry_check`."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path
from typing import Any

import yaml

from robot_gate.bounded_bridge import build_envelope_doc
from robot_gate.compliance_pack import generate_compliance_pack
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.passport import PASSPORT_FILENAME, PASSPORT_LINEAGE_REL_PATH
from robot_gate.telemetry import StaticBaselineProvider
from robot_gate.trust import TrustLadder


def _make_signed_workspace(root: Path, preset: str = "ur5e") -> tuple[GateConfig, Path, Path]:
    doc = yaml.safe_load(render_preset_manifest(preset, organization="Moat MCP Cell GmbH"))
    doc["sensors"] = [
        {
            "sensor_id": "wrist_ft_01",
            "modality": "force_tactile",
            "frame_id": "tool0",
            "freshness_ttl_ms": 200,
            "criticality": "hard_gate",
            "calibration_sha256": "a" * 64,
            "drift_bounds": {"max_force_n": 65.0},
            "transport": "ros2_topic",
        }
    ]
    manifest_path = root / "ROBOT.md"
    manifest_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")

    emb_key = preset.replace("-", "_")
    cfg = GateConfig(
        embodiment=emb_key,
        require_signed_manifest=True,
        signing_kid="mcp-moat-key-1",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(manifest_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    emb = load_manifest(manifest_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)

    env_doc = build_envelope_doc(
        machine_id=emb.name,
        workspace_min=emb.workspace.bmin,
        workspace_max=emb.workspace.bmax,
        exclusions=[(ex.name, ex.bmin, ex.bmax) for ex in emb.exclusions],
        max_tcp_velocity_mps=emb.max_tcp_velocity_mps,
        max_contact_force_n=emb.max_contact_force_n,
    )
    (root / "envelope.json").write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")

    ladder = TrustLadder(root / ".robot-gate" / "trust_ladder.json")
    ladder.record_verified_run(emb_key, "l0_scan")
    assert ladder.promote(emb_key, operator="ehs")[0]

    rec = run_gate_check(root, cfg, sim_only=True)
    assert rec.sim_only_passed
    return cfg, priv, pub


def _call_mcp_tool(server: RobotGateMCPServer, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    resp = server.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
    )
    assert resp is not None
    assert resp["result"]["isError"] is False, resp
    return json.loads(resp["result"]["content"][0]["text"])


def test_mcp_tools_list_exposes_moat_tools(tmp_path: Path) -> None:
    cfg, _priv, _pub = _make_signed_workspace(tmp_path)
    srv = RobotGateMCPServer(tmp_path, cfg)

    resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert resp is not None
    tool_names = {t["name"] for t in resp["result"]["tools"]}
    assert "graft_passport_verify" in tool_names
    assert "graft_registry_check" in tool_names


def test_mcp_graft_passport_verify_single_chain_and_tamper(tmp_path: Path, monkeypatch) -> None:
    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("graft_passport_verify must stay 100% offline (0 network calls)")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    cfg, _priv, pub = _make_signed_workspace(tmp_path)
    res1 = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack1")
    res2 = generate_compliance_pack(tmp_path, output_dir=tmp_path / "pack2")
    srv = RobotGateMCPServer(tmp_path, cfg)

    # 1. Auto-detect default .robot-gate/passport_lineage.json (2-revision chain) -> PASS
    chain_ok = _call_mcp_tool(srv, "graft_passport_verify")
    assert chain_ok["ok"] is True
    assert chain_ok["valid"] is True
    assert chain_ok["mode"] == "chain"
    assert chain_ok["offline_only"] is True
    assert chain_ok["network_calls"] == 0
    assert chain_ok["software_pl_sil_credit"] == 0
    assert chain_ok["replaces_iso_13850_estop"] is False
    assert "ISO 13850" in chain_ok["safety_boundary"]
    assert chain_ok["result"]["length"] == 2
    assert chain_ok["result"]["chain_root_sha256"] == res1.passport_sha256
    assert chain_ok["result"]["head_passport_sha256"] == res2.passport_sha256

    # 2. Verify a single signed GRAFT_CELL_PASSPORT.json -> PASS
    single_ok = _call_mcp_tool(
        srv,
        "graft_passport_verify",
        {"path": str(res2.passport_path), "mode": "passport", "public_key_path": str(pub)},
    )
    assert single_ok["ok"] is True
    assert single_ok["valid"] is True
    assert single_ok["mode"] == "passport"
    assert single_ok["result"]["signature_verified"] is True
    assert single_ok["result"]["passport_sha256"] == res2.passport_sha256

    # 3. Tampered single passport -> FAIL CLOSED
    tampered_p = json.loads(Path(res2.passport_path).read_text(encoding="utf-8"))
    tampered_p["cell"]["trust_level"] = "L3_AUTONOMOUS_FROZEN"
    bad_p_path = tmp_path / "tampered_passport.json"
    bad_p_path.write_text(json.dumps(tampered_p), encoding="utf-8")

    single_bad = _call_mcp_tool(srv, "graft_passport_verify", {"path": str(bad_p_path)})
    assert single_bad["ok"] is False
    assert single_bad["valid"] is False
    assert len(single_bad["result"]["errors"]) >= 1

    # 4. Tampered lineage chain -> FAIL CLOSED
    lineage_file = tmp_path / PASSPORT_LINEAGE_REL_PATH
    tampered_chain = json.loads(lineage_file.read_text(encoding="utf-8"))
    tampered_chain["passports"][0]["cell"]["organization"] = "Forged Corp"
    bad_chain_path = tmp_path / "tampered_chain.json"
    bad_chain_path.write_text(json.dumps(tampered_chain), encoding="utf-8")

    chain_bad = _call_mcp_tool(srv, "graft_passport_verify", {"path": str(bad_chain_path), "mode": "chain"})
    assert chain_bad["ok"] is False
    assert chain_bad["valid"] is False
    assert any("revision[0]" in e for e in chain_bad["result"]["errors"])

    # 5. Missing file -> FAIL CLOSED cleanly
    missing = _call_mcp_tool(srv, "graft_passport_verify", {"path": str(tmp_path / "does_not_exist.json")})
    assert missing["ok"] is False
    assert missing["valid"] is False
    assert PASSPORT_FILENAME not in missing["target_path"] or "not found" in missing["errors"][0].lower()


def test_mcp_graft_registry_check_offline_audit_and_remediations(tmp_path: Path, monkeypatch) -> None:
    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("graft_registry_check must stay 100% offline (0 network calls)")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    cfg, _priv, _pub = _make_signed_workspace(tmp_path)
    srv = RobotGateMCPServer(tmp_path, cfg)

    res = _call_mcp_tool(srv, "graft_registry_check")
    assert res["ok"] is True
    assert res["offline_only"] is True
    assert res["network_calls"] == 0
    assert res["software_pl_sil_credit"] == 0
    assert res["replaces_iso_13850_estop"] is False
    assert "0 PL/SIL" in res["iso_13850_boundary"]
    assert "ISO 13850" in res["iso_13850_boundary"]
    assert isinstance(res["registry_manifest_sha256"], str) and len(res["registry_manifest_sha256"]) == 64
    assert res["applicable_count"] >= 1
    assert isinstance(res["covered"], list)
    assert isinstance(res["exposed"], list)
    assert isinstance(res["remediations"], list)

    # Signed manifest + passing regression_suite covers GRAFT-ADV-2026-0004
    covered_ids = {f["advisory_id"] for f in res["covered"]}
    assert "GRAFT-ADV-2026-0004" in covered_ids

    # Sim-only receipt exposes GRAFT-ADV-2026-0003 with exact remediation action
    exposed_ids = {f["advisory_id"] for f in res["exposed"]}
    assert "GRAFT-ADV-2026-0003" in exposed_ids
    rem_0003 = next(r for r in res["remediations"] if r["advisory_id"] == "GRAFT-ADV-2026-0003")
    assert "check --dir . --live" in rem_0003["remediation_action"]
    assert rem_0003["severity"] == "critical"
