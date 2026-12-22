from __future__ import annotations

import io
import json
import re
import stat
from pathlib import Path

import pytest
import yaml

from robot_gate import __version__
from robot_gate import cli
from robot_gate import foreseen
from robot_gate.bounded_bridge import validate_envelope_doc, verify_envelope_signature
from robot_gate.eu_compliance import HARDWARE_BOUNDARY_FILENAME, validate_hardware_safety_boundary
from robot_gate.gate import GateConfig
from robot_gate.manifest import load_manifest, verify_manifest_signature
from robot_gate.mcp_server import (
    PLUGIN_ECOSYSTEM_VERSION,
    PROMPT_DEFINITIONS,
    TOOL_DEFINITIONS,
    UNINITIALIZED_NEXT_STEP,
    RobotGateMCPServer,
    build_connect_agent_bundle,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _run_stdio(srv: RobotGateMCPServer, requests: list[dict]) -> dict[int, dict]:
    inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out = io.StringIO()
    srv.serve_stdio(inp=inp, out=out)
    responses = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    return {r["id"]: r for r in responses if "id" in r}


def test_empty_dir_cli_mcp_and_main_mcp_boot_without_gate_yaml(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert not (tmp_path / "gate.yaml").exists()

    init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
    out_buf = io.StringIO()
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO(init_req))
    monkeypatch.setattr(cli.sys, "stdout", out_buf)

    rc = cli.main(["mcp", "--dir", str(tmp_path)])
    assert rc == 0
    resp = json.loads(out_buf.getvalue().strip())
    assert resp["result"]["serverInfo"]["name"] == "graft-robot-gate"
    assert resp["result"]["serverInfo"]["version"] == __version__
    assert "prompts" in resp["result"]["capabilities"]
    assert "tools" in resp["result"]["capabilities"]
    assert "resources" in resp["result"]["capabilities"]

    out_buf2 = io.StringIO()
    monkeypatch.setattr(cli.sys, "stdin", io.StringIO(init_req))
    monkeypatch.setattr(cli.sys, "stdout", out_buf2)
    rc2 = cli.main_mcp(["--dir", str(tmp_path)])
    assert rc2 == 0
    resp2 = json.loads(out_buf2.getvalue().strip())
    assert resp2["result"]["serverInfo"]["version"] == __version__


def test_uninitialized_dir_status_and_manifest_tools_return_clean_hint(tmp_path: Path) -> None:
    srv = RobotGateMCPServer(tmp_path, GateConfig())
    by_id = _run_stdio(
        srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "robot_get_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "robot_run_gate_check", "arguments": {"sim_only": True}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "change_status", "arguments": {}}},
        ],
    )

    assert len(TOOL_DEFINITIONS) == 35
    assert len(by_id[1]["result"]["tools"]) == 35

    status_payload = json.loads(by_id[2]["result"]["content"][0]["text"])
    assert by_id[2]["result"]["isError"] is False
    assert status_payload["initialized"] is False
    assert status_payload["manifest_present"] is False
    assert status_payload["trust_tier"] == "L0_OBSERVE"
    assert status_payload["zero_pl_sil_credit"] is True
    assert status_payload["next_step"] == UNINITIALIZED_NEXT_STEP
    assert "robot_scaffold_cell" in status_payload["next_step"]

    for req_id in (3, 4):
        payload = json.loads(by_id[req_id]["result"]["content"][0]["text"])
        assert by_id[req_id]["result"]["isError"] is False
        assert payload["initialized"] is False
        assert payload["next_step"] == UNINITIALIZED_NEXT_STEP


def test_robot_scaffold_cell_creates_all_7_files_valid_signatures_and_zero_secret_leak(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The status names the command that starts this cell's gate; these tests run no systemctl.
    monkeypatch.setattr("robot_gate.phone_cli.user_manager_running", lambda: True)
    srv = RobotGateMCPServer(tmp_path, GateConfig())
    by_id = _run_stdio(
        srv,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "robot_scaffold_cell",
                    "arguments": {
                        "robot_name": "desk_bob_01",
                        "robot_type": "so-arm101",
                        "workspace_bounds_m": {
                            "x": [-0.20, 0.34],
                            "y": [-0.30, 0.30],
                            "z": [0.02, 0.28],
                        },
                        "max_speed_mps": 0.25,
                        "max_payload_kg": 0.5,
                        "declared_by": "Craig Merry",
                        "include_gateway": True,
                        "overwrite": False,
                    },
                },
            },
            # Refusal when overwrite=False on second call
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "robot_scaffold_cell",
                    "arguments": {
                        "robot_name": "desk_bob_01",
                        "overwrite": False,
                    },
                },
            },
            # Same-session status and sim-only gate check work immediately after scaffold
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "robot_get_status", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "robot_run_gate_check", "arguments": {"sim_only": True}}},
        ],
    )

    raw_text = by_id[1]["result"]["content"][0]["text"]
    assert by_id[1]["result"]["isError"] is False
    payload = json.loads(raw_text)

    assert payload["ok"] is True
    assert payload["initialized"] is True
    assert payload["trust_tier"] == "L0_OBSERVE"
    assert payload["zero_pl_sil_credit"] is True
    assert payload["software_pl_sil_credit"] == 0
    assert payload["replaces_iso_13850_estop"] is False
    assert payload["private_key_exposed"] is False

    expected_files = [
        "ROBOT.md",
        "envelope.json",
        "gate.yaml",
        "foreseen_changes.yaml",
        HARDWARE_BOUNDARY_FILENAME,
        "gateway/bearers.yaml",
        "gateway/start-gateway.sh",
    ]
    assert payload["files_created"] == expected_files
    for rel in expected_files:
        p = tmp_path / rel
        assert p.is_file(), f"Missing scaffolded file: {rel}"
        assert len(payload["file_hashes_sha256"][rel]) == 64

    # Keypair permissions and zero leakage of private key or bearer secret
    priv_path = tmp_path / ".robot-gate" / "keys" / "cell.key"
    pub_path = tmp_path / ".robot-gate" / "keys" / "cell.pub"
    assert priv_path.is_file() and pub_path.is_file()
    assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600
    assert "BEGIN PRIVATE KEY" not in raw_text
    assert priv_path.read_text(encoding="utf-8") not in raw_text

    # Verify ROBOT.md v1.1 + Ed25519 signature
    manifest_path = tmp_path / "ROBOT.md"
    sig_res = verify_manifest_signature(manifest_path, pub_path, expected_kid=payload["signing_kid"])
    assert sig_res.valid is True, sig_res.reason
    manifest = load_manifest(manifest_path)
    assert manifest.schema_version == "1.1"
    emb = manifest.get_embodiment("desk_bob_01")
    assert emb.max_tcp_velocity_mps == pytest.approx(0.25)
    assert emb.workspace.bmin == pytest.approx((-0.20, -0.30, 0.02))
    assert emb.workspace.bmax == pytest.approx((0.34, 0.30, 0.28))

    # Verify Envelope 0.2 + Ed25519 signature
    env_doc = json.loads((tmp_path / "envelope.json").read_text(encoding="utf-8"))
    assert env_doc["envelope_version"] == "0.2"
    env_ok, env_note = validate_envelope_doc(env_doc)
    assert env_ok is True, env_note
    env_sig_ok, env_sig_note = verify_envelope_signature(env_doc, pub_path)
    assert env_sig_ok is True, env_sig_note

    # Verify gate.yaml points to ROBOT.md, envelope.json, and cell keys
    gate_cfg = GateConfig.load(tmp_path / "gate.yaml")
    assert gate_cfg.manifest_path == "ROBOT.md"
    assert gate_cfg.envelope_path == "envelope.json"
    assert gate_cfg.public_key_path == ".robot-gate/keys/cell.pub"
    assert gate_cfg.private_key_path == ".robot-gate/keys/cell.key"
    assert "envelope.json" in gate_cfg.watched_paths

    # Verify foreseen_changes.yaml signature
    f_res = foreseen.load(tmp_path / "foreseen_changes.yaml", pub_path)
    assert f_res.usable is True, f_res.error
    assert f_res.status == "valid"
    assert f_res.declared_by == "Craig Merry"

    # Verify hardware_safety_boundary.json
    bnd_doc = json.loads((tmp_path / HARDWARE_BOUNDARY_FILENAME).read_text(encoding="utf-8"))
    bnd_ok, bnd_errs = validate_hardware_safety_boundary(bnd_doc)
    assert bnd_ok is True, bnd_errs
    assert bnd_doc["software_pl_sil_credit"] == 0

    # Verify gateway/bearers.yaml and gateway/start-gateway.sh (and zero token leakage)
    bearers_path = tmp_path / "gateway" / "bearers.yaml"
    assert stat.S_IMODE(bearers_path.stat().st_mode) == 0o600
    bearers_doc = yaml.safe_load(bearers_path.read_text(encoding="utf-8"))
    assert bearers_doc["bind_host"] == "127.0.0.1"
    assert bearers_doc["trust_tier"] == "L0_OBSERVE"
    assert bearers_doc["bearers"][0]["tier"] == "read"
    token = bearers_doc["bearers"][0]["token"]
    assert token.startswith("rmg_read_")
    assert token not in raw_text

    start_sh = (tmp_path / "gateway" / "start-gateway.sh").read_text(encoding="utf-8")
    assert 'ROBOT_MD_MOTION_PRECHECK="robot-gate change status --dir .."' in start_sh
    assert "127.0.0.1" in start_sh

    # Verify overwrite=False refusal
    second = json.loads(by_id[2]["result"]["content"][0]["text"])
    assert second["ok"] is False
    assert "ROBOT.md" in second["existing_files"]

    # Verify same-session reload works seamlessly
    st_after = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert st_after["initialized"] is True
    assert st_after["embodiment"]["name"] == "desk_bob_01"

    gate_after = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert gate_after["sim_only_passed"] is True


def test_mcp_prompts_list_and_get_and_connect_bundle(tmp_path: Path) -> None:
    srv = RobotGateMCPServer(tmp_path, GateConfig())
    by_id = _run_stdio(
        srv,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "prompts/list"},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "prompts/get",
                "params": {"name": "setup-robot-cell", "arguments": {"robot_name": "arm01", "robot_type": "so-arm101"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "prompts/get",
                "params": {"name": "author-robot-md", "arguments": {"robot_name": "arm01", "environment": "lab"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "prompts/get",
                "params": {"name": "preflight-move-check", "arguments": {"goal": "pick test block"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "prompts/get",
                "params": {"name": "does-not-exist", "arguments": {}},
            },
        ],
    )

    prompts = by_id[1]["result"]["prompts"]
    assert len(PROMPT_DEFINITIONS) == 3
    assert [p["name"] for p in prompts] == ["setup-robot-cell", "author-robot-md", "preflight-move-check"]

    for req_id in (2, 3, 4):
        res = by_id[req_id]["result"]
        assert len(res["messages"]) == 1
        msg_text = res["messages"][0]["content"]["text"]
        assert "—" not in msg_text
        assert "civqo" not in msg_text.lower()
        assert "ISO 13850" in msg_text
        assert "0 PL" in msg_text

    assert by_id[5]["error"]["code"] == -32602

    # Check updated build_connect_agent_bundle()
    assert PLUGIN_ECOSYSTEM_VERSION == "0.6.1"
    gem = build_connect_agent_bundle(client="gemini", robot="soarm101", environment="lab")
    assert gem["plugin_version"] == "0.6.1"
    assert "gemini extensions install https://github.com/craigm26/robot-gate" in gem["install_commands"]
    assert "uvx robot-gate mcp --dir ." in gem["install_commands"]
    assert "~/.gemini/config/plugins" not in gem["config_text"]
    assert "v0.5.0" not in gem["config_text"]
    assert gem["config_parsed"]["mcpServers"]["graft-robotics"]["command"] == "uvx"
    assert gem["config_parsed"]["mcpServers"]["graft-robotics"]["args"] == ["robot-gate", "mcp", "--dir", "."]


def test_root_gemini_extension_and_charter_guardrails() -> None:
    ext_path = REPO_ROOT / "gemini-extension.json"
    md_path = REPO_ROOT / "GEMINI.md"
    assert ext_path.is_file(), f"Missing {ext_path}"
    assert md_path.is_file(), f"Missing {md_path}"

    ext_raw = ext_path.read_text(encoding="utf-8")
    ext = json.loads(ext_raw)
    assert ext["name"] == "robot-gate"
    assert ext["version"] == __version__
    assert ext["contextFileName"] == "GEMINI.md"
    assert ext["mcpServers"]["robot-gate"]["command"] == "uvx"
    assert "robot-gate" in ext["mcpServers"]["robot-gate"]["args"]
    assert "mcp" in ext["mcpServers"]["robot-gate"]["args"]
    assert ext["mcpServers"]["graft-workbench"]["command"] == "node"
    assert "${extensionPath}/scripts/workbench-mcp.mjs" in ext["mcpServers"]["graft-workbench"]["args"]

    md_raw = md_path.read_text(encoding="utf-8")
    for text in (ext_raw, md_raw):
        assert "—" not in text
        low = text.lower()
        assert "civqo" not in low
        assert "safety-rated" not in low
        assert "not a substantial modification" not in low
        assert "the five-year log" not in low
        assert re.search(r"\b(?:safe|certified|compliant)\b", low) is None

    assert "robot_scaffold_cell" in md_raw
    assert "L0_OBSERVE" in md_raw
    assert "ISO 13850" in md_raw
    assert "0 PL" in md_raw
