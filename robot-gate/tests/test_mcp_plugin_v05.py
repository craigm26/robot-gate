from __future__ import annotations

import asyncio
import importlib.util
import io
import json
import os
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from robot_gate.compliance_pack import verify_compliance_pack
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.server import create_app
from robot_gate.telemetry import StaticBaselineProvider

_SIBLING_PROJECTS_ROOT = Path(__file__).resolve().parents[3]
PLUGIN_ROOT = (
    Path(os.environ["GRAFT_PLUGIN_ROOT"])
    if os.environ.get("GRAFT_PLUGIN_ROOT")
    else _SIBLING_PROJECTS_ROOT / "craigm26" / "antigravity-plugins" / "plugins" / "graft-robotics"
)
PLUGIN_SERVER_PATH = PLUGIN_ROOT / "server" / "server.py"
RRF_MARKETPLACE_PATH = (
    Path(os.environ["GRAFT_RRF_MARKETPLACE_PATH"])
    if os.environ.get("GRAFT_RRF_MARKETPLACE_PATH")
    else _SIBLING_PROJECTS_ROOT
    / "RobotRegistryFoundation"
    / "claude-code-plugins"
    / ".claude-plugin"
    / "marketplace.json"
)
_SKIP_IF_PLUGIN_MISSING = pytest.mark.skipif(
    not PLUGIN_SERVER_PATH.is_file(),
    reason="external antigravity-plugins sibling repo not present; set GRAFT_PLUGIN_ROOT to run",
)


def _load_plugin_server_module() -> Any:
    assert PLUGIN_SERVER_PATH.is_file(), f"Missing plugin server at {PLUGIN_SERVER_PATH}"
    spec = importlib.util.spec_from_file_location("graft_robotics_plugin_v05", PLUGIN_SERVER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_signed_workspace(root: Path, preset: str = "ur5e") -> GateConfig:
    emb_map = {"ur5e": "ur5e", "so-arm101": "so_arm101", "fairino-fr5": "fairino_fr5"}
    m_path = root / "ROBOT.md"
    m_path.write_text(render_preset_manifest(preset), encoding="utf-8")
    cfg = GateConfig(
        embodiment=emb_map[preset],
        require_signed_manifest=True,
        signing_kid="v05-test-key",
    )
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(m_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")
    emb = load_manifest(m_path).get_embodiment(cfg.embodiment)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    rec = run_gate_check(root, cfg, sim_only=True)
    assert rec.sim_only_passed
    assert rec.passed is False
    assert rec.stage_status("hardware_drift") == "NOT_MEASURED"
    return cfg


@_SKIP_IF_PLUGIN_MISSING
def test_plugin_v05_surface_counts_metadata_and_hooks() -> None:
    mod = _load_plugin_server_module()
    assert mod.PLUGIN_VERSION == "0.5.0"

    tools = mod.mcp._tool_manager._tools
    prompts = mod.mcp._prompt_manager._prompts
    resources = mod.mcp._resource_manager._resources

    assert len(tools) == 19, f"Expected 19 MCP tools, got {len(tools)}: {sorted(tools)}"
    assert len(prompts) == 7, f"Expected 7 MCP prompts, got {len(prompts)}: {sorted(prompts)}"
    assert len(resources) == 5, f"Expected 5 MCP resources, got {len(resources)}: {sorted(resources)}"

    for required_tool in (
        "open_graft_workbench",
        "graft_trust_ladder",
        "graft_generate_compliance_pack",
        "graft_ros2_generate_bundle",
        "graft_vault_status",
        "graft_connect_agent",
    ):
        assert required_tool in tools

    assert "ros2-compliance-audit" in prompts
    cmd_file = PLUGIN_ROOT / "commands" / "ros2-compliance-audit.md"
    assert cmd_file.is_file()
    cmd_text = cmd_file.read_text(encoding="utf-8")
    for token in ("ros2-bridge", "compliance-pack --verify", "vault push", "cloudflare-build.sh", "ISO 13850"):
        assert token in cmd_text

    # Validate JSON files & v0.5.0 version alignment
    plugin_json = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
    claude_plugin_json = json.loads((PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    hooks_json = json.loads((PLUGIN_ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    assert plugin_json["version"] == "0.5.0"
    assert claude_plugin_json["version"] == "0.5.0"

    matcher = hooks_json["hooks"]["PreToolUse"][0]["matcher"]
    for hooked_tool in (
        "graft_ros2_generate_bundle",
        "graft_generate_compliance_pack",
        "graft_connect_agent",
        "graft_trust_ladder",
    ):
        assert hooked_tool in matcher

    skill_md = (PLUGIN_ROOT / "skills" / "graft-robotics" / "SKILL.md").read_text(encoding="utf-8")
    assert "v0.5.0" in skill_md
    assert "19 MCP" in skill_md or "19" in skill_md
    assert "ros2-compliance-audit" in skill_md

    workbench_html = (PLUGIN_ROOT / "server" / "workbench.html").read_text(encoding="utf-8")
    for token in ("0.5.0", "/v1/compliance-pack", "/v1/vault/status", "postMessage", "OFFLINE DEMO", "2000"):
        assert token in workbench_html

    if RRF_MARKETPLACE_PATH.is_file():
        mkt = json.loads(RRF_MARKETPLACE_PATH.read_text(encoding="utf-8"))
        graft_entry = next(p for p in mkt["plugins"] if p["name"] == "graft-robotics")
        ver_tuple = tuple(int(part) for part in str(graft_entry["version"]).split(".")[:3])
        assert ver_tuple >= (0, 5, 0)


def _sc(res: Any) -> dict[str, Any]:
    data = getattr(res, "structured_content", None)
    if data is None:
        data = getattr(res, "structuredContent", None)
    assert isinstance(data, dict), f"Expected structured content dict, got {data!r}"
    return data


@_SKIP_IF_PLUGIN_MISSING
def test_plugin_v05_fail_closed_trust_promotion_without_elicitation() -> None:
    mod = _load_plugin_server_module()
    res = asyncio.run(mod.graft_trust_ladder(action="promote", robot_id="ur5e", ctx=None))
    sc = _sc(res)
    assert sc["promoted"] is False
    assert sc["fail_closed"] is True
    assert sc["elicitation"] == "unsupported"


@_SKIP_IF_PLUGIN_MISSING
def test_plugin_v05_ros2_bundle_vault_offline_connect_and_compliance_pack(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mod = _load_plugin_server_module()
    ws = tmp_path / "cell"
    ws.mkdir()
    _make_signed_workspace(ws, preset="ur5e")

    # 1. graft_ros2_generate_bundle (valid + fail-closed missing workspace)
    ros2_out = tmp_path / "ros2_out"
    ros2_res = mod.graft_ros2_generate_bundle(
        workspace_dir=str(ws),
        output_dir=str(ros2_out),
        stack="moveit2",
        embodiment="ur5e",
        frame_id="base_link",
    )
    ros2_sc = _sc(ros2_res)
    assert ros2_sc["ok"] is True
    assert ros2_sc["plugin_version"] == "0.5.0"
    for fkey in ("launch_file", "params_file", "readme_file"):
        assert Path(ros2_sc["files"][fkey]).is_file()

    missing_res = mod.graft_ros2_generate_bundle(
        workspace_dir=str(tmp_path / "does_not_exist"),
        output_dir=str(tmp_path / "unused"),
    )
    missing_sc = _sc(missing_res)
    assert missing_sc["ok"] is False
    assert missing_sc["fail_closed"] is True

    # 2. graft_vault_status (offline zero-network when GRAFT_VAULT_API_KEY unset)
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)

    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("graft_vault_status must NOT make any network call when GRAFT_VAULT_API_KEY is unset")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)
    vault_res = mod.graft_vault_status(robot_id="ur5e", limit=20)
    vault_sc = _sc(vault_res)
    assert vault_sc["offline"] is True
    assert vault_sc["status"] == "offline"
    assert vault_sc["ok"] is False

    # 3. graft_connect_agent across ALL 6 clients
    expected_files = {
        "claude": ".mcp.json",
        "antigravity": "mcp_config.json",
        "codex": "~/.codex/config.toml",
        "gemini": "gemini-extension.json",
        "apple_mlx": "graft-apple-mlx.json",
        "google_gemma4": "graft-gemma4-ollama.json",
    }
    for client_name, expected_cfg in expected_files.items():
        c_res = mod.graft_connect_agent(
            client=client_name,
            robot="ur5e",
            environment="industrial",
            include_vault=(client_name in ("claude", "apple_mlx")),
        )
        sc = _sc(c_res)
        assert sc["ok"] is True
        assert sc["plugin_version"] == "0.5.0"
        assert sc["config_filename"] == expected_cfg
        assert sc["starting_trust_level"] == "L0_OBSERVE"
        assert "L0 OBSERVE" in sc["l0_starter_prompt"]
        assert "ISO 13850" in sc["iso_13850_boundary"]
        assert "ITAR" in sc["itar_ear_boundary"] and "EAR" in sc["itar_ear_boundary"]
        assert "github actions" not in json.dumps(sc).lower()
        if sc["config_format"] == "json":
            parsed = json.loads(sc["config_text"])
            assert "mcpServers" in parsed
        else:
            assert "[mcp_servers.graft_robotics]" in sc["config_text"]
        if client_name == "apple_mlx":
            # Air-gapped client must automatically disable hosted vault even when include_vault=True
            assert sc["include_vault_effective"] is False
            assert sc["airgapped"] is True
        if client_name == "claude":
            assert sc["include_vault_effective"] is True

    # 4. graft_generate_compliance_pack (verified ZIP, strictly 0 .pem private keys)
    cpack_out = tmp_path / "cpack_out"
    cpack_res = mod.graft_generate_compliance_pack(workspace_dir=str(ws), output_dir=str(cpack_out))
    csc = _sc(cpack_res)
    assert csc["ok"] is True
    assert csc["valid"] is True
    assert csc["private_keys_exposed"] is False
    zip_path = Path(csc["compliance_pack"]["zip_path"])
    assert zip_path.is_file()
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert not any(n.lower().endswith(".pem") for n in names)
        for n in names:
            assert b"BEGIN PRIVATE KEY" not in zf.read(n)


def test_server_cors_compliance_pack_and_vault_status_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_signed_workspace(tmp_path, preset="so-arm101")
    monkeypatch.setenv("BOB_CAMERA_DISABLED", "1")
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)

    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("GET /v1/vault/status must NOT make network calls when GRAFT_VAULT_API_KEY is unset")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    client = TestClient(create_app(tmp_path, cfg))

    # Strict localhost-only CORS check (explicit loopback :8785/:8788 allowed; "null" and external rejected)
    for allowed_origin in (
        "http://127.0.0.1:8785",
        "http://localhost:8785",
        "http://127.0.0.1:8788",
        "http://localhost:8788",
    ):
        r_ok = client.get("/v1/status", headers={"Origin": allowed_origin})
        assert r_ok.status_code == 200
        assert r_ok.headers.get("access-control-allow-origin") == allowed_origin

    for blocked_origin in ("null", "https://evil.example.com"):
        r_blocked = client.get("/v1/status", headers={"Origin": blocked_origin})
        assert r_blocked.status_code == 200
        assert "access-control-allow-origin" not in r_blocked.headers

    # GET /v1/compliance-pack streams verified ZIP with 0 private keys
    r_zip = client.get("/v1/compliance-pack")
    assert r_zip.status_code == 200
    assert r_zip.headers["content-type"] == "application/zip"
    assert r_zip.headers.get("x-graft-private-keys-exposed") == "0"
    assert "graft-compliance-pack.zip" in r_zip.headers.get("content-disposition", "")

    downloaded = tmp_path / "downloaded_compliance_pack.zip"
    downloaded.write_bytes(r_zip.content)
    ver = verify_compliance_pack(downloaded)
    assert ver.valid is True, ver.errors
    with zipfile.ZipFile(downloaded, "r") as zf:
        assert not any(n.lower().endswith(".pem") for n in zf.namelist())

    # GET /v1/vault/status is offline zero-network when GRAFT_VAULT_API_KEY is unset
    r_vault = client.get("/v1/vault/status?robot_id=so_arm101&limit=10")
    assert r_vault.status_code == 200
    vjson = r_vault.json()
    assert vjson["offline"] is True
    assert vjson["status"] == "offline"
    assert vjson["ok"] is False


def test_builtin_mcp_server_exposes_wedge_a_upmarket_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_signed_workspace(tmp_path, preset="fairino-fr5")
    monkeypatch.delenv("GRAFT_VAULT_API_KEY", raising=False)

    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("vault_status must NOT make network calls when GRAFT_VAULT_API_KEY is unset")

    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    srv = RobotGateMCPServer(tmp_path, cfg)
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "compliance_pack", "arguments": {"output_dir": "mcp_cpack"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ros2_generate_bundle",
                "arguments": {"output_dir": "mcp_ros2", "stack": "fairino_fr5", "frame_id": "base_link"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "vault_status", "arguments": {"robot_id": "fairino_fr5", "limit": 10}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "connect_agent",
                "arguments": {"client": "codex", "robot": "fr5", "environment": "industrial", "include_vault": False},
            },
        },
    ]

    inp = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    out = io.StringIO()
    srv.serve_stdio(inp=inp, out=out)

    by_id = {r["id"]: r for r in (json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip())}

    tool_names = [t["name"] for t in by_id[1]["result"]["tools"]]
    assert len(tool_names) == 29
    for expected in (
        "robot_scaffold_cell",
        "compliance_pack",
        "ros2_generate_bundle",
        "vault_status",
        "connect_agent",
        "graft_passport_verify",
        "graft_registry_check",
    ):
        assert expected in tool_names

    cpack_payload = json.loads(by_id[2]["result"]["content"][0]["text"])
    assert by_id[2]["result"]["isError"] is False
    assert cpack_payload["ok"] is True and cpack_payload["valid"] is True
    assert cpack_payload["private_keys_exposed"] is False
    with zipfile.ZipFile(cpack_payload["compliance_pack"]["zip_path"], "r") as zf:
        assert not any(n.lower().endswith(".pem") for n in zf.namelist())

    ros2_payload = json.loads(by_id[3]["result"]["content"][0]["text"])
    assert by_id[3]["result"]["isError"] is False
    assert ros2_payload["ok"] is True
    assert Path(ros2_payload["files"]["launch_file"]).is_file()

    vault_payload = json.loads(by_id[4]["result"]["content"][0]["text"])
    assert by_id[4]["result"]["isError"] is False
    assert vault_payload["offline"] is True and vault_payload["status"] == "offline"

    conn_payload = json.loads(by_id[5]["result"]["content"][0]["text"])
    assert by_id[5]["result"]["isError"] is False
    assert conn_payload["ok"] is True
    assert conn_payload["config_filename"] == "~/.codex/config.toml"
    assert "[mcp_servers.graft_robotics]" in conn_payload["config_text"]
    assert "ISO 13850" in conn_payload["iso_13850_boundary"]
    assert "ITAR" in conn_payload["itar_ear_boundary"]
