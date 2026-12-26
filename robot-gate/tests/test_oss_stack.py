from __future__ import annotations

import io
import json
import shutil
import socket
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml
from packaging.requirements import Requirement
from packaging.version import Version

from robot_gate import cli
from robot_gate.gate import GateConfig, run_gate_check, verify_cell_workspace
from robot_gate.manifest import PRESET_EMBODIMENTS, load_manifest
from robot_gate.mcp_server import RobotGateMCPServer
from robot_gate.oss_stack import inspect_oss_stack

PKG_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PKG_ROOT.parent
OPT_IN_KEYS = ("robot_md_gateway", "robot_md", "rcan", "rrf", "castor_hal")
FORBIDDEN_WORDS = ("safety-rated", "certified", "not a substantial modification", "civqo")


def _run_cli(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    monkeypatch.setattr(cli.sys, "stdout", out)
    monkeypatch.setattr(cli.sys, "stderr", err)
    rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def test_pyproject_core_deps_and_opt_in_extras() -> None:
    pyproject = tomllib.loads((PKG_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = pyproject["project"]["dependencies"]
    dep_names = [d.split(";")[0].split(">")[0].split("=")[0].split("<")[0].strip().lower() for d in deps]

    for core_dep in ("bounded-embodiment", "cryptography", "pyyaml", "segno", "graft-core"):
        assert core_dep in dep_names, f"Missing lean core dependency: {core_dep}"

    for opt_dep in ("robot-md-gateway", "robot-md", "rcan", "castor-hal"):
        assert opt_dep not in dep_names, f"Opt-in package must not be in core dependencies: {opt_dep}"

    extras = pyproject["project"]["optional-dependencies"]
    for extra_name in ("server", "gateway", "robot-md", "rcan", "hal", "so-arm101", "sim", "stack"):
        assert extra_name in extras, f"Missing optional extra: {extra_name}"

    # Floors are read from pyproject.toml itself, so raising a floor there never breaks this test.
    # The test only checks that each extra names its package with a floor at or above the oldest
    # release robot-gate supports, and that both extras agree on the gateway floor.
    def floor(extra: str, name: str) -> Version:
        for spec in extras[extra]:
            req = Requirement(spec)
            if req.name.lower() == name:
                lows = [Version(s.version) for s in req.specifier if s.operator == ">="]
                assert lows, f"{name} in [{extra}] has no >= floor: {spec}"
                return max(lows)
        raise AssertionError(f"{name} missing from [{extra}]")

    assert floor("gateway", "robot-md-gateway") >= Version("0.5.0a11")
    assert floor("robot-md", "robot-md-gateway") == floor("gateway", "robot-md-gateway")
    assert floor("robot-md", "robot-md") >= Version("2.2.0")
    assert floor("rcan", "rcan") >= Version("3.11.0")
    assert any(Requirement(x).name == "rcan" and "pq" in Requirement(x).extras for x in extras["rcan"])
    assert floor("hal", "castor-hal") >= Version("0.1.0")
    assert "robot-gate[server,robot-md,rcan]" in extras["stack"]


def test_default_opt_in_off_without_gate_yaml_and_with_default_init(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Empty directory: every opt-in integration defaults to enabled=False
    empty_stack = inspect_oss_stack(tmp_path, env={})
    assert empty_stack["offline_core_only_by_default"] is True
    assert empty_stack["network_calls_made"] == 0
    assert empty_stack["core"]["bounded_embodiment"]["active"] is True
    assert empty_stack["core"]["robot_md_spec"] == "1.1"
    assert isinstance(empty_stack["core"]["graft_core"]["rust_kernel_active"], bool)
    for key in OPT_IN_KEYS:
        entry = empty_stack["opt_in"][key]
        assert entry["enabled"] is False, f"{key} must default to enabled=False"
        assert isinstance(entry["installed"], bool)
        assert entry["opt_in_install"]
        assert entry["purpose"]

    # 2. Default `robot-gate init` writes explicit `integrations:` block with all OFF
    rc, _, err = _run_cli(monkeypatch, ["init", "--dir", str(tmp_path), "--preset", "so-arm101", "--sign"])
    assert rc == 0, err

    raw_gate = yaml.safe_load((tmp_path / "gate.yaml").read_text(encoding="utf-8"))
    assert "integrations" in raw_gate
    for key in OPT_IN_KEYS:
        assert raw_gate["integrations"][key]["enabled"] is False
    assert raw_gate["integrations"]["rrf"]["url"] is None

    rc_s, out_s, err_s = _run_cli(monkeypatch, ["stack", "--dir", str(tmp_path), "--json"])
    assert rc_s == 0, err_s
    stack_json = json.loads(out_s)
    assert stack_json["gate_yaml_present"] is True
    assert stack_json["core"]["bounded_embodiment"]["active"] is True
    for key in OPT_IN_KEYS:
        assert stack_json["opt_in"][key]["enabled"] is False


def test_explicit_opt_in_flags_and_env_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rc, _, err = _run_cli(
        monkeypatch,
        [
            "init",
            "--dir",
            str(tmp_path),
            "--preset",
            "so-arm101",
            "--sign",
            "--with-gateway",
            "--with-rcan",
            "--rrf-url",
            "http://127.0.0.1:8090",
            "--with-hal",
        ],
    )
    assert rc == 0, err

    rc_s, out_s, err_s = _run_cli(monkeypatch, ["stack", "--dir", str(tmp_path), "--json"])
    assert rc_s == 0, err_s
    stack = json.loads(out_s)

    assert stack["opt_in"]["robot_md_gateway"]["enabled"] is True
    assert stack["opt_in"]["robot_md"]["enabled"] is False
    assert stack["opt_in"]["rcan"]["enabled"] is True
    assert stack["opt_in"]["rrf"]["enabled"] is True
    assert stack["opt_in"]["rrf"]["url"] == "http://127.0.0.1:8090"
    assert stack["opt_in"]["castor_hal"]["enabled"] is True

    # Env override enables robot_md without mutating gate.yaml
    env_stack = inspect_oss_stack(tmp_path, env={"ROBOT_GATE_ENABLE_ROBOT_MD": "1"})
    assert env_stack["opt_in"]["robot_md"]["enabled"] is True


def test_stack_cli_text_hygiene_and_offline_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _forbid_network(*args: object, **kwargs: object) -> None:
        raise AssertionError("Outbound network call is forbidden during offline stack inspection")

    monkeypatch.setattr(socket, "socket", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    rc_init, _, err_init = _run_cli(monkeypatch, ["init", "--dir", str(tmp_path), "--preset", "so-arm101", "--sign"])
    assert rc_init == 0, err_init

    rc_txt, out_txt, err_txt = _run_cli(monkeypatch, ["stack", "--dir", str(tmp_path)])
    assert rc_txt == 0, err_txt
    assert "bounded-embodiment" in out_txt
    assert "ROBOT.md" in out_txt
    assert "0 PL/SIL" in out_txt
    assert "ISO 13850" in out_txt
    assert "\u2014" not in out_txt
    low = out_txt.lower()
    for word in FORBIDDEN_WORDS:
        assert word not in low, f"Forbidden word found in stack output: {word}"

    rc_json, out_json, err_json = _run_cli(monkeypatch, ["stack", "--dir", str(tmp_path), "--json"])
    assert rc_json == 0, err_json
    parsed = json.loads(out_json)
    assert parsed["network_calls_made"] == 0
    assert "\u2014" not in out_json

    rc_ver, out_ver, err_ver = _run_cli(monkeypatch, ["verify", "--dir", str(tmp_path), "--json"])
    assert rc_ver == 0, err_ver
    ver_data = json.loads(out_ver)
    assert ver_data["ok"] is True


def test_mcp_robot_get_status_surfaces_oss_stack(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The status names the command that starts this cell's gate; these tests run no systemctl.
    monkeypatch.setattr("robot_gate.phone_cli.user_manager_running", lambda: True)
    srv = RobotGateMCPServer(tmp_path, GateConfig())

    def _call(req: dict) -> dict:
        inp = io.StringIO(json.dumps(req) + "\n")
        out = io.StringIO()
        srv.serve_stdio(inp=inp, out=out)
        return json.loads(out.getvalue().strip())

    # Uninitialized workspace still returns oss_stack with all opt-in layers OFF
    resp_uninit = _call(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "robot_get_status", "arguments": {}}}
    )
    payload_uninit = json.loads(resp_uninit["result"]["content"][0]["text"])
    assert payload_uninit["initialized"] is False
    assert "oss_stack" in payload_uninit
    assert payload_uninit["oss_stack"]["core"]["bounded_embodiment"]["active"] is True
    for key in OPT_IN_KEYS:
        assert payload_uninit["oss_stack"]["opt_in"][key]["enabled"] is False

    # Scaffold cell and verify initialized status also carries oss_stack
    resp_scaf = _call(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "robot_scaffold_cell",
                "arguments": {"robot_name": "oss_test_arm", "robot_type": "so-arm101"},
            },
        }
    )
    assert resp_scaf["result"]["isError"] is False

    resp_init = _call(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "robot_get_status", "arguments": {}}}
    )
    payload_init = json.loads(resp_init["result"]["content"][0]["text"])
    assert payload_init["initialized"] is True
    assert payload_init["oss_stack"]["core"]["robot_md_spec"] == "1.1"
    assert payload_init["oss_stack"]["gate_yaml_present"] is True


def test_verify_python_cell_and_detects_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rc, _, err = _run_cli(monkeypatch, ["init", "--dir", str(tmp_path), "--preset", "so-arm101", "--sign"])
    assert rc == 0, err
    cfg = GateConfig.load(tmp_path / "gate.yaml")
    run_gate_check(tmp_path, cfg, sim_only=True)

    res = verify_cell_workspace(tmp_path)
    assert res["ok"] is True, res["errors"]
    assert res["checks"]["manifest"]["valid"] is True
    assert res["checks"]["envelope"]["valid"] is True
    assert res["checks"]["audit"]["valid"] is True

    # Tamper ROBOT.md and verify fail-closed
    robot_md = tmp_path / "ROBOT.md"
    robot_md.write_text(
        robot_md.read_text(encoding="utf-8").replace("max_tcp_velocity_mps: 0.15", "max_tcp_velocity_mps: 9.99", 1),
        encoding="utf-8",
    )
    rc_bad, _, _ = _run_cli(monkeypatch, ["verify", "--dir", str(tmp_path), "--json"])
    assert rc_bad == 1


def test_cross_engine_verify_js_scaffolded_cell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scaffolder = REPO_ROOT / "scripts" / "cell-scaffolder.mjs"
    if not scaffolder.is_file() or shutil.which("node") is None:
        pytest.skip("Node.js or scripts/cell-scaffolder.mjs not available in this environment")

    js_script = (
        f"import * as mod from {json.dumps(scaffolder.as_uri())};"
        "const fn = mod.scaffoldRobotCell || mod.scaffoldCell;"
        f"const res = fn({{ workspaceDir: {json.dumps(str(tmp_path))}, preset: 'so-arm101', cellName: 'cross-engine-01' }});"
        "if (!res.ok) process.exit(1);"
    )
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js_script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"JS scaffold failed: {proc.stderr}"

    rc, out, err = _run_cli(monkeypatch, ["verify", "--dir", str(tmp_path), "--json"])
    assert rc == 0, f"Cross-engine Python verify failed: {out}\n{err}"
    data = json.loads(out)
    assert data["ok"] is True, data["errors"]
    assert data["checks"]["manifest"]["valid"] is True
    assert data["checks"]["manifest"]["signature_valid"] is True
    assert data["checks"]["envelope"]["valid"] is True
    assert data["checks"]["envelope"]["schema_ok"] is True
    assert data["checks"]["envelope"]["signature_ok"] is True
    assert data["checks"]["envelope"]["copies_checked"] == 2
    assert data["checks"]["audit"]["valid"] is True
    for key in OPT_IN_KEYS:
        assert data["oss_stack"]["opt_in"][key]["enabled"] is False

    # Set-up and `robot-gate init` sign the same limits for a new cell.
    limits = json.loads((tmp_path / "envelope.json").read_text(encoding="utf-8"))["limits"]
    preset = PRESET_EMBODIMENTS["so-arm101"]
    assert (limits["max_velocity_mps"], limits["max_force_n"]) == (
        preset["max_tcp_velocity_mps"], preset["max_contact_force_n"])

    # Tamper ONLY root envelope.json while leaving .robot-gate/envelope.json intact -> must fail closed!
    root_env = tmp_path / "envelope.json"
    env_obj = json.loads(root_env.read_text(encoding="utf-8"))
    env_obj["workspace"]["max_m"][0] = round(float(env_obj["workspace"]["max_m"][0]) + 0.5, 4)
    root_env.write_text(json.dumps(env_obj, indent=2) + "\n", encoding="utf-8")

    rc_tamper, out_tamper, _ = _run_cli(monkeypatch, ["verify", "--dir", str(tmp_path), "--json"])
    assert rc_tamper == 1
    tamper_data = json.loads(out_tamper)
    assert tamper_data["ok"] is False
    assert tamper_data["checks"]["envelope"]["valid"] is False
    assert any("split-brain" in e or "signature" in e or "SHA-256" in e for e in tamper_data["errors"])


def test_init_signs_the_lower_limits_and_never_rewrites_a_signed_cell(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    argv = ["init", "--dir", str(tmp_path), "--preset", "so-arm101", "--sign"]
    assert _run_cli(monkeypatch, argv)[0] == 0
    robot_md = tmp_path / "ROBOT.md"
    emb = next(iter(load_manifest(robot_md).embodiments.values()))
    assert (emb.max_tcp_velocity_mps, emb.max_contact_force_n) == (0.15, 15.0)

    # A signed cell keeps its own limits when the preset changes.
    monkeypatch.setitem(PRESET_EMBODIMENTS["so-arm101"], "max_tcp_velocity_mps", 0.1)
    before = robot_md.read_bytes()
    _run_cli(monkeypatch, ["init", "--dir", str(tmp_path), "--preset", "so-arm101"])
    assert robot_md.read_bytes() == before


def test_init_on_existing_cell_enables_requested_opt_ins_preserving_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rc1, _, err1 = _run_cli(
        monkeypatch,
        ["init", "--dir", str(tmp_path), "--preset", "ur5e", "--kid", "cell-kid-9", "--sign"],
    )
    assert rc1 == 0, err1
    robot_md_before = (tmp_path / "ROBOT.md").read_text(encoding="utf-8")

    # Follow-up init with opt-in flags updates existing gate.yaml without overwriting ROBOT.md or keys
    rc2, out2, err2 = _run_cli(
        monkeypatch,
        [
            "init",
            "--dir",
            str(tmp_path),
            "--with-gateway",
            "--with-robot-md",
            "--with-rcan",
            "--rrf-url",
            "https://robotregistryfoundation.org",
        ],
    )
    assert rc2 == 0, err2
    assert "Updated opt-in integrations" in out2
    assert (tmp_path / "ROBOT.md").read_text(encoding="utf-8") == robot_md_before

    cfg = GateConfig.load(tmp_path / "gate.yaml")
    assert cfg.embodiment == "ur5e"
    assert cfg.signing_kid == "cell-kid-9"
    assert cfg.require_signed_manifest is True
    assert cfg.integrations["robot_md_gateway"]["enabled"] is True
    assert cfg.integrations["robot_md"]["enabled"] is True
    assert cfg.integrations["rcan"]["enabled"] is True
    assert cfg.integrations["rrf"]["enabled"] is True
    assert cfg.integrations["rrf"]["url"] == "https://robotregistryfoundation.org"
    assert cfg.integrations["castor_hal"]["enabled"] is False

    # Additive second opt-in enables castor_hal while preserving earlier opt-ins
    rc3, _, err3 = _run_cli(monkeypatch, ["init", "--dir", str(tmp_path), "--with-hal"])
    assert rc3 == 0, err3
    stack = inspect_oss_stack(tmp_path, env={})
    for key in OPT_IN_KEYS:
        assert stack["opt_in"][key]["enabled"] is True
    assert stack["opt_in"]["rrf"]["url"] == "https://robotregistryfoundation.org"


def test_oss_stack_canonical_install_commands_and_rrf_url(tmp_path: Path) -> None:
    stack = inspect_oss_stack(tmp_path, env={})
    opt_in = stack["opt_in"]
    assert opt_in["robot_md_gateway"]["opt_in_install"] == 'uv tool install "robot-gate[gateway]"'
    assert opt_in["robot_md"]["opt_in_install"] == 'uv tool install "robot-gate[robot-md]"'
    assert opt_in["rcan"]["opt_in_install"] == 'uv tool install "robot-gate[rcan]"'
    assert opt_in["castor_hal"]["opt_in_install"] == 'uv tool install "robot-gate[hal]"'
    assert opt_in["rrf"]["opt_in_install"] == "robot-gate init --rrf-url https://robotregistryfoundation.org"

