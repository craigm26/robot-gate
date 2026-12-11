"""RG-3 / RG-6: Bounded Embodiment gate-decision rows, gate-internal clean runs, the signed
E-stop attestation in place of the old booleans, and one authoritative Trust Ladder.

In process only: a TestClient gate with a mock servo writer, throwaway keys, and (for the
Workbench reader) the plugin's own Node modules run in a subprocess against a temp directory.
Nothing opens a serial port or talks to a running gate.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from bounded_embodiment.schema import validate as be_validate  # noqa: E402

from hitl_support import gate_clean_dry_run  # noqa: E402
from robot_gate.gate_decisions import (  # noqa: E402
    GENESIS,
    GateDecisionError,
    GateDecisionLog,
    record_hash,
    verify_gate_decisions,
)
from robot_gate.hitl import CODE_REQUIRED  # noqa: E402
from robot_gate.trust import TrustLevel  # noqa: E402
from test_hitl_authorize import _go_live, make_cell  # noqa: E402

SCRIPTS_DIR = Path(__file__).resolve().parents[2] / "scripts"


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)

def _rows(cell: SimpleNamespace) -> list[dict[str, Any]]:
    return cell.runtime.hitl.decisions.read()


def _level(cell: SimpleNamespace) -> TrustLevel:
    return cell.runtime.trust_ladder.get(cell.runtime._active_robot_id()).level


# ---------------------------------------------------------------------------
# gate-decision-0.1 log: unit checks
# ---------------------------------------------------------------------------


def _append(log: GateDecisionLog, **kw: Any) -> dict[str, Any]:
    base = dict(
        principal="approver-phone-1",
        authority="msg-1",
        cmd={"tool_name": "plan.execute"},
        decision="allow",
        applied={"tool_name": "plan.execute"},
        envelope="sha256:" + "1" * 64,
        state_digest="sha256:" + "2" * 64,
    )
    base.update(kw)
    return log.append(**base)


def test_log_chains_and_validates_against_the_be_schema(tmp_path: Path) -> None:
    log = GateDecisionLog(tmp_path / "gd.jsonl")
    r0 = _append(log)
    r1 = _append(log, authority=None, decision="reject", applied=None, reason="HITL_AUTHORIZATION_REQUIRED: none")
    r2 = _append(log, principal="gate:hold", authority=None, cmd=None, decision="stop",
                 applied={"action": "software_hold"}, reason="operator hold")
    assert (r0["seq"], r1["seq"], r2["seq"]) == (0, 1, 2)
    assert r0["prev"] == GENESIS and r1["prev"] == r0["hash"] and r2["prev"] == r1["hash"]
    for r in (r0, r1, r2):
        assert be_validate(r, "gate-decision-0.1") == []
        assert r["hash"] == record_hash(r)
    res = verify_gate_decisions(tmp_path / "gd.jsonl")
    assert res.valid, res.errors
    assert res.record_count == 3 and res.head_hash == r2["hash"]


def test_null_authority_can_never_be_written_as_allow_or_clamp(tmp_path: Path) -> None:
    log = GateDecisionLog(tmp_path / "gd.jsonl")
    for decision in ("allow", "clamp"):
        with pytest.raises(GateDecisionError):
            _append(log, authority=None, decision=decision, reason="x")
    assert not (tmp_path / "gd.jsonl").exists() or log.read() == []


def test_verifier_catches_a_forged_null_authority_allow_and_tampering(tmp_path: Path) -> None:
    log = GateDecisionLog(tmp_path / "gd.jsonl")
    _append(log)
    rows = log.read()
    # A forged row: allow with null authority, re-hashed so only the rule can catch it.
    forged = dict(rows[0], authority=None)
    forged["hash"] = record_hash(forged)
    bad = verify_gate_decisions([forged])
    assert not bad.valid
    assert any("null authority" in e for e in bad.errors)
    # Tampering with any member breaks the hash.
    tampered = dict(rows[0], principal="someone-else")
    assert not verify_gate_decisions([tampered]).valid


# ---------------------------------------------------------------------------
# RG-3 in the gate
# ---------------------------------------------------------------------------


def test_external_record_run_post_is_refused(cell: SimpleNamespace) -> None:
    before = cell.runtime.trust_ladder.get(cell.runtime._active_robot_id()).clean_runs_at_level
    r = cell.client.post("/v1/trust/record-run", json={"skill_name": "forged"})
    assert r.status_code == 403
    assert r.json()["decision"] == "DENY" and r.json()["code"] == "TRUST_RECORD_RUN_GATE_INTERNAL"
    assert cell.runtime.trust_ladder.get(cell.runtime._active_robot_id()).clean_runs_at_level == before


def test_gate_records_runs_from_its_own_receipts(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    rid = rt._active_robot_id()
    # L0: one allowed dry run is the evidence for L1; more dry runs do not pile up.
    gate_clean_dry_run(cell.client)
    gate_clean_dry_run(cell.client)
    assert rt.trust_ladder.get(rid).clean_runs_at_level == 1
    _go_live(cell)
    assert _level(cell) == TrustLevel.L1_ATOMIC_ASSIST
    # L1: dry runs no longer count; a live move the gate dispatched under approval does.
    gate_clean_dry_run(cell.client)
    assert rt.trust_ladder.get(rid).clean_runs_at_level == 0
    moved = cell.cockpit.live_move({"pose": "ready"})
    assert moved.json()["decision"] == "ALLOW", moved.json()
    assert rt.trust_ladder.get(rid).clean_runs_at_level == 1
    audit = [json.loads(ln) for ln in (cell.root / cell.cfg.audit_path).read_text().splitlines() if ln.strip()]
    runs = [a for a in audit if a["event"] == "trust.verified_run"]
    assert [a["details"]["source"] for a in runs] == ["gate:dry_run", "gate:execute_receipt"]
    assert runs[-1]["details"]["evidence"]["audit_hash"] == moved.json()["audit_hash"]


def test_live_promotion_and_arm_use_the_attestation_not_the_booleans(cell: SimpleNamespace) -> None:
    c = cell.client
    gate_clean_dry_run(c)
    # Booleans alone never promote live, and never arm.
    legacy = c.post(
        "/v1/trust/promote",
        json={"hardware_estop_verified": True, "confirm_hardware_estop": True, "physical_estop_verified": True},
    )
    assert legacy.status_code == 403 and legacy.json()["code"] == CODE_REQUIRED
    arm = c.post("/v1/arm", json={"confirm_hardware_estop": True, "physical_estop_verified": True})
    assert arm.status_code in (403, 412) and arm.json()["decision"] == "DENY" and cell.runtime.mode == "sim"
    prom = cell.cockpit.promote()
    assert prom.status_code == 200, prom.json()
    body = prom.json()
    att_id = c.get("/v1/pending").json()["estop_attestation"]["estop_attest_id"]
    assert body["estop_basis"] == "signed_estop_attestation"
    assert body["estop_attest_id"] == att_id
    assert "hardware_estop_verified" not in body and "confirm_hardware_estop" not in body
    audit = [json.loads(ln) for ln in (cell.root / cell.cfg.audit_path).read_text().splitlines() if ln.strip()]
    allow = [a for a in audit if a["event"] == "trust.promote" and a["decision"] == "ALLOW"][-1]["details"]
    assert allow["estop_basis"] == "signed_estop_attestation" and allow["estop_attest_id"] == att_id
    assert "hardware_estop_verified" not in allow


def test_decision_rows_carry_principal_and_authority_and_export_in_ev03(cell: SimpleNamespace) -> None:
    c = cell.client
    _go_live(cell)
    # A live move without an AUTHORIZE, a forged one, then an approved one, then a hold.
    assert c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True}).json()["decision"] == "DENY"
    view = cell.cockpit.dry_run("bob.move", {"pose": "ready"})
    forged = dict(cell.phone.sign(view), principal_id="intruder")
    assert c.post("/v1/bob/move", json={"pose": "ready", "live_hardware": True, "authorization": forged}).json()["decision"] == "DENY"
    ok = cell.cockpit.live_move({"pose": "ready"})
    assert ok.json()["decision"] == "ALLOW"
    assert c.post("/v1/hold", json={"reason": "test hold"}).status_code == 200

    rows = _rows(cell)
    res = verify_gate_decisions(rows)
    assert res.valid, res.errors
    for r in rows:
        assert be_validate(r, "gate-decision-0.1") == []
        if r["authority"] is None:
            assert r["decision"] in ("reject", "stop")
    allows = [r for r in rows if r["decision"] == "allow"]
    # attestation + promotion + arm + the one approved move
    tools = [r["cmd"]["tool_name"] for r in allows]
    assert tools.count("plan.execute") == 1 and "safety.estop_attest" in tools and tools.count("trust.promote") == 2
    move_allow = [r for r in allows if r["cmd"]["tool_name"] == "plan.execute"][0]
    assert move_allow["principal"] == cell.phone.principal_id
    assert move_allow["applied"] == move_allow["cmd"]
    assert move_allow["cmd"]["model_id"] == "test/model" and move_allow["cmd"]["plan_hash"]
    audit = [json.loads(ln) for ln in (cell.root / cell.cfg.audit_path).read_text().splitlines() if ln.strip()]
    live = [a for a in audit if a["event"] == "bob.move" and a["decision"] == "ALLOW"][-1]["details"]
    assert move_allow["authority"] == live["authority"]
    assert rows[-1]["decision"] == "stop" and rows[-1]["principal"] == "gate:hold"
    no_auth = [r for r in rows if r["decision"] == "reject" and r["cmd"].get("code") == CODE_REQUIRED]
    assert no_auth and all(r["authority"] is None for r in no_auth)

    bundle = c.get("/v1/audit/export-ev03").json()
    gd = bundle["gate_decisions"]
    assert gd["schema"] == "gate-decision-0.1"
    assert gd["chain"]["valid"] is True and gd["chain"]["record_count"] == len(rows)
    assert gd["records"] == rows
    assert all(be_validate(r, "gate-decision-0.1") == [] for r in gd["records"])
    assert verify_gate_decisions(gd["records"]).valid
    assert bundle["bounded_embodiment_version"].startswith("0.2")


def test_refused_live_paths_never_write_an_allow(cell: SimpleNamespace) -> None:
    c = cell.client
    _go_live(cell)
    n_allow = sum(1 for r in _rows(cell) if r["decision"] == "allow")
    n_writes = len(cell.writes)
    for path, body in [
        ("/v1/bob/move", {"pose": "ready", "live_hardware": True, "confirm_hardware_estop": True}),
        ("/v1/gripper/command", {"action": "open", "live_hardware": True, "confirm_hardware_estop": True}),
        ("/v1/plan/execute", {"plan_hash": "0" * 64}),
        ("/v1/arm", {"confirm_hardware_estop": True}),
        ("/v1/trust/promote", {"hardware_estop_verified": True, "confirm_hardware_estop": True}),
    ]:
        r = c.post(path, json=body)
        assert r.json().get("decision") == "DENY", (path, r.json())
    rows = _rows(cell)
    assert sum(1 for r in rows if r["decision"] == "allow") == n_allow
    assert len(cell.writes) == n_writes  # no refused path reached the mock servo writer
    assert verify_gate_decisions(rows).valid


# ---------------------------------------------------------------------------
# RG-6: one authoritative Trust Ladder that the Workbench reads
# ---------------------------------------------------------------------------


def _node_trust(root: Path) -> dict[str, Any]:
    js = (
        f"import {{ loadCellState }} from {json.dumps(str(SCRIPTS_DIR / 'cell-scaffolder.mjs'))};"
        f"const s = loadCellState({json.dumps(str(root))}, {json.dumps(str(root / '.wb-state'))});"
        "console.log(JSON.stringify(s.trust));"
    )
    res = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


def _node_set_tier(root: Path, level: str) -> dict[str, Any]:
    js = (
        f"import {{ setTrustTierOnDisk }} from {json.dumps(str(SCRIPTS_DIR / 'cell-scaffolder.mjs'))};"
        f"const r = setTrustTierOnDisk({{ workspaceDir: {json.dumps(str(root))}, level: {json.dumps(level)}, reason: 'test' }});"
        "console.log(JSON.stringify({ level: r.level, refused: Boolean(r.refused), code: r.code || null }));"
    )
    res = subprocess.run(["node", "--input-type=module", "-e", js], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr
    return json.loads(res.stdout.strip().splitlines()[-1])


_WB_NAMES = {0: "L0_OBSERVE", 1: "L1_ATOMIC", 2: "L2_SUPERVISED", 3: "L3_FROZEN"}

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def _assert_same(cell: SimpleNamespace) -> None:
    server = int(_level(cell))
    disk = json.loads((cell.root / ".robot-gate" / "trust_ladder.json").read_text())
    assert disk["authority"] == "robot-gate"
    assert disk["levelNumber"] == server and disk["level"] == _WB_NAMES[server]
    assert disk["robots"][cell.runtime._active_robot_id()]["level"] == server
    wb = _node_trust(cell.root)
    assert wb["levelNumber"] == server and wb["level"] == _WB_NAMES[server]
    assert wb["authority"] == "robot-gate"


@needs_node
def test_workbench_reads_the_server_ladder_after_promote_demote_and_fault(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    rid = rt._active_robot_id()
    _assert_same(cell)
    gate_clean_dry_run(cell.client)
    assert cell.cockpit.promote().status_code == 200
    assert _level(cell) == TrustLevel.L1_ATOMIC_ASSIST
    _assert_same(cell)
    # Demote through the gate.
    assert cell.client.post("/v1/trust/demote", json={"target_level": 0, "reason": "test"}).status_code == 200
    assert _level(cell) == TrustLevel.L0_OBSERVE
    _assert_same(cell)
    # A fault demotion (the path every fault handler uses).
    gate_clean_dry_run(cell.client)
    assert cell.cockpit.promote().status_code == 200
    rt.trust_ladder.demote_on_fault(rid, reason="servo_fault", target_level=TrustLevel.L0_OBSERVE)
    _assert_same(cell)


@needs_node
def test_workbench_demotion_on_disk_reaches_the_gate_and_promotion_is_refused(cell: SimpleNamespace) -> None:
    gate_clean_dry_run(cell.client)
    assert cell.cockpit.promote().status_code == 200
    assert _level(cell) == TrustLevel.L1_ATOMIC_ASSIST
    # The Workbench cannot raise the tier in the gate's file.
    up = _node_set_tier(cell.root, "L2_SUPERVISED")
    assert up["refused"] is True and up["code"] == "TRUST_GATE_AUTHORITATIVE"
    assert _level(cell) == TrustLevel.L1_ATOMIC_ASSIST
    _assert_same(cell)
    # A Workbench demotion written while the gate runs is adopted by the gate.
    down = _node_set_tier(cell.root, "L0_OBSERVE")
    assert down["refused"] is False and down["level"] == "L0_OBSERVE"
    assert _level(cell) == TrustLevel.L0_OBSERVE
    _assert_same(cell)


def test_a_raised_tier_written_to_disk_is_ignored_and_overwritten(cell: SimpleNamespace) -> None:
    rt = cell.runtime
    rid = rt._active_robot_id()
    assert _level(cell) == TrustLevel.L0_OBSERVE
    path = cell.root / ".robot-gate" / "trust_ladder.json"
    raw = json.loads(path.read_text())
    raw["robots"][rid]["level"] = 3
    raw["level"], raw["levelNumber"] = "L3_FROZEN", 3
    path.write_text(json.dumps(raw, indent=2) + "\n")
    assert _level(cell) == TrustLevel.L0_OBSERVE
    after = json.loads(path.read_text())
    assert after["robots"][rid]["level"] == 0 and after["levelNumber"] == 0


def test_standalone_runner_demotion_reaches_the_running_gate(cell: SimpleNamespace) -> None:
    """The autonomy runner's standalone fail-closed demotion (no runtime) writes the file; the
    running gate adopts the lower tier."""
    from robot_gate.autonomy_runner import LocalAutonomyRunner as AutonomyRunner

    gate_clean_dry_run(cell.client)
    assert cell.cockpit.promote().status_code == 200
    runner = AutonomyRunner(workspace_root=cell.root, config=cell.cfg, robot_id=cell.runtime._active_robot_id())
    runner._demote_trust_to_l0("lease_expired", now_s=0.0)
    assert _level(cell) == TrustLevel.L0_OBSERVE
