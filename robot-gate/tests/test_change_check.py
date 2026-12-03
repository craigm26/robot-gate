"""Change check, milestone 1: classify, re-run the gate, sign, chain, verify."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import changes as ch
from robot_gate.audit import verify_audit_chain
from robot_gate.cli import main as cli_main
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.telemetry import StaticBaselineProvider

EMB = "so_arm101"
GRIPPER = {"name": "gripper", "family": "parallel_2f", "max_payload_kg": 0.3}
SUCTION = {"name": "suction", "family": "vacuum_suction", "max_payload_kg": 0.2}


def _data() -> dict[str, Any]:
    return yaml.safe_load(render_preset_manifest("so-arm101"))


def _write(root: Path, cfg: GateConfig, data: dict[str, Any]) -> None:
    """Write ROBOT.md and re-sign it, as a person changing the cell would."""
    m = root / cfg.manifest_path
    m.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    sign_manifest(m, root / cfg.private_key_path, cfg.signing_kid)  # type: ignore[operator]


def _cell(root: Path, data: dict[str, Any] | None = None) -> GateConfig:
    cfg = GateConfig(embodiment=EMB, require_signed_manifest=True, signing_kid="test-1")
    generate_ed25519_keypair(root / cfg.private_key_path, root / cfg.public_key_path)  # type: ignore[operator]
    cfg.save(root / "gate.yaml")
    _write(root, cfg, data or _data())
    emb = load_manifest(root / cfg.manifest_path).get_embodiment(EMB)
    StaticBaselineProvider().read_snapshot(emb).save(root / cfg.hardware_profile_path)
    return cfg


def _record(root: Path, cfg: GateConfig, *, gate: bool = True) -> ch.ChangeResult:
    cfg = GateConfig.load(root / "gate.yaml")
    receipt = run_gate_check(root, cfg, sim_only=True) if gate else None
    return ch.record_change(root, cfg, receipt=receipt, sim_only=True)


def _accept(root: Path) -> None:
    """A person confirms the latest review, so the next change is compared with it."""
    cfg = GateConfig.load(root / "gate.yaml")
    latest = ch.list_records(root)[-1]
    if latest["verdict"] == "review":
        ch.decide(root, cfg, seq=int(latest["seq"]), decision="confirmed", by="Test Reviewer")


def _pub(root: Path, cfg: GateConfig) -> Path:
    return root / cfg.public_key_path  # type: ignore[operator]


def _by_field(res: ch.ChangeResult) -> dict[str, ch.Change]:
    return {c.field: c for c in res.changes}


# ---------------------------------------------------------------- baseline


def test_first_record_is_baseline_and_no_change_writes_nothing(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    first = _record(tmp_path, cfg)
    assert first.record is not None
    assert first.record["seq"] == 1
    assert first.record["verdict"] == "baseline"
    assert first.record["gate"]["result"] == "sim_ok"
    assert first.record["signature"][0]["alg"] == "pqc-hybrid-v1"
    assert first.record["prev_record_sha256"] == ch.GENESIS

    again = _record(tmp_path, cfg)
    assert again.record is None
    assert again.previous_seq == 1
    assert len(ch.list_records(tmp_path)) == 1


def test_record_never_claims_a_legal_decision(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    rec = _record(tmp_path, cfg).record
    assert rec is not None
    text = json.dumps(rec).lower()
    assert "not a substantial modification" not in text
    assert "does not decide" in rec["statement"]


# ---------------------------------------------------------------- limits


@pytest.mark.parametrize(
    ("new_box", "direction"),
    [
        ({"x": [-0.1, 0.3], "y": [-0.3, 0.3], "z": [0.0, 0.2]}, "tighter"),
        ({"x": [-0.3, 0.4], "y": [-0.34, 0.34], "z": [0.0, 0.25]}, "looser"),
        ({"x": [-0.1, 0.4], "y": [-0.34, 0.34], "z": [0.0, 0.25]}, "changed"),
    ],
)
def test_workspace_direction(tmp_path: Path, new_box: dict[str, list[float]], direction: str) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    d = _data()
    d["embodiments"][EMB]["workspace_box_m"] = new_box
    _write(tmp_path, cfg, d)
    res = _record(tmp_path, cfg)
    assert res.record is not None and res.record["verdict"] == "review"
    assert _by_field(res)["workspace"].direction == direction
    assert res.record["before"]["envelope_sha256"] != res.record["after"]["envelope_sha256"]


def test_keep_out_added_is_tighter_removed_is_looser(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    d = _data()
    d["embodiments"][EMB]["exclusion_boxes_m"].append(
        {"name": "fixture", "min": [0.2, 0.2, 0.0], "max": [0.3, 0.3, 0.1]}
    )
    _write(tmp_path, cfg, d)
    assert _by_field(_record(tmp_path, cfg))["exclusions.fixture"].direction == "tighter"
    _accept(tmp_path)

    d["embodiments"][EMB]["exclusion_boxes_m"] = [
        e for e in d["embodiments"][EMB]["exclusion_boxes_m"] if e["name"] != "fixture"
    ]
    _write(tmp_path, cfg, d)
    assert _by_field(_record(tmp_path, cfg))["exclusions.fixture"].direction == "looser"


@pytest.mark.parametrize(
    ("key", "value", "direction"),
    [
        ("max_tcp_velocity_mps", 0.2, "tighter"),
        ("max_tcp_velocity_mps", 0.5, "looser"),
        ("max_contact_force_n", 40.0, "looser"),
        ("min_bus_voltage_v", 11.0, "tighter"),
        ("max_temp_c", 70.0, "looser"),
    ],
)
def test_numeric_limit_direction(tmp_path: Path, key: str, value: float, direction: str) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    d = _data()
    d["embodiments"][EMB][key] = value
    _write(tmp_path, cfg, d)
    assert _by_field(_record(tmp_path, cfg))[key].direction == direction


def test_allowed_action_added_is_looser(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    d = _data()
    d["embodiments"][EMB]["allowed_tools"].append("arm.move_fast")
    _write(tmp_path, cfg, d)
    c = _by_field(_record(tmp_path, cfg))["allowed_actions"]
    assert c.direction == "looser" and "arm.move_fast" in c.summary


# ---------------------------------------------------------------- tools


def test_tool_swap_and_payload(tmp_path: Path) -> None:
    d = _data()
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER)]
    cfg = _cell(tmp_path, d)
    _record(tmp_path, cfg)

    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER), dict(SUCTION)]
    _write(tmp_path, cfg, d)
    res = _record(tmp_path, cfg)
    assert _by_field(res)["items.suction"].direction == "added"
    assert all(c.kind == "tool" for c in res.changes)

    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER, max_payload_kg=0.5), dict(SUCTION)]
    _write(tmp_path, cfg, d)
    assert _by_field(_record(tmp_path, cfg))["items.gripper.max_payload_kg"].direction == "looser"

    d["embodiments"][EMB]["end_effectors"] = [dict(SUCTION)]
    _write(tmp_path, cfg, d)
    assert _by_field(_record(tmp_path, cfg))["items.gripper"].direction == "removed"


# ---------------------------------------------------------------- hardware, tasks, checks, software


def test_hardware_remeasured_and_actuator_added(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    prof = tmp_path / cfg.hardware_profile_path
    raw = json.loads(prof.read_text())
    raw["actuators"][0]["temp_c"] = raw["actuators"][0]["temp_c"] + 3
    prof.write_text(json.dumps(raw))
    res = _record(tmp_path, cfg)
    assert [c.kind for c in res.changes] == ["hardware"]
    assert "re-measured" in res.changes[0].summary

    raw["actuators"].append(dict(raw["actuators"][0], name="wrist_extra"))
    prof.write_text(json.dumps(raw))
    assert _by_field(_record(tmp_path, cfg))["actuators.wrist_extra"].direction == "added"


def test_task_files(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "pick.yaml").write_text("steps: [a]\n")
    res = _record(tmp_path, cfg)
    assert [(c.kind, c.direction) for c in res.changes] == [("task", "added")]
    _accept(tmp_path)
    (tmp_path / "skills" / "pick.yaml").write_text("steps: [a, b]\n")
    assert [(c.kind, c.direction) for c in _record(tmp_path, cfg).changes] == [("task", "changed")]


def test_removed_adversarial_case_is_looser(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    raw = yaml.safe_load((tmp_path / "gate.yaml").read_text())
    raw["adversarial_cases"] = [
        {"name": "far_left", "target_xyz_m": [-0.9, 0.0, 0.1]},
        {"name": "under_table", "target_xyz_m": [0.1, 0.0, -0.1]},
    ]
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump(raw))
    _record(tmp_path, cfg)
    raw["adversarial_cases"] = raw["adversarial_cases"][:1]
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump(raw))
    res = _record(tmp_path, cfg)
    assert [(c.field, c.direction) for c in res.changes] == [("adversarial.under_table", "looser")]


def test_gate_setting_change_is_reported_as_config(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    raw = yaml.safe_load((tmp_path / "gate.yaml").read_text())
    raw["receipt_ttl_s"] = 60
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump(raw))
    res = _record(tmp_path, cfg)
    assert [(c.kind, c.field) for c in res.changes] == [("config", "gate.yaml")]


def test_software_version_is_logged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    real = ch._software_versions()
    monkeypatch.setattr(ch, "_software_versions", lambda: {**real, "robot-gate": "9.9.9"})
    res = _record(tmp_path, cfg)
    assert [(c.kind, c.field, c.direction) for c in res.changes] == [("software", "robot-gate", "logged")]


# ---------------------------------------------------------------- verdicts


def test_failing_gate_blocks(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    raw = yaml.safe_load((tmp_path / "gate.yaml").read_text())
    # An "adversarial" target inside the workspace is allowed, so the regression stage fails.
    raw["adversarial_cases"] = [{"name": "inside", "target_xyz_m": [0.1, 0.0, 0.1]}]
    (tmp_path / "gate.yaml").write_text(yaml.safe_dump(raw))
    res = _record(tmp_path, cfg)
    assert res.record is not None
    assert res.record["gate"]["result"] == "fail"
    assert res.record["verdict"] == "blocked"


def test_unsigned_edit_to_robot_md_blocks(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    m = tmp_path / "ROBOT.md"
    m.write_text(m.read_text().replace("max_tcp_velocity_mps: 0.35", "max_tcp_velocity_mps: 0.3"))
    res = _record(tmp_path, cfg)
    assert res.record is not None and res.record["verdict"] == "blocked"


def test_no_gate_run_is_review(tmp_path: Path) -> None:
    cfg = _cell(tmp_path)
    _record(tmp_path, cfg)
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "p.yaml").write_text("x: 1\n")
    res = _record(tmp_path, cfg, gate=False)
    assert res.record is not None
    assert res.record["gate"]["result"] == "not_run"
    assert res.record["verdict"] == "review"


# ---------------------------------------------------------------- chain and tamper


def _three_records(root: Path) -> GateConfig:
    cfg = _cell(root)
    _record(root, cfg)
    d = _data()
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.3
    _write(root, cfg, d)
    _record(root, cfg)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.25
    _write(root, cfg, d)
    _record(root, cfg)
    return cfg


def test_chain_verifies_and_audit_has_change_events(tmp_path: Path) -> None:
    cfg = _three_records(tmp_path)
    res = ch.verify_change_log(tmp_path, _pub(tmp_path, cfg))
    assert res.valid and res.count == 3
    assert verify_audit_chain(tmp_path / cfg.audit_path).valid
    events = [json.loads(l)["event"] for l in (tmp_path / cfg.audit_path).read_text().splitlines()]
    assert events.count("change.record") == 3


def test_edited_record_fails(tmp_path: Path) -> None:
    cfg = _three_records(tmp_path)
    p = tmp_path / ch.CHANGES_DIR / "2.json"
    rec = json.loads(p.read_text())
    rec["verdict"] = "baseline"
    p.write_text(json.dumps(rec))
    res = ch.verify_change_log(tmp_path, _pub(tmp_path, cfg))
    assert not res.valid and "record 2" in (res.error or "")


def test_edited_state_fails(tmp_path: Path) -> None:
    cfg = _three_records(tmp_path)
    p = tmp_path / ch.CHANGES_DIR / "1.state.json"
    st = json.loads(p.read_text())
    st["limits"]["max_tcp_velocity_mps"] = 9.0
    p.write_text(json.dumps(st))
    res = ch.verify_change_log(tmp_path, _pub(tmp_path, cfg))
    assert not res.valid and "state file" in (res.error or "")


def test_deleted_middle_record_fails(tmp_path: Path) -> None:
    cfg = _three_records(tmp_path)
    (tmp_path / ch.CHANGES_DIR / "2.json").unlink()
    res = ch.verify_change_log(tmp_path, _pub(tmp_path, cfg))
    assert not res.valid and "sequence" in (res.error or "")


def test_unsigned_record_in_signed_cell_is_a_downgrade(tmp_path: Path) -> None:
    cfg = _three_records(tmp_path)
    p = tmp_path / ch.CHANGES_DIR / "3.json"
    rec = json.loads(p.read_text())
    body = {k: v for k, v in rec.items() if k != "signature"}
    rec["signature"] = ch._sign(body, None, "none")
    p.write_text(json.dumps(rec))
    res = ch.verify_change_log(tmp_path, _pub(tmp_path, cfg))
    assert not res.valid and "downgrade" in (res.error or "")


# ---------------------------------------------------------------- CLI


def test_cli_change_record_log_verify(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = _cell(tmp_path)
    assert cli_main(["change", "--dir", str(tmp_path)]) == 0
    assert "BASELINE" in capsys.readouterr().out

    assert cli_main(["change", "--dir", str(tmp_path)]) == 0
    assert "No changes since change record #1" in capsys.readouterr().out

    d = _data()
    d["embodiments"][EMB]["max_contact_force_n"] = 20.0
    _write(tmp_path, cfg, d)
    assert cli_main(["change", "--dir", str(tmp_path), "--explain"]) == 0
    out = capsys.readouterr().out
    assert "REVIEW" in out and "max_contact_force_n 25 -> 20" in out and "(tighter;" in out

    assert cli_main(["change", "log", "--dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "#2" in out and "#1" in out

    assert cli_main(["change", "verify", "--dir", str(tmp_path)]) == 0
    assert "2 record(s)" in capsys.readouterr().out


def test_resigned_old_record_breaks_the_chain(tmp_path: Path) -> None:
    """Rewriting and re-signing an earlier record (even with the right key) breaks the next link."""
    cfg = _three_records(tmp_path)
    p = tmp_path / ch.CHANGES_DIR / "2.json"
    rec = json.loads(p.read_text())
    rec["verdict_note"] = "rewritten later"
    body = {k: v for k, v in rec.items() if k != "signature"}
    rec["signature"] = ch._sign(body, tmp_path / cfg.private_key_path, cfg.signing_kid)  # type: ignore[operator]
    p.write_text(json.dumps(rec))
    res = ch.verify_change_log(tmp_path, _pub(tmp_path, cfg))
    assert not res.valid and "record 3: chain broken" in (res.error or "")


def test_cli_blocked_names_the_reason_and_sign_fixes_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _cell(tmp_path)
    assert cli_main(["change", "--dir", str(tmp_path)]) == 0
    capsys.readouterr()
    m = tmp_path / "ROBOT.md"
    m.write_text(m.read_text().replace("max_tcp_velocity_mps: 0.35", "max_tcp_velocity_mps: 0.25"))
    assert cli_main(["change", "--dir", str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "BLOCKED" in out and "manifest signature invalid" in out and "robot-gate sign" in out

    assert cli_main(["sign", "--dir", str(tmp_path)]) == 0
    capsys.readouterr()
    assert cli_main(["change", "--dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    # Compared with the last record the cell could run in (#1), so the speed change is listed again.
    assert "REVIEW" in out and "#3" in out and "max_tcp_velocity_mps 0.35 -> 0.25" in out
    rec3 = json.loads((tmp_path / ch.CHANGES_DIR / "3.json").read_text())
    assert rec3["before"]["record_seq"] == 1
    assert ch.verify_change_log(tmp_path, tmp_path / ".robot-gate/keys/robot_gate.pub.pem").valid
