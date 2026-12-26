"""Change check, milestone 2: foreseen changes, inside/review verdicts, confirm/reject, status."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import changes as ch
from robot_gate import foreseen as fs
from robot_gate.cli import main as cli_main
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import generate_ed25519_keypair

from test_change_check import EMB, GRIPPER, SUCTION, _cell, _data, _write

FORESEEN: dict[str, Any] = {
    "version": "0.1-draft",
    "declared_by": "Example Integrator GmbH",
    "risk_assessment_ref": "RA-2027-014 rev B",
    "rules": [
        {"kind": "limits", "direction": "tighter_only"},
        {"kind": "tool", "allowed_tools": [dict(GRIPPER), dict(SUCTION)], "max_payload_kg": 0.5,
         "allow_remove": True},
        {"kind": "hardware", "remeasure": True},
        {"kind": "task", "paths": ["skills/*"]},
        {"kind": "checks", "allow_added": True},
        {"kind": "software", "log_only": True, "review_on": "major_version"},
    ],
}


def _cfg(root: Path) -> GateConfig:
    return GateConfig.load(root / "gate.yaml")


def _record(root: Path) -> dict[str, Any]:
    cfg = _cfg(root)
    res = ch.record_change(root, cfg, receipt=run_gate_check(root, cfg, sim_only=True), sim_only=True)
    assert res.record is not None
    return res.record


def _confirm(root: Path) -> None:
    latest = ch.list_records(root)[-1]
    ch.decide(root, _cfg(root), seq=int(latest["seq"]), decision="confirmed", by="A. Reviewer")


def _declare(root: Path, doc: dict[str, Any] | None = None, *, key: Path | None = None) -> None:
    cfg = _cfg(root)
    path = root / cfg.foreseen_path
    path.write_text(yaml.safe_dump(doc or FORESEEN, sort_keys=False), encoding="utf-8")
    fs.sign(path, key or (root / cfg.private_key_path), "test-1")  # type: ignore[operator]


def _ready(root: Path, tools: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """A cell with a baseline and a signed, confirmed foreseen-changes file."""
    d = _data()
    d["embodiments"][EMB]["end_effectors"] = tools if tools is not None else [dict(GRIPPER)]
    _cell(root, d)
    _record(root)
    _declare(root)
    rec = _record(root)
    assert rec["verdict"] == "review"
    assert [c["kind"] for c in rec["changes"]] == ["foreseen"]
    _confirm(root)
    return d


def _results(rec: dict[str, Any]) -> dict[str, str]:
    return {c["field"]: c["result"] for c in rec["changes"]}


# ---------------------------------------------------------------- inside vs review


def test_tighter_limit_is_inside(tmp_path: Path) -> None:
    d = _ready(tmp_path)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.1
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "inside"
    assert rec["changes"][0]["matched_rule"] == 0
    assert "Example Integrator GmbH" in rec["verdict_note"]
    assert rec["foreseen"]["status"] == "valid"


def test_looser_limit_is_review(tmp_path: Path) -> None:
    d = _ready(tmp_path)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.5
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "review"
    assert "only tighter" in rec["changes"][0]["reason"]


def test_declared_tool_added_is_inside(tmp_path: Path) -> None:
    d = _ready(tmp_path)
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER), dict(SUCTION)]
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "inside", rec["changes"]


@pytest.mark.parametrize(
    ("tool", "why"),
    [
        (dict(SUCTION, max_payload_kg=0.4), "above the declared 0.2"),
        (dict(SUCTION, family="magnetic_atc"), "family"),
        ({"name": "welder", "family": "parallel_2f", "max_payload_kg": 0.1}, "not in the declared tools"),
    ],
)
def test_tool_outside_declaration_is_review(tmp_path: Path, tool: dict[str, Any], why: str) -> None:
    d = _ready(tmp_path)
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER), tool]
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "review"
    assert any(why in c["reason"] for c in rec["changes"]), rec["changes"]


def test_tool_removal_inside_when_declared(tmp_path: Path) -> None:
    d = _ready(tmp_path, [dict(GRIPPER), dict(SUCTION)])
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER)]
    _write(tmp_path, _cfg(tmp_path), d)
    assert _record(tmp_path)["verdict"] == "inside"


def test_task_paths(tmp_path: Path) -> None:
    _ready(tmp_path)
    (tmp_path / "skills").mkdir()
    (tmp_path / "skills" / "pick.yaml").write_text("steps: [a]\n")
    assert _record(tmp_path)["verdict"] == "inside"
    (tmp_path / "policies").mkdir()
    (tmp_path / "policies" / "speed.yaml").write_text("x: 1\n")
    rec = _record(tmp_path)
    assert rec["verdict"] == "review"
    assert _results(rec) == {"policies/speed.yaml": "review"}


def test_hardware_remeasure_inside_actuator_added_review(tmp_path: Path) -> None:
    _ready(tmp_path)
    prof = tmp_path / "hardware_profile.json"
    raw = json.loads(prof.read_text())
    raw["actuators"][0]["temp_c"] += 2
    prof.write_text(json.dumps(raw))
    assert _record(tmp_path)["verdict"] == "inside"
    raw["actuators"].append(dict(raw["actuators"][0], name="extra"))
    prof.write_text(json.dumps(raw))
    assert _record(tmp_path)["verdict"] == "review"


def test_checks_added_inside_removed_review(tmp_path: Path) -> None:
    _ready(tmp_path)
    gy = tmp_path / "gate.yaml"
    raw = yaml.safe_load(gy.read_text())
    raw["adversarial_cases"] = [{"name": "far", "target_xyz_m": [-0.9, 0.0, 0.1]},
                                {"name": "low", "target_xyz_m": [0.1, 0.0, -0.1]}]
    gy.write_text(yaml.safe_dump(raw))
    assert _record(tmp_path)["verdict"] == "inside"
    raw["adversarial_cases"] = raw["adversarial_cases"][:1]
    gy.write_text(yaml.safe_dump(raw))
    assert _record(tmp_path)["verdict"] == "review"


@pytest.mark.parametrize(
    ("old", "new", "result"),
    [("0.2.12", "0.2.13", "inside"), ("0.2.12", "0.3.0", "review"), ("1.4.0", "1.9.2", "inside"),
     ("1.4.0", "2.0.0", "review"), ("0.2.12", None, "review")],
)
def test_software_versions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                           old: str, new: str | None, result: str) -> None:
    real = ch._software_versions()
    monkeypatch.setattr(ch, "_software_versions", lambda: {**real, "robot-gate": old})
    _ready(tmp_path)
    monkeypatch.setattr(ch, "_software_versions", lambda: {**real, "robot-gate": new})
    rec = _record(tmp_path)
    assert _results(rec) == {"robot-gate": result}


def test_mixed_changes_list_each_result(tmp_path: Path) -> None:
    d = _ready(tmp_path)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.1     # tighter: inside
    d["embodiments"][EMB]["max_contact_force_n"] = 40.0     # looser: review
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "review"
    assert _results(rec) == {"max_tcp_velocity_mps": "inside", "max_contact_force_n": "review"}
    assert "1 change(s)" in rec["verdict_note"]


def test_failing_checks_block_even_when_inside(tmp_path: Path) -> None:
    _ready(tmp_path)
    gy = tmp_path / "gate.yaml"
    raw = yaml.safe_load(gy.read_text())
    raw["adversarial_cases"] = [{"name": "inside_ws", "target_xyz_m": [0.1, 0.0, 0.1]}]
    gy.write_text(yaml.safe_dump(raw))
    rec = _record(tmp_path)
    assert _results(rec) == {"adversarial.inside_ws": "inside"}
    assert rec["verdict"] == "blocked"


# ---------------------------------------------------------------- the foreseen file itself


def test_no_file_unsigned_file_and_edited_file_all_review(tmp_path: Path) -> None:
    d = _data()
    _cell(tmp_path, d)
    _record(tmp_path)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.1
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "review" and rec["foreseen"]["status"] == "absent"
    _confirm(tmp_path)

    path = tmp_path / "foreseen_changes.yaml"
    path.write_text(yaml.safe_dump(FORESEEN))
    assert ch.load_foreseen(tmp_path, _cfg(tmp_path)).status == "unsigned"
    rec = _record(tmp_path)
    assert rec["verdict"] == "review" and rec["foreseen"]["status"] == "unsigned"
    _confirm(tmp_path)

    _declare(tmp_path)
    _record(tmp_path)
    _confirm(tmp_path)
    path.write_text(path.read_text().replace("tighter_only", "tighter_only\n  note: edited"))
    rec = _record(tmp_path)
    assert rec["foreseen"]["status"] == "invalid_signature"
    assert [c["kind"] for c in rec["changes"]] == ["foreseen"]
    assert rec["verdict"] == "review"


def test_changing_the_foreseen_file_always_needs_a_person(tmp_path: Path) -> None:
    _ready(tmp_path)
    doc = json.loads(json.dumps(FORESEEN))
    doc["rules"][0]["note"] = "widened later"
    _declare(tmp_path, doc)
    rec = _record(tmp_path)
    assert rec["verdict"] == "review"
    assert "always needs a person" in rec["changes"][0]["reason"]


def test_integrator_key(tmp_path: Path) -> None:
    d = _data()
    _cell(tmp_path, d)
    _record(tmp_path)
    ik, ip = tmp_path / "integrator.key.pem", tmp_path / "integrator.pub.pem"
    generate_ed25519_keypair(ik, ip)
    _declare(tmp_path, key=ik)
    assert ch.load_foreseen(tmp_path, _cfg(tmp_path)).status == "invalid_signature"
    gy = tmp_path / "gate.yaml"
    raw = yaml.safe_load(gy.read_text())
    raw["foreseen_public_key_path"] = "integrator.pub.pem"
    gy.write_text(yaml.safe_dump(raw))
    assert ch.load_foreseen(tmp_path, _cfg(tmp_path)).status == "valid"


@pytest.mark.parametrize(
    ("mutate", "msg"),
    [
        (lambda d: d.pop("declared_by"), "declared_by"),
        (lambda d: d["rules"][0].update(direction="any"), "tighter_only"),
        (lambda d: d["rules"][1].update(max_speed=1), "unknown key"),
        (lambda d: d["rules"].append({"kind": "teleport"}), "kind must be one of"),
        (lambda d: d.update(version="9"), "version"),
        (lambda d: d["rules"][3].update(paths=[]), "paths"),
    ],
)
def test_invalid_file_is_rejected_and_not_signed(tmp_path: Path, mutate: Any, msg: str) -> None:
    doc = json.loads(json.dumps(FORESEEN))
    mutate(doc)
    with pytest.raises(fs.ForeseenError, match=msg):
        fs.validate(doc)
    _cell(tmp_path)
    p = tmp_path / "foreseen_changes.yaml"
    p.write_text(yaml.safe_dump(doc))
    with pytest.raises(fs.ForeseenError):
        fs.sign(p, tmp_path / ".robot-gate/keys/robot_gate.key.pem", "k")
    assert ch.load_foreseen(tmp_path, _cfg(tmp_path)).status == "invalid"


def test_template_lists_current_tools_and_needs_names_filled_in(tmp_path: Path) -> None:
    d = _data()
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER)]
    _cell(tmp_path, d)
    text = fs.template(ch.capture_state(tmp_path, _cfg(tmp_path)))
    doc = yaml.safe_load(text)
    assert doc["rules"][1]["allowed_tools"][0]["name"] == "gripper"
    assert doc["declared_by"].startswith("REPLACE")
    fs.validate(doc)  # valid shape, but a person must replace the placeholders before signing
    p = tmp_path / "foreseen_changes.yaml"
    p.write_text(text)
    with pytest.raises(fs.ForeseenError, match="REPLACE"):
        fs.sign(p, tmp_path / ".robot-gate/keys/robot_gate.key.pem", "k")


# ---------------------------------------------------------------- decisions and status


def test_decide_rules(tmp_path: Path) -> None:
    d = _data()
    _cell(tmp_path, d)
    _record(tmp_path)
    cfg = _cfg(tmp_path)
    with pytest.raises(ch.DecisionError, match="not 'review'"):
        ch.decide(tmp_path, cfg, seq=1, decision="confirmed", by="X")
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.1
    _write(tmp_path, cfg, d)
    _record(tmp_path)
    with pytest.raises(ch.DecisionError, match="only the latest"):
        ch.decide(tmp_path, cfg, seq=1, decision="confirmed", by="X")
    with pytest.raises(ch.DecisionError, match="name"):
        ch.decide(tmp_path, cfg, seq=2, decision="confirmed", by="  ")
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.05
    _write(tmp_path, cfg, d)
    with pytest.raises(ch.DecisionError, match="changed since record #2"):
        ch.decide(tmp_path, cfg, seq=2, decision="confirmed", by="X")


def test_status_and_reject(tmp_path: Path) -> None:
    d = _data()
    _cell(tmp_path, d)
    cfg = _cfg(tmp_path)
    assert ch.status(tmp_path, cfg)["ok_to_run"] is False
    _record(tmp_path)
    assert ch.status(tmp_path, cfg)["ok_to_run"] is True

    d["embodiments"][EMB]["max_contact_force_n"] = 40.0
    _write(tmp_path, cfg, d)
    st = ch.status(tmp_path, cfg)
    assert st["ok_to_run"] is False and st["unrecorded_changes"]
    _record(tmp_path)
    assert "waiting for a person" in ch.status(tmp_path, cfg)["reason"]

    rec, _ = ch.decide(tmp_path, cfg, seq=2, decision="rejected", by="A. Reviewer", note="too much force")
    assert rec["verdict"] == "rejected" and rec["decision"]["decides_seq"] == 2
    assert ch.status(tmp_path, cfg)["ok_to_run"] is False

    # Undo the change: compared with the last accepted record (#1), nothing differs.
    d["embodiments"][EMB]["max_contact_force_n"] = 15.0
    _write(tmp_path, cfg, d)
    rec = _record(tmp_path)
    assert rec["verdict"] == "inside" and rec["changes"] == [], rec["changes"]
    assert "back to the state of accepted record #1" in rec["verdict_note"]
    assert ch.status(tmp_path, cfg)["ok_to_run"] is True
    assert ch.verify_change_log(tmp_path, tmp_path / ".robot-gate/keys/robot_gate.pub.pem").valid


def test_unconfirmed_review_is_carried_into_next_record(tmp_path: Path) -> None:
    d = _data()
    _cell(tmp_path, d)
    _record(tmp_path)
    d["embodiments"][EMB]["max_contact_force_n"] = 40.0
    _write(tmp_path, _cfg(tmp_path), d)
    _record(tmp_path)
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.1
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert rec["before"]["record_seq"] == 1
    assert set(_results(rec)) == {"max_contact_force_n", "max_tcp_velocity_mps"}


# ---------------------------------------------------------------- CLI end to end


def test_cli_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    d = _data()
    d["embodiments"][EMB]["end_effectors"] = [dict(GRIPPER)]
    _cell(tmp_path, d)
    run = lambda *a: cli_main([*a, "--dir", str(tmp_path)])  # noqa: E731

    assert run("change") == 0
    assert run("foreseen", "init") == 0
    p = tmp_path / "foreseen_changes.yaml"
    p.write_text(p.read_text().replace("REPLACE: the person or company that wrote the risk assessment", "Example GmbH")
                 .replace("REPLACE: document id and revision, e.g. RA-2027-014 rev B", "RA-1 rev A"))
    assert run("foreseen", "sign") == 0
    assert run("foreseen", "show") == 0
    capsys.readouterr()

    assert run("change") == 0
    out = capsys.readouterr().out
    assert "REVIEW" in out and "change confirm 2" in out
    assert run("change", "status") == 1
    assert run("change", "confirm", "2", "--by", "A. Reviewer", "--note", "new declaration") == 0
    assert run("change", "status") == 0
    capsys.readouterr()

    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.1
    _write(tmp_path, _cfg(tmp_path), d)
    assert run("change") == 0
    out = capsys.readouterr().out
    assert "INSIDE" in out and "Example GmbH" in out
    assert run("change", "status") == 0
    assert run("change", "verify") == 0
