"""Change check, milestone 3: behaviour sources (prompts, models, policies)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from robot_gate import changes as ch
from robot_gate import foreseen as fs

from test_change_check import EMB, _cell, _data, _write
from test_foreseen_changes import FORESEEN, _cfg, _confirm, _declare, _record, _results

BEHAVIOUR = {
    "sources": [
        {"name": "system prompt", "kind": "prompt", "path": "prompts/system.md"},
        {"name": "planner", "kind": "model", "id": "claude-opus-5-5"},
        {"name": "grasp", "kind": "policy", "path": "models/grasp.onnx"},
    ]
}
WITH_BEHAVIOUR: dict[str, Any] = {
    **FORESEEN,
    "rules": FORESEEN["rules"] + [{"kind": "behaviour", "sources": ["prompt", "model"],
                                   "requires": ["envelope_unchanged"]}],
}


def _behaviour(root: Path, doc: dict[str, Any] | None = None) -> None:
    (root / "prompts").mkdir(exist_ok=True)
    (root / "models").mkdir(exist_ok=True)
    if not (root / "prompts/system.md").exists():
        (root / "prompts/system.md").write_text("Pick up the red block.\n")
        (root / "models/grasp.onnx").write_bytes(b"\x00weights-v1")
    (root / "behaviour.yaml").write_text(yaml.safe_dump(doc or BEHAVIOUR, sort_keys=False))


def _ready(root: Path, foreseen: dict[str, Any] | None = WITH_BEHAVIOUR) -> dict[str, Any]:
    d = _data()
    _cell(root, d)
    _behaviour(root)
    _record(root)
    if foreseen is not None:
        _declare(root, foreseen)
        _record(root)
        _confirm(root)
    return d


def test_no_behaviour_file_records_nothing(tmp_path: Path) -> None:
    _cell(tmp_path)
    assert ch.capture_state(tmp_path, _cfg(tmp_path))["behaviour"] is None


def test_adding_the_file_lists_each_source(tmp_path: Path) -> None:
    _cell(tmp_path)
    _record(tmp_path)
    _behaviour(tmp_path)
    rec = _record(tmp_path)
    assert {c["field"]: c["direction"] for c in rec["changes"]} == {
        "prompt.system prompt": "added", "model.planner": "added", "policy.grasp": "added"}
    assert rec["verdict"] == "review"


def test_prompt_edit_is_inside_when_declared(tmp_path: Path) -> None:
    _ready(tmp_path)
    (tmp_path / "prompts/system.md").write_text("Pick up the blue block.\n")
    rec = _record(tmp_path)
    assert _results(rec) == {"prompt.system prompt": "inside"}
    assert rec["verdict"] == "inside"


def test_model_swap_is_inside_and_names_both_ids(tmp_path: Path) -> None:
    _ready(tmp_path)
    doc = json.loads(json.dumps(BEHAVIOUR))
    doc["sources"][1]["id"] = "claude-sonnet-5-5"
    _behaviour(tmp_path, doc)
    rec = _record(tmp_path)
    assert rec["verdict"] == "inside"
    assert "claude-opus-5-5 -> claude-sonnet-5-5" in rec["changes"][0]["summary"]


def test_undeclared_source_kind_is_review(tmp_path: Path) -> None:
    _ready(tmp_path)
    (tmp_path / "models/grasp.onnx").write_bytes(b"\x00weights-v2")
    rec = _record(tmp_path)
    assert _results(rec) == {"policy.grasp": "review"}
    assert "not declared" in rec["changes"][0]["reason"]


def test_prompt_change_together_with_a_limit_change_is_review(tmp_path: Path) -> None:
    d = _ready(tmp_path)
    (tmp_path / "prompts/system.md").write_text("Go faster.\n")
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.2   # tighter: inside on its own
    _write(tmp_path, _cfg(tmp_path), d)
    rec = _record(tmp_path)
    assert _results(rec) == {"max_tcp_velocity_mps": "inside", "prompt.system prompt": "review"}
    assert rec["verdict"] == "review"


def test_requires_can_be_dropped_explicitly(tmp_path: Path) -> None:
    doc = json.loads(json.dumps(WITH_BEHAVIOUR))
    doc["rules"][-1]["requires"] = []
    d = _ready(tmp_path, doc)
    (tmp_path / "prompts/system.md").write_text("Go faster.\n")
    d["embodiments"][EMB]["max_tcp_velocity_mps"] = 0.2
    _write(tmp_path, _cfg(tmp_path), d)
    assert _record(tmp_path)["verdict"] == "inside"


def test_unreadable_or_incomplete_file_is_review(tmp_path: Path) -> None:
    _ready(tmp_path)
    (tmp_path / "behaviour.yaml").write_text("sources: [ {name: x, kind: wizard} ]\n")
    rec = _record(tmp_path)
    assert rec["verdict"] == "review"
    assert any("needs a name and a kind" in c["summary"] for c in rec["changes"])


def test_missing_prompt_file_shows_up(tmp_path: Path) -> None:
    _ready(tmp_path)
    (tmp_path / "prompts/system.md").unlink()
    st = ch.capture_state(tmp_path, _cfg(tmp_path))
    assert st["behaviour"]["sources"]["system prompt"]["value"] == "missing file"
    assert _results(_record(tmp_path)) == {"prompt.system prompt": "inside"}


@pytest.mark.parametrize(
    ("rule", "msg"),
    [
        ({"kind": "behaviour", "sources": []}, "sources"),
        ({"kind": "behaviour", "sources": ["vibes"]}, "sources"),
        ({"kind": "behaviour", "sources": ["prompt"], "requires": ["runtime_gate_on"]}, "requires"),
    ],
)
def test_behaviour_rule_validation(rule: dict[str, Any], msg: str) -> None:
    doc = {**FORESEEN, "rules": [rule]}
    with pytest.raises(fs.ForeseenError, match=msg):
        fs.validate(doc)


def test_template_adds_a_behaviour_rule_for_declared_kinds(tmp_path: Path) -> None:
    _cell(tmp_path)
    _behaviour(tmp_path)
    doc = yaml.safe_load(fs.template(ch.capture_state(tmp_path, _cfg(tmp_path))))
    rule = [r for r in doc["rules"] if r["kind"] == "behaviour"][0]
    assert rule == {"kind": "behaviour", "sources": ["model", "policy", "prompt"],
                    "requires": ["envelope_unchanged"]}
