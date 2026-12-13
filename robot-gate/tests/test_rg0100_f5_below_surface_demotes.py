"""F5: a BELOW_SURFACE refusal lowers an L3 robot's trust exactly as an envelope refusal does
(L3 -> L1, a trust.auto_demote audit row, ``auto_demoted`` in the reply)."""

from __future__ import annotations

import pytest
from test_rg0100_base_height import GRASP, _cell, _manifest

from robot_gate.trust import TrustLevel

#: Joints whose tool point is past the deep keep-in's x max (an envelope refusal).
FAR = {"shoulder_pan": 0.0, "shoulder_lift": 10.0, "elbow_flex": -10.0, "wrist_flex": 0.0, "wrist_roll": 0.0}


def _l3(c) -> str:
    rid = c.runtime._active_robot_id()
    c.runtime.trust_ladder.get(rid).level = TrustLevel.L3_AUTONOMOUS_FROZEN
    return rid


def _demote_rows(c) -> list[dict]:
    import json

    path = c.root / c.runtime.config.audit_path
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [r for r in rows if r.get("event") == "trust.auto_demote"]


@pytest.mark.parametrize("which", ["envelope", "below_surface"])
def test_l3_drops_to_l1_on_the_refusal(tmp_path, monkeypatch, which: str) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest(0.10, deep=True))
    rid = _l3(c)
    joints = FAR if which == "envelope" else GRASP
    _code, v = c.runtime.move_bob(joints_deg=joints, preview_only=True)
    assert v["decision"] == "DENY", v
    if which == "envelope":
        assert "ENVELOPE_0_2_DENY" in v["reason"], v
    else:
        assert v["code"] == "BELOW_SURFACE", v
    assert v["auto_demoted"] is True and v["auto_demote"]["to"] in ("L1_ATOMIC_ASSIST", 1), v["auto_demote"]
    assert c.runtime.trust_ladder.get(rid).level == TrustLevel.L1_ATOMIC_ASSIST
    assert v["trust_level"] == int(TrustLevel.L1_ATOMIC_ASSIST)
    assert len(_demote_rows(c)) == 1


def test_below_surface_below_l3_changes_no_trust(tmp_path, monkeypatch) -> None:
    c = _cell(tmp_path, monkeypatch, _manifest(0.10, deep=True))
    rid = c.runtime._active_robot_id()
    before = c.runtime.trust_ladder.get(rid).level
    _code, v = c.runtime.move_bob(joints_deg=GRASP, preview_only=True)
    assert v["code"] == "BELOW_SURFACE" and v["auto_demoted"] is False
    assert c.runtime.trust_ladder.get(rid).level == before and _demote_rows(c) == []
