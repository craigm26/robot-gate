"""G3: a chat ``move_xyz`` with no usable target falls back to the FK point of the current
``home`` pose, not 0.9.1's typed home point (0.08, 0.0, 0.16), which the URDF arm cannot reach.

In process, simulation only (no live flag, nothing moves); the LLM parser is replaced.
"""

from __future__ import annotations

import math

from hold_support import build_cell

from robot_gate.server import bob_named_pose_xyz_m


def test_move_xyz_without_a_target_uses_the_fk_home_point(tmp_path, monkeypatch) -> None:
    c = build_cell(tmp_path, monkeypatch)
    monkeypatch.setattr(
        c.runtime,
        "_parse_chat_intent_ollama",
        lambda msg, emb: ({"intent": "move_xyz", "arguments": {"force_n": 5.0}, "reply": "ok"}, "ollama:test"),
    )
    r = c.client.post("/v1/chat/command", json={"message": "go back", "provider": "auto"})
    assert r.status_code == 200, r.text
    got = r.json()["proposed_tool_call"]["arguments"]["target_xyz_m"]
    home = bob_named_pose_xyz_m("home")
    assert math.dist(got, home) < 1e-3, (got, home)
    assert math.dist(got, (0.08, 0.0, 0.16)) > 0.05
