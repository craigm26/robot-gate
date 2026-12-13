"""F4: go-live reads /v1/ready again after it turns the phone link on.

0.10.0's ``phone on`` may write ``phone_link: {camera: true}`` to gate.yaml, and gate.yaml is part
of the live check, so the link step can void a live check that was good a moment earlier. go-live
used to decide the live-check step from the reading taken before the link step: it skipped the
check and told the person the steps were done. Now it reads the checklist again, says the live
check no longer counts, and runs it again.
"""

from __future__ import annotations

import io as _io
from typing import Any

import pytest

pytest.importorskip("rcan.hitl")

from test_golive import (  # noqa: F401
    _safe_process,
    baseline_recorded,
    go,
    live_check_valid,
    paired,
    posts,
    ready,
    rig,
    sent,
)

from robot_gate import golive
from robot_gate import phone_cli as pc
from robot_gate import phone_link as pl
from robot_gate.gate_yaml_edit import write_camera


def _link_on_that_writes_camera(the_rig: Any, calls: list[Any]):
    def fake_on(a: Any, out: Any, **_kw: Any) -> int:
        calls.append(a)
        # What 0.10.0's auto camera does inside `phone on`: one line in gate.yaml.
        assert write_camera(the_rig.root / "gate.yaml", True) is True
        the_rig.link = pl.PhoneLink(pl.Config(cell_dir=the_rig.root, bind="127.0.0.1", port=0, upstream_port=the_rig.gate_port,
                                          detect_lan=False, detect_mdns=False, advertise="robot.local",
                                          log_stream=_io.StringIO()))
        the_rig.link_port = the_rig.link.start()
        out.write("Phone link on. Camera on.\n")
        return 0

    return fake_on


def test_a_live_check_voided_by_the_link_step_is_said_and_run_again(rig, sent, monkeypatch) -> None:  # noqa: F811
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    assert ready(rig)["live_check"]["valid"] is True
    rig.link.stop()
    calls: list[Any] = []
    monkeypatch.setattr(pc, "cmd_on", _link_on_that_writes_camera(rig, calls))
    rc, term = go(rig, ["", ""])
    out = term.text()
    assert len(calls) == 1
    after = ready(rig)
    assert "/v1/check" in [p for p, _b in posts(sent)], (posts(sent), out)
    assert after["live_check"]["valid"] is True, after["live_check"]
    assert getattr(golive, "LIVE_CHECK_VOIDED_BY_LINK", "<no sentence>") in out, out
    assert rc == 0, out
    # /v1/ready was read again after the link came on and before the live check was sent.
    paths = [p for _m, p, _b in sent]
    assert "/v1/ready" in paths[1:paths.index("/v1/check")]


def test_a_link_step_that_writes_nothing_keeps_the_live_check(rig, sent, monkeypatch) -> None:  # noqa: F811
    paired(rig)
    baseline_recorded(rig)
    live_check_valid(rig)
    rig.link.stop()

    def fake_on(a: Any, out: Any, **_kw: Any) -> int:
        rig.link = pl.PhoneLink(pl.Config(cell_dir=rig.root, bind="127.0.0.1", port=0, upstream_port=rig.gate_port,
                                          detect_lan=False, detect_mdns=False, advertise="robot.local",
                                          log_stream=_io.StringIO()))
        rig.link_port = rig.link.start()
        return 0

    monkeypatch.setattr(pc, "cmd_on", fake_on)
    _rc, term = go(rig, [""])
    out = term.text()
    assert getattr(golive, "LIVE_CHECK_VOIDED_BY_LINK", "<no sentence>") not in out
    assert "/v1/check" not in [p for p, _b in posts(sent)]
