"""A baseline needs every servo (RS2-04).

The snapshot answers 409 ``SNAPSHOT_INCOMPLETE`` unless every expected servo answered and none
reports a fault, and writes nothing then. A baseline file with an offline actuator reads as not
recorded, so ``/v1/ready`` sends the person back to the snapshot.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from robot_gate.server import FeetechSTS3215Bus, baseline_state  # noqa: E402
from test_hitl_authorize import _healthy_servos, make_cell  # noqa: E402
from test_ready import console, ready, steps_done  # noqa: E402


@pytest.fixture()
def cell(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    return make_cell(tmp_path, monkeypatch)


def _reading(*, online: int = 6, fault: str | None = None, hw_error: int = 0) -> Any:
    """A bus read where only the first ``online`` servos answer (the reviewer's loose cable),
    optionally with one servo reporting ``fault`` status or a hardware error byte."""

    def read(self: Any, **_kw: Any) -> dict[str, Any]:
        res = _healthy_servos()
        servos = []
        for i, s in enumerate(res["servos"]):
            s = dict(s)
            if i >= online:
                s.update(online=False, status="OFFLINE", voltage_v=0.0, temp_c=0.0, load_ratio=0.0)
            else:
                s.update(position_rad=0.7)
            servos.append(s)
        if fault is not None:
            servos[1].update(status=fault)
        if hw_error:
            servos[2].update(hardware_error=hw_error, hardware_error_flags=["overload"])
        res.update(servos=servos, online_servos=online, all_healthy=online == 6 and not fault and not hw_error)
        return res

    return read


def _profile(cell: SimpleNamespace) -> Path:
    return cell.root / cell.cfg.hardware_profile_path


@pytest.mark.parametrize(
    "kw,word",
    [
        ({"online": 1}, "answered"),
        ({"online": 5}, "answered"),
        ({"fault": "FAULT"}, "fault"),
        ({"fault": "CHECKSUM_FAULT"}, "fault"),
        ({"hw_error": 0x20}, "fault"),
    ],
)
def test_a_snapshot_with_a_missing_or_faulted_servo_is_refused(
    cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch, kw: dict[str, Any], word: str
) -> None:
    before = _profile(cell).read_bytes()
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _reading(**kw))
    r = console(cell).post("/v1/snapshot", json={"live": True})
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "SNAPSHOT_INCOMPLETE"
    assert word in r.json()["reason"] and str(cell.root) not in r.text
    assert _profile(cell).read_bytes() == before
    doc = ready(cell)
    assert doc["baseline"]["recorded"] is False and steps_done(doc)["baseline"] is False


def test_a_full_healthy_snapshot_records_the_baseline(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _reading(online=6))
    r = console(cell).post("/v1/snapshot", json={"live": True})
    assert r.status_code == 200, r.text
    assert r.json()["baseline"] == {"recorded": True, "source": "live"}
    assert ready(cell)["baseline"]["recorded"] is True


def test_a_baseline_file_with_an_offline_actuator_reads_as_not_recorded(cell: SimpleNamespace, monkeypatch: pytest.MonkeyPatch) -> None:
    """A file written by 0.8.0 from a partial read: not recorded, so the person redoes it."""
    monkeypatch.setattr(FeetechSTS3215Bus, "read_all_servos", _reading(online=6))
    assert console(cell).post("/v1/snapshot", json={"live": True}).status_code == 200
    doc = json.loads(_profile(cell).read_text(encoding="utf-8"))
    doc["actuators"][3]["online"] = False
    _profile(cell).write_text(json.dumps(doc), encoding="utf-8")
    assert baseline_state(_profile(cell))["recorded"] is False
    assert ready(cell)["baseline"]["recorded"] is False
    assert steps_done(ready(cell))["baseline"] is False
