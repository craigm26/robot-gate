"""robot-gate 0.10.0 stage 1: the read-only servo survey (console route).

A fake bus answers like STS3215 servos and records every packet; the tests prove only PING and
READ packets leave. No serial device is opened; the gate is in-process (TestClient).
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from hold_support import build_cell

from robot_gate import servo_survey as SS
from robot_gate.server import FeetechSTS3215Bus
from robot_gate.sts3215 import BOB_STS3215_JOINTS

ROUTE = "/v1/console/servo-survey"


def _status(sid: int, params: bytes = b"", err: int = 0) -> bytes:
    body = [sid, len(params) + 2, err, *params]
    return bytes([0xFF, 0xFF, *body, (~sum(body)) & 0xFF])


class FakeSurveyBus(FeetechSTS3215Bus):
    """Answers like six STS3215 servos and records every packet. Never opens a device."""

    def __init__(self) -> None:
        super().__init__(default_port="/nonexistent/fake-survey-port")
        self.packets: list[bytes] = []
        self.opens = 0

    def _survey_port_present(self, port: str) -> bool:
        return True

    def _survey_open(self, port: str) -> Any:
        self.opens += 1
        return "fake-handle"

    def _survey_close(self, handle: Any) -> None:
        return None

    def _survey_exchange(self, handle: Any, tx: bytes, rx_len: int) -> bytes:
        self.packets.append(tx)
        sid, inst, params = tx[2], tx[4], tx[5:-1]
        if inst == SS.INST_PING:
            return _status(sid)
        addr, n = params[0], params[1]
        if addr == SS.REG_PRESENT_POSITION:
            load = 120 | (1 << 10)  # 12.0 %, the "other direction" bit set
            return _status(sid, bytes([0x00, 0x08, 0, 0, load & 0xFF, load >> 8, 121, 33]))
        if addr == SS.REG_PRESENT_CURRENT:
            return _status(sid, bytes([20, 0]))  # 20 counts = 130 mA
        if addr == SS.REG_MIN_ANGLE_LIMIT:
            return _status(sid, bytes([0xA3, 0x02, 0x88, 0x0C]))  # 675, 3208
        if addr == SS.REG_OFFSET:
            off = 30 | (1 << 11)  # -30 steps
            return _status(sid, bytes([off & 0xFF, off >> 8]))
        return _status(sid, bytes(n))


@pytest.fixture()
def cell(tmp_path, monkeypatch) -> SimpleNamespace:
    return build_cell(tmp_path, monkeypatch)


def test_read_packet_refuses_every_write_instruction() -> None:
    for inst in (0x03, 0x04, 0x05, 0x83, 0x06):
        with pytest.raises(SS.SurveyWriteRefused):
            SS.read_packet(1, inst, [0x2A, 0, 0])
    assert SS.read_packet(1, SS.INST_READ, [0x45, 2])[4] == 0x02


def test_survey_without_a_servo_port_answers_plain_sim_values(cell) -> None:
    r = cell.console.get(ROUTE, headers=cell.clear_headers)
    assert r.status_code == 200, r.json()
    body = r.json()
    assert body["sim"] is True and body["read_only"] is True and body["instructions_sent"] == []
    assert [s["name"] for s in body["servos"]] == [n for _, n, _ in BOB_STS3215_JOINTS]
    assert all(s["sim"] is True for s in body["servos"])
    for key in ("position_steps", "load_pct", "current_ma", "voltage_v", "temp_c",
                "eeprom_min_angle_steps", "eeprom_max_angle_steps", "eeprom_offset_steps"):
        assert all(key in s for s in body["servos"]), key


def test_survey_reads_every_register_and_sends_no_write(cell) -> None:
    bus = FakeSurveyBus()
    cell.runtime.servo_bus = bus
    r = cell.console.get(ROUTE, headers=cell.clear_headers)
    assert r.status_code == 200, r.json()
    body = r.json()
    assert body["sim"] is False and body["online_servos"] == 6
    row = body["servos"][1]
    assert row["name"] == "shoulder_lift" and row["online"] is True and row["problems"] == []
    assert row["position_steps"] == 2048
    assert row["load_pct"] == -12.0
    assert row["current_ma"] == 130.0
    assert row["voltage_v"] == 12.1 and row["temp_c"] == 33.0
    assert (row["eeprom_min_angle_steps"], row["eeprom_max_angle_steps"]) == (675, 3208)
    assert row["eeprom_offset_steps"] == -30
    # Five packets per servo (PING, READ 0x38, READ 0x45, READ 0x09, READ 0x1F), all read-only.
    assert len(bus.packets) == 6 * 5 and bus.opens == 1
    assert {p[4] for p in bus.packets} <= SS.READ_ONLY_INSTRUCTIONS
    assert all(p[4] not in (0x03, 0x04, 0x05, 0x83) for p in bus.packets)
    read_addrs = {p[5] for p in bus.packets if p[4] == SS.INST_READ}
    assert read_addrs == {0x38, 0x45, 0x09, 0x1F}
    events = [ln for ln in (cell.root / cell.cfg.audit_path).read_text().splitlines() if "servo.survey" in ln]
    assert events, "the survey is recorded in the audit log"


def test_survey_is_refused_while_a_sequence_runs_or_a_move_is_in_flight(cell, monkeypatch) -> None:
    bus = FakeSurveyBus()
    cell.runtime.servo_bus = bus
    cell.runtime._sequence_run = SimpleNamespace(running=True)
    r = cell.console.get(ROUTE, headers=cell.clear_headers)
    assert r.status_code == 409 and r.json()["code"] == "SERVO_SURVEY_BUSY"
    assert "bob.sequence" in r.json()["reason"]
    cell.runtime._sequence_run = None
    monkeypatch.setattr(cell.runtime.hitl, "moves_in_flight", lambda: 1)
    r = cell.console.get(ROUTE, headers=cell.clear_headers)
    assert r.status_code == 409 and "in flight" in r.json()["reason"]
    assert bus.packets == [] and bus.opens == 0


def test_survey_is_console_only(cell) -> None:
    assert cell.console.get(ROUTE).status_code == 401  # no clear token
    assert cell.client.get(ROUTE, headers=cell.clear_headers).status_code == 403  # not loopback
