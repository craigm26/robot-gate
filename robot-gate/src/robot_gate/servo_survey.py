"""Read-only STS3215 servo survey (robot-gate 0.10.0, calibration stage 1).

For every servo on Bob's bus the survey READS: present position, present load, present current
(register 0x45), voltage, temperature, and the EEPROM minimum and maximum angle limits and the
position offset. It sends only PING (0x01) and READ (0x02) packets. :func:`read_packet` refuses to
build any other instruction, so a write can never leave through this module.

The packet exchange is a callable passed in by the bus owner (the gate's
``FeetechSTS3215Bus.survey_servos``), which holds the bus lock and the configured port. A test passes
a fake exchange that records every packet.

0 PL/SIL: reading servo registers is a software diagnostic. It never replaces a hardwired
ISO 13850 E-stop.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from typing import Any

INST_PING = 0x01
INST_READ = 0x02
#: The only instructions the survey may send.
READ_ONLY_INSTRUCTIONS = frozenset({INST_PING, INST_READ})

# STS3215 memory table (Feetech SMS/STS series).
REG_MIN_ANGLE_LIMIT = 0x09  # EEPROM, 2 bytes, steps
REG_MAX_ANGLE_LIMIT = 0x0B  # EEPROM, 2 bytes, steps
REG_OFFSET = 0x1F  # EEPROM, 2 bytes, sign-magnitude (bit 11 = sign), steps
REG_PRESENT_POSITION = 0x38  # 0x38..0x3F: position(2) speed(2) load(2) voltage(1) temperature(1)
REG_PRESENT_CURRENT = 0x45  # 2 bytes, bit 15 = sign, 6.5 mA per count

CURRENT_MA_PER_COUNT = 6.5
STEPS_PER_TURN = 4096

SURVEY_SCHEMA = "robot_gate.servo_survey/0.1"

Exchange = Callable[[bytes, int], bytes]


class SurveyWriteRefused(PermissionError):
    """Something asked the survey to build a packet that is not PING or READ."""


def _checksum(body: Iterable[int]) -> int:
    return (~sum(body)) & 0xFF


def read_packet(servo_id: int, instruction: int, params: Iterable[int] = ()) -> bytes:
    """One instruction packet; only PING and READ are allowed."""
    if instruction not in READ_ONLY_INSTRUCTIONS:
        raise SurveyWriteRefused(f"the servo survey sends only PING and READ, not instruction 0x{instruction:02X}")
    p = [int(v) & 0xFF for v in params]
    body = [int(servo_id) & 0xFF, len(p) + 2, instruction, *p]
    return bytes([0xFF, 0xFF, *body, _checksum(body)])


def _parse_status(rx: bytes, servo_id: int, n_params: int) -> tuple[int, bytes] | str:
    """(error byte, params) or a problem string."""
    if len(rx) < 6 + n_params:
        return "no answer" if not rx else f"short answer ({len(rx)} bytes)"
    if rx[0] != 0xFF or rx[1] != 0xFF:
        return "bad header"
    if rx[2] != (servo_id & 0xFF):
        return f"answer from id {rx[2]}"
    length = rx[3]
    if length != n_params + 2:
        return f"bad length {length}"
    body = rx[2 : 4 + length - 1]
    if _checksum(body) != rx[4 + length - 1]:
        return "bad checksum"
    return rx[4], bytes(rx[5 : 5 + n_params])


def _u16(b: bytes, i: int = 0) -> int:
    return b[i] | (b[i + 1] << 8)


def _signed_bit(value: int, bit: int) -> int:
    """Feetech sign-magnitude: bit ``bit`` is the sign."""
    mag = value & ((1 << bit) - 1)
    return -mag if value & (1 << bit) else mag


def _read(exchange: Exchange, sid: int, addr: int, n: int) -> tuple[int, bytes] | str:
    rx = exchange(read_packet(sid, INST_READ, [addr, n]), 6 + n)
    return _parse_status(rx, sid, n)


def survey_one(exchange: Exchange, sid: int, name: str, zero_steps: int) -> dict[str, Any]:
    row: dict[str, Any] = {"id": sid, "name": name, "online": False, "sim": False, "problems": []}
    ping = _parse_status(exchange(read_packet(sid, INST_PING), 6), sid, 0)
    if isinstance(ping, str):
        row["problems"].append(f"PING: {ping}")
        return row
    row["online"] = True
    errors = ping[0]
    tele = _read(exchange, sid, REG_PRESENT_POSITION, 8)
    if isinstance(tele, str):
        row["problems"].append(f"READ 0x38: {tele}")
    else:
        errors |= tele[0]
        d = tele[1]
        pos = _u16(d, 0)
        row["position_steps"] = pos
        row["position_deg_gate"] = round((pos - zero_steps) * 360.0 / STEPS_PER_TURN, 2)
        row["load_raw"] = _signed_bit(_u16(d, 4), 10)
        row["load_pct"] = round(row["load_raw"] / 10.0, 1)
        row["voltage_v"] = round(d[6] / 10.0, 1)
        row["temp_c"] = float(d[7])
    cur = _read(exchange, sid, REG_PRESENT_CURRENT, 2)
    if isinstance(cur, str):
        row["problems"].append(f"READ 0x45: {cur}")
    else:
        errors |= cur[0]
        raw = _signed_bit(_u16(cur[1]), 15)
        row["current_raw"] = raw
        row["current_ma"] = round(raw * CURRENT_MA_PER_COUNT, 1)
    lim = _read(exchange, sid, REG_MIN_ANGLE_LIMIT, 4)
    if isinstance(lim, str):
        row["problems"].append(f"READ 0x09: {lim}")
    else:
        errors |= lim[0]
        lo, hi = _u16(lim[1], 0), _u16(lim[1], 2)
        row["eeprom_min_angle_steps"] = lo
        row["eeprom_max_angle_steps"] = hi
        # In gate degrees (this gate's zero steps), so they can be set beside the gate's limits.
        row["eeprom_limits_deg_gate"] = [
            round((lo - zero_steps) * 360.0 / STEPS_PER_TURN, 2),
            round((hi - zero_steps) * 360.0 / STEPS_PER_TURN, 2),
        ]
    off = _read(exchange, sid, REG_OFFSET, 2)
    if isinstance(off, str):
        row["problems"].append(f"READ 0x1F: {off}")
    else:
        errors |= off[0]
        row["eeprom_offset_steps"] = _signed_bit(_u16(off[1]), 11)
    row["error_byte"] = errors
    return row


def run_survey(exchange: Exchange, joints: Iterable[tuple[int, str, int]], *, port: str) -> dict[str, Any]:
    """Survey every servo in ``joints`` ((id, name, zero_steps)) through ``exchange``."""
    servos = [survey_one(exchange, sid, name, zero) for sid, name, zero in joints]
    return {
        "schema": SURVEY_SCHEMA,
        "sim": False,
        "port": port,
        "read_only": True,
        "instructions_sent": sorted(f"0x{i:02X}" for i in READ_ONLY_INSTRUCTIONS),
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "online_servos": sum(1 for s in servos if s["online"]),
        "servos": servos,
    }


def sim_survey(joints: Iterable[tuple[int, str, int]], positions_deg: Mapping[str, float], *, port: str,
               why: str) -> dict[str, Any]:
    """Plain values for a gate with no servo bus (sim). Every row says ``sim: true``."""
    servos = []
    for sid, name, zero in joints:
        deg = float(positions_deg.get(name, 0.0))
        servos.append({
            "id": sid, "name": name, "online": False, "sim": True, "problems": [],
            "position_steps": int(round(zero + deg * STEPS_PER_TURN / 360.0)),
            "position_deg_gate": round(deg, 2),
            "load_raw": 0, "load_pct": 0.0, "current_raw": 0, "current_ma": 0.0,
            "voltage_v": 12.0, "temp_c": 25.0,
            "eeprom_min_angle_steps": 0, "eeprom_max_angle_steps": STEPS_PER_TURN - 1,
            "eeprom_limits_deg_gate": [round(-zero * 360.0 / STEPS_PER_TURN, 2),
                                       round((STEPS_PER_TURN - 1 - zero) * 360.0 / STEPS_PER_TURN, 2)],
            "eeprom_offset_steps": 0, "error_byte": 0,
        })
    return {
        "schema": SURVEY_SCHEMA,
        "sim": True,
        "sim_reason": why,
        "port": port,
        "read_only": True,
        "instructions_sent": [],
        "captured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "online_servos": 0,
        "servos": servos,
    }


__all__ = [
    "CURRENT_MA_PER_COUNT",
    "INST_PING",
    "INST_READ",
    "READ_ONLY_INSTRUCTIONS",
    "REG_MAX_ANGLE_LIMIT",
    "REG_MIN_ANGLE_LIMIT",
    "REG_OFFSET",
    "REG_PRESENT_CURRENT",
    "REG_PRESENT_POSITION",
    "SURVEY_SCHEMA",
    "SurveyWriteRefused",
    "read_packet",
    "run_survey",
    "sim_survey",
    "survey_one",
]
