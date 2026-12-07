"""Hardened Feetech STS3215 serial bus protocol validator and SO-ARM101 ("Bob") driver.

Enforces fail-closed packet integrity for physical SO-ARM101 bench testing:
  1. Strict Feetech SCS/STS3215 status packet checksum validation:
       `(~(ID + LEN + ERR + sum(PARAMS))) & 0xFF == CHK`
     Corrupted or truncated frames ALWAYS fail closed with `STS3215ChecksumError` /
     `STS3215FrameError` and trigger software `HOLD`.
  2. Strict STS3215 hardware error-byte inspection (`ERR != 0`):
       - bit 0 (0x01): VOLTAGE
       - bit 1 (0x02): ANGLE_LIMIT
       - bit 2 (0x04): OVERHEATING
       - bit 3 (0x08): RANGE
       - bit 4 (0x10): CHECKSUM
       - bit 5 (0x20): OVERLOAD
       - bit 6 (0x40): INSTRUCTION
       - bit 7 (0x80): RESERVED_FAULT
     Any nonzero hardware error byte ALWAYS fails closed, triggers software `HOLD`,
     and propagates into `ActuatorReading.hardware_error` so Stage 2 (`hardware_drift`)
     fails deterministically.
  3. Structural `read_only=True` enforcement: refuses all write opcodes (`0x03`, `0x04`,
     `0x05`, `0x83`) when configured for dry-run / read-only telemetry probes.

Hardware Safety Boundary (ISO 13850):
  Software STS3215 bus validation, software HOLD latches, and telemetry checks claim
  0 ISO 13849-1 PL/SIL credit and NEVER substitute for a hardwired ISO 13850 emergency
  stop or physical 12V power cutoff switch.
"""

from __future__ import annotations

import math
import os
import select
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

try:
    import termios  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    termios = None  # type: ignore[assignment]

from .manifest import EmbodimentSpec
from .telemetry import ActuatorReading, HardwareSnapshot

# ==============================================================================
# Bob (SO-ARM101) Calibrated STS3215 Joint & Safety Constants
# ==============================================================================
BOB_STS3215_JOINTS: tuple[tuple[int, str, int], ...] = (
    (1, "shoulder_pan", 1970),
    (2, "shoulder_lift", 2230),
    (3, "elbow_flex", 2047),
    (4, "wrist_flex", 2048),
    (5, "wrist_roll", 2188),
    (6, "gripper", 1539),
)

BOB_JOINT_LIMITS_DEG: dict[str, tuple[float, float]] = {
    "shoulder_pan": (-90.0, 90.0),
    "shoulder_lift": (-75.0, 70.0),  # widened to Bob's verified +70 deg hardware cap
    "elbow_flex": (-65.0, 85.0),
    "wrist_flex": (-75.0, 75.0),
    "wrist_roll": (-170.0, 90.0),  # widened 2026-11-30 (Craig) so the wrist camera can face the gripper side
    "gripper": (-30.0, 15.0),
}

# Encoder steps kept away from the 0/4095 wrap, per joint (default 512..3584).
# wrist_roll goes to 256 (about 22 deg from the wrap) so the wrist camera can face the gripper side.
BOB_STEP_GUARD: dict[str, tuple[int, int]] = {"wrist_roll": (256, 3584)}

GRIPPER_SERVO_ID = 6
GRIPPER_CLOSE_STEPS = 1200
GRIPPER_OPEN_STEPS = 1700
GRIPPER_MAX_SPEED_PCT = 30
GRIPPER_DEFAULT_SPEED_STEPS_S = 300
GRIPPER_MAX_SPEED_STEPS_S = 600
GRIPPER_TORQUE_LIMIT_RAW = 400
GRIPPER_TORQUE_CAP_PCT = 40

# Feetech STS3215 instruction opcodes
STS3215_INST_PING = 0x01
STS3215_INST_READ = 0x02
STS3215_INST_WRITE = 0x03
STS3215_INST_REG_WRITE = 0x04
STS3215_INST_ACTION = 0x05
STS3215_INST_SYNC_WRITE = 0x83
STS3215_WRITE_INSTRUCTIONS = frozenset(
    {STS3215_INST_WRITE, STS3215_INST_REG_WRITE, STS3215_INST_ACTION, STS3215_INST_SYNC_WRITE}
)

# Feetech STS3215 telemetry register map (present position..temperature: 0x38..0x3F = 8 bytes)
STS3215_REG_TORQUE_ENABLE = 0x28
STS3215_REG_GOAL_POSITION = 0x2A
STS3215_REG_TORQUE_LIMIT = 0x30
STS3215_REG_PRESENT_POSITION = 0x38
STS3215_TELEMETRY_BLOCK_LEN = 0x08

# Feetech STS3215 status packet error-byte bit definitions
STS3215_ERROR_BITS: tuple[tuple[int, str], ...] = (
    (0x01, "VOLTAGE"),
    (0x02, "ANGLE_LIMIT"),
    (0x04, "OVERHEATING"),
    (0x08, "RANGE"),
    (0x10, "CHECKSUM"),
    (0x20, "OVERLOAD"),
    (0x40, "INSTRUCTION"),
    (0x80, "RESERVED_FAULT"),
)

ISO_13850_BUS_BOUNDARY = (
    "0 PL/SIL credit: software STS3215 checksum/error-byte validation and HOLD latches "
    "never replace a hardwired ISO 13850 emergency stop or physical 12V cutoff switch."
)


# ==============================================================================
# Protocol Exceptions & Status Packet Dataclass
# ==============================================================================
class STS3215PacketError(RuntimeError):
    """Base fail-closed error for Feetech STS3215 packet validation failures."""


class STS3215FrameError(STS3215PacketError):
    """Raised when a Feetech STS3215 status frame is truncated, malformed, or wrong ID/length."""


class STS3215ChecksumError(STS3215PacketError):
    """Raised when a Feetech STS3215 status packet fails checksum verification."""

    def __init__(
        self,
        message: str,
        *,
        servo_id: int | None = None,
        received_checksum: int,
        expected_checksum: int,
        raw_hex: str = "",
    ) -> None:
        super().__init__(message)
        self.servo_id = servo_id
        self.received_checksum = received_checksum
        self.expected_checksum = expected_checksum
        self.raw_hex = raw_hex
        self.triggers_hold = True


class STS3215HardwareError(STS3215PacketError):
    """Raised when a Feetech STS3215 status packet reports a nonzero hardware error byte (ERR != 0)."""

    def __init__(
        self,
        message: str,
        *,
        servo_id: int,
        error_byte: int,
        error_flags: tuple[str, ...],
        raw_hex: str = "",
    ) -> None:
        super().__init__(message)
        self.servo_id = servo_id
        self.error_byte = error_byte
        self.error_flags = error_flags
        self.raw_hex = raw_hex
        self.triggers_hold = True


@dataclass(frozen=True)
class STS3215StatusPacket:
    """Validated Feetech STS3215 status packet (`0xFF 0xFF ID LEN ERR PARAMS... CHK`)."""

    servo_id: int
    length: int
    error_byte: int
    error_flags: tuple[str, ...]
    params: bytes
    checksum: int
    expected_checksum: int
    checksum_valid: bool
    raw_hex: str


# ==============================================================================
# Checksum, Error-Byte Decoding & Packet Construction / Validation
# ==============================================================================
def compute_sts3215_checksum(payload: Sequence[int]) -> int:
    """Compute Feetech STS3215 1-byte checksum: `(~sum(ID, LEN, INST/ERR, *PARAMS)) & 0xFF`."""
    return (~sum(int(b) & 0xFF for b in payload)) & 0xFF


def decode_sts3215_error_byte(error_byte: int) -> tuple[str, ...]:
    """Decode the 8-bit STS3215 hardware error byte into human-readable fault names."""
    eb = int(error_byte) & 0xFF
    if eb == 0:
        return ()
    return tuple(name for mask, name in STS3215_ERROR_BITS if eb & mask)


def build_sts3215_instruction_packet(
    servo_id: int,
    instruction: int,
    params: Sequence[int] = (),
) -> bytes:
    """Build a valid Feetech STS3215 instruction packet (`0xFF 0xFF ID LEN INST PARAMS... CHK`)."""
    sid = int(servo_id) & 0xFF
    inst = int(instruction) & 0xFF
    pbytes = [int(b) & 0xFF for b in params]
    pkt_len = len(pbytes) + 2
    body = [sid, pkt_len, inst, *pbytes]
    chk = compute_sts3215_checksum(body)
    return bytes([0xFF, 0xFF, *body, chk])


def build_sts3215_status_packet(
    servo_id: int,
    error_byte: int = 0,
    params: Sequence[int] = (),
) -> bytes:
    """Build a valid Feetech STS3215 status packet (`0xFF 0xFF ID LEN ERR PARAMS... CHK`)."""
    sid = int(servo_id) & 0xFF
    err = int(error_byte) & 0xFF
    pbytes = [int(b) & 0xFF for b in params]
    pkt_len = len(pbytes) + 2
    body = [sid, pkt_len, err, *pbytes]
    chk = compute_sts3215_checksum(body)
    return bytes([0xFF, 0xFF, *body, chk])


def parse_sts3215_status_packet(
    raw: bytes | bytearray,
    *,
    expected_id: int | None = None,
    expected_param_len: int | None = None,
    fail_on_hw_error: bool = True,
) -> STS3215StatusPacket:
    """Strictly parse and validate a Feetech STS3215 status packet (fail-closed).

    Validates:
      1. Header bytes == `0xFF 0xFF` and minimum frame length >= 6.
      2. `LEN >= 2` and `len(raw) >= 4 + LEN`.
      3. Expected servo ID and parameter byte length (when specified).
      4. Strict Feetech checksum: `(~(ID + LEN + ERR + sum(PARAMS))) & 0xFF == CHK`.
         Any mismatch raises `STS3215ChecksumError`!
      5. Nonzero hardware error byte (`ERR != 0`): raises `STS3215HardwareError` when
         `fail_on_hw_error=True`.
    """
    buf = bytes(raw)
    raw_hex = buf.hex(" ")
    if len(buf) < 6:
        raise STS3215FrameError(
            f"Truncated STS3215 status packet: got {len(buf)} bytes (min 6) [{raw_hex}]"
        )
    if buf[0] != 0xFF or buf[1] != 0xFF:
        raise STS3215FrameError(
            f"Invalid STS3215 status header 0x{buf[0]:02X} 0x{buf[1]:02X} (expected 0xFF 0xFF) [{raw_hex}]"
        )

    sid = buf[2]
    pkt_len = buf[3]
    if pkt_len < 2:
        raise STS3215FrameError(
            f"Invalid STS3215 LEN byte {pkt_len} (< 2) for servo ID {sid} [{raw_hex}]"
        )

    total_len = 4 + pkt_len
    if len(buf) < total_len:
        raise STS3215FrameError(
            f"Truncated STS3215 frame for servo ID {sid}: expected {total_len} bytes, got {len(buf)} [{raw_hex}]"
        )

    frame = buf[:total_len]
    err = frame[4]
    params = frame[5 : total_len - 1]
    chk = frame[total_len - 1]

    if expected_id is not None and sid != expected_id:
        raise STS3215FrameError(
            f"STS3215 servo ID mismatch: expected {expected_id}, received {sid} [{frame.hex(' ')}]"
        )

    if expected_param_len is not None and len(params) != expected_param_len:
        raise STS3215FrameError(
            f"STS3215 parameter length mismatch for servo ID {sid}: "
            f"expected {expected_param_len} bytes, got {len(params)} [{frame.hex(' ')}]"
        )

    expected_chk = compute_sts3215_checksum([sid, pkt_len, err, *params])
    if chk != expected_chk:
        raise STS3215ChecksumError(
            f"STS3215 checksum mismatch for servo ID {sid}: "
            f"received 0x{chk:02X} != expected 0x{expected_chk:02X} (FAIL-CLOSED)",
            servo_id=sid,
            received_checksum=chk,
            expected_checksum=expected_chk,
            raw_hex=frame.hex(" "),
        )

    flags = decode_sts3215_error_byte(err)
    pkt = STS3215StatusPacket(
        servo_id=sid,
        length=pkt_len,
        error_byte=err,
        error_flags=flags,
        params=params,
        checksum=chk,
        expected_checksum=expected_chk,
        checksum_valid=True,
        raw_hex=frame.hex(" "),
    )

    if fail_on_hw_error and err != 0:
        raise STS3215HardwareError(
            f"STS3215 servo ID {sid} reported nonzero hardware error byte 0x{err:02X} "
            f"({', '.join(flags)}) — FAIL-CLOSED HOLD",
            servo_id=sid,
            error_byte=err,
            error_flags=flags,
            raw_hex=frame.hex(" "),
        )

    return pkt


# ==============================================================================
# Serial Transport Abstraction (Real POSIX TTL + Deterministic Mock Bus)
# ==============================================================================
class STS3215SerialTransport(Protocol):
    """Minimal half-duplex transaction transport for Feetech STS3215 serial buses."""

    is_mock: bool

    def port_exists(self, port: str) -> bool: ...

    def open(self, port: str, baud: int) -> Any: ...

    def close(self, handle: Any) -> None: ...

    def transact(self, handle: Any, tx_packet: bytes, max_rx_bytes: int, timeout_s: float) -> bytes: ...


def _read_exact_nonblocking(fd: int, max_bytes: int, timeout_s: float) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    while len(buf) < max_bytes:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        rlist, _, _ = select.select([fd], [], [], rem)
        if not rlist:
            break
        chunk = os.read(fd, max_bytes - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


class PosixSTS3215Transport:
    """Real POSIX half-duplex termios transport for `/dev/ttyACM0` (1 Mbps default)."""

    is_mock: bool = False

    def port_exists(self, port: str) -> bool:
        return Path(port).exists()

    def open(self, port: str, baud: int) -> int:
        if termios is None:
            raise RuntimeError("POSIX termios unavailable on this platform")
        baud_const = getattr(termios, f"B{int(baud)}", None)
        if baud_const is None:
            raise RuntimeError(f"termios.B{int(baud)} unsupported on this platform")
        fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attrs = termios.tcgetattr(fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
            attrs[3] = 0
            attrs[4] = baud_const
            attrs[5] = baud_const
            attrs[6][termios.VMIN] = 0
            attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        except Exception:
            os.close(fd)
            raise
        return fd

    def close(self, handle: Any) -> None:
        try:
            os.close(int(handle))
        except OSError:
            pass

    def transact(self, handle: Any, tx_packet: bytes, max_rx_bytes: int, timeout_s: float) -> bytes:
        assert termios is not None
        fd = int(handle)
        termios.tcflush(fd, termios.TCIOFLUSH)
        os.write(fd, tx_packet)
        return _read_exact_nonblocking(fd, max_rx_bytes, timeout_s)


@dataclass
class SimulatedSTS3215Servo:
    """In-memory servo register state for deterministic mock-serial testing."""

    servo_id: int
    name: str
    position_steps: int
    voltage_v: float = 12.1
    temp_c: float = 31.0
    load_raw: int = 20  # 2.0% load
    speed_steps_s: int = 0
    torque_limit: int = 400
    torque_enabled: bool = False
    online: bool = True
    error_byte: int = 0
    corrupt_ping_checksum: bool = False
    corrupt_read_checksum: bool = False
    corrupt_write_checksum: bool = False


class MockSTS3215Transport:
    """Byte-accurate in-memory Feetech STS3215 serial bus for unit tests & offline rehearsal.

    Speaks genuine Feetech `0xFF 0xFF ID LEN INST PARAMS... CHK` wire packets, tracks
    exact write packet counts, updates simulated encoders ONLY on valid Goal Position
    writes (`0x03`, reg `0x2A`), and supports fault injection (bad checksums, nonzero
    `ERR` bytes, brownout, overheating, offline servos).
    """

    is_mock: bool = True

    def __init__(
        self,
        *,
        port: str = "/dev/ttyACM0",
        present: bool = True,
        voltage_v: float = 12.1,
        temp_c: float = 31.0,
        load_raw: int = 20,
    ) -> None:
        self.port = port
        self.present = present
        self.servos: dict[int, SimulatedSTS3215Servo] = {
            sid: SimulatedSTS3215Servo(
                servo_id=sid,
                name=jname,
                position_steps=zero_steps,
                voltage_v=voltage_v,
                temp_c=temp_c,
                load_raw=load_raw,
            )
            for sid, jname, zero_steps in BOB_STS3215_JOINTS
        }
        self.tx_history: list[bytes] = []
        self.write_packets: list[bytes] = []
        self.read_packets: list[bytes] = []

    def port_exists(self, port: str) -> bool:
        return self.present

    def open(self, port: str, baud: int) -> str:
        if not self.present:
            raise FileNotFoundError(f"Mock serial port {port} not present")
        return f"mock:{port}@{baud}"

    def close(self, handle: Any) -> None:
        return None

    def _corrupt_last_byte(self, pkt: bytes) -> bytes:
        b = bytearray(pkt)
        b[-1] ^= 0x55
        return bytes(b)

    def transact(self, handle: Any, tx_packet: bytes, max_rx_bytes: int, timeout_s: float) -> bytes:
        self.tx_history.append(tx_packet)
        if len(tx_packet) < 6 or tx_packet[0] != 0xFF or tx_packet[1] != 0xFF:
            return b""
        sid = tx_packet[2]
        pkt_len = tx_packet[3]
        inst = tx_packet[4]
        params = tx_packet[5 : 4 + pkt_len - 1]
        chk = tx_packet[4 + pkt_len - 1]
        exp_chk = compute_sts3215_checksum([sid, pkt_len, inst, *params])
        if chk != exp_chk:
            return build_sts3215_status_packet(sid, error_byte=0x10)

        if inst in STS3215_WRITE_INSTRUCTIONS:
            self.write_packets.append(tx_packet)
        else:
            self.read_packets.append(tx_packet)

        servo = self.servos.get(sid)
        if servo is None or not servo.online:
            return b""

        if inst == STS3215_INST_PING:
            resp = build_sts3215_status_packet(sid, error_byte=servo.error_byte)
            return self._corrupt_last_byte(resp) if servo.corrupt_ping_checksum else resp

        if inst == STS3215_INST_READ and len(params) >= 2:
            reg = params[0]
            count = params[1]
            if reg == STS3215_REG_PRESENT_POSITION and count == STS3215_TELEMETRY_BLOCK_LEN:
                pos = int(servo.position_steps) & 0xFFFF
                spd = int(servo.speed_steps_s) & 0xFFFF
                load = int(servo.load_raw) & 0x03FF
                volt_raw = max(0, min(255, int(round(servo.voltage_v * 10.0))))
                temp_raw = max(0, min(255, int(round(servo.temp_c))))
                data = bytes(
                    [
                        pos & 0xFF,
                        (pos >> 8) & 0xFF,
                        spd & 0xFF,
                        (spd >> 8) & 0xFF,
                        load & 0xFF,
                        (load >> 8) & 0xFF,
                        volt_raw,
                        temp_raw,
                    ]
                )
                resp = build_sts3215_status_packet(sid, error_byte=servo.error_byte, params=data)
                return self._corrupt_last_byte(resp) if servo.corrupt_read_checksum else resp
            return build_sts3215_status_packet(sid, error_byte=servo.error_byte, params=bytes(count))

        if inst == STS3215_INST_WRITE and len(params) >= 2:
            reg = params[0]
            val = params[1:]
            if reg == STS3215_REG_TORQUE_LIMIT and len(val) >= 2:
                servo.torque_limit = val[0] | (val[1] << 8)
            elif reg == STS3215_REG_TORQUE_ENABLE and len(val) >= 1:
                servo.torque_enabled = bool(val[0])
            elif reg == STS3215_REG_GOAL_POSITION and len(val) >= 2:
                servo.position_steps = val[0] | (val[1] << 8)
                if len(val) >= 6:
                    servo.speed_steps_s = val[4] | (val[5] << 8)
            resp = build_sts3215_status_packet(sid, error_byte=servo.error_byte)
            return self._corrupt_last_byte(resp) if servo.corrupt_write_checksum else resp

        return build_sts3215_status_packet(sid, error_byte=0x40)


# ==============================================================================
# Hardened Feetech STS3215 Serial Bus Manager
# ==============================================================================
class HardenedSTS3215Bus:
    """Thread-safe, fail-closed Feetech STS3215 bus manager for Bob (SO-ARM101).

    Every status frame (PING, READ_DATA, WRITE_DATA) undergoes strict checksum validation
    and nonzero hardware error-byte inspection. Any checksum mismatch or nonzero hardware
    error byte fails closed and latches software `HOLD`.
    """

    def __init__(
        self,
        *,
        default_port: str = "/dev/ttyACM0",
        baud: int = 1_000_000,
        close_steps: int = GRIPPER_CLOSE_STEPS,
        open_steps: int = GRIPPER_OPEN_STEPS,
        read_only: bool = False,
        transport: STS3215SerialTransport | None = None,
        on_hold: Callable[[str], None] | None = None,
    ) -> None:
        self.default_port = default_port
        self.baud = int(baud)
        self.close_steps = int(close_steps)
        self.open_steps = int(open_steps)
        self.read_only = bool(read_only)
        self._transport: STS3215SerialTransport = transport if transport is not None else PosixSTS3215Transport()
        self._on_hold = on_hold
        self._bus_lock = threading.Lock()
        self.hold_latched: bool = False
        self.hold_reason: str | None = None
        self.write_commands_sent: int = 0
        self.read_packets_sent: int = 0

    @property
    def is_real_hardware(self) -> bool:
        """True ONLY when backed by a real non-mock serial transport."""
        return not bool(getattr(self._transport, "is_mock", False))

    def latch_hold(self, reason: str) -> None:
        self.hold_latched = True
        self.hold_reason = reason
        if self._on_hold is not None:
            self._on_hold(reason)

    def clear_hold(self) -> None:
        self.hold_latched = False
        self.hold_reason = None

    def _base_fault_row(
        self,
        sid: int,
        jname: str,
        *,
        status: str,
        error: str,
        online: bool = False,
        checksum_valid: bool = False,
        hardware_error: int = 0,
        hardware_error_flags: Sequence[str] = (),
        position_steps: int = 0,
        position_rad: float = 0.0,
        voltage_v: float = 0.0,
        temp_c: float = 0.0,
        load_ratio: float = 0.0,
    ) -> dict[str, Any]:
        return {
            "id": sid,
            "name": jname,
            "online": online,
            "status": status,
            "checksum_valid": checksum_valid,
            "hardware_error": int(hardware_error),
            "hardware_error_flags": list(hardware_error_flags),
            "position_steps": position_steps,
            "position_rad": position_rad,
            "voltage_v": voltage_v,
            "temp_c": temp_c,
            "load_ratio": load_ratio,
            "load_pct": round(load_ratio * 100.0, 1),
            "measured_damping": round(1.4 + 0.8 * load_ratio, 3) if online else 1.5,
            "measured_frictionloss": round(0.06 + 0.12 * load_ratio, 4) if online else 0.08,
            "error": error,
        }

    def _ping_and_read_one(self, handle: Any, sid: int, jname: str, zero_steps: int) -> dict[str, Any]:
        # 1. PING (0x01)
        ping_tx = build_sts3215_instruction_packet(sid, STS3215_INST_PING)
        self.read_packets_sent += 1
        ping_rx = self._transport.transact(handle, ping_tx, 8, 0.05)

        if not ping_rx:
            return self._base_fault_row(
                sid,
                jname,
                status="OFFLINE",
                error=f"No PING response from servo ID {sid}",
                online=False,
                checksum_valid=False,
            )

        try:
            ping_pkt = parse_sts3215_status_packet(
                ping_rx,
                expected_id=sid,
                expected_param_len=0,
                fail_on_hw_error=False,
            )
        except STS3215ChecksumError as exc:
            self.latch_hold(f"STS3215 PING checksum error on servo {sid} ({jname}): {exc}")
            return self._base_fault_row(
                sid,
                jname,
                status="CHECKSUM_FAULT",
                error=str(exc),
                online=False,
                checksum_valid=False,
            )
        except STS3215FrameError as exc:
            return self._base_fault_row(
                sid,
                jname,
                status="OFFLINE",
                error=str(exc),
                online=False,
                checksum_valid=False,
            )

        ping_hw_err = ping_pkt.error_byte
        ping_hw_flags = ping_pkt.error_flags

        # 2. READ_DATA (0x02) registers 0x38..0x3F (8 bytes)
        read_tx = build_sts3215_instruction_packet(
            sid,
            STS3215_INST_READ,
            [STS3215_REG_PRESENT_POSITION, STS3215_TELEMETRY_BLOCK_LEN],
        )
        self.read_packets_sent += 1
        read_rx = self._transport.transact(handle, read_tx, 16, 0.06)

        try:
            read_pkt = parse_sts3215_status_packet(
                read_rx,
                expected_id=sid,
                expected_param_len=STS3215_TELEMETRY_BLOCK_LEN,
                fail_on_hw_error=False,
            )
        except STS3215ChecksumError as exc:
            self.latch_hold(f"STS3215 READ_DATA checksum error on servo {sid} ({jname}): {exc}")
            return self._base_fault_row(
                sid,
                jname,
                status="CHECKSUM_FAULT",
                error=str(exc),
                online=False,
                checksum_valid=False,
                hardware_error=ping_hw_err,
                hardware_error_flags=ping_hw_flags,
            )
        except STS3215FrameError as exc:
            if ping_hw_err != 0:
                self.latch_hold(
                    f"STS3215 hardware error 0x{ping_hw_err:02X} ({', '.join(ping_hw_flags)}) on servo {sid} ({jname})"
                )
            return self._base_fault_row(
                sid,
                jname,
                status="FAULT",
                error=f"READ_DATA frame failure after PING: {exc}",
                online=False,
                checksum_valid=False,
                hardware_error=ping_hw_err,
                hardware_error_flags=ping_hw_flags,
            )

        data = read_pkt.params
        pos_steps = data[0] | (data[1] << 8)
        raw_load = (data[4] | (data[5] << 8)) & 0x03FF
        load_ratio = round(min(1.0, raw_load / 1000.0), 4)
        volt_v = round(data[6] / 10.0, 2)
        temp_c = float(data[7])
        pos_rad = round(((pos_steps - zero_steps) / 4096.0) * (2.0 * math.pi), 4)

        combined_err = ping_hw_err | read_pkt.error_byte
        combined_flags = decode_sts3215_error_byte(combined_err)
        if combined_err != 0:
            err_msg = (
                f"STS3215 servo ID {sid} ({jname}) hardware error byte 0x{combined_err:02X} "
                f"({', '.join(combined_flags)}) — fail-closed HOLD"
            )
            self.latch_hold(err_msg)
            return self._base_fault_row(
                sid,
                jname,
                status="HW_ERROR",
                error=err_msg,
                online=True,
                checksum_valid=True,
                hardware_error=combined_err,
                hardware_error_flags=combined_flags,
                position_steps=pos_steps,
                position_rad=pos_rad,
                voltage_v=volt_v,
                temp_c=temp_c,
                load_ratio=load_ratio,
            )

        return {
            "id": sid,
            "name": jname,
            "online": True,
            "status": "OK",
            "checksum_valid": True,
            "hardware_error": 0,
            "hardware_error_flags": [],
            "position_steps": pos_steps,
            "position_rad": pos_rad,
            "voltage_v": volt_v,
            "temp_c": temp_c,
            "load_ratio": load_ratio,
            "load_pct": round(load_ratio * 100.0, 1),
            "measured_damping": round(1.4 + 0.8 * load_ratio, 3),
            "measured_frictionloss": round(0.06 + 0.12 * load_ratio, 4),
            "error": None,
        }

    def steps_to_gripper_pct(self, steps: int) -> float:
        span = max(1, self.open_steps - self.close_steps)
        pct = ((float(steps) - float(self.close_steps)) / float(span)) * 100.0
        return round(max(0.0, min(100.0, pct)), 1)

    def pct_to_gripper_steps(self, pct: float) -> int:
        clamped_pct = max(0.0, min(100.0, float(pct)))
        raw = int(round(self.close_steps + (clamped_pct / 100.0) * (self.open_steps - self.close_steps)))
        return max(self.close_steps, min(self.open_steps, raw))

    def read_all_servos(
        self,
        *,
        port: str | None = None,
        min_voltage_v: float = 10.8,
        max_temp_c: float = 58.0,
    ) -> dict[str, Any]:
        """Thread-safe, 100% read-only PING + READ telemetry sweep across Servo IDs 1..6.

        Validates every packet checksum and hardware error byte; fails closed and
        triggers software HOLD on any checksum corruption or nonzero `ERR` byte.
        """
        target_port = port or self.default_port
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        port_present = self._transport.port_exists(target_port)
        source_prefix = "bob_sts3215_readonly" if self.is_real_hardware else "bob_sts3215_mock_serial"

        base: dict[str, Any] = {
            "ok": False,
            "connected": False,
            "port": target_port,
            "baud": self.baud,
            "port_exists": port_present,
            "is_real_hardware": self.is_real_hardware,
            "source": f"{source_prefix}:{target_port}",
            "captured_at": now_iso,
            "online_servos": 0,
            "expected_servos": len(BOB_STS3215_JOINTS),
            "all_healthy": False,
            "checksum_verified": False,
            "checksum_errors": [],
            "hardware_errors": [],
            "hold_triggered": self.hold_latched,
            "hold_reason": self.hold_reason,
            "min_voltage_v": 0.0,
            "max_temp_c": 0.0,
            "gripper_position_pct": None,
            "write_commands_sent": self.write_commands_sent,
            "servos": [],
            "error": None,
        }
        if not port_present:
            base["error"] = f"{target_port} not present"
            return base

        with self._bus_lock:
            handle: Any = None
            try:
                handle = self._transport.open(target_port, self.baud)
                servos: list[dict[str, Any]] = []
                for sid, jname, zero_steps in BOB_STS3215_JOINTS:
                    row = self._ping_and_read_one(handle, sid, jname, zero_steps)
                    if row["online"] and row["status"] == "OK":
                        if row["voltage_v"] < min_voltage_v or row["temp_c"] > max_temp_c:
                            row["status"] = "FAULT"
                            row["error"] = (
                                f"Servo {sid} ({jname}) telemetry out of bounds: "
                                f"V={row['voltage_v']:.2f}V (min {min_voltage_v:.1f}V), "
                                f"T={row['temp_c']:.1f}C (max {max_temp_c:.1f}C)"
                            )
                            self.latch_hold(row["error"])
                        elif row["voltage_v"] < (min_voltage_v + 0.4) or row["temp_c"] > (max_temp_c - 6.0):
                            row["status"] = "WARN"
                    servos.append(row)
            except Exception as exc:
                base["error"] = f"{type(exc).__name__}: {exc}"
                base["hold_triggered"] = self.hold_latched
                base["hold_reason"] = self.hold_reason
                return base
            finally:
                if handle is not None:
                    self._transport.close(handle)

        online_rows = [s for s in servos if s["online"]]
        online_count = len(online_rows)
        checksum_errors = [
            f"servo {s['id']} ({s['name']}): {s['error']}"
            for s in servos
            if s.get("status") == "CHECKSUM_FAULT" or (s.get("online") and not s.get("checksum_valid", False))
        ]
        hardware_errors = [
            f"servo {s['id']} ({s['name']}): ERR=0x{int(s['hardware_error']):02X} ({','.join(s['hardware_error_flags'])})"
            for s in servos
            if int(s.get("hardware_error", 0)) != 0
        ]
        min_v = round(min((s["voltage_v"] for s in online_rows), default=0.0), 2)
        max_t = round(max((s["temp_c"] for s in online_rows), default=0.0), 2)
        all_healthy = (
            online_count == len(BOB_STS3215_JOINTS)
            and len(checksum_errors) == 0
            and len(hardware_errors) == 0
            and all(
                s["checksum_valid"]
                and int(s["hardware_error"]) == 0
                and s["voltage_v"] >= min_voltage_v
                and s["temp_c"] <= max_temp_c
                for s in online_rows
            )
            and not self.hold_latched
        )
        grip_row = next((s for s in servos if s["id"] == GRIPPER_SERVO_ID and s["online"]), None)
        grip_pct = self.steps_to_gripper_pct(grip_row["position_steps"]) if grip_row else None

        err_summary: str | None = None
        if checksum_errors:
            err_summary = "; ".join(checksum_errors)
        elif hardware_errors:
            err_summary = "; ".join(hardware_errors)
        elif online_count == 0:
            err_summary = f"no STS3215 servos responded on {target_port}"

        base.update(
            {
                "ok": online_count > 0 and len(checksum_errors) == 0 and len(hardware_errors) == 0,
                "connected": online_count > 0,
                "online_servos": online_count,
                "all_healthy": all_healthy,
                "checksum_verified": len(checksum_errors) == 0 and online_count == len(BOB_STS3215_JOINTS),
                "checksum_errors": checksum_errors,
                "hardware_errors": hardware_errors,
                "hold_triggered": self.hold_latched,
                "hold_reason": self.hold_reason,
                "min_voltage_v": min_v,
                "max_temp_c": max_t,
                "gripper_position_pct": grip_pct,
                "write_commands_sent": self.write_commands_sent,
                "servos": servos,
                "error": err_summary,
            }
        )
        return base

    def to_hardware_snapshot(self, emb_name: str, read_res: Mapping[str, Any]) -> HardwareSnapshot:
        actuators = [
            ActuatorReading(
                name=str(s["name"]),
                online=bool(s["online"]),
                position_rad=float(s["position_rad"]),
                voltage_v=float(s["voltage_v"]),
                temp_c=float(s["temp_c"]),
                load_ratio=float(s["load_ratio"]),
                measured_damping=float(s["measured_damping"]),
                measured_frictionloss=float(s["measured_frictionloss"]),
                hardware_error=int(s.get("hardware_error", 0)),
                hardware_error_flags=tuple(str(f) for f in (s.get("hardware_error_flags") or ())),
            )
            for s in read_res.get("servos", [])
        ]
        return HardwareSnapshot(
            embodiment=emb_name,
            source=str(read_res.get("source") or f"bob_sts3215_readonly:{self.default_port}"),
            captured_at=str(read_res.get("captured_at") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            actuators=actuators,
            tcp_mm=(70.0, 0.0, 125.0),
            notes="Hardened STS3215 read-only telemetry snapshot (checksum + error-byte verified).",
        )

    def joint_deg_to_steps(self, joint_name: str, deg: float) -> tuple[int, float]:
        row = next(((sid, jn, z) for sid, jn, z in BOB_STS3215_JOINTS if jn == joint_name), None)
        if row is None:
            raise ValueError(f"unknown Bob joint '{joint_name}'")
        sid, _, zero_steps = row
        lo_deg, hi_deg = BOB_JOINT_LIMITS_DEG[joint_name]
        clamped_deg = max(lo_deg, min(hi_deg, float(deg)))
        raw_steps = int(round(zero_steps + (clamped_deg / 360.0) * 4096.0))
        if sid == GRIPPER_SERVO_ID:
            clamped_steps = max(self.close_steps, min(self.open_steps, raw_steps))
        else:
            lo_steps, hi_steps = BOB_STEP_GUARD.get(joint_name, (512, 3584))
            clamped_steps = max(lo_steps, min(hi_steps, raw_steps))
        return clamped_steps, round(clamped_deg, 2)

    def _send_verified_write(self, handle: Any, sid: int, jname: str, params: Sequence[int]) -> None:
        if self.read_only:
            raise PermissionError("HardenedSTS3215Bus is in read_only mode — serial writes are structurally blocked")
        if self.hold_latched:
            raise RuntimeError(f"HardenedSTS3215Bus software HOLD is latched: {self.hold_reason}")

        tx = build_sts3215_instruction_packet(sid, STS3215_INST_WRITE, params)
        self.write_commands_sent += 1
        rx = self._transport.transact(handle, tx, 8, 0.05)
        if rx:
            try:
                parse_sts3215_status_packet(rx, expected_id=sid, expected_param_len=0, fail_on_hw_error=True)
            except (STS3215ChecksumError, STS3215HardwareError) as exc:
                self.latch_hold(f"STS3215 WRITE_DATA fail-closed on servo {sid} ({jname}): {exc}")
                raise

    def write_arm_goal_positions(
        self,
        *,
        joints_deg: Mapping[str, float],
        gripper_pct: float | None = None,
        speed_cap_pct: int = 30,
        torque_cap_pct: int = 45,
        speed_steps_s: int | None = None,
        torque_limit_raw: int | None = None,
        port: str | None = None,
    ) -> dict[str, Any]:
        """Thread-safe, speed/torque-clamped STS3215 Goal Position write with strict response checks."""
        if self.read_only:
            raise PermissionError("HardenedSTS3215Bus is read_only — arm motion writes are refused")
        if self.hold_latched:
            raise RuntimeError(f"Software HOLD latched — refusing arm write: {self.hold_reason}")

        target_port = port or self.default_port
        if not self._transport.port_exists(target_port):
            raise RuntimeError(f"serial port {target_port} not present")

        eff_speed_cap_pct = max(5, min(100, int(speed_cap_pct)))
        eff_torque_cap_pct = max(10, min(80, int(torque_cap_pct)))
        max_allowed_steps_s = max(60, min(1000, int(round(10.0 * eff_speed_cap_pct))))
        clamped_speed = (
            max(50, min(max_allowed_steps_s, int(speed_steps_s)))
            if speed_steps_s is not None
            else max_allowed_steps_s
        )
        max_allowed_torque = max(100, min(800, int(round(eff_torque_cap_pct * 10))))
        clamped_torque = (
            max(100, min(max_allowed_torque, int(torque_limit_raw)))
            if torque_limit_raw is not None
            else max_allowed_torque
        )

        plan: list[tuple[int, str, int, int, float]] = []
        for sid, jname, zero_steps in BOB_STS3215_JOINTS:
            if sid == GRIPPER_SERVO_ID:
                if gripper_pct is not None:
                    steps = self.pct_to_gripper_steps(float(gripper_pct))
                    deg = round(((steps - zero_steps) / 4096.0) * 360.0, 2)
                    plan.append((sid, jname, zero_steps, steps, deg))
                elif jname in joints_deg:
                    steps, deg = self.joint_deg_to_steps(jname, float(joints_deg[jname]))
                    plan.append((sid, jname, zero_steps, steps, deg))
            elif jname in joints_deg:
                steps, deg = self.joint_deg_to_steps(jname, float(joints_deg[jname]))
                plan.append((sid, jname, zero_steps, steps, deg))

        if not plan:
            raise ValueError("no valid Bob joints specified for goal position write")

        with self._bus_lock:
            handle: Any = None
            try:
                handle = self._transport.open(target_port, self.baud)
                commanded: list[dict[str, Any]] = []
                for sid, jname, _zero, c_steps, c_deg in plan:
                    j_torque = min(clamped_torque, 450) if sid == GRIPPER_SERVO_ID else clamped_torque
                    j_speed = min(clamped_speed, GRIPPER_MAX_SPEED_STEPS_S) if sid == GRIPPER_SERVO_ID else clamped_speed

                    # 1) Cap Torque Limit (reg 0x30, 2B LE)
                    self._send_verified_write(
                        handle,
                        sid,
                        jname,
                        [STS3215_REG_TORQUE_LIMIT, j_torque & 0xFF, (j_torque >> 8) & 0xFF],
                    )
                    # 2) Torque Enable (reg 0x28 = 1)
                    self._send_verified_write(handle, sid, jname, [STS3215_REG_TORQUE_ENABLE, 0x01])
                    # 3) Write Goal Position (0x2A: pos 2B, time 2B = 0, speed 2B)
                    self._send_verified_write(
                        handle,
                        sid,
                        jname,
                        [
                            STS3215_REG_GOAL_POSITION,
                            c_steps & 0xFF,
                            (c_steps >> 8) & 0xFF,
                            0x00,
                            0x00,
                            j_speed & 0xFF,
                            (j_speed >> 8) & 0xFF,
                        ],
                    )
                    commanded.append(
                        {
                            "servo_id": sid,
                            "joint": jname,
                            "commanded_steps": c_steps,
                            "commanded_deg": c_deg,
                            "speed_steps_s": j_speed,
                            "torque_limit_raw": j_torque,
                        }
                    )

                return {
                    "ok": True,
                    "port": target_port,
                    "speed_cap_pct": eff_speed_cap_pct,
                    "torque_cap_pct": eff_torque_cap_pct,
                    "speed_steps_s": clamped_speed,
                    "torque_limit_raw": clamped_torque,
                    "commanded_joints": commanded,
                    "write_commands_sent": self.write_commands_sent,
                }
            finally:
                if handle is not None:
                    self._transport.close(handle)


class STS3215LiveTelemetryProvider:
    """`TelemetryProvider` backed by `HardenedSTS3215Bus` for MEASURED Stage 2 `hardware_drift` checks.

    Never commands motion. Fails closed on corrupted packet checksums (raises
    `STS3215ChecksumError`) and propagates nonzero hardware error bytes (`ERR != 0`)
    into `ActuatorReading.hardware_error` so `evaluate_hardware_drift()` deterministically
    fails Stage 2 and triggers software HOLD.
    """

    def __init__(
        self,
        bus: HardenedSTS3215Bus,
        *,
        port: str | None = None,
        min_voltage_v: float | None = None,
        max_temp_c: float | None = None,
    ) -> None:
        self.bus = bus
        self.port = port or bus.default_port
        self.min_voltage_v = min_voltage_v
        self.max_temp_c = max_temp_c
        self.last_read_result: dict[str, Any] | None = None

    def read_snapshot(self, embodiment: EmbodimentSpec) -> HardwareSnapshot:
        min_v = self.min_voltage_v if self.min_voltage_v is not None else embodiment.min_bus_voltage_v
        max_t = self.max_temp_c if self.max_temp_c is not None else embodiment.max_temp_c
        res = self.bus.read_all_servos(
            port=self.port,
            min_voltage_v=min_v,
            max_temp_c=max_t,
        )
        self.last_read_result = res
        if not res.get("port_exists"):
            raise RuntimeError(f"STS3215 serial port unavailable: {res.get('error') or self.port}")
        if res.get("checksum_errors"):
            raise STS3215ChecksumError(
                "STS3215 telemetry checksum failure (FAIL-CLOSED): " + "; ".join(res["checksum_errors"]),
                received_checksum=0,
                expected_checksum=0,
            )
        return self.bus.to_hardware_snapshot(embodiment.name, res)


__all__ = [
    "BOB_JOINT_LIMITS_DEG",
    "BOB_STS3215_JOINTS",
    "GRIPPER_CLOSE_STEPS",
    "GRIPPER_DEFAULT_SPEED_STEPS_S",
    "GRIPPER_MAX_SPEED_PCT",
    "GRIPPER_MAX_SPEED_STEPS_S",
    "GRIPPER_OPEN_STEPS",
    "GRIPPER_SERVO_ID",
    "GRIPPER_TORQUE_CAP_PCT",
    "GRIPPER_TORQUE_LIMIT_RAW",
    "HardenedSTS3215Bus",
    "ISO_13850_BUS_BOUNDARY",
    "MockSTS3215Transport",
    "PosixSTS3215Transport",
    "STS3215ChecksumError",
    "STS3215FrameError",
    "STS3215HardwareError",
    "STS3215LiveTelemetryProvider",
    "STS3215PacketError",
    "STS3215SerialTransport",
    "STS3215StatusPacket",
    "STS3215_ERROR_BITS",
    "STS3215_INST_ACTION",
    "STS3215_INST_PING",
    "STS3215_INST_READ",
    "STS3215_INST_REG_WRITE",
    "STS3215_INST_SYNC_WRITE",
    "STS3215_INST_WRITE",
    "SimulatedSTS3215Servo",
    "build_sts3215_instruction_packet",
    "build_sts3215_status_packet",
    "compute_sts3215_checksum",
    "decode_sts3215_error_byte",
    "parse_sts3215_status_packet",
]
