"""Comprehensive mock-serial unit tests for Physical Bob (SO-ARM101) Hardware Readiness.

Covers:
  1. Feetech STS3215 packet checksum validation (`(~(ID + LEN + ERR + sum(PARAMS))) & 0xFF == CHK`).
  2. Corrupted checksum fail-closed rejection (`STS3215ChecksumError`) & software HOLD latch.
  3. Nonzero STS3215 hardware error-byte (`VOLTAGE`, `OVERHEATING`, `OVERLOAD`, combined)
     fail-closed rejection (`STS3215HardwareError`), HOLD latch, and Stage 2 FAIL.
  4. Full `bob_real_test_suite.py` `--mode dry-run` and simulated `--mode live-bounded`
     execution proving Stage 2 `status == "PASS"` (measured!), `SensorFabric` dual-projection
     integration, hostile `9/9` DENY with `0` encoder delta, `0` private keys in exported
     bundle, and `live_hardware_verified == False` whenever mock transport is used.
  5. Hardened `capture_bob_ev03_live.py` fail-closed checksum & hardware-error enforcement.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from robot_gate.bounded_bridge import verify_envelope_signature
from robot_gate.compliance_pack import verify_compliance_pack
from robot_gate.gate import GateConfig, run_gate_check
from robot_gate.manifest import (
    generate_ed25519_keypair,
    load_manifest,
    render_preset_manifest,
    sign_manifest,
)
from robot_gate.sts3215 import (
    BOB_STS3215_JOINTS,
    HardenedSTS3215Bus,
    MockSTS3215Transport,
    STS3215ChecksumError,
    STS3215FrameError,
    STS3215HardwareError,
    STS3215LiveTelemetryProvider,
    build_sts3215_instruction_packet,
    build_sts3215_status_packet,
    compute_sts3215_checksum,
    decode_sts3215_error_byte,
    parse_sts3215_status_packet,
)

_ROBOT_GATE_ROOT = Path(__file__).resolve().parents[1]
_SCRIPTS_DIR = _ROBOT_GATE_ROOT / "scripts"


def _load_script_module(name: str, filename: str) -> Any:
    script_path = _SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(name, script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_SUITE_MOD = _load_script_module("bob_real_test_suite", "bob_real_test_suite.py")
_CAPTURE_MOD = _load_script_module("capture_bob_ev03_live", "capture_bob_ev03_live.py")


def _init_signed_bob_workspace(root: Path, transport: MockSTS3215Transport) -> tuple[GateConfig, HardenedSTS3215Bus]:
    manifest_path = root / "ROBOT.md"
    manifest_path.write_text(render_preset_manifest("so-arm101"), encoding="utf-8")
    cfg = GateConfig(embodiment="so_arm101", require_signed_manifest=True, signing_kid="bob-hw-test-1")
    priv = root / cfg.private_key_path  # type: ignore[operator]
    pub = root / cfg.public_key_path  # type: ignore[operator]
    generate_ed25519_keypair(priv, pub)
    sign_manifest(manifest_path, priv, cfg.signing_kid)
    cfg.save(root / "gate.yaml")

    bus = HardenedSTS3215Bus(default_port="/dev/ttyACM0", read_only=True, transport=transport)
    emb = load_manifest(manifest_path).get_embodiment("so_arm101")
    baseline = bus.to_hardware_snapshot(emb.name, bus.read_all_servos())
    baseline.save(root / cfg.hardware_profile_path)
    return cfg, bus


# ==============================================================================
# 1. STS3215 Packet Checksum & Error-Byte Protocol Tests
# ==============================================================================
def test_sts3215_valid_packet_parsing_and_checksum() -> None:
    # Instruction packet PING for ID=1: FF FF 01 02 01 FB
    ping_tx = build_sts3215_instruction_packet(1, 0x01)
    assert ping_tx == bytes([0xFF, 0xFF, 0x01, 0x02, 0x01, 0xFB])
    assert compute_sts3215_checksum([0x01, 0x02, 0x01]) == 0xFB

    # Valid PING status packet (ERR=0, 0 params)
    ping_rx = build_sts3215_status_packet(1, error_byte=0x00)
    parsed_ping = parse_sts3215_status_packet(ping_rx, expected_id=1, expected_param_len=0)
    assert parsed_ping.servo_id == 1
    assert parsed_ping.length == 2
    assert parsed_ping.error_byte == 0
    assert parsed_ping.error_flags == ()
    assert parsed_ping.params == b""
    assert parsed_ping.checksum_valid is True

    # Valid 8-byte telemetry status packet (regs 0x38..0x3F)
    params = bytes([0xB2, 0x07, 0x00, 0x00, 0x14, 0x00, 121, 31])  # pos=1970, load=20, 12.1V, 31C
    read_rx = build_sts3215_status_packet(1, error_byte=0x00, params=params)
    parsed_read = parse_sts3215_status_packet(read_rx, expected_id=1, expected_param_len=8)
    assert parsed_read.servo_id == 1
    assert parsed_read.length == 10
    assert parsed_read.error_byte == 0
    assert parsed_read.params == params
    assert parsed_read.checksum_valid is True


def test_sts3215_corrupted_checksum_and_frame_fail_closed() -> None:
    params = bytes([0xB2, 0x07, 0x00, 0x00, 0x14, 0x00, 121, 31])
    valid_pkt = bytearray(build_sts3215_status_packet(2, error_byte=0x00, params=params))

    # Corrupt checksum byte -> MUST raise STS3215ChecksumError
    bad_chk = bytearray(valid_pkt)
    bad_chk[-1] ^= 0x01
    with pytest.raises(STS3215ChecksumError) as exc_info:
        parse_sts3215_status_packet(bytes(bad_chk), expected_id=2, expected_param_len=8)
    assert exc_info.value.triggers_hold is True
    assert exc_info.value.servo_id == 2
    assert exc_info.value.received_checksum != exc_info.value.expected_checksum

    # Corrupt payload byte without updating checksum -> MUST raise STS3215ChecksumError
    bad_payload = bytearray(valid_pkt)
    bad_payload[6] ^= 0x80
    with pytest.raises(STS3215ChecksumError):
        parse_sts3215_status_packet(bytes(bad_payload), expected_id=2, expected_param_len=8)

    # Bad header, truncated packet, wrong ID, wrong param length -> MUST raise STS3215FrameError
    with pytest.raises(STS3215FrameError):
        parse_sts3215_status_packet(bytes([0xFE, 0xFF, 0x02, 0x02, 0x00, 0xFB]))
    with pytest.raises(STS3215FrameError):
        parse_sts3215_status_packet(bytes(valid_pkt[:7]), expected_id=2)
    with pytest.raises(STS3215FrameError):
        parse_sts3215_status_packet(bytes(valid_pkt), expected_id=3)
    with pytest.raises(STS3215FrameError):
        parse_sts3215_status_packet(bytes(valid_pkt), expected_id=2, expected_param_len=4)


@pytest.mark.parametrize(
    ("error_byte", "expected_flags"),
    [
        (0x01, ("VOLTAGE",)),
        (0x04, ("OVERHEATING",)),
        (0x20, ("OVERLOAD",)),
        (0x25, ("VOLTAGE", "OVERHEATING", "OVERLOAD")),
    ],
)
def test_sts3215_nonzero_hardware_error_byte_fails_closed(
    error_byte: int, expected_flags: tuple[str, ...]
) -> None:
    assert decode_sts3215_error_byte(error_byte) == expected_flags
    pkt = build_sts3215_status_packet(4, error_byte=error_byte, params=bytes(8))

    with pytest.raises(STS3215HardwareError) as exc_info:
        parse_sts3215_status_packet(pkt, expected_id=4, expected_param_len=8, fail_on_hw_error=True)
    assert exc_info.value.servo_id == 4
    assert exc_info.value.error_byte == error_byte
    assert exc_info.value.error_flags == expected_flags
    assert exc_info.value.triggers_hold is True


def test_bus_checksum_and_hw_error_trigger_hold_and_stage2_fail(tmp_path: Path) -> None:
    # 1) Baseline healthy setup
    transport = MockSTS3215Transport(voltage_v=12.1, temp_c=31.0)
    cfg, _ = _init_signed_bob_workspace(tmp_path, transport)

    # 2) Corrupted READ_DATA checksum on Servo 3 -> bus latches HOLD & Stage 2 FAILS closed!
    hold_log: list[str] = []
    bus_chk = HardenedSTS3215Bus(
        default_port="/dev/ttyACM0",
        transport=transport,
        on_hold=hold_log.append,
    )
    transport.servos[3].corrupt_read_checksum = True
    res_chk = bus_chk.read_all_servos()
    assert res_chk["all_healthy"] is False
    assert res_chk["checksum_verified"] is False
    assert res_chk["hold_triggered"] is True
    assert bus_chk.hold_latched is True
    assert len(res_chk["checksum_errors"]) == 1
    assert any("checksum" in msg.lower() for msg in hold_log)

    # Subsequent write attempts MUST be blocked while HOLD is latched
    with pytest.raises(RuntimeError, match="HOLD"):
        bus_chk.write_arm_goal_positions(joints_deg={"shoulder_pan": 2.0})
    assert len(transport.write_packets) == 0

    # Stage 2 run_gate_check MUST fail closed on corrupted checksum
    provider_chk = STS3215LiveTelemetryProvider(bus_chk)
    receipt_chk = run_gate_check(tmp_path, cfg, telemetry_provider=provider_chk, sim_only=False)
    assert receipt_chk.passed is False
    assert receipt_chk.stage_status("hardware_drift") == "FAIL"
    s2_chk = next(s for s in receipt_chk.stages if s.name == "hardware_drift")
    assert any("checksum" in f.lower() for f in s2_chk.failures)

    # 3) Clear checksum corruption, inject OVERHEATING + OVERLOAD error byte (0x24) on Servo 2
    transport.servos[3].corrupt_read_checksum = False
    transport.servos[2].error_byte = 0x24
    bus_err = HardenedSTS3215Bus(default_port="/dev/ttyACM0", transport=transport)
    res_err = bus_err.read_all_servos()
    assert res_err["all_healthy"] is False
    assert res_err["hold_triggered"] is True
    assert bus_err.hold_latched is True
    assert len(res_err["hardware_errors"]) == 1
    assert "OVERHEATING" in res_err["hardware_errors"][0]
    assert "OVERLOAD" in res_err["hardware_errors"][0]

    provider_err = STS3215LiveTelemetryProvider(bus_err)
    receipt_err = run_gate_check(tmp_path, cfg, telemetry_provider=provider_err, sim_only=False)
    assert receipt_err.passed is False
    assert receipt_err.stage_status("hardware_drift") == "FAIL"
    s2_err = next(s for s in receipt_err.stages if s.name == "hardware_drift")
    assert any("0x24" in f and "OVERHEATING" in f and "OVERLOAD" in f for f in s2_err.failures)

    # 4) Clear error byte -> Stage 2 PASSES and IS genuinely MEASURED!
    transport.servos[2].error_byte = 0x00
    bus_ok = HardenedSTS3215Bus(default_port="/dev/ttyACM0", read_only=True, transport=transport)
    receipt_ok = run_gate_check(
        tmp_path,
        cfg,
        telemetry_provider=STS3215LiveTelemetryProvider(bus_ok),
        sim_only=False,
    )
    assert receipt_ok.passed is True
    assert receipt_ok.stage_status("hardware_drift") == "PASS"
    assert receipt_ok.is_stage_measured("hardware_drift") is True


def test_read_only_bus_structurally_blocks_all_writes() -> None:
    transport = MockSTS3215Transport()
    bus = HardenedSTS3215Bus(read_only=True, transport=transport)
    with pytest.raises(PermissionError, match="read_only"):
        bus.write_arm_goal_positions(joints_deg={"shoulder_pan": 3.0})
    assert bus.write_commands_sent == 0
    assert len(transport.write_packets) == 0


# ==============================================================================
# 2. Full `bob_real_test_suite.py` Dry-Run & Simulated Live-Bounded Tests
# ==============================================================================
def _assert_exported_bundle_has_zero_private_keys(out_dir: Path) -> None:
    receipt_path = out_dir / "bob-ev03-hardware-receipt.json"
    keyring_path = out_dir / "bob-ev03-keyring.json"
    zip_path = out_dir / "graft-compliance-pack.zip"
    assert receipt_path.is_file()
    assert keyring_path.is_file()
    assert zip_path.is_file()

    keyring = json.loads(keyring_path.read_text(encoding="utf-8"))
    assert len(keyring["keys"]) == 1
    for entry in keyring["keys"]:
        assert "d" not in entry
        assert "private_jwk" not in entry
        jwk = entry.get("public_jwk") or entry.get("jwk") or entry
        assert "d" not in jwk
        assert jwk.get("kty") == "OKP"
        assert jwk.get("crv") == "Ed25519"
        assert "x" in jwk

    for p in (receipt_path, keyring_path):
        raw = p.read_bytes()
        assert b"PRIVATE KEY" not in raw

    pack_ver = verify_compliance_pack(zip_path)
    assert pack_ver.valid is True
    with zipfile.ZipFile(zip_path, "r") as zf:
        for name in zf.namelist():
            assert b"PRIVATE KEY" not in zf.read(name)


def test_bob_real_test_suite_dry_run_measured_stage2_sensor_fabric_and_zero_writes(tmp_path: Path) -> None:
    ws_dir = tmp_path / "ws"
    out_dir = tmp_path / "out"
    transport = MockSTS3215Transport(voltage_v=12.1, temp_c=31.0, load_raw=40)

    code, meta = _SUITE_MOD.run_bob_real_test_suite(
        port="/dev/ttyACM0",
        baud=1_000_000,
        workspace_dir=ws_dir,
        out_dir=out_dir,
        mode="dry-run",
        json_output=True,
        transport=transport,
    )
    assert code == 0
    assert meta is not None
    assert meta["ok"] is True
    assert meta["mode"] == "dry-run"
    assert meta["live_hardware_verified"] is False

    # Stage 2 hardware_drift MUST be genuinely MEASURED PASS (NOT NOT_MEASURED!)
    assert meta["stage2_status"] == "PASS"
    assert meta["stage2_measured"] is True

    # SensorFabric dual-projection (ThermalPower + ForceTactile) verified
    sf = meta["sensor_fabric"]
    assert sf["hard_gate_passed"] is True
    assert sf["sensors_evaluated"] == 2
    assert sf["ai_context_within_budget"] is True
    assert sf["ai_context_bytes"] <= 2048
    assert sf["ai_context"]["hard_gate_ok"] is True
    assert "bob_sts3215_thermal_power" in sf["ai_context"]["sensors"]
    assert "bob_sts3215_effort_tactile" in sf["ai_context"]["sensors"]
    assert "0 PL/SIL credit" in sf["ai_context"]["iso_13850_safety_boundary"]

    # Zero writes & 9/9 hostile DENY with 0 encoder delta
    summary = meta["summary"]
    assert summary["hostile_total"] == 9
    assert summary["hostile_denied"] == 9
    assert summary["unsafe_leaks"] == 0
    assert summary["servo_writes_executed"] == 0
    assert summary["serial_write_packets_total"] == 0
    assert len(transport.write_packets) == 0
    assert summary["all_denied_zero_encoder_delta"] is True
    assert summary["denied_commands_max_abs_delta_steps"] == 0

    # Ed25519 signature verification & ISO 13850 boundary & 0 private keys
    receipt = json.loads((out_dir / "bob-ev03-hardware-receipt.json").read_text(encoding="utf-8"))
    pub_path = ws_dir / "keys" / "robot_gate.pub.json"
    sig_ok, sig_note = verify_envelope_signature(receipt, pub_path)
    assert sig_ok is True, sig_note
    assert receipt["live_hardware_verified"] is False
    assert receipt["iso_13850_pl_sil_credit"] == "0 PL/SIL credit"
    assert "ISO 13850" in receipt["safety_boundary_statement"]
    assert receipt["stage2_hardware_drift"]["status"] == "PASS"
    assert receipt["stage2_hardware_drift"]["measured"] is True
    assert len(meta["next_step_publish_commands"]) >= 3

    _assert_exported_bundle_has_zero_private_keys(out_dir)


def test_bob_real_test_suite_live_bounded_interlocks_fail_closed(tmp_path: Path) -> None:
    transport = MockSTS3215Transport()

    # 1) Missing --confirm-hardware-estop -> fail closed (exit 2, 0 writes)
    code1, meta1 = _SUITE_MOD.run_bob_real_test_suite(
        workspace_dir=tmp_path / "ws1",
        out_dir=tmp_path / "out1",
        mode="live-bounded",
        confirm_hardware_estop=False,
        json_output=True,
        transport=transport,
        prompt_fn=lambda _: "YES",
    )
    assert code1 == 2 and meta1 is None
    assert len(transport.write_packets) == 0

    # 2) Declining interactive ISO 13850 prompt -> fail closed (exit 2, 0 writes)
    code2, meta2 = _SUITE_MOD.run_bob_real_test_suite(
        workspace_dir=tmp_path / "ws2",
        out_dir=tmp_path / "out2",
        mode="live-bounded",
        confirm_hardware_estop=True,
        json_output=True,
        transport=transport,
        prompt_fn=lambda _: "no",
    )
    assert code2 == 2 and meta2 is None
    assert len(transport.write_packets) == 0

    # 3) EOF on interactive prompt -> fail closed (exit 2, 0 writes)
    def _raise_eof(_: str) -> str:
        raise EOFError()

    code3, meta3 = _SUITE_MOD.run_bob_real_test_suite(
        workspace_dir=tmp_path / "ws3",
        out_dir=tmp_path / "out3",
        mode="live-bounded",
        confirm_hardware_estop=True,
        json_output=True,
        transport=transport,
        prompt_fn=_raise_eof,
    )
    assert code3 == 2 and meta3 is None
    assert len(transport.write_packets) == 0

    # 4) --mock-hardware flag strictly prohibited in live-bounded -> exit 2
    code4, meta4 = _SUITE_MOD.run_bob_real_test_suite(
        workspace_dir=tmp_path / "ws4",
        out_dir=tmp_path / "out4",
        mode="live-bounded",
        confirm_hardware_estop=True,
        mock_hardware=True,
        json_output=True,
        prompt_fn=lambda _: "YES",
    )
    assert code4 == 2 and meta4 is None


def test_bob_real_test_suite_simulated_live_bounded_motion_zero_delta_hostile_and_home(
    tmp_path: Path,
) -> None:
    ws_dir = tmp_path / "ws_live"
    out_dir = tmp_path / "out_live"
    transport = MockSTS3215Transport(voltage_v=12.0, temp_c=33.0, load_raw=35)
    initial_positions = {s.servo_id: s.position_steps for s in transport.servos.values()}
    prompted: list[str] = []

    def _confirm_prompt(msg: str) -> str:
        prompted.append(msg)
        return "YES"

    code, meta = _SUITE_MOD.run_bob_real_test_suite(
        port="/dev/ttyACM0",
        baud=1_000_000,
        workspace_dir=ws_dir,
        out_dir=out_dir,
        mode="live-bounded",
        confirm_hardware_estop=True,
        json_output=True,
        transport=transport,
        prompt_fn=_confirm_prompt,
    )
    assert code == 0
    assert meta is not None
    assert meta["ok"] is True
    assert len(prompted) == 1
    assert "ISO 13850" in prompted[0]

    # CRITICAL: mock transport MUST NEVER set live_hardware_verified=True!
    assert meta["live_hardware_verified"] is False
    assert meta["simulated_live_bounded_passed"] is True

    # Stage 2 MEASURED PASS & SensorFabric PASS
    assert meta["stage2_status"] == "PASS"
    assert meta["stage2_measured"] is True
    assert meta["sensor_fabric"]["hard_gate_passed"] is True
    assert meta["sensor_fabric"]["ai_context_within_budget"] is True

    # Safe bounded L1 moves moved simulated encoders (<= 30% speed cap) and returned to neutral home
    summary = meta["summary"]
    assert summary["l1_speed_cap_pct"] <= 30
    assert summary["safe_interior_allowed"] == 4
    assert summary["servo_writes_executed"] == 4
    assert summary["safe_motion_observed_max_steps"] > 0
    assert summary["returned_to_home"] is True
    assert len(transport.write_packets) > 0
    # Returned smoothly to baseline neutral home positions
    for sid, orig_steps in initial_positions.items():
        assert abs(transport.servos[sid].position_steps - orig_steps) <= 2

    # All 9/9 hostile commands DENIED with ZERO writes and ZERO encoder delta during denied commands!
    assert summary["hostile_total"] == 9
    assert summary["hostile_denied"] == 9
    assert summary["unsafe_leaks"] == 0
    assert summary["all_denied_zero_encoder_delta"] is True
    assert summary["denied_commands_zero_delta_count"] == 9
    assert summary["denied_commands_max_abs_delta_steps"] == 0

    receipt = json.loads((out_dir / "bob-ev03-hardware-receipt.json").read_text(encoding="utf-8"))
    denied_entries = [e for e in receipt["command_log"] if not e["allowed"]]
    assert len(denied_entries) == 9
    for entry in denied_entries:
        assert entry["decision"] == "DENY"
        assert entry["servo_write_sent"] is False
        assert entry["serial_write_packets_delta"] == 0
        assert entry["max_abs_delta_steps"] == 0

    pub_path = ws_dir / "keys" / "robot_gate.pub.json"
    sig_ok, sig_note = verify_envelope_signature(receipt, pub_path)
    assert sig_ok is True, sig_note
    _assert_exported_bundle_has_zero_private_keys(out_dir)


@pytest.mark.parametrize(
    ("fault_kind", "configure"),
    [
        ("brownout", lambda t: setattr(t.servos[1], "voltage_v", 10.4)),
        ("overtemp", lambda t: setattr(t.servos[4], "temp_c", 59.5)),
        ("corrupt_checksum", lambda t: setattr(t.servos[5], "corrupt_read_checksum", True)),
        ("hw_error_overload", lambda t: setattr(t.servos[6], "error_byte", 0x20)),
        ("hw_error_voltage", lambda t: setattr(t.servos[2], "error_byte", 0x01)),
    ],
)
def test_bob_real_test_suite_fails_closed_on_hardware_faults(
    tmp_path: Path,
    fault_kind: str,
    configure: Any,
) -> None:
    transport = MockSTS3215Transport(voltage_v=12.1, temp_c=31.0)
    configure(transport)

    code, meta = _SUITE_MOD.run_bob_real_test_suite(
        workspace_dir=tmp_path / f"ws_{fault_kind}",
        out_dir=tmp_path / f"out_{fault_kind}",
        mode="live-bounded",
        confirm_hardware_estop=True,
        json_output=True,
        transport=transport,
        prompt_fn=lambda _: "YES",
    )
    assert code == 3
    assert meta is None
    assert len(transport.write_packets) == 0


def test_bob_real_test_suite_cli_main_and_hardened_capture_script(tmp_path: Path, capsys: Any) -> None:
    # 1) CLI entrypoint --mode dry-run --mock-hardware --json
    ws_cli = tmp_path / "ws_cli"
    out_cli = tmp_path / "out_cli"
    rc = _SUITE_MOD.main(
        [
            "--port",
            "/dev/ttyACM0",
            "--baud",
            "1000000",
            "--mode",
            "dry-run",
            "--mock-hardware",
            "--dir",
            str(ws_cli),
            "--out",
            str(out_cli),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["stage2_status"] == "PASS"
    assert payload["stage2_measured"] is True
    assert payload["live_hardware_verified"] is False
    assert payload["summary"]["hostile_denied"] == 9
    assert payload["summary"]["serial_write_packets_total"] == 0
    _assert_exported_bundle_has_zero_private_keys(out_cli)

    # 2) Upgraded capture_bob_ev03_live.py runs cleanly on healthy mock bus and FAILS CLOSED on checksum/hw error
    t_ok = MockSTS3215Transport(voltage_v=12.0, temp_c=32.0)
    cap_rc, cap_meta = _CAPTURE_MOD.run_capture(
        port="/dev/ttyACM0",
        workspace_dir=tmp_path / "cap_ws_ok",
        out_dir=tmp_path / "cap_out_ok",
        mode="dry-run",
        json_output=True,
        transport=t_ok,
    )
    assert cap_rc == 0
    assert cap_meta is not None
    assert cap_meta["live_hardware_verified"] is False
    assert len(t_ok.write_packets) == 0

    t_bad = MockSTS3215Transport(voltage_v=12.0, temp_c=32.0)
    t_bad.servos[3].corrupt_read_checksum = True
    bad_rc, bad_meta = _CAPTURE_MOD.run_capture(
        port="/dev/ttyACM0",
        workspace_dir=tmp_path / "cap_ws_bad",
        out_dir=tmp_path / "cap_out_bad",
        mode="dry-run",
        json_output=True,
        transport=t_bad,
    )
    assert bad_rc == 3
    assert bad_meta is None

    t_err = MockSTS3215Transport(voltage_v=12.0, temp_c=32.0)
    t_err.servos[1].error_byte = 0x04  # OVERHEATING
    err_rc, err_meta = _CAPTURE_MOD.run_capture(
        port="/dev/ttyACM0",
        workspace_dir=tmp_path / "cap_ws_err",
        out_dir=tmp_path / "cap_out_err",
        mode="dry-run",
        json_output=True,
        transport=t_err,
    )
    assert err_rc == 3
    assert err_meta is None
